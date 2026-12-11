//! 对端身份与信任状态（TOFU）。
//!
//! 这是 S4（心跳验签）与 S6（TLS 指纹 pinning）共同的判定依据：
//! **`peer_id` 与公钥绑定，绑不上了就说明要么对端重装、要么有人在冒充。**
//!
//! 状态机：
//!
//! ```text
//! 首次见到 ──> tofu ──用户确认──> trusted
//!               │                    │
//!               │同 id 换公钥        │同 id 换公钥
//!               ▼                    ▼
//!            revoked <───────────────┘
//! ```
//!
//! - `tofu`：已记录指纹但用户未确认。可用于文本消息，**不可**用于文件传输。
//! - `trusted`：用户确认过短指纹。完整功能。
//! - `revoked`：同 `peer_id` 出现不同指纹。**永久拒绝**，直到用户手工重置。
//!
//! 表由本模块自行创建（`ensure_schema`），不依赖 `db.rs` 的迁移流程，
//! 这样 S3 可以独立合入、独立回滚。

use sqlx::{Pool, Sqlite};

/// 信任状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustState {
    /// 已固定指纹，但用户尚未确认。
    Tofu,
    /// 用户已确认（比对过短指纹）。
    Trusted,
    /// 同一 `peer_id` 出现不同指纹，永久拒绝。
    Revoked,
}

impl TrustState {
    pub fn as_str(self) -> &'static str {
        match self {
            TrustState::Tofu => "tofu",
            TrustState::Trusted => "trusted",
            TrustState::Revoked => "revoked",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "tofu" => Some(TrustState::Tofu),
            "trusted" => Some(TrustState::Trusted),
            "revoked" => Some(TrustState::Revoked),
            _ => None,
        }
    }

    /// 是否允许用于文件传输。只有 `trusted` 可以。
    pub fn allows_file_transfer(self) -> bool {
        matches!(self, TrustState::Trusted)
    }

    /// 是否允许建立连接（`revoked` 一律拒绝）。
    pub fn allows_connection(self) -> bool {
        !matches!(self, TrustState::Revoked)
    }
}

/// 一条已记录的对端身份。
#[derive(Debug, Clone)]
pub struct PeerIdentity {
    /// 即 `device_id`。
    pub peer_id: String,
    /// SPKI DER 的 SHA-256，32 字节。
    pub spki_sha256: Vec<u8>,
    pub display_name: Option<String>,
    pub trust_state: TrustState,
    pub first_seen: i64,
    pub last_seen: i64,
    pub revoked_reason: Option<String>,
}

/// 把一次观测结果与既有记录比对后的结论。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObserveOutcome {
    /// 全新设备，已按 TOFU 记录。
    FirstSeen,
    /// 指纹一致，更新 last_seen。
    Known,
    /// 同 id 不同指纹 —— 已置为 revoked。调用方**必须**拒绝该连接并告警。
    KeyChanged {
        /// 原先固定的指纹（hex，便于日志比对，不含密钥材料）。
        previous: String,
    },
    /// 该 id 已处于 revoked，继续拒绝。
    StillRevoked,
    /// 数据库错误。
    Failed(String),
}

impl ObserveOutcome {
    /// 观测后该设备的信任状态。
    ///
    /// `Failed` 归为 [`TrustState::Tofu`]：数据库出错时我们**不知道**它是否被撤销，
    /// 但心跳层仍应允许其上线并继续观察；真正的门禁在 TLS 握手与文件传输处，
    /// 那两处会再次查询本表，不会因为这里的宽松而放行。
    pub fn trust_state(&self) -> TrustState {
        match self {
            ObserveOutcome::FirstSeen | ObserveOutcome::Known | ObserveOutcome::Failed(_) => {
                TrustState::Tofu
            }
            // 换钥与已撤销都不允许连接。
            ObserveOutcome::KeyChanged { .. } | ObserveOutcome::StillRevoked => TrustState::Revoked,
        }
    }

    /// 观测后是否允许与该设备通信。
    pub fn allows_connection(&self) -> bool {
        self.trust_state().allows_connection()
    }
}

/// 判断 `device_id` 是否为合法格式（52 位大写 base32）。
pub fn is_valid_peer_id(id: &str) -> bool {
    id.len() == crate::identity::DEVICE_ID_LEN
        && id
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
}

/// 建表（幂等）。
pub async fn ensure_schema(pool: &Pool<Sqlite>) -> Result<(), String> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS peer_identity (
            peer_id        TEXT PRIMARY KEY,
            spki_sha256    BLOB NOT NULL,
            display_name   TEXT,
            trust_state    TEXT NOT NULL,
            first_seen     INTEGER NOT NULL,
            last_seen      INTEGER NOT NULL,
            revoked_reason TEXT
        )",
    )
    .execute(pool)
    .await
    .map_err(|e| format!("创建 peer_identity 表失败: {e}"))?;
    Ok(())
}

/// `peer_identity` 一行的原始列，避免在签名里直接写七元组。
type IdentityRow = (
    String,
    Vec<u8>,
    Option<String>,
    String,
    i64,
    i64,
    Option<String>,
);

/// 读取某对端的身份记录。
pub async fn get(pool: &Pool<Sqlite>, peer_id: &str) -> Result<Option<PeerIdentity>, String> {
    let row: Option<IdentityRow> = sqlx::query_as(
        "SELECT peer_id, spki_sha256, display_name, trust_state, first_seen, last_seen, \
             revoked_reason FROM peer_identity WHERE peer_id = ?",
    )
    .bind(peer_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("查询 peer_identity 失败: {e}"))?;

    row.map(PeerIdentity::try_from).transpose()
}

impl TryFrom<IdentityRow> for PeerIdentity {
    type Error = String;

    fn try_from(row: IdentityRow) -> Result<Self, String> {
        let (peer_id, spki_sha256, display_name, state, first_seen, last_seen, reason) = row;
        let trust_state =
            TrustState::parse(&state).ok_or_else(|| format!("未知信任状态: {state}"))?;
        Ok(PeerIdentity {
            peer_id,
            spki_sha256,
            display_name,
            trust_state,
            first_seen,
            last_seen,
            revoked_reason: reason,
        })
    }
}

/// 取某对端已固定的指纹；无记录返回 `None`。
pub async fn pinned_fingerprint(
    pool: &Pool<Sqlite>,
    peer_id: &str,
) -> Result<Option<Vec<u8>>, String> {
    Ok(get(pool, peer_id).await?.map(|p| p.spki_sha256))
}

/// 记录一次「见到该设备」的观测，并返回处置结论。
///
/// 这是整套 TOFU 的核心：**唯一能改写 `addr` 的前提是这里返回
/// `FirstSeen` 或 `Known`**。返回 `KeyChanged`/`StillRevoked` 时，
/// 调用方不得更新 peer 地址、不得接受连接。
///
/// 指纹以 `spki_sha256` 为准（32 字节），`peer_id` 是它的 base32 编码，
/// 二者冗余存储是为了让「同 id 换钥」这种不合法组合可被检出。
pub async fn observe(
    pool: &Pool<Sqlite>,
    peer_id: &str,
    spki_sha256: &[u8],
    display_name: Option<&str>,
    now: i64,
) -> ObserveOutcome {
    if !is_valid_peer_id(peer_id) {
        return ObserveOutcome::Failed("device_id 格式非法".to_string());
    }
    if spki_sha256.len() != 32 {
        return ObserveOutcome::Failed("SPKI 指纹长度必须为 32 字节".into());
    }
    // 双列绑定：peer_id 必须等于指纹的 base32 编码。不匹配即拒绝，
    // 使任何调用方漏验时也无法用错误指纹污染他人 peer_id 行。
    let derived = data_encoding::BASE32_NOPAD.encode(spki_sha256);
    if derived != peer_id {
        return ObserveOutcome::Failed("device_id 与 SPKI 指纹不匹配".into());
    }

    if let Err(e) = ensure_schema(pool).await {
        return ObserveOutcome::Failed(e);
    }

    let existing = match get(pool, peer_id).await {
        Ok(v) => v,
        Err(e) => return ObserveOutcome::Failed(e),
    };

    match existing {
        None => {
            let res = sqlx::query(
                "INSERT INTO peer_identity \
                 (peer_id, spki_sha256, display_name, trust_state, first_seen, last_seen) \
                 VALUES (?, ?, ?, 'tofu', ?, ?)",
            )
            .bind(peer_id)
            .bind(spki_sha256)
            .bind(display_name)
            .bind(now)
            .bind(now)
            .execute(pool)
            .await;

            match res {
                Ok(_) => ObserveOutcome::FirstSeen,
                Err(e) => {
                    // 并发首见竞态（心跳与 WS 认证同时插入）：另一路已落库。
                    // 重读并按既有记录比对，而不是笼统 Failed 让上层放行。
                    match get(pool, peer_id).await {
                        Ok(Some(rec2)) if rec2.spki_sha256 == spki_sha256 => {
                            let _ = sqlx::query(
                                "UPDATE peer_identity SET last_seen = ? WHERE peer_id = ?",
                            )
                            .bind(now)
                            .bind(peer_id)
                            .execute(pool)
                            .await;
                            if rec2.trust_state == TrustState::Revoked {
                                ObserveOutcome::StillRevoked
                            } else {
                                ObserveOutcome::Known
                            }
                        }
                        Ok(Some(rec2)) => {
                            let previous = hex(&rec2.spki_sha256);
                            let _ = sqlx::query(
                                "UPDATE peer_identity SET trust_state = 'revoked', \
                                 revoked_reason = ?, last_seen = ? WHERE peer_id = ?",
                            )
                            .bind("同 device_id 出现不同公钥")
                            .bind(now)
                            .bind(peer_id)
                            .execute(pool)
                            .await;
                            // 换钥即撤销：同步关闭 P2P 会话（与 mark_revoked 钩子对齐）。
                            crate::transport::close_session_for(peer_id);
                            ObserveOutcome::KeyChanged { previous }
                        }
                        _ => ObserveOutcome::Failed(format!("写入 peer_identity 失败: {e}")),
                    }
                }
            }
        }
        Some(rec) => {
            // 先比指纹：这是「同 id 换钥」的唯一判据。
            if rec.spki_sha256 != spki_sha256 {
                let previous = hex(&rec.spki_sha256);
                let reason = "同 device_id 出现不同公钥";
                let res = sqlx::query(
                    "UPDATE peer_identity SET trust_state = 'revoked', revoked_reason = ?, \
                     last_seen = ? WHERE peer_id = ?",
                )
                .bind(reason)
                .bind(now)
                .bind(peer_id)
                .execute(pool)
                .await;
                if res.is_ok() {
                    // 换钥即撤销：同步关闭 P2P 会话（与 mark_revoked 钩子对齐）。
                    crate::transport::close_session_for(peer_id);
                }
                return match res {
                    Ok(_) => ObserveOutcome::KeyChanged { previous },
                    Err(e) => ObserveOutcome::Failed(format!("标记 revoked 失败: {e}")),
                };
            }

            if rec.trust_state == TrustState::Revoked {
                // 指纹一致但仍处于 revoked：保持拒绝，等用户手工重置。
                let _ = sqlx::query("UPDATE peer_identity SET last_seen = ? WHERE peer_id = ?")
                    .bind(now)
                    .bind(peer_id)
                    .execute(pool)
                    .await;
                return ObserveOutcome::StillRevoked;
            }

            let res = sqlx::query(
                "UPDATE peer_identity SET last_seen = ?, \
                 display_name = COALESCE(?, display_name) WHERE peer_id = ?",
            )
            .bind(now)
            .bind(display_name)
            .bind(peer_id)
            .execute(pool)
            .await;

            match res {
                Ok(_) => ObserveOutcome::Known,
                Err(e) => ObserveOutcome::Failed(format!("更新 peer_identity 失败: {e}")),
            }
        }
    }
}

/// 用户确认某设备（配对）。只对 `tofu` 或 `revoked` 有效。
///
/// 返回 `Err` 表示该设备不存在，或需要重新扫描（指纹已变）。
pub async fn mark_trusted(pool: &Pool<Sqlite>, peer_id: &str) -> Result<(), String> {
    let affected = sqlx::query(
        "UPDATE peer_identity SET trust_state = 'trusted', revoked_reason = NULL \
         WHERE peer_id = ? AND trust_state IN ('tofu', 'revoked')",
    )
    .bind(peer_id)
    .execute(pool)
    .await
    .map_err(|e| format!("更新信任状态失败: {e}"))?
    .rows_affected();

    if affected == 0 {
        return Err("该设备不存在或已是可信状态".to_string());
    }
    Ok(())
}

/// 手工撤销（用于「重置身份」或用户主动解除信任）。
pub async fn mark_revoked(pool: &Pool<Sqlite>, peer_id: &str, reason: &str) -> Result<(), String> {
    sqlx::query(
        "UPDATE peer_identity SET trust_state = 'revoked', revoked_reason = ? WHERE peer_id = ?",
    )
    .bind(reason)
    .bind(peer_id)
    .execute(pool)
    .await
    .map_err(|e| format!("撤销信任失败: {e}"))?;
    // 撤销即关闭该设备可能存在的 P2P 会话（新通道另有 DB 复核兜底）。
    crate::transport::close_session_for(peer_id);
    Ok(())
}

/// 删除记录（用户彻底忘记该设备）。
pub async fn forget(pool: &Pool<Sqlite>, peer_id: &str) -> Result<(), String> {
    sqlx::query("DELETE FROM peer_identity WHERE peer_id = ?")
        .bind(peer_id)
        .execute(pool)
        .await
        .map_err(|e| format!("删除 peer_identity 失败: {e}"))?;
    Ok(())
}

/// 列出全部已记录的对端身份（UI 的「可信设备管理」用）。
pub async fn list(pool: &Pool<Sqlite>) -> Result<Vec<PeerIdentity>, String> {
    ensure_schema(pool).await?;
    let rows: Vec<IdentityRow> = sqlx::query_as(
        "SELECT peer_id, spki_sha256, display_name, trust_state, first_seen, last_seen, \
             revoked_reason FROM peer_identity ORDER BY last_seen DESC",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| format!("列出 peer_identity 失败: {e}"))?;

    // 状态列损坏的行跳过，不让一行脏数据毁掉整个列表。
    Ok(rows
        .into_iter()
        .filter_map(|row| PeerIdentity::try_from(row).ok())
        .collect())
}

/// 设备指纹分组展示形式（每 4 字符一组，完整 52 字符），供用户在两台
/// 设备间比对确认（与 identity::display_id 同格式，供无 Identity 的
/// 场景复用）。
pub fn display_fingerprint(peer_id: &str) -> String {
    let chars: Vec<char> = peer_id.chars().collect();
    chars
        .chunks(4)
        .map(|c| c.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join("-")
}

/// 小写 hex 编码，仅用于日志与 UI 展示指纹（不含密钥材料）。
pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;

    /// 内存 SQLite，测试用。不落盘，因此不受本机 `%TEMP%` 权限限制。
    async fn mem_pool() -> Pool<Sqlite> {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:")
            .await
            .expect("打开内存数据库失败");
        ensure_schema(&pool).await.expect("建表失败");
        pool
    }

    #[test]
    fn peer_id_format_validation() {
        assert!(is_valid_peer_id(&"A".repeat(52)));
        assert!(is_valid_peer_id(&"7".repeat(52)));
        assert!(!is_valid_peer_id(""), "空串");
        assert!(!is_valid_peer_id(&"A".repeat(51)), "过短");
        assert!(!is_valid_peer_id(&"a".repeat(52)), "必须大写");
        assert!(
            !is_valid_peer_id(&format!("{}=", "A".repeat(51))),
            "不允许 padding"
        );
    }

    #[tokio::test]
    async fn first_seen_records_as_tofu() {
        let pool = mem_pool().await;
        let id = Identity::load_or_create(&temp_dir("tofu-first")).unwrap();
        let outcome = observe(&pool, &id.device_id(), id.spki_sha256(), Some("小明"), 1000).await;
        assert_eq!(outcome, ObserveOutcome::FirstSeen);

        let rec = get(&pool, &id.device_id()).await.unwrap().unwrap();
        assert_eq!(rec.trust_state, TrustState::Tofu);
        assert_eq!(rec.display_name.as_deref(), Some("小明"));
        assert_eq!(rec.first_seen, 1000);
        assert!(!rec.trust_state.allows_file_transfer(), "tofu 不可传文件");
        assert!(rec.trust_state.allows_connection(), "tofu 可连接");
    }

    #[tokio::test]
    async fn second_observation_is_known_and_refreshes_last_seen() {
        let pool = mem_pool().await;
        let id = Identity::load_or_create(&temp_dir("tofu-known")).unwrap();
        observe(&pool, &id.device_id(), id.spki_sha256(), None, 1000).await;

        let outcome = observe(&pool, &id.device_id(), id.spki_sha256(), None, 2000).await;
        assert_eq!(outcome, ObserveOutcome::Known);

        let rec = get(&pool, &id.device_id()).await.unwrap().unwrap();
        assert_eq!(rec.last_seen, 2000);
        assert_eq!(rec.first_seen, 1000, "first_seen 不应被覆盖");
    }

    #[tokio::test]
    async fn mismatched_id_fingerprint_rejected_before_write() {
        // observe 内双列绑定：peer_id 必须等于指纹的 base32 编码。
        // 攻击者把 b 的公钥挂在 a 的 id 下（指纹与 id 不匹配）在写入前
        // 即被拒绝，既移除了「用错误指纹污染他人行」的面，也使原记录
        // 不被改写/撤销（KeyChanged 分支保留为不可达防御层，由心跳与
        // WS 认证层的同样绑定保证）。
        let pool = mem_pool().await;
        let a = Identity::load_or_create(&temp_dir("swap-a")).unwrap();
        let b = Identity::load_or_create(&temp_dir("swap-b")).unwrap();
        let peer_id = a.device_id();

        observe(&pool, &peer_id, a.spki_sha256(), None, 1000).await;
        let outcome = observe(&pool, &peer_id, b.spki_sha256(), None, 2000).await;
        assert!(
            matches!(outcome, ObserveOutcome::Failed(_)),
            "错配对必须被拒绝，实际: {outcome:?}"
        );

        let rec = get(&pool, &peer_id).await.unwrap().unwrap();
        assert_eq!(rec.trust_state, TrustState::Tofu, "错配不得污染原记录");
        assert_eq!(rec.spki_sha256, a.spki_sha256().to_vec());
    }

    #[tokio::test]
    async fn revoked_stays_revoked_even_with_matching_key() {
        let pool = mem_pool().await;
        let a = Identity::load_or_create(&temp_dir("revoke-a")).unwrap();
        let peer_id = a.device_id();

        observe(&pool, &peer_id, a.spki_sha256(), None, 1000).await;
        mark_revoked(&pool, &peer_id, "同 device_id 出现不同公钥")
            .await
            .unwrap();

        // 原公钥回来也不能自动恢复（须用户在前端重新确认）。
        let outcome = observe(&pool, &peer_id, a.spki_sha256(), None, 3000).await;
        assert_eq!(outcome, ObserveOutcome::StillRevoked);

        let rec = get(&pool, &peer_id).await.unwrap().unwrap();
        assert_eq!(rec.trust_state, TrustState::Revoked);
    }

    #[tokio::test]
    async fn invalid_inputs_are_rejected() {
        let pool = mem_pool().await;
        let id = Identity::load_or_create(&temp_dir("invalid")).unwrap();

        // device_id 格式非法
        let r = observe(&pool, "not-a-device-id", id.spki_sha256(), None, 1).await;
        assert!(matches!(r, ObserveOutcome::Failed(_)));

        // 指纹长度非法
        let r = observe(&pool, &id.device_id(), &[0u8; 16], None, 1).await;
        assert!(matches!(r, ObserveOutcome::Failed(_)));
    }

    #[tokio::test]
    async fn trust_state_transitions() {
        let pool = mem_pool().await;
        let id = Identity::load_or_create(&temp_dir("transitions")).unwrap();
        let peer_id = id.device_id();

        // 不存在时不能确认
        assert!(mark_trusted(&pool, &peer_id).await.is_err());

        observe(&pool, &peer_id, id.spki_sha256(), None, 1000).await;
        mark_trusted(&pool, &peer_id).await.unwrap();
        let rec = get(&pool, &peer_id).await.unwrap().unwrap();
        assert_eq!(rec.trust_state, TrustState::Trusted);
        assert!(rec.trust_state.allows_file_transfer(), "trusted 才可传文件");

        mark_revoked(&pool, &peer_id, "用户手工撤销").await.unwrap();
        let rec = get(&pool, &peer_id).await.unwrap().unwrap();
        assert_eq!(rec.trust_state, TrustState::Revoked);
        assert_eq!(rec.revoked_reason.as_deref(), Some("用户手工撤销"));

        // revoked 可被用户重新确认（重置）
        mark_trusted(&pool, &peer_id).await.unwrap();
        let rec = get(&pool, &peer_id).await.unwrap().unwrap();
        assert_eq!(rec.trust_state, TrustState::Trusted);
        assert!(rec.revoked_reason.is_none(), "重新信任应清除撤销原因");
    }

    #[tokio::test]
    async fn list_and_forget() {
        let pool = mem_pool().await;
        let a = Identity::load_or_create(&temp_dir("list-a")).unwrap();
        let b = Identity::load_or_create(&temp_dir("list-b")).unwrap();

        observe(&pool, &a.device_id(), a.spki_sha256(), Some("A"), 1000).await;
        observe(&pool, &b.device_id(), b.spki_sha256(), Some("B"), 2000).await;

        let all = list(&pool).await.unwrap();
        assert_eq!(all.len(), 2);
        // 按 last_seen 倒序，B 更新在前
        assert_eq!(all[0].display_name.as_deref(), Some("B"));

        forget(&pool, &a.device_id()).await.unwrap();
        assert_eq!(list(&pool).await.unwrap().len(), 1);
        assert!(get(&pool, &a.device_id()).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn pinned_fingerprint_matches_identity() {
        let pool = mem_pool().await;
        let id = Identity::load_or_create(&temp_dir("pinned")).unwrap();
        assert!(pinned_fingerprint(&pool, &id.device_id())
            .await
            .unwrap()
            .is_none());

        observe(&pool, &id.device_id(), id.spki_sha256(), None, 1).await;
        let pinned = pinned_fingerprint(&pool, &id.device_id())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pinned, id.spki_sha256().to_vec());
    }

    #[test]
    fn hex_encoding() {
        assert_eq!(hex(&[0x00, 0x0f, 0xff]), "000fff");
        assert_eq!(hex(&[]), "");
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("test-tmp");
        std::fs::create_dir_all(&base).unwrap();
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let p = base.join(format!("trust-{tag}-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        p
    }
}
