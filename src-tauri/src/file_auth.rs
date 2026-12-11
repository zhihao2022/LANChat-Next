//! S7 文件传输授权绑定。
//!
//! 对等面的 HTTP 端点（`/api/start_send`、`/api/upload`、`/api/auto_download`）
//! 全部位于 mTLS 代理之后。代理在握手期已用客户端证书的 SPKI 指纹校验过
//! 设备身份，并把该 `device_id` 以可信请求头注入（见 `tls_proxy.rs`）。
//! 本模块负责：
//!   1. 从请求头取出可信 DID（必须通过代理的 HMAC 签名校验，裸头一律拒绝）；
//!   2. 校验该 DID 在对等信任表中处于 `trusted`（TOFU 未确认不可传文件，
//!      撤销即拒），与 `trust.rs` 的状态机语义一致；
//!   3. 按 DID 查 peer 记录得到**可信来源地址**（不信任请求体里的地址）；
//!   4. 幂等：同一 (DID, sender_msg_id) 的重复请求不重复上传；
//!   5. 每 peer 轻量速率限制（防止枚举 / 洪泛）。

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::http::HeaderMap;
use sqlx::{Pool, Sqlite};

use crate::trust::TrustState;

/// 幂等表：记录已经受理过的 (DID, sender_msg_id)。进程级、重启即清空，
/// 与「一次传输会话」的语义一致。
static IDEMPOTENT: OnceLock<Mutex<HashSet<(String, i64)>>> = OnceLock::new();

/// 速率限制表：每个 DID 最近 N 次请求的时间戳。
static RATE: OnceLock<Mutex<HashMap<String, Vec<Instant>>>> = OnceLock::new();

fn idempotent_set() -> &'static Mutex<HashSet<(String, i64)>> {
    IDEMPOTENT.get_or_init(|| Mutex::new(HashSet::new()))
}

fn rate_map() -> &'static Mutex<HashMap<String, Vec<Instant>>> {
    RATE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 速率限制窗口与阈值：每个 peer 每 10 秒最多 30 个文件请求。
pub const RATE_WINDOW: Duration = Duration::from_secs(10);
pub const RATE_MAX: usize = 30;

/// 从请求头取出经过 mTLS 代理注入并签名的可信 DID。
///
/// 只有 `peer_mode` 的 handler 才应调用；本机 UI 面不会带此头。
/// 无进程内密钥签名的裸 DID 头（keep-alive 后续请求伪造、本机直连
/// 内部端口伪造）一律拒绝。
pub fn did_from_headers(headers: &HeaderMap, internal_key: &[u8; 32]) -> Option<String> {
    let raw = headers
        .get(crate::tls_proxy::PEER_DID_HEADER)?
        .to_str()
        .ok()?;
    crate::tls_proxy::verify_peer_did_value(internal_key, raw.trim(), crate::heartbeat::now_secs())
}

/// 授权一个对等面文件请求。返回可信来源地址。
///
/// 校验项：
/// - DID 存在于对等信任表且为 `trusted`（`allows_file_transfer()`；
///   TOFU 未经用户确认、revoked 一律拒绝）；
/// - peer 表中能查到该 DID 对应的地址（这是唯一可信的地址来源）；
/// - 速率限制未超限；
/// - (DID, sender_msg_id) 未被受理过（幂等）。
pub async fn authorize(
    pool: &Pool<Sqlite>,
    did: &str,
    sender_msg_id: i64,
    peer_addr: &std::sync::Arc<crate::peers::PeerManager>,
) -> Result<IpAddr, AuthError> {
    // 1) 信任表状态（数据库不可用时保守拒绝）。
    let identity = crate::trust::get(pool, did)
        .await
        .map_err(|_| AuthError::Untrusted)?
        .ok_or(AuthError::Untrusted)?;
    if !identity.trust_state.allows_file_transfer() {
        return Err(AuthError::Untrusted);
    }

    // 2) 可信来源地址：只从已认证 peer 记录取，绝不使用请求体里的地址。
    // 记录里的 addr 是 "ip:port" 形式，按 SocketAddr 解析（此前按 IpAddr
    // 解析恒失败，该路径实际 fail-closed 但速率/幂等从未生效，现一并修复）。
    let addr = peer_addr
        .get_all_peers()
        .iter()
        .find(|p| p.id == did)
        .map(|p| p.addr.clone());
    // P2P-only 设备无 LAN 地址：已认证 DID + 已连通 P2P 会话即来源可信，
    // 返回回环占位 IP（调用方仅用于日志/溯源，不作拨号目标）。
    let p2p_connected = crate::transport::is_connected_global(did);
    let ip: IpAddr = match addr {
        Some(a) => match a.parse::<std::net::SocketAddr>() {
            Ok(sa) => sa.ip(),
            Err(_) if p2p_connected => IpAddr::from([127, 0, 0, 1]),
            Err(_) => return Err(AuthError::UnknownPeer),
        },
        None if p2p_connected => IpAddr::from([127, 0, 0, 1]),
        None => return Err(AuthError::UnknownPeer),
    };

    // 3) 速率限制。
    if !allow_rate(did) {
        return Err(AuthError::RateLimited);
    }

    // 4) 幂等：同一 (DID, msg_id) 只受理一次。
    let key = (did.to_string(), sender_msg_id);
    let mut set = idempotent_set().lock().map_err(|_| AuthError::Internal)?;
    if set.contains(&key) {
        return Err(AuthError::Duplicate);
    }
    set.insert(key);

    Ok(ip)
}

/// 仅做幂等检查（用于 WS `file_request` 路径，那里 DID 已由 WS 认证绑定）。
pub fn claim_once(did: &str, sender_msg_id: i64) -> Result<(), AuthError> {
    let mut set = idempotent_set().lock().map_err(|_| AuthError::Internal)?;
    let key = (did.to_string(), sender_msg_id);
    if set.contains(&key) {
        return Err(AuthError::Duplicate);
    }
    set.insert(key);
    Ok(())
}

fn allow_rate(did: &str) -> bool {
    let mut map = match rate_map().lock() {
        Ok(m) => m,
        Err(_) => return false,
    };
    let now = Instant::now();
    let entry = map.entry(did.to_string()).or_default();
    entry.retain(|t| now.duration_since(*t) < RATE_WINDOW);
    if entry.len() >= RATE_MAX {
        return false;
    }
    entry.push(now);
    true
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    /// 不在信任表 / 已撤销 / 查表失败。
    Untrusted,
    /// 信任表里允许，但 peer 表查不到可信地址。
    UnknownPeer,
    /// 触发速率限制。
    RateLimited,
    /// 幂等命中：同一请求重复。
    Duplicate,
    /// 内部锁错误。
    Internal,
}

impl AuthError {
    pub fn as_str(&self) -> &'static str {
        match self {
            AuthError::Untrusted => "对端未被信任或已被撤销",
            AuthError::UnknownPeer => "对端不在已知设备表中",
            AuthError::RateLimited => "请求过于频繁",
            AuthError::Duplicate => "重复请求（幂等）",
            AuthError::Internal => "内部错误",
        }
    }
}

/// 校验 `sender_msg_id` 对应的文件是否属于指定接收者。
/// 复用纯 DB helper，便于单元测试构造只读 SQLx 内存库。
pub async fn file_belongs_to(pool: &Pool<Sqlite>, msg_id: i64, receiver_id: &str) -> bool {
    crate::db::get_sender_file_by_msg_id_for_peer(pool, msg_id, receiver_id)
        .await
        .is_ok()
}

/// 仅用于测试：清空幂等表与速率表。
#[cfg(test)]
pub fn reset_for_test() {
    idempotent_set().lock().expect("lock").clear();
    rate_map().lock().expect("lock").clear();
}

/// 仅供信任状态判定的辅助（避免上层依赖 TrustState 枚举细节）。
/// 文件传输门禁：只有 `Trusted`（用户已确认）才放行。
pub fn trust_allows(state: TrustState) -> bool {
    state.allows_file_transfer()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn did_format_validation() {
        // 合法：base32 大写、长度合理（32 字节 SHA-256 → 52 字符）。
        let valid = "A".repeat(crate::identity::DEVICE_ID_LEN);
        assert!(crate::trust::is_valid_peer_id(&valid));
        assert!(!crate::trust::is_valid_peer_id("not-valid!"));
        assert!(!crate::trust::is_valid_peer_id(""));
        assert!(!crate::trust::is_valid_peer_id(&"A".repeat(51)));
        assert!(!crate::trust::is_valid_peer_id(&"A".repeat(53)));
    }

    #[test]
    fn idempotency_claim_once() {
        reset_for_test();
        assert!(claim_once("PEER1", 42).is_ok());
        assert_eq!(claim_once("PEER1", 42), Err(AuthError::Duplicate));
        assert!(claim_once("PEER2", 42).is_ok());
        assert!(claim_once("PEER1", 43).is_ok());
    }

    #[test]
    fn rate_limit_enforced() {
        reset_for_test();
        for _ in 0..RATE_MAX {
            assert!(allow_rate("flooder"));
        }
        assert!(!allow_rate("flooder"));
        assert!(allow_rate("normal"));
    }

    #[test]
    fn trust_state_gate() {
        // 文件传输只认 Trusted：TOFU（仅观测未确认）与 Revoked 都拒绝。
        assert!(!trust_allows(TrustState::Tofu));
        assert!(trust_allows(TrustState::Trusted));
        assert!(!trust_allows(TrustState::Revoked));
    }

    #[tokio::test]
    async fn authorize_requires_trusted_state() {
        reset_for_test();
        let pool = sqlx::SqlitePool::connect("sqlite::memory:")
            .await
            .expect("内存库");
        crate::trust::ensure_schema(&pool).await.expect("建表");
        let ident = crate::identity::Identity::generate_ephemeral();
        let did = ident.device_id();
        crate::trust::observe(&pool, &did, ident.spki_sha256(), None, 1000).await;

        let peers = std::sync::Arc::new(crate::peers::PeerManager::new());
        peers.add_or_update_with_memory(did.clone(), "n".into(), "127.0.0.1:8891".into(), 0);

        // TOFU 未确认 → 拒绝（此前误用 allows_connection 时此处会放行，
        // 即任意 LAN 设备发一条心跳即可推送文件）。
        assert_eq!(
            authorize(&pool, &did, 424242, &peers).await,
            Err(AuthError::Untrusted)
        );

        // 用户确认后 → 放行，且返回 peer 表中的可信来源 IP。
        crate::trust::mark_trusted(&pool, &did)
            .await
            .expect("确认信任");
        assert_eq!(
            authorize(&pool, &did, 424242, &peers).await,
            Ok(IpAddr::from([127, 0, 0, 1]))
        );
    }

    /// 回归：缺失头、裸 DID、空值、非法格式、错密钥签名、过期签名一律拒绝；
    /// 只有代理的合法签名头通过。这保证 keep-alive 后续请求的伪造头、
    /// 以及本机直连内部端口的裸头都无法进入对等面文件端点。
    #[test]
    fn did_header_gate_rejects_missing_empty_and_malformed() {
        use axum::http::HeaderMap;

        let key = [7u8; 32];
        let now = crate::heartbeat::now_secs();
        let valid_did = "A".repeat(crate::identity::DEVICE_ID_LEN);

        let mut h = HeaderMap::new();
        assert_eq!(did_from_headers(&h, &key), None); // 头缺失

        // 裸 DID（无签名）→ 拒绝。
        h.insert(
            crate::tls_proxy::PEER_DID_HEADER,
            valid_did.parse().expect("valid header value"),
        );
        assert_eq!(did_from_headers(&h, &key), None);

        // 合法签名 → 通过。
        let signed = crate::tls_proxy::sign_peer_did_value(&key, &valid_did, now, &[1u8; 16]);
        h.insert(
            crate::tls_proxy::PEER_DID_HEADER,
            signed.parse().expect("signed header value"),
        );
        assert_eq!(did_from_headers(&h, &key), Some(valid_did.clone())); // 合法

        // 错密钥签名 → 拒绝。
        let wrong = crate::tls_proxy::sign_peer_did_value(&[9u8; 32], &valid_did, now, &[1u8; 16]);
        h.insert(
            crate::tls_proxy::PEER_DID_HEADER,
            wrong.parse().expect("wrong-key header value"),
        );
        assert_eq!(did_from_headers(&h, &key), None);

        // 过期签名 → 拒绝。
        let stale = crate::tls_proxy::sign_peer_did_value(&key, &valid_did, now - 3600, &[1u8; 16]);
        h.insert(
            crate::tls_proxy::PEER_DID_HEADER,
            stale.parse().expect("stale header value"),
        );
        assert_eq!(did_from_headers(&h, &key), None);

        let mut empty = HeaderMap::new();
        empty.insert(
            crate::tls_proxy::PEER_DID_HEADER,
            "".parse().expect("empty header value"),
        );
        assert_eq!(did_from_headers(&empty, &key), None); // 空值

        let mut bad = HeaderMap::new();
        bad.insert(
            crate::tls_proxy::PEER_DID_HEADER,
            "spoofed-did-with-dashes".parse().expect("header value"),
        );
        assert_eq!(did_from_headers(&bad, &key), None); // 非法格式（伪造）
    }
}
