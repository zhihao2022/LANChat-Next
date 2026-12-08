//! S7 文件传输授权绑定。
//!
//! 对等面的 HTTP 端点（`/api/start_send`、`/api/upload`、`/api/auto_download`）
//! 全部位于 mTLS 代理之后。代理在握手期已用客户端证书的 SPKI 指纹校验过
//! 设备身份，并把该 `device_id` 以可信请求头注入（见 `tls_proxy.rs`）。
//! 本模块负责：
//!   1. 从请求头取出可信 DID（拒绝格式非法者）；
//!   2. 校验该 DID 在对等信任表中处于允许状态（TOFU / 已信任，撤销即拒）；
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

/// 从请求头取出经过 mTLS 代理注入的可信 DID。
///
/// 只有 `peer_mode` 的 handler 才应调用；本机 UI 面不会带此头。
pub fn did_from_headers(headers: &HeaderMap) -> Option<String> {
    let raw = headers
        .get(crate::tls_proxy::PEER_DID_HEADER)?
        .to_str()
        .ok()?;
    let did = raw.trim();
    if crate::trust::is_valid_peer_id(did) {
        Some(did.to_string())
    } else {
        None
    }
}

/// 授权一个对等面文件请求。返回可信来源地址。
///
/// 校验项：
/// - DID 存在于对等信任表且未被撤销（`allows_connection()`）；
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
    if !identity.trust_state.allows_connection() {
        return Err(AuthError::Untrusted);
    }

    // 2) 可信来源地址：只从已认证 peer 记录取，绝不使用请求体里的地址。
    let addr = peer_addr
        .get_all_peers()
        .iter()
        .find(|p| p.id == did)
        .map(|p| p.addr.clone())
        .ok_or(AuthError::UnknownPeer)?;
    let ip: IpAddr = addr.parse().map_err(|_| AuthError::UnknownPeer)?;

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
pub fn trust_allows(state: TrustState) -> bool {
    state.allows_connection()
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
        assert!(trust_allows(TrustState::Tofu));
        assert!(!trust_allows(TrustState::Revoked));
    }

    /// 回归：缺失 DID 头、空值、非法格式一律拒绝；只有合法设备 ID 通过。
    /// 这保证未认证请求无法靠伪造头进入对等面文件端点。
    #[test]
    fn did_header_gate_rejects_missing_empty_and_malformed() {
        use axum::http::HeaderMap;

        let mut h = HeaderMap::new();
        assert_eq!(did_from_headers(&h), None); // 头缺失

        let valid = "A".repeat(crate::identity::DEVICE_ID_LEN);
        h.insert(
            crate::tls_proxy::PEER_DID_HEADER,
            valid.parse().expect("valid header value"),
        );
        assert_eq!(did_from_headers(&h), Some(valid.clone())); // 合法

        let mut empty = HeaderMap::new();
        empty.insert(
            crate::tls_proxy::PEER_DID_HEADER,
            "".parse().expect("empty header value"),
        );
        assert_eq!(did_from_headers(&empty), None); // 空值

        let mut bad = HeaderMap::new();
        bad.insert(
            crate::tls_proxy::PEER_DID_HEADER,
            "spoofed-did-with-dashes".parse().expect("header value"),
        );
        assert_eq!(did_from_headers(&bad), None); // 非法格式（伪造）

        let mut short = HeaderMap::new();
        short.insert(
            crate::tls_proxy::PEER_DID_HEADER,
            "ABC".parse().expect("header value"),
        );
        assert_eq!(did_from_headers(&short), None); // 长度不足
    }
}
