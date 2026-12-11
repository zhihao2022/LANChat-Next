//! S5 认证原语：会话令牌 + WebSocket 首包设备身份认证。
//!
//! 安全模型：
//! - **UI 面**（本机设置/历史/删除）只接受来自回环地址、且带有效会话
//!   Cookie 的请求。Cookie 由 `GET /` 下发（`HttpOnly; SameSite=Strict`），
//!   因此跨站页面无法读取、也无法在跨站请求中带上它 —— 兼具 CSRF 防护。
//! - **对等面**的 WebSocket 在首帧必须携带 Ed25519 签名的认证帧；签名者
//!   身份由公钥指纹（`device_id`）确定，并与 TOFU 表比对。撤销/换钥直接拒绝。
//! - 本机 UI 的 WebSocket 只订阅广播、不发帧，因此无需认证帧也能工作。

use crate::{heartbeat, identity, trust};
use serde_json::{json, Value};
use sqlx::{Pool, Sqlite};
use std::fmt;

/// 会话 Cookie 名。
pub const SESSION_COOKIE: &str = "lanchat_session";

/// WS 认证帧签名域。与心跳签名域分离，防止跨协议重放。
const WS_AUTH_DOMAIN: &str = "LANChat-WS-v1";

/// 认证帧允许的时间偏差（秒）。
const MAX_CLOCK_SKEW_SECS: i64 = 120;

/// 认证随机数长度（字节）。
const NONCE_BYTES: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    /// 认证帧缺字段或版本不对。
    InvalidFrame(&'static str),
    BadDeviceId,
    BadPublicKey,
    /// 公钥算出的指纹与声明的 device_id 不一致（冒充）。
    DeviceIdMismatch,
    BadSignature,
    ClockSkew(i64),
    /// nonce 重放。
    Replay,
    /// 该设备已被撤销或换了公钥。
    Revoked,
    /// 数据库错误（保守拒绝）。
    Db,
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthError::InvalidFrame(field) => write!(f, "认证帧字段无效: {field}"),
            AuthError::BadDeviceId => f.write_str("device_id 格式非法"),
            AuthError::BadPublicKey => f.write_str("公钥字段非法"),
            AuthError::DeviceIdMismatch => f.write_str("公钥与声明的 device_id 不匹配"),
            AuthError::BadSignature => f.write_str("认证签名校验失败"),
            AuthError::ClockSkew(d) => write!(f, "时间戳偏差 {d}s 超出窗口"),
            AuthError::Replay => f.write_str("重放的 nonce"),
            AuthError::Revoked => f.write_str("设备已被撤销或换钥"),
            AuthError::Db => f.write_str("信任表查询失败"),
        }
    }
}

impl std::error::Error for AuthError {}

/// 通过认证帧校验的对端身份。
#[derive(Debug, Clone)]
pub struct WsPeer {
    pub device_id: String,
    pub public_key: Vec<u8>,
    pub spki_sha256: [u8; 32],
}

/// 生成一个进程级会话令牌（启动时调用一次）。
pub fn generate_session_token() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// 定长比较，避免通过响应时序逐字节猜令牌。
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let a = a.as_bytes();
    let b = b.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// 构造一个 WS 认证帧（JSON 文本）。
pub fn build_ws_auth(ident: &identity::Identity) -> Result<Value, AuthError> {
    let mut nonce = [0u8; NONCE_BYTES];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce);
    let nonce_b64 = data_encoding::BASE64URL_NOPAD.encode(&nonce);
    let pub_b64 = data_encoding::BASE64URL_NOPAD.encode(&ident.public_key_bytes());
    let device_id = ident.device_id();
    let ts = heartbeat::now_secs();
    let payload = format!("{WS_AUTH_DOMAIN}|{device_id}|{pub_b64}|{ts}|{nonce_b64}");
    let sig = data_encoding::BASE64URL_NOPAD.encode(&ident.sign(payload.as_bytes()));
    Ok(json!({
        "v": 1,
        "kind": "auth",
        "device_id": device_id,
        "pub": pub_b64,
        "ts": ts,
        "nonce": nonce_b64,
        "sig": sig,
    }))
}

/// 判断一帧是否为认证帧（用于区分首帧类型）。
pub fn is_ws_auth_frame(value: &Value) -> bool {
    value.get("v").and_then(|v| v.as_u64()) == Some(1)
        && value.get("kind").and_then(|v| v.as_str()) == Some("auth")
        && value.get("sig").is_some()
        && value.get("nonce").is_some()
}

/// 校验 WS 认证帧。
///
/// 校验顺序：格式 → device_id 合法性 → 公钥/指纹一致性 → 时间窗口 →
/// 签名 → 重放 → TOFU 撤销检查。任一步失败都拒绝连接。
pub async fn verify_ws_auth(
    frame: &Value,
    pool: &Pool<Sqlite>,
    nonces: &heartbeat::ReplayCache,
    now: i64,
) -> Result<WsPeer, AuthError> {
    if frame.get("v").and_then(|v| v.as_u64()) != Some(1) {
        return Err(AuthError::InvalidFrame("v"));
    }
    if frame.get("kind").and_then(|v| v.as_str()) != Some("auth") {
        return Err(AuthError::InvalidFrame("kind"));
    }
    let device_id = frame
        .get("device_id")
        .and_then(|v| v.as_str())
        .ok_or(AuthError::InvalidFrame("device_id"))?;
    let pub_b64 = frame
        .get("pub")
        .and_then(|v| v.as_str())
        .ok_or(AuthError::InvalidFrame("pub"))?;
    let ts = frame
        .get("ts")
        .and_then(|v| v.as_i64())
        .ok_or(AuthError::InvalidFrame("ts"))?;
    let nonce = frame
        .get("nonce")
        .and_then(|v| v.as_str())
        .ok_or(AuthError::InvalidFrame("nonce"))?;
    let sig_b64 = frame
        .get("sig")
        .and_then(|v| v.as_str())
        .ok_or(AuthError::InvalidFrame("sig"))?;

    if !trust::is_valid_peer_id(device_id) {
        return Err(AuthError::BadDeviceId);
    }
    // nonce 必须解码为发送端生成的 16 字节随机数：拒绝空/超短（易碰撞）
    // 与超大（放大重放缓存内存的填充）nonce 字符串。
    let nonce_bytes = data_encoding::BASE64URL_NOPAD
        .decode(nonce.as_bytes())
        .map_err(|_| AuthError::InvalidFrame("nonce"))?;
    if nonce_bytes.len() != NONCE_BYTES {
        return Err(AuthError::InvalidFrame("nonce"));
    }
    let public_key = data_encoding::BASE64URL_NOPAD
        .decode(pub_b64.as_bytes())
        .map_err(|_| AuthError::BadPublicKey)?;
    if public_key.len() != 32 {
        return Err(AuthError::BadPublicKey);
    }
    let spki_sha256 =
        identity::spki_sha256_of_public_key(&public_key).ok_or(AuthError::BadPublicKey)?;
    let derived = identity::device_id_of_public_key(&public_key).ok_or(AuthError::BadPublicKey)?;
    if derived != device_id {
        return Err(AuthError::DeviceIdMismatch);
    }

    let delta = now.saturating_sub(ts);
    if delta.abs() > MAX_CLOCK_SKEW_SECS {
        return Err(AuthError::ClockSkew(delta));
    }

    let sig = data_encoding::BASE64URL_NOPAD
        .decode(sig_b64.as_bytes())
        .map_err(|_| AuthError::BadSignature)?;
    let payload = format!("{WS_AUTH_DOMAIN}|{device_id}|{pub_b64}|{ts}|{nonce}");
    if !identity::verify_signature(&public_key, payload.as_bytes(), &sig) {
        return Err(AuthError::BadSignature);
    }

    // 按 (发送者, nonce) 分键，与心跳重放缓存同一策略（见 heartbeat.rs）。
    let nonce_key = format!("{device_id}:{nonce}");
    if !nonces.check_and_insert(&nonce_key, now) {
        return Err(AuthError::Replay);
    }

    match trust::observe(pool, device_id, &spki_sha256, None, now).await {
        trust::ObserveOutcome::FirstSeen | trust::ObserveOutcome::Known => {}
        trust::ObserveOutcome::KeyChanged { .. } | trust::ObserveOutcome::StillRevoked => {
            return Err(AuthError::Revoked)
        }
        trust::ObserveOutcome::Failed(_) => return Err(AuthError::Db),
    }

    Ok(WsPeer {
        device_id: device_id.to_string(),
        public_key,
        spki_sha256,
    })
}

/// 把业务消息里的 `from_id` 覆盖为已认证的 device_id，
/// 防止对端自称身份（P0-3 的身份冒充）。
pub fn bind_identity(value: &mut Value, peer: &WsPeer) {
    if let Some(obj) = value.as_object_mut() {
        obj.insert("from_id".to_string(), json!(peer.device_id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 测试临时目录：本机 `%TEMP%` 被安全软件限制（os error 5），
    /// 与 identity.rs / pathsafe.rs 测试一致，改用 `target/test-tmp`。
    fn test_dir(tag: &str) -> std::path::PathBuf {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("test-tmp");
        std::fs::create_dir_all(&base).expect("创建 test-tmp 失败");
        let dir = base.join(format!("{tag}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("创建测试目录失败");
        dir
    }

    #[test]
    fn constant_time_eq_works() {
        assert!(constant_time_eq("abc", "abc"));
        assert!(!constant_time_eq("abc", "abd"));
        assert!(!constant_time_eq("abc", "abcd"));
        assert!(!constant_time_eq("", "a"));
    }

    #[test]
    fn session_tokens_are_unique() {
        let a = generate_session_token();
        let b = generate_session_token();
        assert_ne!(a, b);
        assert_eq!(a.len(), 36); // UUID v4 文本长度
    }

    #[tokio::test]
    async fn auth_frame_tampering_rejected_without_db() {
        // 用临时目录构造一个真实身份，检查签名校验与冒充检测。
        let dir = test_dir("lanchat-auth-test");
        let ident = identity::Identity::load_or_create(&dir).expect("identity");
        let frame = build_ws_auth(&ident).expect("auth frame");
        assert!(is_ws_auth_frame(&frame));

        let nonces = heartbeat::ReplayCache::new();
        // connect_lazy 不需要真实数据库：所有断言都在触及 DB 之前拒绝。
        let pool = sqlx::SqlitePool::connect_lazy("sqlite::memory:").expect("lazy pool");

        // 1) 篡改 device_id：公钥推算出的指纹不再匹配 → DeviceIdMismatch。
        let mut tampered = frame.clone();
        tampered["device_id"] = json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        let err = verify_ws_auth(&tampered, &pool, &nonces, heartbeat::now_secs())
            .await
            .unwrap_err();
        assert_eq!(err, AuthError::DeviceIdMismatch);

        // 2) 篡改签名 → BadSignature（指纹是对的，走到签名校验）。
        let mut bad_sig = frame.clone();
        bad_sig["sig"] = json!("AAAA");
        let err = verify_ws_auth(&bad_sig, &pool, &nonces, heartbeat::now_secs())
            .await
            .unwrap_err();
        assert_eq!(err, AuthError::BadSignature);

        // 3) 过期时间戳 → ClockSkew。
        let mut old = frame.clone();
        old["ts"] = json!(heartbeat::now_secs() - 10_000);
        let err = verify_ws_auth(&old, &pool, &nonces, heartbeat::now_secs())
            .await
            .unwrap_err();
        // delta = now - ts，时间戳在过去 → 正偏差。
        assert_eq!(err, AuthError::ClockSkew(10_000));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bind_identity_overwrites_claim() {
        let dir = test_dir("lanchat-auth-bind");
        let ident = identity::Identity::load_or_create(&dir).expect("identity");
        let peer = WsPeer {
            device_id: ident.device_id(),
            public_key: ident.public_key_bytes().to_vec(),
            spki_sha256: *ident.spki_sha256(),
        };
        let mut msg = json!({"from_id": "attacker", "content": "hi"});
        bind_identity(&mut msg, &peer);
        assert_eq!(msg["from_id"], json!(peer.device_id));
        assert_eq!(msg["content"], json!("hi"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
