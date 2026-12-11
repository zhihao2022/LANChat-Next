//! UDP 心跳 v2：签名、防重放、防身份伪造。
//!
//! UDP 广播天然无法加密（同网段所有设备都要能收到），所以这里只做两件事：
//!
//! 1. **签名**：报文用发送方的 Ed25519 私钥签名，接收端用包内公钥验签。
//! 2. **绑定身份**：包内公钥必须能算出包内声明的 `device_id`，否则丢弃。
//!
//! 第 2 点是关键——只验签是不够的：攻击者可以用**自己的**公钥签一个声称是
//! 受害者 `device_id` 的包，签名是"合法"的。必须先确认公钥确实属于那个 id。
//!
//! 报文格式（`|` 分隔，UTF-8）：
//!
//! ```text
//! LANChat2|<device_id>|<pubkey_b64>|<name>|<port>|<mem_mb>|<unix_ts>|<nonce_b64>|<reply>|<sig_b64>
//! ```
//!
//! 签名载荷（不含 `sig` 字段本身，前缀 `v2` 防止跨协议重放）：
//!
//! ```text
//! v2|<device_id>|<pubkey_b64>|<name>|<port>|<mem_mb>|<unix_ts>|<nonce_b64>|<reply>
//! ```
//!
//! `reply` 为 `1`/`0`：这条是不是对某条心跳的**应答**。v1 用「多一个字段」
//! 区分应答，v2 把它变成一个显式的、**被签名覆盖**的字段——否则攻击者可以
//! 把应答标成非应答，制造无限对答风暴。收到 `reply=0` 的包才回一条 `reply=1`，
//! 收到 `reply=1` 就不再回应，对答必然在两步内收敛。
//!
//! 旧版 `LANChat|ONLINE|...` 报文明文、无签名、无身份凭证，**一律拒绝**。
//! 按项目决策「允许与旧版协议不兼容」，不做 v1 兼容层（`docs/PROGRESS.md` 决策 1）。
//!
//! ## 已知取舍
//!
//! 心跳里的 `name`、`mem_mb`、`port` 仍然由发送方自述，只是被签了名。
//! 签名保证"这些话确实是那个 device 说的"，不保证话本身是真的。因此：
//!
//! - `port` 只在**没有活跃连接**时才用于地址推断（见 [`AddressPolicy`]）；
//! - `name` 必须在展示层按不可信文本处理（前端已改用 `textContent`）。

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::identity;

/// 协议前缀。v1 是 `LANChat`，v2 加了版本号。
pub const PREFIX: &str = "LANChat2";

/// 签名载荷的域分隔前缀。混入版本号可防止 v1/v2 载荷互相重放。
const SIGN_DOMAIN: &str = "v2";

/// 允许的时间偏差（秒）。超过这个窗口的包一律丢弃。
pub const MAX_CLOCK_SKEW_SECS: i64 = 120;

/// nonce 缓存的有效期（秒），必须不短于时间窗口，否则窗口内仍可重放。
pub const NONCE_TTL_SECS: u64 = 600;

/// nonce 缓存条目上限。达到上限时先清过期项，仍满则拒绝新包（宁可丢包也不无限增长）。
const NONCE_CACHE_CAPACITY: usize = 8192;

/// 名字字段的最大字节数。心跳要能塞进单个 UDP 包，且展示层有长度限制。
const MAX_NAME_BYTES: usize = 64;

/// 一条通过校验的心跳。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedHeartbeat {
    /// 发送方 `device_id`，已确认与其公钥匹配。
    pub device_id: String,
    /// 发送方公钥（32 字节）。用于写入 TOFU 表。
    pub public_key: Vec<u8>,
    /// 自述显示名。**不可信文本**，展示时必须转义。
    pub name: String,
    /// 自述监听端口。只在无活跃连接时才用于地址推断。
    pub port: u16,
    pub available_memory_mb: u64,
    /// 发送方时间戳（秒）。
    pub timestamp: i64,
    /// 是否为对某条心跳的应答（`reply=1`）。
    pub reply: bool,
}

/// 心跳解析/校验失败的原因。每一种都对应一类攻击或错配。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeartbeatError {
    /// 不是 v2 报文（可能是 v1，或根本不是 LANChat 的包）。
    NotV2,
    /// 字段数量不对。
    FieldCount(usize),
    /// `device_id` 格式非法。
    BadDeviceId,
    /// 公钥 base64 解码失败或长度不是 32 字节。
    BadPublicKey,
    /// 公钥算出的 `device_id` 与包内声明不一致 —— **冒充尝试**。
    DeviceIdMismatch,
    /// 签名校验失败。
    BadSignature,
    /// 时间戳超出允许窗口。
    ClockSkew(i64),
    /// nonce 已见过 —— **重放**。
    Replay,
    /// 数字字段解析失败。
    BadNumber(&'static str),
    /// 名字字段非法（含分隔符/控制字符/过长）。
    BadName,
    /// nonce 不是合法的 16 字节 base64。
    BadNonce,
}

impl std::fmt::Display for HeartbeatError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HeartbeatError::NotV2 => f.write_str("不是 v2 心跳报文"),
            HeartbeatError::FieldCount(n) => write!(f, "字段数应为 10，实际 {n}"),
            HeartbeatError::BadDeviceId => f.write_str("device_id 格式非法"),
            HeartbeatError::BadPublicKey => f.write_str("公钥字段非法"),
            HeartbeatError::DeviceIdMismatch => f.write_str("公钥与声明的 device_id 不匹配"),
            HeartbeatError::BadSignature => f.write_str("签名校验失败"),
            HeartbeatError::ClockSkew(d) => write!(f, "时间戳偏差 {d}s 超出允许范围"),
            HeartbeatError::Replay => f.write_str("重放的 nonce"),
            HeartbeatError::BadNumber(field) => write!(f, "{field} 不是合法数字"),
            HeartbeatError::BadName => f.write_str("名称字段非法"),
            HeartbeatError::BadNonce => f.write_str("nonce 字段非法"),
        }
    }
}

impl std::error::Error for HeartbeatError {}

impl HeartbeatError {
    /// 是否属于「有人在做不该做的事」，需要写 WARN 日志。
    ///
    /// 错配、坏签名、重放这三类值得告警；格式错误（比如别的程序的 UDP 包）
    /// 只值得 debug，否则日志会被噪声淹没。
    pub fn is_suspicious(&self) -> bool {
        matches!(
            self,
            HeartbeatError::DeviceIdMismatch
                | HeartbeatError::BadSignature
                | HeartbeatError::Replay
        )
    }
}

/// 构造一条 v2 心跳报文。
///
/// `nonce` 必须是每次调用都不同的 16 字节随机数；调用方负责提供，
/// 这样同一时刻的重发（比如重试）可以复用 nonce 而被接收端正确判为重放。
/// `reply` 标记这条是不是对某条心跳的应答，见模块文档。
pub fn build(
    signing: &identity::Identity,
    name: &str,
    port: u16,
    available_memory_mb: u64,
    nonce: [u8; 16],
    reply: bool,
) -> Result<String, HeartbeatError> {
    if !is_valid_name(name) {
        return Err(HeartbeatError::BadName);
    }
    let device_id = signing.device_id();
    let pubkey_b64 = data_encoding::BASE64URL_NOPAD.encode(&signing.public_key_bytes());
    let nonce_b64 = data_encoding::BASE64URL_NOPAD.encode(&nonce);
    let timestamp = now_secs();
    let reply_s = if reply { "1" } else { "0" };

    let payload = format!(
        "{SIGN_DOMAIN}|{device_id}|{pubkey_b64}|{name}|{port}|{available_memory_mb}|{timestamp}|{nonce_b64}|{reply_s}"
    );
    let sig_b64 = data_encoding::BASE64URL_NOPAD.encode(&signing.sign(payload.as_bytes()));

    Ok(format!(
        "{PREFIX}|{device_id}|{pubkey_b64}|{name}|{port}|{available_memory_mb}|{timestamp}|{nonce_b64}|{reply_s}|{sig_b64}"
    ))
}

/// 解析并校验一条心跳报文。
///
/// `nonces` 是本进程共享的重放缓存；同一条报文第二次出现会被拒绝。
pub fn parse_and_verify(
    raw: &str,
    nonces: &ReplayCache,
) -> Result<VerifiedHeartbeat, HeartbeatError> {
    parse_and_verify_at(raw, nonces, now_secs())
}

/// 与 [`parse_and_verify`] 相同，但由调用方指定「当前时间」，便于测试时间窗口。
pub fn parse_and_verify_at(
    raw: &str,
    nonces: &ReplayCache,
    now: i64,
) -> Result<VerifiedHeartbeat, HeartbeatError> {
    let parts: Vec<&str> = raw.split('|').collect();
    if parts.first() != Some(&PREFIX) {
        return Err(HeartbeatError::NotV2);
    }
    if parts.len() != 10 {
        return Err(HeartbeatError::FieldCount(parts.len()));
    }

    let device_id = parts[1];
    let pubkey_b64 = parts[2];
    let name = parts[3];
    let port_s = parts[4];
    let mem_s = parts[5];
    let ts_s = parts[6];
    let nonce_b64 = parts[7];
    let reply_s = parts[8];
    let sig_b64 = parts[9];

    let reply = match reply_s {
        "0" => false,
        "1" => true,
        // 其它值一律拒绝：应答标记必须是明确的 0/1，
        // 否则「是不是应答」这个语义就是攻击者可控的。
        _ => return Err(HeartbeatError::BadNumber("reply")),
    };

    if !crate::trust::is_valid_peer_id(device_id) {
        return Err(HeartbeatError::BadDeviceId);
    }
    if !is_valid_name(name) {
        return Err(HeartbeatError::BadName);
    }

    let public_key = data_encoding::BASE64URL_NOPAD
        .decode(pubkey_b64.as_bytes())
        .map_err(|_| HeartbeatError::BadPublicKey)?;
    if public_key.len() != 32 {
        return Err(HeartbeatError::BadPublicKey);
    }

    let nonce_bytes = data_encoding::BASE64URL_NOPAD
        .decode(nonce_b64.as_bytes())
        .map_err(|_| HeartbeatError::BadNonce)?;
    if nonce_bytes.len() != 16 {
        return Err(HeartbeatError::BadNonce);
    }

    let port: u16 = port_s
        .parse()
        .map_err(|_| HeartbeatError::BadNumber("port"))?;
    let available_memory_mb: u64 = mem_s
        .parse()
        .map_err(|_| HeartbeatError::BadNumber("mem_mb"))?;
    let timestamp: i64 = ts_s
        .parse()
        .map_err(|_| HeartbeatError::BadNumber("unix_ts"))?;

    // ① 公钥必须属于声明的 device_id。
    // 少了这一步，攻击者可以用自己的公钥签一个自称受害者的包，签名照样合法。
    let derived =
        identity::device_id_of_public_key(&public_key).ok_or(HeartbeatError::BadPublicKey)?;
    if derived != device_id {
        return Err(HeartbeatError::DeviceIdMismatch);
    }

    // ② 时间窗口。用 abs 比较，允许时钟略微走快或走慢。
    let delta = now.saturating_sub(timestamp);
    if delta.abs() > MAX_CLOCK_SKEW_SECS {
        return Err(HeartbeatError::ClockSkew(delta));
    }

    // ③ 验签。载荷重构必须与 build() 逐字节一致。
    let payload = format!(
        "{SIGN_DOMAIN}|{device_id}|{pubkey_b64}|{name}|{port}|{available_memory_mb}|{timestamp}|{nonce_b64}|{reply_s}"
    );
    let sig = data_encoding::BASE64URL_NOPAD
        .decode(sig_b64.as_bytes())
        .map_err(|_| HeartbeatError::BadSignature)?;
    if !identity::verify_signature(&public_key, payload.as_bytes(), &sig) {
        return Err(HeartbeatError::BadSignature);
    }

    // ④ 防重放。放在验签之后：否则攻击者可以灌入垃圾 nonce 把缓存打满，
    //    把合法心跳挤掉，制造拒绝服务。缓存键带上 device_id：nonce 是包内
    //    明文字段，攻击者观察心跳后可用自身签名占用同一 nonce 干扰受害者包；
    //    按发送者分键后跨发送者占用不再命中同一条目。
    let nonce_key = format!("{device_id}:{nonce_b64}");
    if !nonces.check_and_insert(&nonce_key, now) {
        return Err(HeartbeatError::Replay);
    }

    Ok(VerifiedHeartbeat {
        device_id: device_id.to_string(),
        public_key,
        name: name.to_string(),
        port,
        available_memory_mb,
        timestamp,
        reply,
    })
}

/// 名字字段是否可用。
///
/// 拒绝 `|`（会破坏字段分割）、控制字符与换行（可污染日志/终端），
/// 以及超长（心跳要塞进单个 UDP 包）。
fn is_valid_name(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_NAME_BYTES {
        return false;
    }
    // 名字来自用户设置，但会经由网络进入他人日志与 UI，一律按不可信处理。
    name.chars()
        .all(|c| c != '|' && !c.is_control() && c != '\u{2028}' && c != '\u{2029}')
}

/// 重放缓存：已见过的 nonce → 过期时刻（Unix 秒）。
///
/// 线程安全，可被多个接收循环共享（桌面版与 Web 版各有一个监听循环）。
pub struct ReplayCache {
    inner: Mutex<HashMap<String, i64>>,
}

impl ReplayCache {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
        }
    }

    /// 若 nonce 未见过则记录并返回 `true`；已见过返回 `false`。
    ///
    /// 条目在 `now >= 过期时刻` 时失效：此时同一 nonce 可以再次出现
    /// （攻击窗口只剩时间窗口内那 120 秒，见 [`MAX_CLOCK_SKEW_SECS`]）。
    ///
    /// 缓存满了先清过期项；仍满则拒绝，避免内存被无界放大。
    pub fn check_and_insert(&self, nonce: &str, now: i64) -> bool {
        let Ok(mut map) = self.inner.lock() else {
            // 锁中毒说明别的线程 panic 过。此时无法判断是否重放，保守拒绝。
            return false;
        };

        if let Some(expiry) = map.get(nonce) {
            if now < *expiry {
                return false; // 未过期 → 重放
            }
            // 已过期：允许复用，下面覆盖新的过期时刻。
        }

        if map.len() >= NONCE_CACHE_CAPACITY {
            map.retain(|_, exp| *exp > now);
            if map.len() >= NONCE_CACHE_CAPACITY {
                // 全是未过期条目：说明短时间内涌入大量合法/半合法心跳。
                // 宁丢包也不让内存增长。
                return false;
            }
        }

        map.insert(nonce.to_string(), now + NONCE_TTL_SECS as i64);
        true
    }

    /// 当前缓存条目数（测试与诊断用）。
    pub fn len(&self) -> usize {
        self.inner.lock().map(|m| m.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// 清理过期条目。接收循环可定期调用，避免只在满载时才清理。
    pub fn prune(&self, now: i64) {
        if let Ok(mut map) = self.inner.lock() {
            map.retain(|_, exp| *exp > now);
        }
    }
}

impl Default for ReplayCache {
    fn default() -> Self {
        Self::new()
    }
}

/// 地址推断策略：什么时候允许用心跳包里的 `port` 改 peer 地址。
///
/// 这是 P0-5 的另一半。签名只证明「这个包是那个设备发的」，
/// 但如果该设备已经有活跃连接，攻击者重放旧包仍能把地址改到别处。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressPolicy {
    /// 首次见到该设备，或它当前离线：采用 `源 IP:包内 port`。
    Adopt,
    /// 已有活跃连接：**忽略**包内地址，保留现有连接用的地址。
    Ignore,
    /// 该设备已被撤销：不更新任何状态。
    Reject,
}

/// 依据信任状态与在线情况决定是否采纳包内地址。
pub fn address_policy(
    trust: crate::trust::TrustState,
    has_active_connection: bool,
) -> AddressPolicy {
    if !trust.allows_connection() {
        return AddressPolicy::Reject;
    }
    if has_active_connection {
        AddressPolicy::Ignore
    } else {
        AddressPolicy::Adopt
    }
}

/// 当前 Unix 秒。取不到系统时间时返回 0（会被时间窗口拒绝，属安全失败）。
pub fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;
    use std::path::PathBuf;

    fn ident(tag: &str) -> Identity {
        Identity::load_or_create(&temp_dir(tag)).unwrap()
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("test-tmp");
        std::fs::create_dir_all(&base).unwrap();
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let p = base.join(format!("hb-{tag}-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn hb(
        id: &Identity,
        name: &str,
        port: u16,
        mem: u64,
        nonce: [u8; 16],
    ) -> Result<String, HeartbeatError> {
        build(id, name, port, mem, nonce, false)
    }

    fn nonce(n: u8) -> [u8; 16] {
        [n; 16]
    }

    // ── 正常路径 ────────────────────────────────────────────────────────

    #[test]
    fn build_and_verify_roundtrip() {
        let id = ident("rt");
        let raw = hb(&id, "小明", 8888, 4096, nonce(1)).unwrap();
        let cache = ReplayCache::new();
        let hb = parse_and_verify(&raw, &cache).unwrap();

        assert_eq!(hb.device_id, id.device_id());
        assert_eq!(hb.public_key, id.public_key_bytes().to_vec());
        assert_eq!(hb.name, "小明");
        assert_eq!(hb.port, 8888);
        assert_eq!(hb.available_memory_mb, 4096);
        assert!(!hb.reply, "build 默认构造的是普通心跳");
    }

    #[test]
    fn reply_roundtrip_and_marker_is_signed() {
        // reply=true 的报文能被解析，且 reply 标记被签名覆盖：
        // 把标记改成 0（不改签名）必须验签失败。
        let id = ident("reply");
        let raw = build(&id, "n", 8888, 0, nonce(24), true).unwrap();
        let parts: Vec<&str> = raw.split('|').collect();
        assert_eq!(parts[8], "1");

        let cache = ReplayCache::new();
        let hb = parse_and_verify(&raw, &cache).unwrap();
        assert!(hb.reply);

        let forged = raw.replacen("|1|", "|0|", 1);
        assert_eq!(
            parse_and_verify(&forged, &cache),
            Err(HeartbeatError::BadSignature),
            "reply 标记被签名覆盖，篡改必须失败"
        );
    }

    #[test]
    fn message_has_ten_fields_and_v2_prefix() {
        let id = ident("fields");
        let raw = hb(&id, "test", 1234, 0, nonce(2)).unwrap();
        let parts: Vec<&str> = raw.split('|').collect();
        assert_eq!(parts.len(), 10, "报文应为 10 个字段: {raw}");
        assert_eq!(parts[0], "LANChat2");
        assert_eq!(parts[1], id.device_id());
        assert_eq!(parts[8], "0", "第 9 个字段是 reply 标记");
    }

    #[test]
    fn device_id_in_packet_matches_public_key() {
        // 接收端能独立从公钥算出 id —— 这是身份绑定的基础。
        let id = ident("bind");
        let raw = hb(&id, "x", 1, 0, nonce(3)).unwrap();
        let parts: Vec<&str> = raw.split('|').collect();
        let pk = data_encoding::BASE64URL_NOPAD
            .decode(parts[2].as_bytes())
            .unwrap();
        assert_eq!(identity::device_id_of_public_key(&pk).unwrap(), parts[1]);
    }

    // ── 冒充与伪造 ──────────────────────────────────────────────────────

    #[test]
    fn rejects_v1_plaintext_heartbeat() {
        // 旧版明文心跳一律拒绝，不做兼容层。
        let cache = ReplayCache::new();
        let v1 = "LANChat|ONLINE|victim-id|attacker|8888|4096";
        assert_eq!(parse_and_verify(v1, &cache), Err(HeartbeatError::NotV2));
    }

    #[test]
    fn rejects_public_key_not_matching_declared_id() {
        // 攻击者用自己的公钥签一个自称受害者的包：签名合法，但身份不匹配。
        let attacker = ident("attacker");
        let victim = ident("victim");

        let raw = hb(&attacker, "小明", 8888, 0, nonce(4)).unwrap();
        // 把包内的 device_id 换成受害者的
        let replaced = raw.replacen(&attacker.device_id(), &victim.device_id(), 1);

        let cache = ReplayCache::new();
        assert_eq!(
            parse_and_verify(&replaced, &cache),
            Err(HeartbeatError::DeviceIdMismatch),
            "公钥与声明 id 不符必须拒绝"
        );
    }

    #[test]
    fn rejects_tampered_name() {
        let id = ident("tamper");
        let raw = hb(&id, "小明", 8888, 0, nonce(5)).unwrap();
        // 改名字但不重签
        let tampered = raw.replacen("|小明|", "|小红|", 1);
        let cache = ReplayCache::new();
        assert_eq!(
            parse_and_verify(&tampered, &cache),
            Err(HeartbeatError::BadSignature)
        );
    }

    #[test]
    fn rejects_tampered_port() {
        let id = ident("tamper-port");
        let raw = hb(&id, "n", 8888, 0, nonce(6)).unwrap();
        let tampered = raw.replacen("|8888|", "|9999|", 1);
        let cache = ReplayCache::new();
        assert_eq!(
            parse_and_verify(&tampered, &cache),
            Err(HeartbeatError::BadSignature),
            "篡改端口必须破坏签名"
        );
    }

    #[test]
    fn rejects_swapped_signature_from_other_message() {
        let id = ident("sigswap");
        let a = hb(&id, "a", 1, 0, nonce(7)).unwrap();
        let b = hb(&id, "b", 1, 0, nonce(8)).unwrap();
        let sig_a = a.rsplit('|').next().unwrap();
        let sig_b = b.rsplit('|').next().unwrap();

        let spliced = a.replacen(sig_a, sig_b, 1);
        let cache = ReplayCache::new();
        assert_eq!(
            parse_and_verify(&spliced, &cache),
            Err(HeartbeatError::BadSignature)
        );
    }

    // ── 重放 ────────────────────────────────────────────────────────────

    #[test]
    fn rejects_replay_of_same_message() {
        let id = ident("replay");
        let raw = hb(&id, "n", 8888, 0, nonce(9)).unwrap();
        let cache = ReplayCache::new();

        assert!(parse_and_verify(&raw, &cache).is_ok(), "首次应通过");
        assert_eq!(
            parse_and_verify(&raw, &cache),
            Err(HeartbeatError::Replay),
            "重放必须拒绝"
        );
    }

    #[test]
    fn different_nonces_both_accepted() {
        let id = ident("nonces");
        let cache = ReplayCache::new();
        let a = hb(&id, "n", 8888, 0, nonce(10)).unwrap();
        let b = hb(&id, "n", 8888, 0, nonce(11)).unwrap();
        assert!(parse_and_verify(&a, &cache).is_ok());
        assert!(parse_and_verify(&b, &cache).is_ok());
        assert_eq!(cache.len(), 2);
    }

    #[test]
    fn replayed_after_nonce_expiry_is_accepted_again() {
        // TTL 过期后同一 nonce 可再次使用。真实攻击窗口只有时间窗口内那 120s。
        let cache = ReplayCache::new();
        let now = 1_000_000;
        cache.check_and_insert("n1", now);
        assert!(!cache.check_and_insert("n1", now + 1), "未过期应拒绝");
        // 恰好过期后再来
        assert!(
            cache.check_and_insert("n1", now + NONCE_TTL_SECS as i64 + 1),
            "过期后应接受"
        );
    }

    #[test]
    fn cache_prunes_expired_entries() {
        let cache = ReplayCache::new();
        let now = 5000;
        for i in 0..100 {
            cache.check_and_insert(&format!("n{i}"), now);
        }
        assert_eq!(cache.len(), 100);
        cache.prune(now + NONCE_TTL_SECS as i64 + 1);
        assert!(cache.is_empty(), "全部过期后应清空");
    }

    #[test]
    fn cache_refuses_when_full_of_live_entries() {
        let cache = ReplayCache::new();
        let now = 1;
        for i in 0..NONCE_CACHE_CAPACITY {
            assert!(cache.check_and_insert(&format!("live{i}"), now));
        }
        // 缓存已满且全部未过期：拒绝新 nonce，避免无界增长
        assert!(!cache.check_and_insert("overflow", now));
    }

    // ── 时间窗口 ────────────────────────────────────────────────────────

    #[test]
    fn rejects_stale_timestamp() {
        let id = ident("stale");
        let raw = hb(&id, "n", 8888, 0, nonce(12)).unwrap();
        let cache = ReplayCache::new();
        let future = now_secs() + MAX_CLOCK_SKEW_SECS + 5;
        assert!(matches!(
            parse_and_verify_at(&raw, &cache, future),
            Err(HeartbeatError::ClockSkew(_))
        ));
    }

    #[test]
    fn rejects_far_future_timestamp() {
        let id = ident("future");
        let raw = hb(&id, "n", 8888, 0, nonce(13)).unwrap();
        let cache = ReplayCache::new();
        let past = now_secs() - MAX_CLOCK_SKEW_SECS - 5;
        assert!(matches!(
            parse_and_verify_at(&raw, &cache, past),
            Err(HeartbeatError::ClockSkew(_))
        ));
    }

    #[test]
    fn accepts_within_skew_window() {
        let id = ident("skew-ok");
        let raw = hb(&id, "n", 8888, 0, nonce(14)).unwrap();
        let cache = ReplayCache::new();
        let edge = now_secs() + MAX_CLOCK_SKEW_SECS - 1;
        assert!(parse_and_verify_at(&raw, &cache, edge).is_ok());
    }

    // ── 字段格式 ────────────────────────────────────────────────────────

    #[test]
    fn rejects_wrong_field_count() {
        let cache = ReplayCache::new();
        assert_eq!(
            parse_and_verify("LANChat2|A|B|C", &cache),
            Err(HeartbeatError::FieldCount(4))
        );
        assert_eq!(
            parse_and_verify("LANChat2|A|B|C|1|2|3|4|5|6|7", &cache),
            Err(HeartbeatError::FieldCount(11))
        );
    }

    #[test]
    fn rejects_bad_reply_marker() {
        // reply 标记必须是明确的 0/1，否则「是不是应答」由攻击者决定。
        let id = ident("badreply");
        // port/mem 取非零值，保证 `|0|` 只出现在 reply 字段，避免误替换
        let raw = hb(&id, "n", 5, 7, nonce(23)).unwrap();
        let bad = raw.replacen("|0|", "|2|", 1);
        let cache = ReplayCache::new();
        assert_eq!(
            parse_and_verify(&bad, &cache),
            Err(HeartbeatError::BadNumber("reply"))
        );
    }

    #[test]
    fn rejects_bad_device_id_format() {
        let id = ident("badid");
        let raw = hb(&id, "n", 1, 0, nonce(15)).unwrap();
        let bad = raw.replacen(&id.device_id(), "short-id", 1);
        let cache = ReplayCache::new();
        assert_eq!(
            parse_and_verify(&bad, &cache),
            Err(HeartbeatError::BadDeviceId)
        );
    }

    #[test]
    fn rejects_bad_public_key() {
        let id = ident("badpk");
        let raw = hb(&id, "n", 1, 0, nonce(16)).unwrap();
        let bad = raw.replacen(
            &data_encoding::BASE64URL_NOPAD.encode(&id.public_key_bytes()),
            "AAAA",
            1,
        );
        let cache = ReplayCache::new();
        assert_eq!(
            parse_and_verify(&bad, &cache),
            Err(HeartbeatError::BadPublicKey)
        );
    }

    #[test]
    fn rejects_bad_numbers() {
        let id = ident("badnum");
        let raw = hb(&id, "n", 8888, 0, nonce(17)).unwrap();
        let cache = ReplayCache::new();
        // 端口换成非数字：签名会先失败还是数字解析先失败？数字解析在前。
        let bad = raw.replacen("|8888|", "|abc|", 1);
        assert_eq!(
            parse_and_verify(&bad, &cache),
            Err(HeartbeatError::BadNumber("port"))
        );
    }

    #[test]
    fn rejects_names_with_separator() {
        let id = ident("badname");
        assert_eq!(
            hb(&id, "a|b", 1, 0, nonce(18)),
            Err(HeartbeatError::BadName)
        );
        assert_eq!(
            hb(&id, "a\nb", 1, 0, nonce(19)),
            Err(HeartbeatError::BadName)
        );
        assert_eq!(hb(&id, "", 1, 0, nonce(20)), Err(HeartbeatError::BadName));
        assert_eq!(
            hb(&id, &"x".repeat(MAX_NAME_BYTES + 1), 1, 0, nonce(21)),
            Err(HeartbeatError::BadName)
        );
    }

    #[test]
    fn forged_name_with_separator_is_rejected_on_receive() {
        // 攻击者试图用 `|` 注入额外字段
        let id = ident("inject");
        let raw = hb(&id, "ok", 8888, 0, nonce(22)).unwrap();
        let injected = raw.replacen("|ok|", "|ok|evil|", 1);
        let cache = ReplayCache::new();
        // 正常报文已是 10 字段，注入后变成 11 → 直接拒绝
        assert_eq!(
            parse_and_verify(&injected, &cache),
            Err(HeartbeatError::FieldCount(11))
        );
    }

    // ── 可疑性分级 ──────────────────────────────────────────────────────

    #[test]
    fn suspicious_errors_are_classified() {
        assert!(HeartbeatError::DeviceIdMismatch.is_suspicious());
        assert!(HeartbeatError::BadSignature.is_suspicious());
        assert!(HeartbeatError::Replay.is_suspicious());
        assert!(!HeartbeatError::NotV2.is_suspicious());
        assert!(!HeartbeatError::FieldCount(3).is_suspicious());
        assert!(!HeartbeatError::ClockSkew(999).is_suspicious());
    }

    // ── 地址策略 ────────────────────────────────────────────────────────

    #[test]
    fn address_policy_matrix() {
        use crate::trust::TrustState;
        assert_eq!(
            address_policy(TrustState::Revoked, false),
            AddressPolicy::Reject
        );
        assert_eq!(
            address_policy(TrustState::Revoked, true),
            AddressPolicy::Reject,
            "撤销的设备即便有连接也不采纳新地址"
        );
        assert_eq!(
            address_policy(TrustState::Tofu, true),
            AddressPolicy::Ignore,
            "有活跃连接时忽略包内地址，防连接劫持"
        );
        assert_eq!(
            address_policy(TrustState::Tofu, false),
            AddressPolicy::Adopt
        );
        assert_eq!(
            address_policy(TrustState::Trusted, false),
            AddressPolicy::Adopt
        );
        assert_eq!(
            address_policy(TrustState::Trusted, true),
            AddressPolicy::Ignore
        );
    }
}
