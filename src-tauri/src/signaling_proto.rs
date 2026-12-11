//! P2P 信令协议：签名信封、挑战响应、邀请、SDP/候选校验。
//!
//! 设计见 `docs/P2P_DESIGN.md` §4。核心不变量：
//! - 身份只来自 Ed25519 公钥：`from_did` 必须等于 `from_pub` 的设备指纹
//!   （双绑定，与心跳/WS 认证同一规则），信封字段自称一律不采信。
//! - 签名绑定整段 SDP（payload 哈希覆盖 SDP 原文，含 DTLS fingerprint 与
//!   ICE 凭据），answer/candidate 以 `bind` 绑定到具体 offer 的签名。
//! - 每种签名用途独立域分离（SIG/AUTH/INVITE），跨协议签名不可移植。
//! - 校验顺序固定：解析→时效→双绑定→哈希→验签→seq 防重放→状态机；
//!   调用方在全部通过前不得触碰 WebRTC 栈。

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::identity::Identity;

pub const PROTO_VERSION: u32 = 1;
/// 信令帧上限（字节）。
pub const MAX_FRAME_BYTES: usize = 64 * 1024;
/// SDP 上限（字节）。
pub const MAX_SDP_BYTES: usize = 32 * 1024;
/// 每会话 trickle 候选上限。
pub const MAX_CANDIDATES_PER_SESSION: usize = 64;
/// 信封有效期上限（秒）：exp 不得超过 now+此值（另加时钟偏移容忍）。
pub const MAX_ENVELOPE_TTL_SECS: i64 = 300;
/// 允许的时钟偏移（秒）。
pub const CLOCK_SKEW_SECS: i64 = 120;
/// 邀请有效期上限（秒）。
pub const MAX_INVITE_TTL_SECS: i64 = 600;

// ── base64url 小工具 ──────────────────────────────────────────────────────

pub fn b64e(b: &[u8]) -> String {
    data_encoding::BASE64URL_NOPAD.encode(b)
}

pub fn b64d(s: &str) -> Result<Vec<u8>, String> {
    data_encoding::BASE64URL_NOPAD
        .decode(s.as_bytes())
        .map_err(|_| "base64url 解码失败".to_string())
}

fn lp(out: &mut Vec<u8>, x: &[u8]) {
    out.extend_from_slice(&(x.len() as u32).to_be_bytes());
    out.extend_from_slice(x);
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

// ── 签名信封 ──────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Envelope {
    pub v: u32,
    #[serde(rename = "type")]
    pub typ: String,
    pub session_id: String,
    pub from_did: String,
    pub to_did: String,
    pub from_pub: String,
    pub seq: u64,
    pub exp: i64,
    #[serde(default)]
    pub payload: Value,
    /// 与 offer 签名绑定的哈希（b64url 32B）；invite 阶段为 32B 零。
    #[serde(default)]
    pub bind: String,
    #[serde(default)]
    pub sig: String,
}

impl Envelope {
    pub fn new(typ: &str, session_id: &str, from_did: &str, to_did: &str, pubkey: &[u8]) -> Self {
        Envelope {
            v: PROTO_VERSION,
            typ: typ.to_string(),
            session_id: session_id.to_string(),
            from_did: from_did.to_string(),
            to_did: to_did.to_string(),
            from_pub: b64e(pubkey),
            seq: 0,
            exp: 0,
            payload: Value::Object(Default::default()),
            bind: b64e(&[0u8; 32]),
            sig: String::new(),
        }
    }

    pub fn payload_hash(&self) -> [u8; 32] {
        // serde_json 默认（无 preserve_order）以 BTreeMap 排序键，序列化确定；
        // 即便启用 preserve_order，发送端哈希的顺序与线上顺序一致，接收端
        // 按收到的顺序重序列化并重算，结果仍相等。
        let s = serde_json::to_string(&self.payload).unwrap_or_default();
        sha256(s.as_bytes())
    }

    pub fn bind_bytes(&self) -> Result<[u8; 32], String> {
        let v = if self.bind.is_empty() {
            vec![0u8; 32]
        } else {
            b64d(&self.bind)?
        };
        v.try_into().map_err(|_| "bind 长度非法".to_string())
    }

    pub fn pubkey_bytes(&self) -> Result<[u8; 32], String> {
        let v = b64d(&self.from_pub)?;
        v.try_into().map_err(|_| "from_pub 长度非法".to_string())
    }

    fn canonical_input(&self, payload_hash: &[u8; 32], bind: &[u8; 32]) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(b"LANCHAT-P2P-SIG-v1\0");
        lp(&mut out, &self.v.to_be_bytes());
        lp(&mut out, self.typ.as_bytes());
        lp(&mut out, self.session_id.as_bytes());
        lp(&mut out, self.from_did.as_bytes());
        lp(&mut out, self.to_did.as_bytes());
        let pubv = b64d(&self.from_pub).unwrap_or_default();
        lp(&mut out, &pubv);
        lp(&mut out, &self.seq.to_be_bytes());
        lp(&mut out, &self.exp.to_be_bytes());
        lp(&mut out, payload_hash);
        lp(&mut out, bind);
        out
    }

    /// 设置 exp=now+ttl、递增 seq 并签名。seq 由调用方维护（每会话每方向单调）。
    pub fn sign(&mut self, identity: &Identity, now: i64, ttl_secs: i64) -> Result<(), String> {
        self.sign_with_seq(identity, now, ttl_secs, self.seq)
    }

    pub fn sign_with_seq(
        &mut self,
        identity: &Identity,
        now: i64,
        ttl_secs: i64,
        seq: u64,
    ) -> Result<(), String> {
        if !crate::trust::is_valid_peer_id(&self.from_did) || self.from_did != identity.device_id()
        {
            return Err("信封 from_did 与本机身份不一致".to_string());
        }
        self.v = PROTO_VERSION;
        self.exp = now + ttl_secs.min(MAX_ENVELOPE_TTL_SECS);
        self.seq = seq;
        let ph = self.payload_hash();
        let bind = self.bind_bytes()?;
        let input = self.canonical_input(&ph, &bind);
        self.sig = b64e(&identity.sign(&input));
        Ok(())
    }
}

/// 校验信封签名与结构（不含 seq 防重放与状态机，调用方随后做）。
/// 成功返回经证实的发送方公钥（32B）。
pub fn verify_envelope(env: &Envelope, now: i64) -> Result<[u8; 32], String> {
    if env.v != PROTO_VERSION {
        return Err("协议版本不支持".into());
    }
    if !matches!(
        env.typ.as_str(),
        "invite" | "accept" | "offer" | "answer" | "candidate" | "cancel" | "bye"
    ) {
        return Err("信令类型未知".into());
    }
    if env.session_id.is_empty() || env.session_id.len() > 128 {
        return Err("session_id 非法".into());
    }
    if !crate::trust::is_valid_peer_id(&env.from_did)
        || !crate::trust::is_valid_peer_id(&env.to_did)
    {
        return Err("DID 格式非法".into());
    }
    if env.from_did == env.to_did {
        return Err("反射信令（from==to）".into());
    }
    if env.seq == 0 {
        return Err("seq 非法".into());
    }
    // 时效：拒绝过期与远未来（合法签名的未来 exp 同样拒绝，防长寿命重放）。
    if env.exp < now - CLOCK_SKEW_SECS {
        return Err("信令已过期".into());
    }
    if env.exp > now + MAX_ENVELOPE_TTL_SECS + CLOCK_SKEW_SECS {
        return Err("信令有效期异常".into());
    }
    let pubkey = env.pubkey_bytes()?;
    let derived =
        crate::identity::device_id_of_public_key(&pubkey).ok_or_else(|| "公钥非法".to_string())?;
    if derived != env.from_did {
        return Err("DID 与公钥双绑定不符".into());
    }
    let sig = b64d(&env.sig)?;
    if sig.len() != 64 {
        return Err("签名长度非法".into());
    }
    let ph = env.payload_hash();
    let bind = env.bind_bytes()?;
    let input = env.canonical_input(&ph, &bind);
    if !crate::identity::verify_signature(&pubkey, &input, &sig) {
        return Err("签名验证失败".into());
    }
    Ok(pubkey)
}

/// offer 签名 → bind 哈希（answer/candidate 绑定到该 offer）。
pub fn bind_for_offer(offer_sig_b64: &str) -> Result<String, String> {
    let sig = b64d(offer_sig_b64)?;
    Ok(b64e(&sha256(&sig)))
}

// ── seq 防重放 ────────────────────────────────────────────────────────────

/// 按 (发送方 DID, session_id) 严格递增校验。仅对“验签通过”的消息调用
/// （先验签后插入，防毒化：未签名的洪泛不能占用序号空间）。
#[derive(Default)]
pub struct SeqTracker {
    last: HashMap<(String, String), u64>,
    /// 插入顺序队列（有序淘汰最旧条目，避免整表清空被单个洪泛者触发窗内重放）。
    order: std::collections::VecDeque<(String, String)>,
}

impl SeqTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// 返回 true 表示 seq 新鲜且已记录；false 表示重放/乱序（须拒绝）。
    pub fn check_and_insert(&mut self, from_did: &str, session_id: &str, seq: u64) -> bool {
        let key = (from_did.to_string(), session_id.to_string());
        match self.last.get(&key) {
            Some(&last) if seq <= last => false,
            Some(_) => {
                self.last.insert(key, seq);
                true
            }
            None => {
                if self.last.len() > 8192 {
                    // 有界淘汰最旧的 4096 条（会话短命，被淘汰条目对应会话多已结束，
                    // 窗内重放仍须过验签+状态机+邀请消耗）。
                    for _ in 0..4096 {
                        if let Some(old) = self.order.pop_front() {
                            self.last.remove(&old);
                        } else {
                            break;
                        }
                    }
                }
                self.order.push_back(key.clone());
                self.last.insert(key, seq);
                true
            }
        }
    }
}

// ── 挑战响应认证 ──────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthResponse {
    #[serde(rename = "type")]
    pub typ: String,
    pub did: String,
    pub pubkey: String,
    pub nonce: String,
    pub exp: i64,
    pub sig: String,
}

fn auth_input(did: &str, nonce: &[u8], exp: i64, pubkey: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(b"LANCHAT-P2P-AUTH-v1\0");
    lp(&mut out, did.as_bytes());
    lp(&mut out, nonce);
    lp(&mut out, &exp.to_be_bytes());
    lp(&mut out, pubkey);
    out
}

pub fn sign_auth_response(identity: &Identity, nonce_b64: &str, exp: i64) -> AuthResponse {
    let nonce = b64d(nonce_b64).unwrap_or_default();
    let pubkey = identity.public_key_bytes();
    let input = auth_input(&identity.device_id(), &nonce, exp, &pubkey);
    AuthResponse {
        typ: "auth_response".to_string(),
        did: identity.device_id(),
        pubkey: b64e(&pubkey),
        nonce: nonce_b64.to_string(),
        exp,
        sig: b64e(&identity.sign(&input)),
    }
}

/// 服务端校验：双绑定 + 时效 + 验签。nonce 一次性由服务端另行管理。
pub fn verify_auth_response(resp: &AuthResponse, now: i64) -> Result<[u8; 32], String> {
    if resp.typ != "auth_response" {
        return Err("认证消息类型错误".into());
    }
    if !crate::trust::is_valid_peer_id(&resp.did) {
        return Err("DID 格式非法".into());
    }
    if resp.exp < now - CLOCK_SKEW_SECS || resp.exp > now + 300 + CLOCK_SKEW_SECS {
        return Err("认证已过期".into());
    }
    let pubkey: [u8; 32] = b64d(&resp.pubkey)?
        .try_into()
        .map_err(|_| "pubkey 长度非法".to_string())?;
    if crate::identity::device_id_of_public_key(&pubkey).as_deref() != Some(resp.did.as_str()) {
        return Err("DID 与公钥双绑定不符".into());
    }
    let nonce = b64d(&resp.nonce)?;
    if nonce.len() < 16 {
        return Err("nonce 过短".into());
    }
    let sig = b64d(&resp.sig)?;
    let input = auth_input(&resp.did, &nonce, resp.exp, &pubkey);
    if !crate::identity::verify_signature(&pubkey, &input, &sig) {
        return Err("认证签名验证失败".into());
    }
    Ok(pubkey)
}

// ── 邀请 ──────────────────────────────────────────────────────────────────

pub const INVITE_PREFIX: &str = "LANCHAT-P2P-INVITE:";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Invite {
    pub v: u32,
    pub inviter_did: String,
    pub inviter_pub: String,
    /// 意定对方 DID；空字符串表示不预绑定（仍须用户核对指纹）。
    pub intended_did: String,
    /// 一次性邀请 id（b64url 32B）。明文只存在于邀请串与发起方内存哈希中。
    pub invite_id: String,
    pub exp: i64,
    pub signaling_url: String,
    pub sig: String,
}

fn invite_input(inv: &Invite, pubkey: &[u8], invite_id: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(b"LANCHAT-P2P-INVITE-v1\0");
    lp(&mut out, inv.inviter_did.as_bytes());
    lp(&mut out, pubkey);
    lp(&mut out, inv.intended_did.as_bytes());
    lp(&mut out, invite_id);
    lp(&mut out, &inv.exp.to_be_bytes());
    lp(&mut out, inv.signaling_url.as_bytes());
    out
}

/// 生成邀请。返回 (Invite, invite_id 原文 b64) —— 调用方只存其 SHA256。
pub fn make_invite(
    identity: &Identity,
    signaling_url: &str,
    intended_did: Option<&str>,
    now: i64,
    ttl_secs: i64,
) -> Result<(Invite, String), String> {
    let mut id_bytes = [0u8; 32];
    {
        use rand::RngCore as _;
        rand::rngs::OsRng.fill_bytes(&mut id_bytes);
    }
    let pubkey = identity.public_key_bytes();
    let mut inv = Invite {
        v: PROTO_VERSION,
        inviter_did: identity.device_id(),
        inviter_pub: b64e(&pubkey),
        intended_did: intended_did.unwrap_or("").to_string(),
        invite_id: b64e(&id_bytes),
        exp: now + ttl_secs.clamp(1, MAX_INVITE_TTL_SECS),
        signaling_url: signaling_url.to_string(),
        sig: String::new(),
    };
    let input = invite_input(&inv, &pubkey, &id_bytes);
    inv.sig = b64e(&identity.sign(&input));
    let id = inv.invite_id.clone();
    Ok((inv, id))
}

pub fn encode_invite(inv: &Invite) -> Result<String, String> {
    let json = serde_json::to_string(inv).map_err(|e| e.to_string())?;
    Ok(format!("{INVITE_PREFIX}{}", b64e(json.as_bytes())))
}

/// 导入邀请：结构、双绑定、时效（寿命上限）、签名全校验后才返回。
pub fn decode_and_verify_invite(s: &str, now: i64) -> Result<Invite, String> {
    let s = s.trim();
    let body = s
        .strip_prefix(INVITE_PREFIX)
        .ok_or_else(|| "邀请格式非法（缺少前缀）".to_string())?;
    if body.len() > 8192 {
        return Err("邀请过大".into());
    }
    let raw = b64d(body)?;
    let inv: Invite = serde_json::from_slice(&raw).map_err(|_| "邀请内容解析失败".to_string())?;
    if inv.v != PROTO_VERSION {
        return Err("邀请版本不支持".into());
    }
    if !crate::trust::is_valid_peer_id(&inv.inviter_did) {
        return Err("邀请 DID 非法".into());
    }
    if !inv.intended_did.is_empty() && !crate::trust::is_valid_peer_id(&inv.intended_did) {
        return Err("邀请意定 DID 非法".into());
    }
    if inv.exp < now - CLOCK_SKEW_SECS {
        return Err("邀请已过期".into());
    }
    if inv.exp > now + MAX_INVITE_TTL_SECS + CLOCK_SKEW_SECS {
        return Err("邀请有效期异常".into());
    }
    let pubkey: [u8; 32] = b64d(&inv.inviter_pub)?
        .try_into()
        .map_err(|_| "邀请公钥非法".to_string())?;
    if crate::identity::device_id_of_public_key(&pubkey).as_deref()
        != Some(inv.inviter_did.as_str())
    {
        return Err("邀请 DID 与公钥不符".into());
    }
    let invite_id = b64d(&inv.invite_id)?;
    if invite_id.len() != 32 {
        return Err("邀请 id 非法".into());
    }
    let sig = b64d(&inv.sig)?;
    let input = invite_input(&inv, &pubkey, &invite_id);
    if !crate::identity::verify_signature(&pubkey, &input, &sig) {
        return Err("邀请签名验证失败".into());
    }
    Ok(inv)
}

/// 邀请 id 的存储键（发起方只存哈希，offer 中亦只发送哈希）。
pub fn invite_id_hash(invite_id_b64: &str) -> Result<String, String> {
    let raw = b64d(invite_id_b64)?;
    Ok(b64e(&sha256(&raw)))
}

// ── SDP / 候选校验（在触碰协议栈之前） ───────────────────────────────────

/// 校验 SDP 并返回 DTLS fingerprint（sha-256）。返回 Err 即拒绝整段 SDP。
pub fn validate_sdp(sdp: &str, is_offer: bool) -> Result<String, String> {
    if sdp.is_empty() || sdp.len() > MAX_SDP_BYTES {
        return Err("SDP 大小非法".into());
    }
    let mut m_application = 0usize;
    let mut fingerprints: Vec<String> = Vec::new();
    let mut setups: Vec<String> = Vec::new();
    let mut ufrag_count = 0usize;
    let mut pwd_count = 0usize;
    for raw_line in sdp.split('\n') {
        let line = raw_line.trim_end_matches('\r');
        let lower = line.to_ascii_lowercase();
        if let Some(rest) = line.strip_prefix("m=") {
            let kind = rest.split_whitespace().next().unwrap_or("");
            if kind == "application" {
                m_application += 1;
            } else {
                return Err("SDP 含非 application 的 m 段".into());
            }
        } else if let Some(fp) = lower.strip_prefix("a=fingerprint:") {
            fingerprints.push(fp.trim().to_string());
        } else if let Some(v) = lower.strip_prefix("a=setup:") {
            setups.push(v.trim().to_string());
        } else if let Some(v) = lower.strip_prefix("a=ice-ufrag:") {
            if !v.trim().is_empty() {
                ufrag_count += 1;
            }
        } else if let Some(v) = lower.strip_prefix("a=ice-pwd:") {
            if !v.trim().is_empty() {
                pwd_count += 1;
            }
        } else if lower == "a=ice-lite" {
            return Err("SDP 为 ice-lite（拒绝）".into());
        } else if lower.starts_with("a=candidate:") {
            // 内嵌候选与 trickle 同一策略校验（防校验器/栈解析差异绕过 relay 等禁项）；
            // SDP 内环回候选一律拒绝（同机测试走 trickle 的 allow_loopback 通道）。
            let cand = &line[2..];
            validate_candidate(cand, false).map_err(|e| format!("SDP 内嵌候选非法: {e}"))?;
        }
    }
    if m_application != 1 {
        return Err("SDP 的 m=application 段数量非法".into());
    }
    if fingerprints.len() != 1 {
        return Err("SDP fingerprint 数量非法".into());
    }
    let fp = &fingerprints[0];
    let hex_part = fp
        .strip_prefix("sha-256 ")
        .ok_or_else(|| "fingerprint 算法不是 sha-256".to_string())?;
    if !valid_fp_hex(hex_part) {
        return Err("fingerprint 格式非法".into());
    }
    if ufrag_count != 1 || pwd_count != 1 {
        return Err("SDP ICE 凭据数量非法".into());
    }
    if setups.len() != 1 {
        return Err("SDP setup 数量非法".into());
    }
    match (is_offer, setups[0].as_str()) {
        (true, "actpass") => {}
        (false, "active" | "passive") => {}
        _ => return Err("SDP setup 角色非法".into()),
    }
    Ok(fp.clone())
}

fn valid_fp_hex(s: &str) -> bool {
    // 32 组两位十六进制，冒号分隔。
    let parts: Vec<&str> = s.split(':').collect();
    parts.len() == 32
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
}

fn ip_allowed(ip: std::net::IpAddr, allow_loopback: bool) -> bool {
    use std::net::IpAddr;
    if ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => {
            if v4 == std::net::Ipv4Addr::BROADCAST {
                return false;
            }
            if v4.is_loopback() {
                return allow_loopback;
            }
            // 文档段 192.0.2/24、198.51.100/24、203.0.113/24
            let o = v4.octets();
            if (o[0] == 192 && o[1] == 0 && o[2] == 2)
                || (o[0] == 198 && o[1] == 51 && o[2] == 100)
                || (o[0] == 203 && o[1] == 0 && o[2] == 113)
            {
                return false;
            }
            true
        }
        IpAddr::V6(v6) => {
            // IPv4-mapped 按内嵌 v4 规则审（防 ::ffff:127.0.0.1 绕过环回禁令）。
            if let Some(v4) = v6.to_ipv4_mapped() {
                return ip_allowed(IpAddr::V4(v4), allow_loopback);
            }
            if v6.is_loopback() {
                return allow_loopback;
            }
            // 文档段 2001:db8::/32、站点本地 fec0::/10
            let seg = v6.segments();
            if seg[0] == 0x2001 && seg[1] == 0x0db8 {
                return false;
            }
            if (seg[0] & 0xffc0) == 0xfec0 {
                return false;
            }
            true
        }
    }
}

/// 校验 trickle 候选字符串的策略面（解析交给协议栈，本函数只做准入）。
pub fn validate_candidate(cand: &str, allow_loopback: bool) -> Result<(), String> {
    if cand.is_empty() || cand.len() > 512 {
        return Err("候选大小非法".into());
    }
    if cand.contains(".local") {
        return Err("拒绝 mDNS 候选".into());
    }
    if cand.contains('%') {
        return Err("候选含 zone-id（拒绝）".into());
    }
    let body = cand
        .strip_prefix("candidate:")
        .ok_or_else(|| "候选缺少 candidate: 前缀".to_string())?;
    let toks: Vec<&str> = body.split_whitespace().collect();
    // foundation component transport priority address port typ type ...
    if toks.len() < 8 {
        return Err("候选字段不足".into());
    }
    if toks[1] != "1" {
        return Err("拒绝非 component 1 候选".into());
    }
    if !toks[2].eq_ignore_ascii_case("udp") {
        return Err("拒绝非 udp 候选".into());
    }
    let port: u16 = toks[5].parse().map_err(|_| "候选端口非法".to_string())?;
    if port == 0 {
        return Err("候选端口为 0".into());
    }
    if toks.iter().any(|t| t.eq_ignore_ascii_case("tcptype")) {
        return Err("拒绝 tcp 候选".into());
    }
    // 严格位置校验（与栈解析器固定位置对齐，防重复 typ/尾随 token causing differential）：
    // typ 必须恰出现一次且在索引 6，其值在索引 7；任意位置出现 relay 字样一律拒绝。
    if toks
        .iter()
        .filter(|t| t.eq_ignore_ascii_case("typ"))
        .count()
        != 1
    {
        return Err("候选 typ 字段必须恰出现一次".into());
    }
    if toks.iter().any(|t| t.eq_ignore_ascii_case("relay")) {
        return Err("拒绝 relay 候选".into());
    }
    if !toks[6].eq_ignore_ascii_case("typ") {
        return Err("候选 typ 不在固定位置".into());
    }
    match toks[7].to_ascii_lowercase().as_str() {
        "host" | "srflx" | "prflx" => {}
        _ => return Err("候选类型非法".into()),
    }
    // raddr 只认首个出现（与栈的 first-pair 解析对齐，后置 raddr 不得掩盖首个）。
    let mut raddr: Option<&str> = None;
    let mut i = 0;
    while i + 1 < toks.len() {
        if toks[i].eq_ignore_ascii_case("raddr") {
            raddr = Some(toks[i + 1]);
            break;
        }
        i += 1;
    }
    let ip: std::net::IpAddr = toks[4]
        .parse()
        .map_err(|_| "候选地址不是 IP（拒绝主机名候选）".to_string())?;
    if !ip_allowed(ip, allow_loopback) {
        return Err("候选地址被策略拒绝".into());
    }
    if let Some(r) = raddr {
        let rip: std::net::IpAddr = r.parse().map_err(|_| "raddr 非法".to_string())?;
        if !ip_allowed(rip, allow_loopback) {
            return Err("raddr 被策略拒绝".into());
        }
    }
    Ok(())
}

/// 信令 URL 准入：wss 任意；ws 仅环回（本地测试）。
pub fn validate_signaling_url(url: &str) -> Result<(), String> {
    let url = url.trim();
    if let Some(rest) = url.strip_prefix("wss://") {
        if rest.is_empty() || rest.contains(char::is_whitespace) {
            return Err("信令地址非法".into());
        }
        return Ok(());
    }
    if let Some(rest) = url.strip_prefix("ws://") {
        let host = rest.split('/').next().unwrap_or("");
        let host = host.rsplit('@').next().unwrap_or(host);
        let hostname = if let Some(h) = host.strip_prefix('[') {
            h.split(']').next().unwrap_or("")
        } else {
            host.split(':').next().unwrap_or("")
        };
        if hostname == "127.0.0.1" || hostname == "localhost" || hostname == "::1" {
            return Ok(());
        }
        return Err("明文 ws 信令仅允许环回地址；公网请用 wss".into());
    }
    Err("信令地址必须以 wss:// 开头（ws:// 仅环回）".into())
}

/// STUN 地址准入：仅 stun:/stuns:，拒绝一切 turn(s):。
pub fn validate_stun_url(u: &str) -> Result<(), String> {
    let u = u.trim();
    if u.starts_with("turn:") || u.starts_with("turns:") {
        return Err(format!("拒绝 TURN 地址（direct-only）: {u}"));
    }
    if let Some(rest) = u.strip_prefix("stun:").or_else(|| u.strip_prefix("stuns:")) {
        if rest.is_empty() || rest.contains(char::is_whitespace) {
            return Err("STUN 地址非法".into());
        }
        return Ok(());
    }
    Err(format!("STUN 地址必须以 stun: 或 stuns: 开头: {u}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn pair() -> (Identity, Identity) {
        (
            Identity::generate_ephemeral(),
            Identity::generate_ephemeral(),
        )
    }

    fn envelope(a: &Identity, b: &Identity, typ: &str) -> Envelope {
        Envelope::new(
            typ,
            "sess-1",
            &a.device_id(),
            &b.device_id(),
            &a.public_key_bytes(),
        )
    }

    #[test]
    fn sign_verify_roundtrip_and_tamper() {
        let (a, b) = pair();
        let now = 1_700_000_000;
        let mut env = envelope(&a, &b, "offer");
        env.payload = json!({"sdp": "v=0\r\na=fingerprint:sha-256 AA\r\n"});
        env.sign_with_seq(&a, now, 120, 1).unwrap();
        let pk = verify_envelope(&env, now).unwrap();
        assert_eq!(pk, a.public_key_bytes());
        // 篡改 SDP 一字节 → 指纹不再一致（payload 哈希不符）→ 验签失败。
        let mut forged = env.clone();
        forged.payload = json!({"sdp": "v=0\r\na=fingerprint:sha-256 AB\r\n"});
        assert!(verify_envelope(&forged, now).is_err());
        // 过期拒绝、远未来拒绝。
        assert!(verify_envelope(&env, now + 10_000).is_err());
        let mut future = envelope(&a, &b, "offer");
        future.payload = json!({"sdp": "x"});
        future.sign_with_seq(&a, now, 120, 2).unwrap();
        future.exp = now + 100_000;
        assert!(verify_envelope(&future, now).is_err());
    }

    #[test]
    fn reflection_and_pub_mismatch_rejected() {
        let (a, b) = pair();
        let now = 1_700_000_000;
        // from == to 反射。
        let mut refl = Envelope::new(
            "offer",
            "s",
            &a.device_id(),
            &a.device_id(),
            &a.public_key_bytes(),
        );
        refl.sign_with_seq(&a, now, 120, 1).unwrap();
        assert!(verify_envelope(&refl, now).is_err());
        // DID 与公钥错配（b 的 DID 挂 a 的公钥）。
        let mut mix = Envelope::new(
            "offer",
            "s",
            &b.device_id(),
            &a.device_id(),
            &a.public_key_bytes(),
        );
        mix.seq = 1;
        mix.exp = now + 60;
        // 即便用 a 的私钥签，verify 亦因派生 DID != from_did 拒绝；
        // 这里手签绕过 sign 的检查以模拟构造器。
        let ph = mix.payload_hash();
        let bind = mix.bind_bytes().unwrap();
        let input: Vec<u8> = {
            let mut v = Vec::new();
            v.extend_from_slice(b"LANCHAT-P2P-SIG-v1\0");
            lp(&mut v, &mix.v.to_be_bytes());
            lp(&mut v, mix.typ.as_bytes());
            lp(&mut v, mix.session_id.as_bytes());
            lp(&mut v, mix.from_did.as_bytes());
            lp(&mut v, mix.to_did.as_bytes());
            lp(&mut v, &mix.pubkey_bytes().unwrap());
            lp(&mut v, &mix.seq.to_be_bytes());
            lp(&mut v, &mix.exp.to_be_bytes());
            lp(&mut v, &ph);
            lp(&mut v, &bind);
            v
        };
        mix.sig = b64e(&a.sign(&input));
        assert!(verify_envelope(&mix, now).is_err());
    }

    #[test]
    fn seq_tracker_rejects_replay_and_reorder() {
        let mut t = SeqTracker::new();
        assert!(t.check_and_insert("DID-A", "s1", 1));
        assert!(t.check_and_insert("DID-A", "s1", 2));
        assert!(!t.check_and_insert("DID-A", "s1", 2));
        assert!(!t.check_and_insert("DID-A", "s1", 1));
        assert!(t.check_and_insert("DID-A", "s2", 1));
        assert!(t.check_and_insert("DID-B", "s1", 1));
    }

    #[test]
    fn auth_roundtrip_tamper_and_binding() {
        let (a, _b) = pair();
        let now = 1_700_000_000;
        let nonce = b64e(&[9u8; 32]);
        let resp = sign_auth_response(&a, &nonce, now + 120);
        assert!(verify_auth_response(&resp, now).is_ok());
        let mut forged = resp.clone();
        forged.did = Identity::generate_ephemeral().device_id();
        assert!(verify_auth_response(&forged, now).is_err());
        assert!(verify_auth_response(&resp, now + 10_000).is_err());
    }

    #[test]
    fn invite_roundtrip_tamper_expiry_and_hash() {
        let (a, b) = pair();
        let now = 1_700_000_000;
        let (inv, id_b64) =
            make_invite(&a, "wss://sig.example:8443", Some(&b.device_id()), now, 600).unwrap();
        let enc = encode_invite(&inv).unwrap();
        let decoded = decode_and_verify_invite(&enc, now).unwrap();
        assert_eq!(decoded.inviter_did, a.device_id());
        assert_eq!(decoded.intended_did, b.device_id());
        // 篡改 signaling 地址 → 签名覆盖不一致。
        let mut bad = inv.clone();
        bad.signaling_url = "wss://evil.example".into();
        let bad_enc = encode_invite(&bad).unwrap();
        assert!(decode_and_verify_invite(&bad_enc, now).is_err());
        // 过期邀请拒绝；远未来 exp 拒绝（寿命上限）。
        assert!(decode_and_verify_invite(&enc, now + 100_000).is_err());
        let mut far = inv.clone();
        far.exp = now + 100_000;
        let far_enc = encode_invite(&far).unwrap();
        assert!(decode_and_verify_invite(&far_enc, now).is_err());
        // 哈希确定性：offer 只发哈希，接收方以发起方存储的哈希比对。
        assert_eq!(
            invite_id_hash(&id_b64).unwrap(),
            invite_id_hash(&decoded.invite_id).unwrap()
        );
    }

    fn fp_sdp(setup: &str, extra: &str) -> String {
        let fp = (0..32)
            .map(|i| format!("{i:02X}"))
            .collect::<Vec<_>>()
            .join(":");
        format!(
            "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n\
             m=application 9 DTLS/SCTP 5000\r\n\
             a=ice-ufrag:abcd\r\na=ice-pwd:0123456789abcdefghij0123\r\n\
             a=fingerprint:sha-256 {fp}\r\na=setup:{setup}\r\na=sctp-port:5000\r\n{extra}"
        )
    }

    #[test]
    fn sdp_validator_accepts_valid_and_rejects_attacks() {
        let offer = fp_sdp("actpass", "");
        let fp = validate_sdp(&offer, true).expect("合法 offer SDP 应通过");
        assert!(fp.starts_with("sha-256 "));
        let answer = fp_sdp("active", "");
        assert!(validate_sdp(&answer, false).is_ok());
        // sha-1 指纹拒绝。
        assert!(validate_sdp(&offer.replace("sha-256", "sha-1"), true).is_err());
        // 重复 fingerprint 拒绝。
        let dup = format!("{offer}a=fingerprint:sha-256 {}\r\n", &fp[8..]);
        assert!(validate_sdp(&dup, true).is_err());
        // 音频段拒绝。
        assert!(validate_sdp(&fp_sdp("actpass", "m=audio 9 RTP/AVP 0\r\n"), true).is_err());
        // ice-lite 拒绝。
        assert!(validate_sdp(&fp_sdp("actpass", "a=ice-lite\r\n"), true).is_err());
        // relay 候选行拒绝。
        let relay = fp_sdp(
            "actpass",
            "a=candidate:1 1 udp 1 203.0.113.5 3478 typ relay raddr 192.168.1.2 rport 5000\r\n",
        );
        assert!(validate_sdp(&relay, true).is_err());
        // offer 角色错误（active）拒绝。
        assert!(validate_sdp(&fp_sdp("active", ""), true).is_err());
        // 重复 setup 拒绝（last-wins 差分）。
        assert!(validate_sdp(&fp_sdp("actpass", "a=setup:active\r\n"), true).is_err());
        // 大写 TYP relay 内嵌候选拒绝（栈固定位置解析差分）。
        let upper = fp_sdp(
            "actpass",
            "a=candidate:1 1 udp 1 8.8.8.8 60000 TYP relay raddr 192.168.1.2 rport 5000\r\n",
        );
        assert!(validate_sdp(&upper, true).is_err());
        // 内嵌环回候选拒绝（allow_loopback 不适用于 SDP）。
        let loop_c = fp_sdp(
            "actpass",
            "a=candidate:1 1 udp 1 127.0.0.1 60000 typ host\r\n",
        );
        assert!(validate_sdp(&loop_c, true).is_err());
    }

    #[test]
    fn candidate_validator_policy() {
        let host = "candidate:2693830880 1 udp 2130706431 192.168.1.20 54321 typ host";
        assert!(validate_candidate(host, false).is_ok());
        let srflx =
            "candidate:1 1 udp 1 203.0.113.9 60000 typ srflx raddr 192.168.1.20 rport 54321";
        // 文档段源地址拒绝（raddr 合法但 srflx 地址在文档段）。
        assert!(validate_candidate(srflx, false).is_err());
        let srflx_pub =
            "candidate:1 1 udp 1 198.51.100.9 60000 typ srflx raddr 192.168.1.20 rport 54321";
        assert!(validate_candidate(srflx_pub, false).is_err());
        let real_pub = "candidate:1 1 udp 1 8.8.8.8 60000 typ srflx raddr 10.0.0.2 rport 54321";
        assert!(validate_candidate(real_pub, false).is_ok());
        // relay/tcp/loopback/mDNS/组播 一律拒绝（环回测试模式除外）。
        assert!(validate_candidate(
            "candidate:1 1 udp 1 8.8.8.8 60000 typ relay raddr 10.0.0.2 rport 1",
            false
        )
        .is_err());
        assert!(validate_candidate(
            "candidate:1 1 tcp 1 192.168.1.2 9 typ host tcptype active",
            false
        )
        .is_err());
        assert!(validate_candidate("candidate:1 1 udp 1 127.0.0.1 60000 typ host", false).is_err());
        assert!(validate_candidate("candidate:1 1 udp 1 127.0.0.1 60000 typ host", true).is_ok());
        assert!(validate_candidate("candidate:1 1 udp 1 abc.local 60000 typ host", true).is_err());
        assert!(validate_candidate("candidate:1 1 udp 1 224.0.0.1 60000 typ host", true).is_err());
        // 尾随第二个 typ 掩盖首个 relay（位置差分）必须拒绝。
        assert!(validate_candidate(
            "candidate:1 1 udp 1 8.8.8.8 60000 typ relay raddr 192.168.1.2 rport 1 typ host",
            false
        )
        .is_err());
        // IPv4-mapped 环回按 v4 规则拒绝（非 allow 模式）。
        assert!(
            validate_candidate("candidate:1 1 udp 1 ::ffff:127.0.0.1 60000 typ host", false)
                .is_err()
        );
        // 首个 raddr 环回不得被后置良性 raddr 掩盖。
        assert!(validate_candidate(
            "candidate:1 1 udp 1 8.8.8.8 60000 typ srflx raddr 127.0.0.1 rport 1 raddr 192.168.1.2",
            false
        )
        .is_err());
    }

    #[test]
    fn url_validators() {
        assert!(validate_signaling_url("wss://sig.example:8443/ws").is_ok());
        assert!(validate_signaling_url("ws://127.0.0.1:19090").is_ok());
        assert!(validate_signaling_url("ws://sig.example:8080").is_err());
        assert!(validate_signaling_url("http://127.0.0.1:19090").is_err());
        assert!(validate_stun_url("stun:stun.l.google.com:19302").is_ok());
        assert!(validate_stun_url("stuns:stun.example:534").is_ok());
        assert!(validate_stun_url("turn:turn.example:3478").is_err());
        assert!(validate_stun_url("turns:turn.example:534").is_err());
    }
}
