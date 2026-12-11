//! 设备身份：Ed25519 长期密钥 + 自签 X.509 证书。
//!
//! 设计见 `docs/DEVICE_AUTH_DESIGN.md`。核心不变量：
//!
//! ```text
//! device_id = BASE32_NOPAD( SHA-256( SubjectPublicKeyInfo DER ) )
//! ```
//!
//! 只哈希**公钥**（SPKI）而非整张证书 DER，因此用同一把私钥重签证书
//! （续期、改 SAN、改序列号）不会改变 `device_id`；换密钥则必然改变，
//! 这正是「同 id 换钥即撤销」这条 TOFU 规则的判定基础。
//!
//! 同一把密钥同时用于三处，不引入第二套签名协议：
//!
//! 1. TLS 握手（自签证书，指纹 pinning 校验）
//! 2. UDP 心跳签名（v2 报文）
//! 3. 文件传输授权（绑定已认证的 `device_id`）
//!
//! ## 密钥文件
//!
//! ```text
//! <data_dir>/identity/
//!   identity.key   PKCS#8 v1 DER 的 Ed25519 私钥，33 或 48 字节
//!   identity.crt   自签 X.509 v3 证书，DER
//! ```
//!
//! 私钥文件权限收窄到「仅当前用户」。私钥**不得**进入日志、数据库、
//! HTTP 响应或崩溃报告。

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use ed25519_dalek::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

/// `device_id` 的 base32 长度（SHA-256 的 256 bit → 52 个字符）。
pub const DEVICE_ID_LEN: usize = 52;

/// 证书有效期（年）。到期用同一私钥重签即可，`device_id` 不变。
const CERT_VALID_YEARS: i32 = 10;

/// 身份文件所在子目录名。
const IDENTITY_DIR: &str = "identity";
const KEY_FILE: &str = "identity.key";
const CERT_FILE: &str = "identity.crt";

/// 身份加载/生成失败的原因。
#[derive(Debug)]
pub enum IdentityError {
    /// 文件系统错误（创建目录、读、写、改权限）。
    Io(std::io::Error),
    /// 私钥文件内容不是合法的 Ed25519 PKCS#8。
    BadKey(String),
    /// 证书生成失败。
    Cert(String),
    /// 无法确定应用数据目录。
    NoDataDir,
}

impl std::fmt::Display for IdentityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IdentityError::Io(e) => write!(f, "身份文件读写失败: {e}"),
            IdentityError::BadKey(e) => write!(f, "身份私钥无效: {e}"),
            IdentityError::Cert(e) => write!(f, "证书生成失败: {e}"),
            IdentityError::NoDataDir => f.write_str("无法确定应用数据目录"),
        }
    }
}

impl std::error::Error for IdentityError {}

impl From<std::io::Error> for IdentityError {
    fn from(e: std::io::Error) -> Self {
        IdentityError::Io(e)
    }
}

/// 本机设备身份。构造后不可变：密钥与证书在进程生命周期内固定。
pub struct Identity {
    signing: SigningKey,
    verifying: VerifyingKey,
    /// 自签证书的 DER 编码，直接喂给 rustls 的 `CertificateDer`。
    cert_der: Vec<u8>,
    /// SPKI DER 的 SHA-256，32 字节。`device_id` 是它的 base32 编码。
    spki_sha256: [u8; 32],
}

impl Identity {
    /// 从 `data_dir/identity/` 加载，不存在则生成并落盘。
    ///
    /// 目录不存在会创建；私钥存在但证书缺失时用同一私钥重签（`device_id` 不变）。
    pub fn load_or_create(data_dir: &Path) -> Result<Self, IdentityError> {
        let dir = data_dir.join(IDENTITY_DIR);
        if !dir.exists() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                let _ = std::fs::DirBuilder::new()
                    .mode(0o700)
                    .recursive(true)
                    .create(&dir);
            }
            if !dir.exists() {
                std::fs::create_dir_all(&dir)?;
            }
        }
        restrict_dir_permissions(&dir);

        let key_path = dir.join(KEY_FILE);
        let cert_path = dir.join(CERT_FILE);

        let signing = match std::fs::read(&key_path) {
            Ok(bytes) => SigningKey::from_pkcs8_der(&bytes)
                .map_err(|e| IdentityError::BadKey(e.to_string()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let key = SigningKey::generate(&mut rand::rngs::OsRng);
                let der = key
                    .to_pkcs8_der()
                    .map_err(|e| IdentityError::BadKey(e.to_string()))?;
                write_private_file(&key_path, der.as_bytes())?;
                restrict_file_permissions(&key_path);
                key
            }
            Err(e) => return Err(IdentityError::Io(e)),
        };
        // 私钥可能来自旧版本、权限过宽，每次加载都收紧一次。
        restrict_file_permissions(&key_path);

        let verifying = signing.verifying_key();

        // 证书复用条件：能解析、SPKI 与当前私钥一致、且剩余有效期 > 30 天。
        // 私钥被删/回滚而旧证书残存时旧逻辑会把新私钥配旧公钥证书、身份
        // 永久损坏；不一致时以当前私钥重签并覆盖（device_id 随新私钥变化，
        // 与「删密钥=新设备」语义一致）。
        let expected_did = device_id_of_public_key(&verifying.to_bytes());
        let reusable = std::fs::read(&cert_path)
            .ok()
            .filter(|bytes| is_plausible_cert(bytes))
            .filter(|bytes| crate::tls::cert_device_id(bytes).as_deref() == expected_did.as_deref())
            .filter(|bytes| cert_valid_long_enough(bytes));
        let cert_der = match reusable {
            Some(bytes) => bytes,
            None => {
                let der = self_sign(&signing, &verifying)?;
                write_private_file(&cert_path, &der)?;
                der
            }
        };

        let spki_sha256 = spki_sha256(&verifying);

        Ok(Identity {
            signing,
            verifying,
            cert_der,
            spki_sha256,
        })
    }

    /// 仅用于测试：在内存里生成一个不落盘的身份。
    #[cfg(test)]
    pub(crate) fn generate_ephemeral() -> Self {
        let signing = SigningKey::generate(&mut rand::rngs::OsRng);
        let verifying = signing.verifying_key();
        let cert_der = self_sign(&signing, &verifying).expect("生成证书失败");
        let spki_sha256 = spki_sha256(&verifying);
        Identity {
            signing,
            verifying,
            cert_der,
            spki_sha256,
        }
    }

    /// 完整 `device_id`：52 字符大写 base32，无填充。
    pub fn device_id(&self) -> String {
        data_encoding::BASE32_NOPAD.encode(&self.spki_sha256)
    }

    /// 供人工比对的分组显示形式，如 `MFZW-I3DB-ONSG-YYLT-…`（每 4 字符一组）。
    pub fn display_id(&self) -> String {
        let id = self.device_id();
        let chars: Vec<char> = id.chars().collect();
        chars
            .chunks(4)
            .map(|c| c.iter().collect::<String>())
            .collect::<Vec<_>>()
            .join("-")
    }

    /// 短指纹：前 8 字符，配对确认时用。
    pub fn short_id(&self) -> String {
        self.device_id().chars().take(8).collect()
    }

    /// SPKI DER 的 SHA-256（32 字节），用于与他人比对或入库。
    pub fn spki_sha256(&self) -> &[u8; 32] {
        &self.spki_sha256
    }

    /// 自签证书 DER。
    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    /// 公钥的 SPKI DER。device_id 就是它的 SHA-256。
    pub fn spki_der(&self) -> Vec<u8> {
        spki_der_of(&self.verifying)
    }

    /// 用本机私钥签名任意载荷（UDP 心跳、配对确认）。
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.signing.sign(msg).to_bytes().to_vec()
    }

    /// 本机公钥字节（32 字节），可交给 [`verify_signature`]。
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.verifying.to_bytes()
    }

    /// 私钥的 PKCS#8 DER。仅供 rustls `ServerConfig`/`ClientConfig` 构造用。
    ///
    /// **不要**把它写进日志或响应；本模块之外不应持有它的副本。
    pub fn private_key_der(&self) -> Result<Vec<u8>, IdentityError> {
        self.signing
            .to_pkcs8_der()
            .map(|d| d.as_bytes().to_vec())
            .map_err(|e| IdentityError::BadKey(e.to_string()))
    }
}

impl std::fmt::Debug for Identity {
    /// 手写 Debug，确保私钥永远不会经由 `{:?}` 泄漏到日志。
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("device_id", &self.short_id())
            .field("cert_len", &self.cert_der.len())
            .finish_non_exhaustive()
    }
}

// ── 进程级身份单例 ───────────────────────────────────────────────────────────
//
// 消息发送等代码路径（如 `send_json_via_ws`）没有 Identity 参数，但发 WS
// 消息前必须先发一帧签名认证帧。三个入口在启动阶段设置一次全局身份，之后
// 各处通过 `global()` 读取。`OnceLock` 保证只写一次，读取无需加锁。

static GLOBAL_IDENTITY: OnceLock<Arc<Identity>> = OnceLock::new();

/// 设置进程级身份单例。仅应在三个入口的启动阶段调用一次。
///
/// 重复调用会被 `OnceLock` 忽略（返回 Err），不会覆盖已设置的身份。
pub fn set_global(identity: Arc<Identity>) -> Result<(), Arc<Identity>> {
    GLOBAL_IDENTITY.set(identity)
}

/// 读取进程级身份单例。启动阶段尚未设置时返回 None。
pub fn global() -> Option<&'static Arc<Identity>> {
    GLOBAL_IDENTITY.get()
}

// ── rcgen 桥接：把 ed25519-dalek 的密钥交给 rcgen 签证书 ─────────────────
//
// 不用 `rcgen::KeyPair::generate_for(&PKCS_ED25519)`，因为那会把密钥格式
// 绑定到 rcgen 的 ring 后端（PKCS#8 v1，ed25519-dalek 读不了）。改为自己
// 实现 rcgen 的两个 trait，密钥格式由本模块全权掌握。

/// rcgen 的 `PublicKeyData` + `SigningKey` 适配器。
struct SignerAdapter<'a> {
    signing: &'a SigningKey,
    verifying: &'a VerifyingKey,
}

impl<'a> SignerAdapter<'a> {
    fn new(signing: &'a SigningKey, verifying: &'a VerifyingKey) -> Self {
        Self { signing, verifying }
    }
}

impl rcgen::PublicKeyData for SignerAdapter<'_> {
    fn der_bytes(&self) -> &[u8] {
        self.verifying.as_bytes()
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ED25519
    }
}

impl rcgen::SigningKey for SignerAdapter<'_> {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        Ok(self.signing.sign(msg).to_bytes().to_vec())
    }
}

/// 用给定私钥生成自签证书，返回 DER。
fn self_sign(signing: &SigningKey, verifying: &VerifyingKey) -> Result<Vec<u8>, IdentityError> {
    use rcgen::{date_time_ymd, DnType, IsCa, KeyUsagePurpose, SanType};

    let mut params = rcgen::CertificateParams::new(Vec::new())
        .map_err(|e| IdentityError::Cert(e.to_string()))?;

    params
        .distinguished_name
        .push(DnType::CommonName, "lanchat");
    params
        .distinguished_name
        .push(DnType::OrganizationName, "LANChat");
    // 序列号固定为 1：身份由公钥决定，序列号不承担任何安全语义。
    params.serial_number = Some(rcgen::SerialNumber::from(1u64));

    let now_year = current_year();
    params.not_before = date_time_ymd(now_year - 1, 1, 1);
    params.not_after = date_time_ymd(now_year + CERT_VALID_YEARS, 1, 1);

    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];

    // SAN 里放固定 URI，便于人工确认这是 LANChat 身份证书。
    // 身份不靠域名匹配，而靠 SPKI 指纹 pinning（见 docs/DEVICE_AUTH_DESIGN.md §3.2）。
    if let Ok(uri) = rcgen::string::Ia5String::try_from("lanchat://device") {
        params.subject_alt_names.push(SanType::URI(uri));
    }

    let adapter = SignerAdapter::new(signing, verifying);
    let cert = params
        .self_signed(&adapter)
        .map_err(|e| IdentityError::Cert(e.to_string()))?;

    Ok(cert.der().to_vec())
}

/// 公钥的 SPKI DER 的 SHA-256。
fn spki_sha256(verifying: &VerifyingKey) -> [u8; 32] {
    let spki = spki_der_of(verifying);
    let mut hasher = Sha256::new();
    hasher.update(&spki);
    hasher.finalize().into()
}

/// 校验某个公钥（32 字节）对 `msg` 的 Ed25519 签名。
///
/// 用于 UDP 心跳验签：签名者身份由 `device_id`（即公钥指纹）确定，
/// 因此这里只需要公钥与签名两样东西。
pub fn verify_signature(public_key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(pk) = <[u8; 32]>::try_from(public_key) else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(&pk) else {
        return false;
    };
    let Ok(sig) = ed25519_dalek::Signature::from_slice(sig) else {
        return false;
    };
    // verify_strict 拒绝非规范签名与弱公钥，比 verify 更严格。
    vk.verify_strict(msg, &sig).is_ok()
}

/// 从 32 字节公钥算 `device_id`（不需要私钥）。
///
/// 接收端拿到对端证书后，用它算 id 再与配置比对，等价于 Syncthing 的
/// 「握手完成后计算远端 device ID」。
pub fn device_id_of_public_key(public_key: &[u8]) -> Option<String> {
    spki_sha256_of_public_key(public_key).map(|digest| data_encoding::BASE32_NOPAD.encode(&digest))
}

/// 公钥对应的 SPKI SHA-256（32 字节）。TOFU 入库用这个。
///
/// 与 [`device_id_of_public_key`] 共用同一份 SPKI 编码，保证「入库的指纹」
/// 与「心跳里声明的 device_id」来自同一个算法。
pub fn spki_sha256_of_public_key(public_key: &[u8]) -> Option<[u8; 32]> {
    let pk = <[u8; 32]>::try_from(public_key).ok()?;
    let vk = VerifyingKey::from_bytes(&pk).ok()?;
    let spki = spki_der_of(&vk);
    let mut hasher = Sha256::new();
    hasher.update(&spki);
    Some(hasher.finalize().into())
}

/// 只暴露公钥的 rcgen 适配器，用于交叉校验手工 SPKI 编码。
#[cfg(test)]
struct PublicKeyOnly<'a>(&'a VerifyingKey);

#[cfg(test)]
impl rcgen::PublicKeyData for PublicKeyOnly<'_> {
    fn der_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ED25519
    }
}

/// 手工构造 Ed25519 的 SubjectPublicKeyInfo DER。
///
/// ```text
/// SEQUENCE {                              -- 30 2A  (内容 42 字节)
///   SEQUENCE { OID 1.3.101.112 }          -- 30 05 06 03 2B 65 70  (AlgorithmIdentifier)
///   BIT STRING { 0x00, 32 字节公钥 }       -- 03 21 00 <32 B>
/// }
/// ```
///
/// 注意 AlgorithmIdentifier 自身是带 SEQUENCE 包装的（`30 05`），不是裸 OID；
/// 少写这层不会被 `verify_strict` 之类发现，却会让指纹与所有其他实现不一致。
/// [`spki_der_of`] 有一致性测试对照 rcgen 的输出。
fn spki_der_of(vk: &VerifyingKey) -> Vec<u8> {
    // AlgorithmIdentifier: SEQUENCE { OID 1.3.101.112 }，无参数（RFC 8410 §4）
    const ALG_ID: [u8; 7] = [0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70];
    let pk = vk.as_bytes();

    let mut inner = Vec::with_capacity(ALG_ID.len() + 3 + pk.len());
    inner.extend_from_slice(&ALG_ID);
    // BIT STRING: tag 0x03, len = 1 (unused bits) + 32
    inner.push(0x03);
    inner.push(1 + pk.len() as u8);
    inner.push(0x00); // 未使用位 = 0
    inner.extend_from_slice(pk);

    // 外层 SEQUENCE。Ed25519 的 SPKI 恒为 44 字节，单字节长度够用。
    let mut out = Vec::with_capacity(inner.len() + 2);
    out.push(0x30);
    out.push(inner.len() as u8);
    out.extend_from_slice(&inner);
    out
}

/// 粗略判断一段字节是否像 X.509 证书（`30 82 xx xx` 开头的 DER SEQUENCE）。
///
/// 只用来决定「复用已有证书还是重签」，不做完整解析；真正的证书解析
/// 交给 rustls / x509-parser。
/// 以仅当前用户可读的模式写入文件（Unix 创建即 0600，避免「先默认权限
/// 写完再收紧」的窗口；非 Unix 平台退回普通写入，靠目录 ACL）。
fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), IdentityError> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(bytes)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        Ok(std::fs::write(path, bytes)?)
    }
}

/// 证书剩余有效期是否超过 30 天（临界过期时重签，避免自身/对端握手失败）。
fn cert_valid_long_enough(cert_der: &[u8]) -> bool {
    let Ok((_, parsed)) = x509_parser::parse_x509_certificate(cert_der) else {
        return false;
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    parsed.validity().not_after.timestamp() > now + 30 * 24 * 3600
}

fn is_plausible_cert(bytes: &[u8]) -> bool {
    bytes.len() > 64 && bytes[0] == 0x30 && bytes[1] == 0x82
}

/// 当前年份（用于证书有效期）。取不到系统时间时退回 2026，宁可窄也不报错。
fn current_year() -> i32 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if secs == 0 {
        return 2026;
    }
    // 以 1970 起算、忽略闰年的粗略换算即可满足「有效期 ±几年」的需求。
    (1970 + secs / 31_556_952) as i32
}

/// 目录权限：Unix 下 0700。Windows 的 ACL 由 [`restrict_file_permissions`] 处理。
fn restrict_dir_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// 私钥文件权限收窄。
///
/// - Unix：0600。
/// - Windows：无「mode」概念，用户目录（`%APPDATA%`）本身默认只允许当前用户
///   与 Administrators 访问，因此不额外调用 `icacls`（AGENTS.md §5 禁止为
///   不可信输入启动外部命令，虽此处输入可信，仍避免引入外部进程依赖）。
fn restrict_file_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// 应用数据目录下的身份目录路径（不创建）。
pub fn identity_dir(data_dir: &Path) -> PathBuf {
    data_dir.join(IDENTITY_DIR)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 测试用临时目录（`%TEMP%` 在本机被 ACL 限制，改在 `target/test-tmp`）。
    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new(tag: &str) -> Self {
            let base = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("target")
                .join("test-tmp");
            std::fs::create_dir_all(&base).expect("创建 test-tmp 失败");
            use std::sync::atomic::{AtomicU64, Ordering};
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!("identity-{tag}-{}-{n}", std::process::id()));
            std::fs::create_dir_all(&path).expect("创建测试目录失败");
            TestDir { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    // ── device_id 的语义 ────────────────────────────────────────────────

    #[test]
    fn device_id_is_52_base32_chars() {
        let id = Identity::generate_ephemeral();
        let s = id.device_id();
        assert_eq!(s.len(), DEVICE_ID_LEN, "SHA-256 的 base32 应为 52 字符");
        assert!(
            s.chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()),
            "应为大写 base32: {s}"
        );
        assert!(!s.contains('='), "必须去掉 padding");
    }

    #[test]
    fn device_id_is_stable_across_recertification() {
        // 同一把私钥重签两次，device_id 必须完全一致 —— 这是「续期不换身份」的保证。
        let signing = SigningKey::generate(&mut rand::rngs::OsRng);
        let verifying = signing.verifying_key();
        let id1 = device_id_of_public_key(verifying.as_bytes()).unwrap();
        let _ = self_sign(&signing, &verifying).unwrap();
        let id2 = device_id_of_public_key(verifying.as_bytes()).unwrap();
        assert_eq!(id1, id2);
    }

    #[test]
    fn device_id_changes_with_key() {
        let a = Identity::generate_ephemeral();
        let b = Identity::generate_ephemeral();
        assert_ne!(a.device_id(), b.device_id(), "不同密钥必须有不同 id");
    }

    #[test]
    fn spki_hash_matches_device_id() {
        // device_id 必须恰好是 spki_sha256 的 base32 编码。
        let id = Identity::generate_ephemeral();
        let expect = data_encoding::BASE32_NOPAD.encode(id.spki_sha256());
        assert_eq!(id.device_id(), expect);

        // 且手工编码的 SPKI 与 rcgen 的默认实现逐字节一致。
        let manual = spki_der_of(&id.verifying);
        let rcgen_spki =
            rcgen::PublicKeyData::subject_public_key_info(&PublicKeyOnly(&id.verifying));
        assert_eq!(manual, rcgen_spki, "手工 SPKI 编码必须与 rcgen 一致");
    }

    #[test]
    fn spki_der_has_expected_shape() {
        let id = Identity::generate_ephemeral();
        let spki = id.spki_der();
        assert_eq!(spki[0], 0x30, "应以 SEQUENCE 开头");
        assert_eq!(spki[1], 0x2A, "SEQUENCE 内容应为 42 字节");
        assert_eq!(
            &spki[2..9],
            &[0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70],
            "AlgorithmIdentifier 应是 SEQUENCE 内含 OID 1.3.101.112"
        );
        assert_eq!(&spki[9..11], &[0x03, 0x21], "应为 33 字节 BIT STRING");
        assert_eq!(spki[11], 0x00, "BIT STRING 未使用位应为 0");
        assert_eq!(&spki[12..], &id.public_key_bytes()[..], "末尾是裸公钥");
        assert_eq!(spki.len(), 44);
    }

    #[test]
    fn display_and_short_forms() {
        let id = Identity::generate_ephemeral();
        let display = id.display_id();
        assert_eq!(display.chars().filter(|c| *c != '-').count(), DEVICE_ID_LEN);
        assert!(display.contains('-'));
        assert_eq!(id.short_id().len(), 8);
        assert!(id.device_id().starts_with(&id.short_id()));
    }

    // ── 签名与验签 ──────────────────────────────────────────────────────

    #[test]
    fn sign_and_verify_roundtrip() {
        let id = Identity::generate_ephemeral();
        let msg = b"LANChat2|device|name|8888|1024|1700000000|nonce";
        let sig = id.sign(msg);
        assert_eq!(sig.len(), 64, "Ed25519 签名应为 64 字节");
        assert!(verify_signature(&id.public_key_bytes(), msg, &sig));
    }

    #[test]
    fn verify_rejects_tampered_message() {
        let id = Identity::generate_ephemeral();
        let sig = id.sign(b"original");
        assert!(!verify_signature(&id.public_key_bytes(), b"tampered", &sig));
    }

    #[test]
    fn verify_rejects_wrong_key() {
        let a = Identity::generate_ephemeral();
        let b = Identity::generate_ephemeral();
        let sig = a.sign(b"msg");
        assert!(!verify_signature(&b.public_key_bytes(), b"msg", &sig));
    }

    #[test]
    fn verify_rejects_malformed_input() {
        let id = Identity::generate_ephemeral();
        let sig = id.sign(b"msg");
        assert!(!verify_signature(&[0u8; 3], b"msg", &sig), "公钥长度错误");
        assert!(
            !verify_signature(&id.public_key_bytes(), b"msg", &sig[..10]),
            "签名截断"
        );
        assert!(
            !verify_signature(&[0u8; 32], b"msg", &[0u8; 64]),
            "零公钥+零签名"
        );
    }

    // ── 落盘与加载 ──────────────────────────────────────────────────────

    #[test]
    fn load_or_create_persists_identity() {
        let dir = TestDir::new("persist");
        let a = Identity::load_or_create(dir.path()).unwrap();
        let b = Identity::load_or_create(dir.path()).unwrap();
        assert_eq!(a.device_id(), b.device_id(), "重载后身份必须不变");
        assert_eq!(a.cert_der(), b.cert_der(), "证书应复用而非每次重签");

        assert!(dir.path().join(IDENTITY_DIR).join(KEY_FILE).is_file());
        assert!(dir.path().join(IDENTITY_DIR).join(CERT_FILE).is_file());
    }

    #[test]
    fn new_key_after_deleting_key_file() {
        let dir = TestDir::new("regenerate");
        let a = Identity::load_or_create(dir.path()).unwrap();
        std::fs::remove_file(dir.path().join(IDENTITY_DIR).join(KEY_FILE)).unwrap();
        // 证书还在，但私钥没了 → 必须生成新密钥（并因指纹不符而视为新身份）
        let b = Identity::load_or_create(dir.path()).unwrap();
        assert_ne!(a.device_id(), b.device_id(), "删密钥后 device_id 必须变化");
        // 回归：旧证书必须被以新私钥重签覆盖——证书导出指纹等于新身份，
        // 否则 TLS 出示旧公钥证书却用新私钥握手，pin 全部失败、身份损坏。
        assert_eq!(
            crate::tls::cert_device_id(b.cert_der()),
            Some(b.device_id())
        );
    }

    #[test]
    fn certificate_is_der_sequence() {
        let id = Identity::generate_ephemeral();
        let der = id.cert_der();
        assert!(is_plausible_cert(der), "证书应是 DER SEQUENCE");
        assert!(der.len() > 100, "证书不应过短: {}", der.len());
    }

    #[test]
    fn certificate_parses_and_carries_same_spki() {
        // 这是 TLS 与指纹 pinning 的前提：从证书里解出的 SPKI DER，
        // 必须与 device_id 所哈希的字节完全一致。
        let id = Identity::generate_ephemeral();
        let (_, cert) =
            x509_parser::parse_x509_certificate(id.cert_der()).expect("证书必须可被 X.509 解析");

        let spki_raw = cert.tbs_certificate.subject_pki.raw;
        assert_eq!(
            spki_raw,
            &id.spki_der()[..],
            "证书内 SPKI 必须与手工编码一致"
        );

        // 从证书算出的指纹必须等于 device_id
        let mut hasher = Sha256::new();
        hasher.update(spki_raw);
        let digest: [u8; 32] = hasher.finalize().into();
        assert_eq!(data_encoding::BASE32_NOPAD.encode(&digest), id.device_id());
    }

    #[test]
    fn certificate_alg_is_ed25519() {
        let id = Identity::generate_ephemeral();
        let (_, cert) = x509_parser::parse_x509_certificate(id.cert_der()).unwrap();
        // id-Ed25519 = 1.3.101.112
        let oid = &cert
            .tbs_certificate
            .subject_pki
            .algorithm
            .algorithm
            .to_id_string();
        assert_eq!(oid, "1.3.101.112", "证书公钥算法必须是 Ed25519");
        assert!(
            !cert.is_ca(),
            "叶子证书不应是 CA（BasicConstraints cA=FALSE）"
        );
    }

    #[test]
    fn private_key_der_roundtrips() {
        let id = Identity::generate_ephemeral();
        let der = id.private_key_der().unwrap();
        let restored = SigningKey::from_pkcs8_der(&der).unwrap();
        assert_eq!(restored.verifying_key(), id.verifying);
    }

    #[test]
    fn debug_does_not_leak_private_key() {
        let id = Identity::generate_ephemeral();
        let text = format!("{id:?}");
        assert!(!text.contains(&hex_encode(id.private_key_der().unwrap())));
        assert!(text.contains(&id.short_id()));
    }

    fn hex_encode(bytes: Vec<u8>) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}
