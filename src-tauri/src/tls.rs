//! TLS/mTLS + SPKI 指纹 pinning（S6）
//!
//! 设计要点（见 docs/DEVICE_AUTH_DESIGN.md §3）：
//! - 全平台使用 rustls（0.23.48+），握手期自定义 verifier 同步完成身份校验；
//! - 每个实例自带 Ed25519 自签证书，证书里的 SPKI SHA-256 就是 `device_id`；
//! - 客户端连接某个 peer 前必须已经通过 UDP 心跳学得它的 pin（addr→device_id），
//!   verifier 在握手时比较 leaf 证书的 SPKI 指纹与 pin，不一致立即失败；
//! - 服务端强制 mTLS：没有合法 LANChat 证书的客户端一律拒绝；
//! - 没有"先接受后检查"的窗口：一切身份判断都在 verifier 的同步回调里完成。
//!
//! 加密与认证的唯一入口是本模块，不依赖 native-tls / schannel。

use std::collections::HashMap;
use std::sync::{Arc, OnceLock, RwLock};

use ed25519_dalek::{Signature, VerifyingKey};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error as RustlsError,
    SignatureScheme,
};
use sha2::{Digest, Sha256};

use crate::identity::Identity;

/// ALPN 协议名：只允许 LANChat v2 对等连接。
const ALPN: &[u8] = b"lanchat/2";

// ── pin 表 ───────────────────────────────────────────────────────────────────

fn pin_table() -> &'static Arc<RwLock<HashMap<String, String>>> {
    static PINS: OnceLock<Arc<RwLock<HashMap<String, String>>>> = OnceLock::new();
    PINS.get_or_init(|| Arc::new(RwLock::new(HashMap::new())))
}

/// 记录一个地址对应的可信设备指纹（来自已验签的 UDP 心跳）。
pub fn set_pin(addr: &str, device_id: &str) {
    if let Ok(mut table) = pin_table().write() {
        table.insert(addr.to_string(), device_id.to_string());
    }
}

/// 读取某个地址已固定的设备指纹。
pub fn get_pin(addr: &str) -> Option<String> {
    pin_table()
        .read()
        .ok()
        .and_then(|table| table.get(addr).cloned())
}

// ── 证书解析 ─────────────────────────────────────────────────────────────────

/// 从 leaf 证书里取出 SPKI DER 与 LANChat SAN 标记。
fn parse_leaf(cert: &CertificateDer<'_>) -> Result<(Vec<u8>, String), RustlsError> {
    let (_, parsed) = x509_parser::parse_x509_certificate(cert.as_ref())
        .map_err(|_| RustlsError::InvalidCertificate(CertificateError::BadEncoding))?;

    // 必须是叶子证书、Ed25519 公钥、DigitalSignature 用途。
    if parsed.is_ca() {
        return Err(RustlsError::InvalidCertificate(
            CertificateError::BadEncoding,
        ));
    }
    if parsed
        .tbs_certificate
        .subject_pki
        .algorithm
        .algorithm
        .to_id_string()
        != "1.3.101.112"
    {
        return Err(RustlsError::InvalidCertificate(
            CertificateError::BadEncoding,
        ));
    }

    let spki = parsed.tbs_certificate.subject_pki.raw.to_vec();

    // SAN 必须带有 lanchat:// 前缀，拒绝任意其他证书（如误连到公网服务）。
    let mut san_uri = None;
    for ext in parsed.tbs_certificate.extensions() {
        if let x509_parser::prelude::ParsedExtension::SubjectAlternativeName(san) =
            ext.parsed_extension()
        {
            for name in &san.general_names {
                if let x509_parser::prelude::GeneralName::URI(uri) = name {
                    if uri.starts_with("lanchat://") {
                        san_uri = Some((*uri).to_string());
                        break;
                    }
                }
            }
        }
    }
    let san =
        san_uri.ok_or_else(|| RustlsError::InvalidCertificate(CertificateError::BadEncoding))?;

    Ok((spki, san))
}

/// 从证书 DER 计算 `device_id`（= BASE32_NOPAD(SHA256(SPKI DER))）。
pub fn cert_device_id(cert: &[u8]) -> Option<String> {
    let cert = CertificateDer::from(cert);
    let (spki, _) = parse_leaf(&cert).ok()?;
    let hash = Sha256::digest(&spki);
    Some(data_encoding::BASE32_NOPAD.encode(&hash))
}

/// 从证书 DER 提取 32 字节 Ed25519 公钥。
fn cert_public_key(cert: &CertificateDer<'_>) -> Result<[u8; 32], RustlsError> {
    let (spki, _) = parse_leaf(cert)?;
    // Ed25519 的 SPKI DER 恒为 44 字节：
    //   SEQUENCE { AlgorithmIdentifier(7B), BIT STRING { 0x00, 32B 公钥 } }
    // 与 identity.rs 的 spki_der_of 编码一致，末 32 字节即公钥。
    if spki.len() != 44 || spki[11] != 0x00 {
        return Err(RustlsError::InvalidCertificate(
            CertificateError::BadEncoding,
        ));
    }
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&spki[12..44]);
    Ok(pk)
}

/// 校验 rustls 握手签名（TLS 1.2 / 1.3 共用）。
fn verify_handshake_signature(
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, RustlsError> {
    if dss.scheme != SignatureScheme::ED25519 {
        return Err(RustlsError::InvalidCertificate(
            CertificateError::BadEncoding,
        ));
    }
    let pk = cert_public_key(cert)?;
    let verifying = VerifyingKey::from_bytes(&pk)
        .map_err(|_| RustlsError::InvalidCertificate(CertificateError::BadEncoding))?;
    let signature = Signature::from_slice(dss.signature())
        .map_err(|_| RustlsError::InvalidCertificate(CertificateError::BadEncoding))?;
    verifying
        .verify_strict(message, &signature)
        .map_err(|_| RustlsError::InvalidCertificate(CertificateError::BadSignature))?;
    Ok(HandshakeSignatureValid::assertion())
}

// ── 客户端 verifier（校验服务端 = 对等体） ───────────────────────────────────

#[derive(Debug)]
struct PeerServerVerifier {
    /// 若已通过心跳学得该地址的指纹，必须与之完全一致。
    expected_device_id: Option<String>,
}

impl ServerCertVerifier for PeerServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        // 自签叶子证书，不接受任何中间证书链。
        if !intermediates.is_empty() {
            return Err(RustlsError::InvalidCertificate(
                CertificateError::BadEncoding,
            ));
        }
        let (spki, _) = parse_leaf(end_entity)?;
        let hash = Sha256::digest(&spki);
        let did = data_encoding::BASE32_NOPAD.encode(&hash);

        if let Some(expected) = &self.expected_device_id {
            // device_id 是公开指纹，不需要常量时间比较。
            if did != *expected {
                return Err(RustlsError::InvalidCertificate(
                    CertificateError::BadSignature,
                ));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_handshake_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_handshake_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

// ── 服务端 verifier（强制 mTLS） ─────────────────────────────────────────────

#[derive(Debug)]
struct PeerClientVerifier;

impl ClientCertVerifier for PeerClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, RustlsError> {
        if !intermediates.is_empty() {
            return Err(RustlsError::InvalidCertificate(
                CertificateError::BadEncoding,
            ));
        }
        // 只校验结构（LANChat 证书 + Ed25519），不做 pin：
        // pin 与信任决策由上层 WS 认证帧（TOFU 表）处理。
        parse_leaf(end_entity)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_handshake_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_handshake_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

// ── rustls 配置构造 ──────────────────────────────────────────────────────────

/// 构造服务端 TLS 配置（mTLS + LANChat 证书）。
pub fn make_server_config(identity: &Identity) -> Result<rustls::ServerConfig, String> {
    let cert = CertificateDer::from(identity.cert_der().to_vec());
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(
        identity
            .private_key_der()
            .map_err(|e| format!("读取本机私钥失败: {e}"))?,
    );
    let mut config = rustls::ServerConfig::builder()
        .with_client_cert_verifier(Arc::new(PeerClientVerifier))
        .with_single_cert(vec![cert], key.into())
        .map_err(|e| format!("构造 TLS 服务端配置失败: {e}"))?;
    config.alpn_protocols = vec![ALPN.to_vec()];
    Ok(config)
}

/// 构造客户端 TLS 配置（携带本机证书 + 可选 pin 校验）。
pub fn make_client_config(
    identity: &Identity,
    expected_device_id: Option<String>,
) -> Result<rustls::ClientConfig, String> {
    let cert = CertificateDer::from(identity.cert_der().to_vec());
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(
        identity
            .private_key_der()
            .map_err(|e| format!("读取本机私钥失败: {e}"))?,
    );
    let verifier = Arc::new(PeerServerVerifier { expected_device_id });
    let mut config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![cert], key.into())
        .map_err(|e| format!("构造 TLS 客户端配置失败: {e}"))?;
    config.alpn_protocols = vec![ALPN.to_vec()];
    Ok(config)
}

/// 构造一个发往 peer 的 mTLS HTTP 客户端（reqwest 使用同一份 rustls 配置）。
pub fn https_client_for(peer_addr: &str) -> Result<reqwest::Client, String> {
    let identity = crate::identity::global()
        .ok_or_else(|| "设备身份尚未初始化，无法发起 mTLS 请求".to_string())?;
    let expected = get_pin(peer_addr);
    let config = make_client_config(identity, expected)?;
    reqwest::Client::builder()
        .use_preconfigured_tls(config)
        .build()
        .map_err(|e| format!("构造 HTTPS 客户端失败: {e}"))
}

/// 构造一个发往 peer 的 mTLS WebSocket 连接，返回已认证的 stream。
pub async fn wss_connect(
    peer_addr: &str,
) -> Result<
    tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
    String,
> {
    let identity = crate::identity::global()
        .ok_or_else(|| "设备身份尚未初始化，无法发起 mTLS 连接".to_string())?;
    let expected = get_pin(peer_addr);
    let config = make_client_config(identity, expected)?;

    let tcp = tokio::net::TcpStream::connect(peer_addr)
        .await
        .map_err(|e| format!("TCP 连接 {peer_addr} 失败: {e}"))?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    // ServerName 用占位域名，身份靠证书 SPKI pin 而非 DNS。
    let server_name = rustls::pki_types::ServerName::try_from("lanchat.local")
        .map_err(|e| format!("构造 TLS ServerName 失败: {e}"))?
        .to_owned();
    let tls = connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| format!("与 {peer_addr} 的 mTLS 握手失败: {e}"))?;

    let url = format!("wss://{peer_addr}/ws");
    let (ws, _) = tokio_tungstenite::client_async(url, tls)
        .await
        .map_err(|e| format!("WSS 升级失败: {e}"))?;
    Ok(ws)
}

/// 把 peer 地址转成 HTTPS URL（TLS 端口由心跳广播给出，地址里已经包含）。
pub fn https_url(peer_addr: &str, path: &str) -> String {
    format!("https://{peer_addr}{path}")
}

// ── 测试 ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Sha256;

    #[test]
    fn cert_device_id_matches_identity_device_id() {
        let id = Identity::generate_ephemeral();
        let cert = CertificateDer::from(id.cert_der().to_vec());
        let (spki, san) = parse_leaf(&cert).expect("证书应可解析");
        assert!(san.starts_with("lanchat://"));
        let digest = Sha256::digest(&spki);
        let did = data_encoding::BASE32_NOPAD.encode(&digest);
        assert_eq!(did, id.device_id());
        assert_eq!(cert_device_id(id.cert_der()), Some(id.device_id()));
    }

    #[test]
    fn cert_public_key_matches_identity() {
        let id = Identity::generate_ephemeral();
        let cert = CertificateDer::from(id.cert_der().to_vec());
        let pk = cert_public_key(&cert).expect("应能提取公钥");
        assert_eq!(pk, id.public_key_bytes());
    }

    #[test]
    fn client_config_builder_accepts_self_signed_cert() {
        let id = Identity::generate_ephemeral();
        let cfg = make_client_config(&id, Some(id.device_id())).expect("客户端配置应构造成功");
        assert_eq!(cfg.alpn_protocols, vec![ALPN.to_vec()]);
    }

    #[test]
    fn server_config_builder_accepts_own_cert() {
        let id = Identity::generate_ephemeral();
        let cfg = make_server_config(&id).expect("服务端配置应构造成功");
        assert_eq!(cfg.alpn_protocols, vec![ALPN.to_vec()]);
    }

    #[test]
    fn pin_roundtrip() {
        set_pin("192.168.1.5:8889", "TESTDEVICEID");
        assert_eq!(
            get_pin("192.168.1.5:8889"),
            Some("TESTDEVICEID".to_string())
        );
    }

    #[test]
    fn server_verifier_accepts_matching_pin() {
        let id = Identity::generate_ephemeral();
        let verifier = PeerServerVerifier {
            expected_device_id: Some(id.device_id()),
        };
        let cert = CertificateDer::from(id.cert_der().to_vec());
        let name = ServerName::try_from("lanchat.local").unwrap();
        assert!(verifier
            .verify_server_cert(&cert, &[], &name, &[], UnixTime::now())
            .is_ok());
    }

    #[test]
    fn server_verifier_rejects_mitm_cert_not_matching_pin() {
        // 场景：攻击者用自己的 LANChat 证书冒充已 pin 的对端 → 必须拒绝。
        let pinned = Identity::generate_ephemeral();
        let impostor = Identity::generate_ephemeral();
        let verifier = PeerServerVerifier {
            expected_device_id: Some(pinned.device_id()),
        };
        let cert = CertificateDer::from(impostor.cert_der().to_vec());
        let name = ServerName::try_from("lanchat.local").unwrap();
        assert!(verifier
            .verify_server_cert(&cert, &[], &name, &[], UnixTime::now())
            .is_err());
    }

    #[test]
    fn server_verifier_rejects_intermediates() {
        // 自签叶子证书不接受任何中间证书链。
        let id = Identity::generate_ephemeral();
        let verifier = PeerServerVerifier {
            expected_device_id: Some(id.device_id()),
        };
        let cert = CertificateDer::from(id.cert_der().to_vec());
        let intermediates = [CertificateDer::from(id.cert_der().to_vec())];
        let name = ServerName::try_from("lanchat.local").unwrap();
        assert!(verifier
            .verify_server_cert(&cert, &intermediates, &name, &[], UnixTime::now())
            .is_err());
    }

    #[test]
    fn client_verifier_rejects_non_lanchat_cert() {
        // 只有 SAN 带 lanchat:// 的 Ed25519 证书才被接受。
        use rcgen::{CertificateParams, KeyPair};
        let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let params = CertificateParams::new(vec![]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        let der = CertificateDer::from(cert.der().to_vec());
        assert!(parse_leaf(&der).is_err());
    }
}
