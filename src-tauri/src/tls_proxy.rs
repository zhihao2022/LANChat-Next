//! TLS 终止代理：mTLS 入口 → 内部明文 axum 监听
//!
//! axum 0.7 的 `serve` 直接持有 `TcpListener`，无法注入 rustls acceptor。
//! 因此用一个轻量代理：外部监听 `0.0.0.0:<tls_port>`，完成 mTLS 握手后
//! 把解密后的字节流透明转发到仅绑定回环地址的内部 axum 端口。
//! 内部端口不对外暴露，攻击者无法绕过 mTLS 直接访问。

use tokio::io::{copy, split, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

/// S7：由 mTLS 代理注入、携带「已通过证书校验的对端设备 ID」的请求头。
/// 内部 axum 只信任由本代理注入的这一份；客户端自带的同名头会被覆盖。
pub const PEER_DID_HEADER: &str = "x-lanchat-peer-did";

/// 启动 TLS 代理并阻塞（由调用方 spawn）。
pub async fn run(tls_bind: &str, upstream: &str, acceptor: TlsAcceptor) -> Result<(), String> {
    let listener = TcpListener::bind(tls_bind)
        .await
        .map_err(|e| format!("绑定 TLS 端口 {tls_bind} 失败: {e}"))?;

    println!("[TLS] mTLS 代理监听 {tls_bind} → {upstream}");

    loop {
        match listener.accept().await {
            Ok((socket, peer)) => {
                let acceptor = acceptor.clone();
                let upstream = upstream.to_string();
                tokio::spawn(async move {
                    if let Err(e) = handle(socket, acceptor, &upstream).await {
                        eprintln!("[TLS] 来自 {peer} 的连接处理失败: {e}");
                    }
                });
            }
            Err(e) => eprintln!("[TLS] accept 失败: {e}"),
        }
    }
}

async fn handle(
    socket: tokio::net::TcpStream,
    acceptor: TlsAcceptor,
    upstream: &str,
) -> Result<(), String> {
    let tls = acceptor
        .accept(socket)
        .await
        .map_err(|e| format!("mTLS 握手失败: {e}"))?;

    // S7：握手成功后，客户端证书已通过 PeerClientVerifier 校验（合法
    // lanchat:// Ed25519 叶证书）。从证书提取 device_id，注入到转发给
    // 内部 axum 的 HTTP 请求头里，让对等面 handler 知道「这个请求是谁」。
    // 攻击者在明文 HTTP 里自带的同名头会被本代理注入的头覆盖（我们插在
    // 请求行之后、第一个位置，HeaderMap::get 取第一份）。
    let did = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .and_then(|cert| crate::tls::cert_device_id(cert.as_ref()))
        .unwrap_or_default();

    let up = tokio::net::TcpStream::connect(upstream)
        .await
        .map_err(|e| format!("连接内部服务失败: {e}"))?;

    let (mut tls_read, mut tls_write) = split(tls);
    let (mut up_read, mut up_write) = split(up);

    // 读出请求头（读到 \r\n\r\n 为止），剥掉一切客户端自带的 DID 头，再
    // 插入由证书派生的可信 DID 头，然后把剩余字节继续双向透明转发。
    let mut head = Vec::<u8>::new();
    let mut tmp = [0u8; 8192];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = tls_read
            .read(&mut tmp)
            .await
            .map_err(|e| format!("读取请求头失败: {e}"))?;
        if n == 0 {
            return Ok(());
        }
        head.extend_from_slice(&tmp[..n]);
        if head.len() > 1024 * 1024 {
            return Err("请求头过大".to_string());
        }
    }

    // 找到头块结束符；它之前的字节是「请求行 + 各请求头」，之后的字节是
    // 已经随第一次 read 一起到达的请求体，必须原样转发，不能丢。
    let end = head
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(head.len());
    let header_part = &head[..end];
    let body_part = &head[end.saturating_add(4).min(head.len())..];

    let rewritten = rewrite_request_head(header_part, &did);
    up_write
        .write_all(&rewritten)
        .await
        .map_err(|e| format!("写入请求头失败: {e}"))?;
    if !body_part.is_empty() {
        up_write
            .write_all(body_part)
            .await
            .map_err(|e| format!("写入请求体失败: {e}"))?;
    }

    let (a, b) = tokio::try_join!(
        copy(&mut tls_read, &mut up_write),
        copy(&mut up_read, &mut tls_write),
    )
    .map_err(|e| format!("转发失败: {e}"))?;
    let _ = (a, b);
    Ok(())
}

/// 重写请求头：剥掉客户端自带的同名 DID 头，插入由证书派生的可信 DID 头，
/// 最后补上 `\r\n\r\n` 头块结束符。`header_part` 不含结束符。
fn rewrite_request_head(header_part: &[u8], did: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(header_part.len() + 128);
    let iter = header_part.split(|b| *b == b'\n');
    for line in iter {
        // 去掉行尾的 '\r'（最后一行可能没有）。
        let line = if line.last() == Some(&b'\r') {
            &line[..line.len() - 1]
        } else {
            line
        };
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with(format!("{}:", PEER_DID_HEADER).as_bytes()) {
            continue; // 丢弃客户端伪造的 DID 头
        }
        out.extend_from_slice(line);
        out.extend_from_slice(b"\r\n");
    }
    if !did.is_empty() {
        out.extend_from_slice(format!("{}: {}\r\n", PEER_DID_HEADER, did).as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn injects_trusted_did_and_strips_spoofed_header() {
        let raw = b"POST /api/upload HTTP/1.1\r\nHost: x\r\nx-lanchat-peer-did: ATTACKER\r\nContent-Length: 3\r\n\r\nabc";
        let end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let rewritten = rewrite_request_head(&raw[..end], "TRUSTED");
        let text = String::from_utf8(rewritten).unwrap();
        assert!(text.contains("x-lanchat-peer-did: TRUSTED\r\n"));
        assert!(!text.to_ascii_lowercase().contains("attacker"));
        assert!(text.ends_with("\r\n\r\n"));
    }

    #[test]
    fn no_cert_leaves_no_did_header() {
        let raw = b"GET /api/auto_download HTTP/1.1\r\nHost: x\r\n\r\n";
        let end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let rewritten = rewrite_request_head(&raw[..end], "");
        let text = String::from_utf8(rewritten).unwrap();
        assert!(!text.to_ascii_lowercase().contains(PEER_DID_HEADER));
        assert!(text.ends_with("\r\n\r\n"));
    }
}
