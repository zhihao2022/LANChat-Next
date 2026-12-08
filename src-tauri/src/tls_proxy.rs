//! TLS 终止代理：mTLS 入口 → 内部明文 axum 监听
//!
//! axum 0.7 的 `serve` 直接持有 `TcpListener`，无法注入 rustls acceptor。
//! 因此用一个轻量代理：外部监听 `0.0.0.0:<tls_port>`，完成 mTLS 握手后
//! 把解密后的字节流透明转发到仅绑定回环地址的内部 axum 端口。
//! 内部端口不对外暴露，攻击者无法绕过 mTLS 直接访问。

use tokio::io::{copy, split};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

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

    let up = tokio::net::TcpStream::connect(upstream)
        .await
        .map_err(|e| format!("连接内部服务失败: {e}"))?;

    let (mut tls_read, mut tls_write) = split(tls);
    let (mut up_read, mut up_write) = split(up);

    let (a, b) = tokio::try_join!(
        copy(&mut tls_read, &mut up_write),
        copy(&mut up_read, &mut tls_write),
    )
    .map_err(|e| format!("转发失败: {e}"))?;
    let _ = (a, b);
    Ok(())
}
