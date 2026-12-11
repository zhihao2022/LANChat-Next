//! TLS 终止代理：mTLS 入口 → 内部明文 axum 监听
//!
//! axum 0.7 的 `serve` 直接持有 `TcpListener`，无法注入 rustls acceptor。
//! 因此用一个轻量代理：外部监听 `0.0.0.0:<tls_port>`，完成 mTLS 握手后
//! 把解密后的字节流透明转发到仅绑定回环地址的内部 axum 端口。
//! 内部端口不对外暴露，攻击者无法绕过 mTLS 直接访问。

use sha2::{Digest, Sha256};
use tokio::io::{
    split, AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

/// S7：由 mTLS 代理注入、携带「已通过证书校验的对端设备 ID」的请求头。
/// 内部 axum 只信任由本代理注入的这一份；客户端自带的同名头会被覆盖。
pub const PEER_DID_HEADER: &str = "x-lanchat-peer-did";

/// 签名 DID 头时间戳允许偏差（秒）。代理与内部服务同进程，窗口可收窄；
/// 120 秒与心跳/WS 认证窗口一致。
const SIGNED_DID_MAX_SKEW_SECS: i64 = 120;

/// 代理同时处理的最大连接数（防慢速连接耗尽任务/文件描述符）。
const MAX_PROXY_CONNECTIONS: usize = 128;

/// 计算 HMAC-SHA256（手写实现：仅依赖已引入的 sha2）。
fn hmac_sha256(key: &[u8; 32], msg: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    key_block[..32].copy_from_slice(key);
    let ipad: Vec<u8> = key_block.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = key_block.iter().map(|b| b ^ 0x5c).collect();
    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// 生成签名 DID 头值：`{did}.{ts}.{nonce_b64}.{hmac_b64}`。
///
/// 内部对等面只接受这种签名头（见 [`verify_peer_did_value`]）。这使代理
/// 的 keep-alive 覆盖范围、以及本机直连内部端口时的裸头伪造都不再构成
/// 绕过：无进程内密钥就无法伪造合法身份头。
pub fn sign_peer_did_value(key: &[u8; 32], did: &str, ts: i64, nonce: &[u8; 16]) -> String {
    let nonce_b64 = data_encoding::BASE64URL_NOPAD.encode(nonce);
    let mac = hmac_sha256(key, format!("{did}|{ts}|{nonce_b64}").as_bytes());
    format!(
        "{did}.{ts}.{nonce_b64}.{}",
        data_encoding::BASE64URL_NOPAD.encode(&mac)
    )
}

/// 校验签名 DID 头值，成功返回其中的 device_id。
pub fn verify_peer_did_value(key: &[u8; 32], value: &str, now: i64) -> Option<String> {
    let mut parts = value.split('.');
    let did = parts.next()?;
    let ts_s = parts.next()?;
    let nonce_b64 = parts.next()?;
    let sig_b64 = parts.next()?;
    if parts.next().is_some() || !crate::trust::is_valid_peer_id(did) {
        return None;
    }
    let ts: i64 = ts_s.parse().ok()?;
    if (now - ts).abs() > SIGNED_DID_MAX_SKEW_SECS {
        return None;
    }
    let expected_mac = hmac_sha256(key, format!("{did}|{ts}|{nonce_b64}").as_bytes());
    let expected_b64 = data_encoding::BASE64URL_NOPAD.encode(&expected_mac);
    if !crate::auth::constant_time_eq(sig_b64, &expected_b64) {
        return None;
    }
    Some(did.to_string())
}

/// 启动 TLS 代理并阻塞（由调用方 spawn）。
pub async fn run(
    tls_bind: &str,
    upstream: &str,
    acceptor: TlsAcceptor,
    internal_key: [u8; 32],
) -> Result<(), String> {
    let listener = TcpListener::bind(tls_bind)
        .await
        .map_err(|e| format!("绑定 TLS 端口 {tls_bind} 失败: {e}"))?;

    println!("[TLS] mTLS 代理监听 {tls_bind} → {upstream}");

    let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_PROXY_CONNECTIONS));
    loop {
        match listener.accept().await {
            Ok((socket, peer)) => {
                // 并发上限：超限直接关连接，防半开连接洪泛耗尽资源。
                let permit = match semaphore.clone().try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        eprintln!("[TLS] 并发连接已达上限，拒绝来自 {peer} 的新连接");
                        continue;
                    }
                };
                let acceptor = acceptor.clone();
                let upstream = upstream.to_string();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(e) = handle(socket, acceptor, &upstream, internal_key).await {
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
    internal_key: [u8; 32],
) -> Result<(), String> {
    handle_stream(socket, acceptor, upstream, internal_key, None, None).await
}

/// P2P 入站：DataChannel 字节流承载同一套 mTLS，之后与 LAN 路径完全同路。
/// `expected_did` 必须与客户端证书 DID 一致（会话绑定校验证书身份）；
/// `on_authenticated` 在 ALPN+证书身份通过后回调一次（供会话状态机）。
pub async fn handle_p2p_stream<S>(
    stream: S,
    acceptor: TlsAcceptor,
    upstream: &str,
    internal_key: [u8; 32],
    expected_did: &str,
    on_authenticated: Option<std::sync::Arc<dyn Fn() + Send + Sync>>,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    handle_stream(
        stream,
        acceptor,
        upstream,
        internal_key,
        Some(expected_did),
        on_authenticated,
    )
    .await
}

async fn handle_stream<S>(
    socket: S,
    acceptor: TlsAcceptor,
    upstream: &str,
    internal_key: [u8; 32],
    expected_did: Option<&str>,
    on_authenticated: Option<std::sync::Arc<dyn Fn() + Send + Sync>>,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // 握手超时：防慢速握手长期占用连接配额（slowloris 式耗尽）。
    let tls = tokio::time::timeout(std::time::Duration::from_secs(15), acceptor.accept(socket))
        .await
        .map_err(|_| "mTLS 握手超时".to_string())?
        .map_err(|e| format!("mTLS 握手失败: {e}"))?;

    // 协商结果必须确认为 lanchat/2，拒绝协议降级/误连其他 TLS 服务。
    let negotiated = tls.get_ref().1.alpn_protocol().map(|b| b.to_vec());
    if negotiated.as_deref() != Some(b"lanchat/2") {
        return Err("ALPN 协商不是 lanchat/2，拒绝连接".to_string());
    }

    // S7：握手成功后，客户端证书已通过 PeerClientVerifier 校验（合法
    // lanchat:// Ed25519 叶证书）。从证书提取 device_id 并签名后注入到
    // 转发给内部 axum 的 HTTP 请求头里，让对等面 handler 知道「这个请求
    // 是谁」。攻击者在明文 HTTP 里自带的同名头会被本代理注入的头覆盖
    // （我们插在请求行之后、第一个位置，HeaderMap::get 取第一份）。
    let did = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .and_then(|cert| crate::tls::cert_device_id(cert.as_ref()))
        .unwrap_or_default();
    // P2P 会话绑定：证书 DID 必须正是会话对端，期望不符在进入代理前拒绝
    // （内层 mTLS 的 PeerClientVerifier 只验结构合法，不验具体身份），
    // 防止任意持证者借会话通道冒充会话对端。
    if let Some(expected) = expected_did {
        if did.is_empty() || did != expected {
            return Err("P2P 证书身份与会话对端不一致，拒绝".to_string());
        }
    }
    if let Some(cb) = on_authenticated {
        cb();
    }
    let signed_did = if did.is_empty() {
        String::new()
    } else {
        use rand::RngCore;
        let mut nonce = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        sign_peer_did_value(&internal_key, &did, crate::heartbeat::now_secs(), &nonce)
    };

    let up = tokio::net::TcpStream::connect(upstream)
        .await
        .map_err(|e| format!("连接内部服务失败: {e}"))?;

    proxy_stream(tls, up, &signed_did).await
}

/// 逐请求转发一连串 HTTP/1.1 请求（支持 keep-alive）：
/// 每个请求头都剥离自带 DID 头并注入签名头，请求/响应体按 framing
/// （Content-Length / chunked）精确转发，WS Upgrade 后切换双向裸转发。
/// 此前只重写第一条请求：其后请求（合法客户端的后续分块、攻击者的
/// 伪造 DID 请求）都会绕过注入/剥离——现逐请求处理根除该面，
/// 且合法 keep-alive 复用（含多分块上传）从此也能带上签名身份。
async fn proxy_stream<C, U>(client: C, upstream: U, signed_did: &str) -> Result<(), String>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let (client_read, mut client_write) = split(client);
    let (upstream_read, mut upstream_write) = split(upstream);
    let mut client_buf = BufReader::new(client_read);
    let mut upstream_buf = BufReader::new(upstream_read);

    let mut first = true;
    'outer: loop {
        let head_timeout = if first {
            std::time::Duration::from_secs(30)
        } else {
            std::time::Duration::from_secs(120)
        };
        first = false;

        let Some(req_lines) = read_head(&mut client_buf, head_timeout).await? else {
            break;
        };
        // 首行即空行（畸形/探测流量）：空头无请求行，直接关连接不转发。
        if req_lines.is_empty() {
            break;
        }
        let req_close = head_wants_close(&req_lines);
        let upgrade = head_is_upgrade(&req_lines);

        let rewritten = rewrite_request_head(&req_lines.concat(), signed_did);
        upstream_write
            .write_all(&rewritten)
            .await
            .map_err(|e| format!("写入请求头失败: {e}"))?;
        let req_framing = parse_framing(&req_lines, false, 0)?;
        forward_body(&mut client_buf, &mut upstream_write, req_framing).await?;

        if upgrade {
            // WS Upgrade：此后双向裸转发（帧不是 HTTP 请求，不再解析头）。
            tokio::select! {
                _ = copy_raw(&mut client_buf, &mut upstream_write) => {}
                _ = copy_raw(&mut upstream_buf, &mut client_write) => {}
            }
            break 'outer;
        }

        // 转发响应头；跳过 1xx 中间响应（100-continue 等，无 body）。
        let (resp_lines, status) = loop {
            let Some(lines) =
                read_head(&mut upstream_buf, std::time::Duration::from_secs(120)).await?
            else {
                break 'outer;
            };
            if lines.is_empty() {
                break 'outer;
            }
            let st = status_of(&lines);
            // read_head 不包含结尾空行，转发时必须补上 \r\n，
            // 否则客户端 HTTP 解析器永远等不到头结束（keep-alive 死锁）。
            let mut resp_head = lines.concat();
            resp_head.extend_from_slice(b"\r\n");
            client_write
                .write_all(&resp_head)
                .await
                .map_err(|e| format!("写回响应头失败: {e}"))?;
            if st == 101 {
                tokio::select! {
                    _ = copy_raw(&mut client_buf, &mut upstream_write) => {}
                    _ = copy_raw(&mut upstream_buf, &mut client_write) => {}
                }
                break 'outer;
            }
            if (100..200).contains(&st) {
                continue;
            }
            break (lines, st);
        };

        let resp_close = head_wants_close(&resp_lines);
        let framing = parse_framing(&resp_lines, true, status)?;
        let close_delimited = forward_body(&mut upstream_buf, &mut client_write, framing).await?;
        // 关键：写完响应后必须 flush。rustls 小记录可能滞留在内部缓冲，
        // 不 flush 时对端收不到响应头/体，keep-alive 连接上双方互相等待
        // （发送端无超时则无限挂起，接收端代理停在读下一请求头）。
        client_write
            .flush()
            .await
            .map_err(|e| format!("刷新响应失败: {e}"))?;
        upstream_write
            .flush()
            .await
            .map_err(|e| format!("刷新请求失败: {e}"))?;
        if close_delimited || req_close || resp_close {
            break 'outer;
        }
    }

    let _ = client_write.shutdown().await;
    let _ = upstream_write.shutdown().await;
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Framing {
    None,
    Length(u64),
    Chunked,
    CloseDelimited,
}

/// 读取一个头块（逐行到空行）。返回每行原始字节（含行尾）；干净 EOF
/// 且尚无任何字节时返回 None。整体超时防慢速发送。
async fn read_head<R>(
    reader: &mut R,
    timeout_dur: std::time::Duration,
) -> Result<Option<Vec<Vec<u8>>>, String>
where
    R: AsyncBufRead + Unpin,
{
    let fut = async {
        let mut lines: Vec<Vec<u8>> = Vec::new();
        let mut total = 0usize;
        loop {
            let mut line = Vec::new();
            let n = reader
                .read_until(b'\n', &mut line)
                .await
                .map_err(|e| format!("读取请求头失败: {e}"))?;
            if n == 0 {
                return if lines.is_empty() {
                    Ok(None)
                } else {
                    Err("请求头未结束即 EOF".to_string())
                };
            }
            total += n;
            if total > 1024 * 1024 {
                return Err("请求头过大".to_string());
            }
            let content: &[u8] = if line.ends_with(b"\r\n") {
                &line[..line.len() - 2]
            } else if line.ends_with(b"\n") {
                &line[..line.len() - 1]
            } else {
                &line[..]
            };
            if content.is_empty() {
                break;
            }
            lines.push(line);
        }
        Ok(Some(lines))
    };
    match tokio::time::timeout(timeout_dur, fut).await {
        Ok(v) => v,
        Err(_) => Err("读取请求头超时".to_string()),
    }
}

fn head_header_value(lines: &[Vec<u8>], name: &str) -> Option<String> {
    // 空头（首行即空行，read_head 返回空 vec）不得切片 panic：release 下 panic=abort。
    if lines.len() <= 1 {
        return None;
    }
    let prefix = format!("{}:", name.to_ascii_lowercase());
    for line in &lines[1..] {
        let s = String::from_utf8_lossy(line);
        let s = s.trim_end_matches(['\r', '\n']);
        let lower = s.to_ascii_lowercase();
        if lower.starts_with(&prefix) {
            // prefix 为纯 ASCII，字节偏移与原串一致。
            return Some(s[prefix.len()..].trim().to_string());
        }
    }
    None
}

fn head_wants_close(lines: &[Vec<u8>]) -> bool {
    head_header_value(lines, "connection")
        .map(|v| v.to_ascii_lowercase().contains("close"))
        .unwrap_or(false)
}

fn head_is_upgrade(lines: &[Vec<u8>]) -> bool {
    head_header_value(lines, "upgrade").is_some()
}

fn status_of(lines: &[Vec<u8>]) -> u16 {
    lines
        .first()
        .and_then(|l| {
            String::from_utf8_lossy(l)
                .split_whitespace()
                .nth(1)
                .map(|s| s.to_string())
        })
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

fn parse_framing(lines: &[Vec<u8>], is_response: bool, status: u16) -> Result<Framing, String> {
    if is_response && ((100..200).contains(&status) || status == 204 || status == 304) {
        return Ok(Framing::None);
    }
    if let Some(te) = head_header_value(lines, "transfer-encoding") {
        if te.to_ascii_lowercase().contains("chunked") {
            return Ok(Framing::Chunked);
        }
    }
    if let Some(cl) = head_header_value(lines, "content-length") {
        let n: u64 = cl
            .trim()
            .parse()
            .map_err(|_| "Content-Length 非法".to_string())?;
        return Ok(Framing::Length(n));
    }
    Ok(if is_response {
        Framing::CloseDelimited
    } else {
        Framing::None
    })
}

async fn copy_exact<R, W>(reader: &mut R, writer: &mut W, mut remaining: u64) -> Result<(), String>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    while remaining > 0 {
        let buf = reader
            .fill_buf()
            .await
            .map_err(|e| format!("读取请求体失败: {e}"))?;
        if buf.is_empty() {
            return Err("请求体未结束即 EOF".to_string());
        }
        let take = std::cmp::min(buf.len() as u64, remaining) as usize;
        writer
            .write_all(&buf[..take])
            .await
            .map_err(|e| format!("转发请求体失败: {e}"))?;
        reader.consume(take);
        remaining -= take as u64;
    }
    Ok(())
}

/// 按 framing 转发 body（原样字节）。返回 true 表示 close-delimited 已读到 EOF。
async fn forward_body<R, W>(
    reader: &mut R,
    writer: &mut W,
    framing: Framing,
) -> Result<bool, String>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    match framing {
        Framing::None => Ok(false),
        Framing::Length(n) => {
            copy_exact(reader, writer, n).await?;
            Ok(false)
        }
        Framing::Chunked => {
            loop {
                let mut line = Vec::new();
                let n = reader
                    .read_until(b'\n', &mut line)
                    .await
                    .map_err(|e| format!("读取 chunk 头失败: {e}"))?;
                if n == 0 {
                    return Err("chunked body 未结束即 EOF".to_string());
                }
                writer
                    .write_all(&line)
                    .await
                    .map_err(|e| format!("转发 chunk 头失败: {e}"))?;
                let size_s = String::from_utf8_lossy(&line);
                let size_hex = size_s.trim().split(';').next().unwrap_or("").trim();
                let size =
                    u64::from_str_radix(size_hex, 16).map_err(|_| "chunk 大小非法".to_string())?;
                if size == 0 {
                    // trailers：逐行转发直到空行。
                    loop {
                        let mut t = Vec::new();
                        let m = reader
                            .read_until(b'\n', &mut t)
                            .await
                            .map_err(|e| format!("读取 trailer 失败: {e}"))?;
                        if m == 0 {
                            // trailer 未以空行结束即 EOF = 畸形截断响应，不能按
                            // 完整 chunked body 放行给下一条 keep-alive 请求
                            return Err("chunked trailer 未结束即 EOF".to_string());
                        }
                        writer
                            .write_all(&t)
                            .await
                            .map_err(|e| format!("转发 trailer 失败: {e}"))?;
                        if t == b"\r\n" || t == b"\n" {
                            break;
                        }
                    }
                    break;
                }
                copy_exact(reader, writer, size).await?;
                // 每块数据后的 CRLF 行原样转发。
                let mut crlf = Vec::new();
                let m = reader
                    .read_until(b'\n', &mut crlf)
                    .await
                    .map_err(|e| format!("读取 chunk 尾失败: {e}"))?;
                if m == 0 {
                    return Err("chunked body 未结束即 EOF".to_string());
                }
                writer
                    .write_all(&crlf)
                    .await
                    .map_err(|e| format!("转发 chunk 尾失败: {e}"))?;
            }
            Ok(false)
        }
        Framing::CloseDelimited => {
            loop {
                let buf = reader
                    .fill_buf()
                    .await
                    .map_err(|e| format!("读取响应体失败: {e}"))?;
                if buf.is_empty() {
                    break;
                }
                let len = buf.len();
                writer
                    .write_all(buf)
                    .await
                    .map_err(|e| format!("转发响应体失败: {e}"))?;
                reader.consume(len);
            }
            Ok(true)
        }
    }
}

/// 裸双向转发中的单方向复制（读到 EOF 或写失败即返回）。
async fn copy_raw<R, W>(reader: &mut R, writer: &mut W)
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        match reader.fill_buf().await {
            Ok(buf) if !buf.is_empty() => {
                let len = buf.len();
                if writer.write_all(buf).await.is_err() {
                    break;
                }
                reader.consume(len);
            }
            _ => break,
        }
    }
}

/// 重写请求头：剥掉客户端自带的同名 DID 头，插入由证书派生并签名后的
/// 可信 DID 头值，最后补上 `\r\n\r\n` 头块结束符。`header_part` 不含结束符。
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
    use tokio::io::AsyncReadExt;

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
    fn signed_did_value_roundtrip_and_tamper_rejected() {
        let key = [7u8; 32];
        let did = "A".repeat(52);
        let v = sign_peer_did_value(&key, &did, 1_700_000_000, &[3u8; 16]);
        assert_eq!(
            verify_peer_did_value(&key, &v, 1_700_000_000),
            Some(did.clone())
        );
        // 篡改 DID（换成另一台设备）→ 签名不匹配。
        let forged = v.replacen(&did, &"B".repeat(52), 1);
        assert_eq!(verify_peer_did_value(&key, &forged, 1_700_000_000), None);
        // 错密钥 → 拒绝。
        assert_eq!(verify_peer_did_value(&[9u8; 32], &v, 1_700_000_000), None);
        // 过期（超出 120 秒窗口）→ 拒绝；窗口内可接受。
        assert_eq!(verify_peer_did_value(&key, &v, 1_700_000_121), None);
        assert_eq!(verify_peer_did_value(&key, &v, 1_700_000_119), Some(did));
        // 裸 DID（无签名）→ 拒绝：这是 keep-alive 第二请求/本机直连场景的防线。
        assert_eq!(
            verify_peer_did_value(&key, &"A".repeat(52), 1_700_000_000),
            None
        );
    }

    // ── proxy_stream 集成测试（duplex 两端模拟）──

    async fn read_raw_head<R>(reader: &mut R) -> String
    where
        R: AsyncBufRead + Unpin,
    {
        let mut out = Vec::new();
        loop {
            let mut line = Vec::new();
            let n = reader.read_until(b'\n', &mut line).await.unwrap();
            assert!(n > 0, "head 未结束即 EOF: {out:?}");
            out.extend_from_slice(&line);
            if line == b"\r\n" || line == b"\n" {
                break;
            }
        }
        String::from_utf8(out).unwrap()
    }

    #[tokio::test]
    async fn keep_alive_second_request_gets_signed_did_not_forged() {
        let key = [7u8; 32];
        let did = "A".repeat(52);
        let signed = sign_peer_did_value(&key, &did, crate::heartbeat::now_secs(), &[1u8; 16]);
        let (client, mut client_peer) = tokio::io::duplex(65536);
        let (upstream, mut upstream_peer) = tokio::io::duplex(65536);
        let signed_proxy = signed.clone();
        let proxy =
            tokio::spawn(async move { proxy_stream(client, upstream, &signed_proxy).await });

        // 上游 mock：依次读两条请求（第二条带伪造 DID 头 + CL body），各回一响应。
        let up_task = tokio::spawn(async move {
            let (ur, mut uw) = split(&mut upstream_peer);
            let mut ubr = BufReader::new(ur);
            let h1 = read_raw_head(&mut ubr).await;
            uw.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
            let h2 = read_raw_head(&mut ubr).await;
            let mut body = [0u8; 3];
            ubr.read_exact(&mut body).await.unwrap();
            uw.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
            (h1, h2, body)
        });

        // 客户端：同一连接依次发两条请求（keep-alive）。
        client_peer
            .write_all(b"GET /api/auto_download HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        client_peer
            .write_all(
                b"POST /api/upload HTTP/1.1\r\nHost: x\r\n\
                  x-lanchat-peer-did: FORGED\r\nContent-Length: 3\r\n\r\nabc",
            )
            .await
            .unwrap();

        let (_h1, h2, body) = tokio::time::timeout(std::time::Duration::from_secs(10), up_task)
            .await
            .expect("上游 mock 超时")
            .expect("上游 mock 任务失败");
        assert!(
            h2.contains(&format!("x-lanchat-peer-did: {signed}")),
            "第二条请求应带签名 DID，实际头:\n{h2}"
        );
        assert!(!h2.contains("FORGED"), "伪造 DID 头必须被剥离:\n{h2}");
        assert_eq!(&body, b"abc");

        // 客户端应收到两条响应；关闭写半端后代理应收尾。
        let mut resp = Vec::new();
        let mut tmp = [0u8; 4096];
        let read_resp = async {
            loop {
                let n = client_peer.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                resp.extend_from_slice(&tmp[..n]);
                if resp.windows(2).filter(|w| *w == b"ok").count() >= 2 && resp.len() >= 68 {
                    break;
                }
            }
            resp
        };
        let resp = tokio::time::timeout(std::time::Duration::from_secs(10), read_resp)
            .await
            .expect("读响应超时");
        let resp_text = String::from_utf8_lossy(&resp);
        assert_eq!(
            resp_text.matches("200 OK").count(),
            2,
            "应收到两条响应: {resp_text}"
        );
        assert_eq!(
            resp_text.matches("\r\n\r\nok").count(),
            2,
            "每条响应头必须以空行正确结束（回归: 代理曾丢失结尾 CRLF 致 keep-alive 死锁）"
        );
        drop(client_peer);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), proxy).await;
    }

    #[tokio::test]
    async fn chunked_request_and_response_forwarded_intact() {
        let key = [7u8; 32];
        let did = "A".repeat(52);
        let signed = sign_peer_did_value(&key, &did, crate::heartbeat::now_secs(), &[2u8; 16]);
        let (client, mut client_peer) = tokio::io::duplex(65536);
        let (upstream, mut upstream_peer) = tokio::io::duplex(65536);
        let signed_proxy = signed.clone();
        let proxy =
            tokio::spawn(async move { proxy_stream(client, upstream, &signed_proxy).await });

        let up_task = tokio::spawn(async move {
            let (ur, mut uw) = split(&mut upstream_peer);
            let mut ubr = BufReader::new(ur);
            let h = read_raw_head(&mut ubr).await;
            // chunked body: 5 hello, 3 abc, 0
            let mut got = Vec::new();
            let mut buf = [0u8; 1024];
            while !got.windows(5).any(|w| w == b"0\r\n\r\n") {
                let n = ubr.read(&mut buf).await.unwrap();
                assert!(n > 0);
                got.extend_from_slice(&buf[..n]);
            }
            uw.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
            )
            .await
            .unwrap();
            (h, got)
        });

        client_peer
            .write_all(
                b"POST /api/upload HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n\
                  5\r\nhello\r\n3\r\nabc\r\n0\r\n\r\n",
            )
            .await
            .unwrap();

        let (h, got) = tokio::time::timeout(std::time::Duration::from_secs(10), up_task)
            .await
            .expect("上游 mock 超时")
            .expect("上游 mock 失败");
        assert!(h.contains(&signed), "chunked 请求头应带签名 DID:\n{h}");
        assert!(
            got.windows(5).any(|w| w == b"hello"),
            "chunk 数据应完整: {got:?}"
        );
        assert!(
            got.windows(3).any(|w| w == b"abc"),
            "chunk 数据应完整: {got:?}"
        );

        let mut resp = Vec::new();
        let read_resp = async {
            let mut tmp = [0u8; 4096];
            loop {
                let n = client_peer.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                resp.extend_from_slice(&tmp[..n]);
                if resp.windows(5).any(|w| w == b"0\r\n\r\n") {
                    break;
                }
            }
            resp
        };
        let resp = tokio::time::timeout(std::time::Duration::from_secs(10), read_resp)
            .await
            .expect("读响应超时");
        assert!(
            String::from_utf8_lossy(&resp).contains("Transfer-Encoding: chunked"),
            "响应头应原样转发: {}",
            String::from_utf8_lossy(&resp)
        );
        drop(client_peer);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), proxy).await;
    }

    #[tokio::test]
    async fn upgrade_switches_to_raw_passthrough() {
        let key = [7u8; 32];
        let did = "A".repeat(52);
        let signed = sign_peer_did_value(&key, &did, crate::heartbeat::now_secs(), &[3u8; 16]);
        let (client, mut client_peer) = tokio::io::duplex(65536);
        let (upstream, mut upstream_peer) = tokio::io::duplex(65536);
        let signed_proxy = signed.clone();
        let proxy =
            tokio::spawn(async move { proxy_stream(client, upstream, &signed_proxy).await });

        let up_task = tokio::spawn(async move {
            let (ur, mut uw) = split(&mut upstream_peer);
            let mut ubr = BufReader::new(ur);
            let h = read_raw_head(&mut ubr).await;
            let mut raw = [0u8; 9];
            ubr.read_exact(&mut raw).await.unwrap();
            uw.write_all(b"PONGWS12").await.unwrap();
            (h, raw)
        });

        client_peer
            .write_all(
                b"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nPINGWS123",
            )
            .await
            .unwrap();

        let (h, raw) = tokio::time::timeout(std::time::Duration::from_secs(10), up_task)
            .await
            .expect("上游 mock 超时")
            .expect("上游 mock 失败");
        assert!(h.contains(&signed), "Upgrade 头应带签名 DID:\n{h}");
        assert_eq!(&raw, b"PINGWS123");

        let mut resp = Vec::new();
        let read_resp = async {
            let mut tmp = [0u8; 1024];
            loop {
                let n = client_peer.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                resp.extend_from_slice(&tmp[..n]);
                if resp.len() >= 8 {
                    break;
                }
            }
            resp
        };
        let resp = tokio::time::timeout(std::time::Duration::from_secs(10), read_resp)
            .await
            .expect("读响应超时");
        assert!(
            resp.windows(8).any(|w| w == b"PONGWS12"),
            "裸转发应收到: {resp:?}"
        );
        drop(client_peer);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), proxy).await;
    }

    #[tokio::test]
    async fn empty_first_line_does_not_panic_and_closes() {
        // 回归：首行即空行时 read_head 返回空 vec，head_header_value 切片曾 panic
        // （release panic=abort 下为远程可触发的整进程崩溃）。
        let key = [7u8; 32];
        let did = "A".repeat(52);
        let signed = sign_peer_did_value(&key, &did, crate::heartbeat::now_secs(), &[4u8; 16]);
        let (client, mut client_peer) = tokio::io::duplex(4096);
        let (upstream, _upstream_peer) = tokio::io::duplex(4096);
        let proxy = tokio::spawn(async move { proxy_stream(client, upstream, &signed).await });
        client_peer.write_all(b"\r\n").await.unwrap();
        let res = tokio::time::timeout(std::time::Duration::from_secs(5), proxy).await;
        assert!(res.is_ok(), "空头不应 panic/挂起: {res:?}");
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
