// 消息发送和接收模块
use serde::{Deserialize, Serialize};

#[cfg(feature = "desktop")]
use tauri::{AppHandle, Emitter};

#[cfg(not(feature = "desktop"))]
type AppHandle = ();

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TextMessage {
    pub msg_type: String,  // "text"
    pub from_id: String,   // 发送者 UUID
    pub from_name: String, // 发送者名字
    pub content: String,   // 消息内容
    pub timestamp: u64,    // Unix 时间戳
}

// 握手协议消息
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeMessage {
    pub protocol: String, // "handshake"
    pub action: String,   // "ready_to_receive" 或 "ack"
    pub from_id: String,  // 发送者 UUID
}

// 发送握手消息（询问对方是否准备好接收）
pub async fn send_handshake(peer_addr: &str, from_id: String, action: &str) -> Result<(), String> {
    let handshake = HandshakeMessage {
        protocol: "handshake".to_string(),
        action: action.to_string(),
        from_id,
    };

    let json = serde_json::to_string(&handshake).map_err(|e| format!("序列化失败: {}", e))?;

    // S6：对等面统一走 mTLS WSS；失败不再回退到明文 TCP。
    let mut ws_stream = crate::tls::wss_connect(peer_addr).await?;
    let identity = crate::identity::global()
        .ok_or_else(|| "设备身份尚未初始化，无法发送认证帧".to_string())?;
    let auth_frame = crate::auth::build_ws_auth(identity)
        .map_err(|e| format!("构造 WS 认证帧失败: {}", e))?
        .to_string();
    {
        use futures_util::SinkExt;
        use tokio_tungstenite::tungstenite::protocol::Message as WsMessage;
        ws_stream
            .send(WsMessage::Text(auth_frame))
            .await
            .map_err(|e| format!("发送 WS 认证帧失败: {}", e))?;
        ws_stream
            .send(WsMessage::Text(json))
            .await
            .map_err(|e| format!("发送握手失败: {}", e))?;
        let _ = ws_stream.close(None).await;
    }
    Ok(())
}

// 发送文本消息
pub async fn send_text_message(
    peer_addr: &str,
    from_id: String,
    from_name: String,
    content: String,
) -> Result<(), String> {
    println!("[Messaging] 正在连接到 {}...", peer_addr);

    // 构造消息
    let message = TextMessage {
        msg_type: "text".to_string(),
        from_id,
        from_name,
        content,
        timestamp: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    };

    // 序列化为 JSON
    let json = serde_json::to_string(&message).map_err(|e| format!("序列化失败: {}", e))?;

    // S6：统一走 mTLS WSS，不再回退到明文 TCP。
    let mut ws_stream = crate::tls::wss_connect(peer_addr).await?;
    let identity = crate::identity::global()
        .ok_or_else(|| "设备身份尚未初始化，无法发送认证帧".to_string())?;
    let auth_frame = crate::auth::build_ws_auth(identity)
        .map_err(|e| format!("构造 WS 认证帧失败: {}", e))?
        .to_string();
    {
        use futures_util::SinkExt;
        use tokio_tungstenite::tungstenite::protocol::Message as WsMessage;
        ws_stream
            .send(WsMessage::Text(auth_frame))
            .await
            .map_err(|e| format!("发送 WS 认证帧失败: {}", e))?;
        ws_stream
            .send(WsMessage::Text(json))
            .await
            .map_err(|e| format!("发送失败: {}", e))?;
        let _ = ws_stream.close(None).await;
    }
    println!("[Messaging] 消息发送成功");
    Ok(())
}

/// 发送任意 JSON 负载到对方的 WebSocket（用于 file_offer / file_request 等自定义协议）
///
/// S5：对端 WS 入口强制要求首帧为签名认证帧（见 `auth::verify_ws_auth`），
/// 因此这里在业务 JSON 之前先发一帧 `build_ws_auth` 生成的认证帧。
/// 身份未初始化（如极早期启动）时返回错误，不静默降级为明文帧。
pub async fn send_json_via_ws(peer_addr: &str, json: &str) -> Result<(), String> {
    let identity = crate::identity::global()
        .ok_or_else(|| "设备身份尚未初始化，无法发送认证 WS 消息".to_string())?;
    let auth_frame = crate::auth::build_ws_auth(identity)
        .map_err(|e| format!("构造 WS 认证帧失败: {}", e))?
        .to_string();

    let mut ws_stream = crate::tls::wss_connect(peer_addr).await?;
    {
        use futures_util::SinkExt;
        use tokio_tungstenite::tungstenite::protocol::Message as WsMessage;
        // 第一帧：签名认证帧
        ws_stream
            .send(WsMessage::Text(auth_frame))
            .await
            .map_err(|e| format!("发送 WS 认证帧失败: {}", e))?;
        // 第二帧：业务负载
        ws_stream
            .send(WsMessage::Text(json.to_string()))
            .await
            .map_err(|e| format!("发送 WS 消息失败: {}", e))?;
        let _ = ws_stream.close(None).await;
    }
    Ok(())
}

// 注：此前的明文 TCP 消息服务器（start_message_server / handle_message_connection）
// 已整段删除。它在 0.0.0.0 明文监听、无 TLS 无认证且直接信任包内 from_id 落库，
// 虽无调用点在册，任何未来误接线都会整体绕过 S5/S6 认证面。对端消息一律走
// wss_connect + 首帧签名认证（见 send_json_via_ws）。

// 查询聊天历史（支持分页）
pub async fn get_chat_history(
    pool: &sqlx::Pool<sqlx::Sqlite>,
    peer_id: &str,
    limit: i32,
) -> Result<Vec<serde_json::Value>, String> {
    get_chat_history_with_offset(pool, peer_id, limit, 0).await
}

// 查询聊天历史（带偏移量，用于懒加载）
pub async fn get_chat_history_with_offset(
    pool: &sqlx::Pool<sqlx::Sqlite>,
    peer_id: &str,
    limit: i32,
    offset: i32,
) -> Result<Vec<serde_json::Value>, String> {
    // 底层 SQL 交给 db.rs 处理，这里只负责序列化 JSON
    let messages = crate::db::get_chat_history_with_offset(pool, peer_id, limit, offset).await?;

    // 转换为 MessageResponse 并序列化为 JSON
    let responses: Vec<serde_json::Value> = messages
        .into_iter()
        .map(|msg| {
            let response = crate::models::MessageResponse::from(msg);
            serde_json::to_value(response).unwrap_or(serde_json::json!({}))
        })
        .collect();

    Ok(responses)
}

// ======================================
// 补发挂起的文件（后台静默文件传输）
// ======================================
async fn resend_file_background(
    my_id: &str,
    peer_addr: &str,
    file_name: &str,
    file_path: &str,
    file_size: i64,
    sender_msg_id: i64,
) -> Result<(), String> {
    println!("[Messaging] 正在后台补发文件: {}", file_name);
    use sha2::Digest as _;

    // 区分 Android content URI 和普通文件路径
    #[cfg(target_os = "android")]
    let mut file = if file_path.starts_with("content://") {
        println!("[Messaging] 检测到 content URI，调用 Android 专用 FD 获取机制");
        let android_file = crate::android_fd::AndroidFile::from_content_uri(file_path)
            .map_err(|e| format!("无法从 Content URI 获取文件: {}", e))?;
        tokio::fs::File::from_std(android_file.into_file())
    } else if file_path.starts_with("fd:") {
        // 解析 msg_id 并从 FD 缓存克隆
        let msg_id_str = &file_path["fd:".len()..];
        let msg_id: i64 = msg_id_str
            .parse()
            .map_err(|_| format!("无效的 fd: 路径: {}", file_path))?;
        match crate::android_fd::duplicate_cached_file(msg_id) {
            Some((file, _, _)) => file,
            None => return Err(format!("FD 缓存未命中: msg_id={}", msg_id)),
        }
    } else {
        tokio::fs::File::open(file_path)
            .await
            .map_err(|e| format!("无法打开文件: {}", e))?
    };

    #[cfg(not(target_os = "android"))]
    let mut file = tokio::fs::File::open(file_path)
        .await
        .map_err(|e| format!("无法打开文件: {}", e))?;

    // S6：mTLS HTTPS，不再使用明文 HTTP。
    let client = crate::tls::https_client_for(peer_addr)?;

    let upload_url = crate::tls::https_url(peer_addr, "/api/upload");
    let chunk_size = 50 * 1024 * 1024usize;
    // DB 声明大小仅作分块规划；实际以读到的字节为准（见循环内的不变量校验）。
    let declared_size = if file_size < 0 {
        0usize
    } else {
        file_size as usize
    };
    let total_chunks = if declared_size == 0 {
        1
    } else {
        declared_size.div_ceil(chunk_size)
    };
    let mut offset: usize = 0;
    let mut chunk_index: usize = 0;
    let mut hasher = sha2::Sha256::new();

    loop {
        if declared_size > 0 && offset >= declared_size {
            break;
        }
        let want = if declared_size == 0 {
            0
        } else {
            std::cmp::min(chunk_size, declared_size - offset)
        };
        let mut buf = vec![0u8; want];
        let mut bytes_read = 0usize;
        while bytes_read < want {
            use tokio::io::AsyncReadExt;
            let n = file
                .read(&mut buf[bytes_read..])
                .await
                .map_err(|e| format!("读取待补发文件失败: {e}"))?;
            if n == 0 {
                break;
            }
            bytes_read += n;
        }
        if bytes_read == 0 && declared_size > 0 {
            return Err("文件在补发期间被截断或删除".to_string());
        }
        buf.truncate(bytes_read);
        hasher.update(&buf);
        let is_last = offset + bytes_read >= declared_size;

        let mut form = reqwest::multipart::Form::new()
            .text("peer_id", my_id.to_string())
            .text("file_name", file_name.to_string())
            .text("file_size", declared_size.to_string())
            .text("chunk_index", chunk_index.to_string())
            .text("chunk_total", total_chunks.to_string())
            .text("sender_msg_id", sender_msg_id.to_string());
        if is_last {
            form = form.text(
                "sha256",
                data_encoding::HEXLOWER.encode(&hasher.clone().finalize()),
            );
        }
        let form = form.part(
            "chunk",
            reqwest::multipart::Part::bytes(buf)
                .mime_str("application/octet-stream")
                .map_err(|e| format!("设置 MIME 类型失败: {e}"))?,
        );

        let resp = client
            .post(&upload_url)
            .multipart(form)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("HTTP Error: {}", resp.status()));
        }

        offset += bytes_read;
        chunk_index += 1;
        if chunk_index.is_multiple_of(5) {
            println!(
                "[Messaging] 文件 {} 补发中: {}/{} MB",
                file_name,
                offset / (1024 * 1024),
                declared_size / (1024 * 1024)
            );
        }
        if is_last {
            break;
        }
    }
    if offset != declared_size {
        return Err(format!(
            "补发字节数不符: 已发 {offset} / 声明 {declared_size}"
        ));
    }
    Ok(())
}

// 补发挂起的消息给上线的用户
pub async fn resend_pending_messages(
    pool: &sqlx::Pool<sqlx::Sqlite>,
    peer_id: &str,
    peer_addr: &str,
    #[allow(unused_variables)] app: Option<AppHandle>,
) -> Result<(), String> {
    // per-peer 在途互斥：重连边沿与周期重试可能并发触发同一队列，
    // 无互斥会重复发送、甚至两路同时写同一接收端临时文件。
    use std::collections::HashSet;
    use std::sync::{Mutex, OnceLock};
    static RESEND_INFLIGHT: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    let inflight = RESEND_INFLIGHT.get_or_init(|| Mutex::new(HashSet::new()));
    {
        let Ok(mut g) = inflight.lock() else {
            return Ok(());
        };
        if !g.insert(peer_id.to_string()) {
            return Ok(());
        }
    }
    let r = resend_pending_messages_inner(pool, peer_id, peer_addr, app).await;
    if let Ok(mut g) = inflight.lock() {
        g.remove(peer_id);
    }
    r
}

async fn resend_pending_messages_inner(
    pool: &sqlx::Pool<sqlx::Sqlite>,
    peer_id: &str,
    peer_addr: &str,
    #[allow(unused_variables)] app: Option<AppHandle>,
) -> Result<(), String> {
    println!("[Messaging] 检查用户 {} 的挂起消息...", peer_id);

    let pending_messages = crate::db::get_pending_messages(pool, peer_id).await?;
    if pending_messages.is_empty() {
        println!("[Messaging] 用户 {} 没有挂起消息", peer_id);
        return Ok(());
    }

    println!(
        "[Messaging] 发现 {} 条挂起消息，开始握手...",
        pending_messages.len()
    );
    let my_id = crate::db::get_user_id(pool).await?;

    // 文件补发门禁：对端须仍为 Trusted（撤销后不再投递 offer/直传；
    // 文本补发不受影响）。查询失败按未信任处理（文件标失败可见）。
    let peer_trusted = matches!(
        crate::trust::get(pool, peer_id).await,
        Ok(Some(rec)) if rec.trust_state.allows_file_transfer()
    );

    match send_handshake(peer_addr, my_id.clone(), "ready_to_receive").await {
        Ok(_) => {
            println!("[UDP] ✓ 握手请求已发送");
            tokio::time::sleep(tokio::time::Duration::from_millis(500)).await;
            let mut any_marked = false;

            for (msg_id, content, msg_type, _timestamp, file_path, file_size) in pending_messages {
                if msg_type == "text" {
                    // 补发文本消息
                    match send_text_message(
                        peer_addr,
                        my_id.clone(),
                        "System".to_string(),
                        content.clone(),
                    )
                    .await
                    {
                        Ok(_) => {
                            println!("[UDP] ✓ 文本消息 {} 补发成功", msg_id);
                            match crate::db::mark_message_as_sent(pool, msg_id).await {
                                Ok(()) => any_marked = true,
                                Err(e) => eprintln!(
                                    "[UDP] ✗ 文本消息 {} 标记已发送失败，保持 pending 待下轮重试: {}",
                                    msg_id, e
                                ),
                            }
                        }
                        Err(e) => {
                            eprintln!("[UDP] ✗ 文本消息 {} 补发失败: {}", msg_id, e);
                        }
                    }
                    tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
                } else if msg_type == "file" {
                    if !peer_trusted {
                        eprintln!("[UDP] 文件消息 {} 未确认信任，跳过补发并标记失败", msg_id);
                        let _ = crate::db::mark_message_failed(pool, msg_id).await;
                        continue;
                    }
                    match (file_path.as_ref(), file_size) {
                        (Some(path), Some(size)) if !path.trim().is_empty() => {
                            // 检查接收端 auto_download 设置（S6：mTLS）
                            let auto_dl_url =
                                crate::tls::https_url(peer_addr, "/api/auto_download");
                            let probe_client = match crate::tls::https_client_for(peer_addr) {
                                Ok(c) => c,
                                Err(e) => {
                                    eprintln!(
                                        "[UDP] ✗ 文件消息 {} mTLS 客户端构造失败，保留挂起: {}",
                                        msg_id, e
                                    );
                                    continue;
                                }
                            };
                            let auto_enabled = match probe_client.get(&auto_dl_url).send().await {
                                Ok(resp) => {
                                    if let Ok(data) = resp.json::<serde_json::Value>().await {
                                        data.get("enabled")
                                            .and_then(|v| v.as_bool())
                                            .unwrap_or(true)
                                    } else {
                                        true
                                    }
                                }
                                Err(_) => true,
                            };

                            if auto_enabled {
                                // 自动下载开启 → 直接上传（原行为）
                                match resend_file_background(
                                    &my_id, peer_addr, &content, path, size, msg_id,
                                )
                                .await
                                {
                                    Ok(_) => {
                                        println!("[UDP] ✓ 文件消息 {} 补发成功", msg_id);
                                        match crate::db::mark_message_as_sent(pool, msg_id).await {
                                            Ok(()) => any_marked = true,
                                            Err(e) => eprintln!(
                                                "[UDP] ✗ 文件消息 {} 标记已发送失败，保持 pending 待下轮重试: {}",
                                                msg_id, e
                                            ),
                                        }
                                    }
                                    Err(e) => {
                                        eprintln!("[UDP] ✗ 文件消息 {} 补发失败: {}", msg_id, e);
                                    }
                                }
                            } else {
                                // 自动下载关闭 → 发 file_offer，不直接上传
                                let my_name =
                                    crate::db::get_username(pool).await.unwrap_or_default();
                                let offer = serde_json::json!({
                                    "msg_type": "file_offer",
                                    "from_id": my_id,
                                    "from_name": my_name,
                                    "file_name": content,
                                    "file_size": size,
                                    "sender_msg_id": msg_id,
                                });
                                if let Ok(mut ws_stream) = crate::tls::wss_connect(peer_addr).await
                                {
                                    use futures_util::SinkExt;
                                    use tokio_tungstenite::tungstenite::protocol::Message as WsMessage;
                                    let mut offer_sent = false;
                                    if let Some(identity) = crate::identity::global() {
                                        if let Ok(auth) = crate::auth::build_ws_auth(identity) {
                                            offer_sent = ws_stream
                                                .send(WsMessage::Text(auth.to_string()))
                                                .await
                                                .is_ok();
                                        }
                                    }
                                    if offer_sent {
                                        offer_sent = ws_stream
                                            .send(WsMessage::Text(offer.to_string()))
                                            .await
                                            .is_ok();
                                    }
                                    let _ = ws_stream.close(None).await;
                                    if offer_sent {
                                        // 更新发送端 status 为 offering，前端显示「等待对方接收」
                                        let _ = crate::db::update_file_status_by_id(
                                            pool, msg_id, "offering",
                                        )
                                        .await;
                                        #[cfg(feature = "desktop")]
                                        if let Some(ref app_handle) = app {
                                            let update = serde_json::json!({
                                                "msg_type": "file_status_update",
                                                "sender_msg_id": msg_id,
                                                "file_status": "offering",
                                            });
                                            let _ = app_handle.emit("new-message", update);
                                        }
                                        println!(
                                            "[UDP] ✓ 文件消息 {} 已发出 file_offer，等待手动接收",
                                            msg_id
                                        );
                                        match crate::db::mark_message_as_sent(pool, msg_id).await {
                                            Ok(()) => any_marked = true,
                                            Err(e) => eprintln!(
                                                "[UDP] ✗ 文件消息 {} 标记已发送失败，保持 pending 待下轮重试: {}",
                                                msg_id, e
                                            ),
                                        }
                                    } else {
                                        eprintln!(
                                            "[UDP] ✗ 文件消息 {} file_offer 发送失败，保留挂起",
                                            msg_id
                                        );
                                    }
                                } else {
                                    eprintln!(
                                        "[UDP] ✗ 文件消息 {} file_offer 发送失败（无法连接 WS）",
                                        msg_id
                                    );
                                }
                            }
                        }
                        _ => {
                            if let Some(size) = file_size {
                                // 有文件大小但无路径 → Web端发送的离线文件，浏览器持有 File 引用
                                // 尝试发送 file_offer 给接收端，后续 file_request → start_upload 由 WS handler 处理
                                let my_name =
                                    crate::db::get_username(pool).await.unwrap_or_default();
                                let offer = serde_json::json!({
                                    "msg_type": "file_offer",
                                    "from_id": my_id,
                                    "from_name": my_name,
                                    "file_name": content,
                                    "file_size": size,
                                    "sender_msg_id": msg_id,
                                });
                                if let Ok(mut ws_stream) = crate::tls::wss_connect(peer_addr).await
                                {
                                    use futures_util::SinkExt;
                                    use tokio_tungstenite::tungstenite::protocol::Message as WsMessage;
                                    let mut offer_sent = false;
                                    if let Some(identity) = crate::identity::global() {
                                        if let Ok(auth) = crate::auth::build_ws_auth(identity) {
                                            offer_sent = ws_stream
                                                .send(WsMessage::Text(auth.to_string()))
                                                .await
                                                .is_ok();
                                        }
                                    }
                                    if offer_sent {
                                        offer_sent = ws_stream
                                            .send(WsMessage::Text(offer.to_string()))
                                            .await
                                            .is_ok();
                                    }
                                    let _ = ws_stream.close(None).await;
                                    if offer_sent {
                                        // 更新发送端 status 为 offering，前端显示「等待对方接收」
                                        let _ = crate::db::update_file_status_by_id(
                                            pool, msg_id, "offering",
                                        )
                                        .await;
                                        #[cfg(feature = "desktop")]
                                        if let Some(ref app_handle) = app {
                                            let update = serde_json::json!({
                                                "msg_type": "file_status_update",
                                                "sender_msg_id": msg_id,
                                                "file_status": "offering",
                                            });
                                            let _ = app_handle.emit("new-message", update);
                                        }
                                        println!(
                                        "[UDP] ✓ Web端文件消息 {} 已发出 file_offer，等待手动接收",
                                        msg_id
                                    );
                                        match crate::db::mark_message_as_sent(pool, msg_id).await {
                                            Ok(()) => any_marked = true,
                                            Err(e) => eprintln!(
                                                "[UDP] ✗ Web端文件消息 {} 标记已发送失败，保持 pending 待下轮重试: {}",
                                                msg_id, e
                                            ),
                                        }
                                    } else {
                                        eprintln!("[UDP] ✗ Web端文件消息 {} file_offer 发送失败，保留挂起", msg_id);
                                    }
                                } else {
                                    eprintln!(
                                        "[UDP] ✗ Web端文件消息 {} file_offer 发送失败（无法连接 WS），保留挂起状态",
                                        msg_id
                                    );
                                }
                            } else {
                                // 既无路径也无大小 → 数据异常：标记失败并对用户可见，
                                // 不再伪装成已发送（此前会静默移出队列）。
                                eprintln!("[UDP] ⚠ 无法补发的文件消息 {}: 路径缺失且无文件大小(数据异常)，标记失败。", msg_id);
                                let _ = crate::db::mark_message_failed(pool, msg_id).await;
                            }
                        }
                    }
                }
            }

            if any_marked {
                #[cfg(feature = "desktop")]
                if let Some(app_handle) = app {
                    let _ = app_handle.emit("messages-resent", peer_id.to_string());
                }
            }
        }
        Err(e) => eprintln!("[Messaging] 握手失败: {}", e),
    }
    Ok(())
}
