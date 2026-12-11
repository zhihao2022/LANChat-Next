// commands.rs - Tauri 命令（桌面端和移动端共享）
use std::sync::atomic::AtomicBool;
#[cfg(not(target_os = "android"))]
use std::sync::atomic::Ordering;

#[cfg(feature = "desktop")]
use crate::db::DbState;

#[cfg(feature = "desktop")]
use crate::peers::{Peer, PeerManager};

#[cfg(feature = "desktop")]
use std::sync::Arc;

#[cfg(feature = "desktop")]
use tauri::{AppHandle, Emitter, Manager, State};

// 用于管理 PeerManager 的状态
#[cfg(feature = "desktop")]
pub struct PeerState {
    pub manager: Arc<PeerManager>,
}

/// 托盘闪烁状态（仅桌面端）
pub struct TrayFlashState {
    pub is_flashing: Arc<AtomicBool>,
}

impl Default for TrayFlashState {
    fn default() -> Self {
        Self {
            is_flashing: Arc::new(AtomicBool::new(false)),
        }
    }
}

/// 托盘菜单项（桌面端），用于语言热更新
#[cfg(all(feature = "desktop", not(target_os = "android")))]
pub struct TrayMenuItems {
    pub show_item: tauri::menu::MenuItem<tauri::Wry>,
    pub toggle_notif: tauri::menu::CheckMenuItem<tauri::Wry>,
    pub quit_item: tauri::menu::MenuItem<tauri::Wry>,
}

#[cfg(feature = "desktop")]
/// 根据设备内存和文件大小计算最优分块大小
fn calculate_optimal_chunk_size(_file_size: usize) -> usize {
    #[cfg(feature = "desktop")]
    {
        use sysinfo::System;

        let mut sys = System::new_all();
        sys.refresh_all();

        // 获取可用内存（字节）。sysinfo 0.30 的 available_memory() 返回字节
        // （旧注释误作 KB 并 *1024，导致预算被放大 1024 倍、恒钳上限）。
        let available_memory = sys.available_memory() as usize;

        // 使用可用内存的 80%（大胆使用内存以获得更快的速度）
        let max_chunk_memory = available_memory * 80 / 100;

        // 动态计算分块大小：使用可用内存的 80%，但上限 50MB。
        // 上限必须与接收端请求体上限（64MiB）对齐：旧实现可发高达 500MB 的
        // 单分块，beta.4 起被接收端限流截断，表现为连接中途断开、发送失败。
        let chunk_size = max_chunk_memory.clamp(10 * 1024 * 1024, 50 * 1024 * 1024);

        println!(
            "[Command] 系统可用内存: {} MB",
            available_memory / (1024 * 1024)
        );
        println!(
            "[Command] 内存预算: {} MB",
            max_chunk_memory / (1024 * 1024)
        );
        println!(
            "[Command] 计算的分块大小: {} MB",
            chunk_size / (1024 * 1024)
        );

        chunk_size
    }

    #[cfg(not(feature = "desktop"))]
    {
        // Web 端：固定 50MB（与接收端 64MiB 请求体上限对齐，见桌面分支说明）
        println!("[Command] Web 端使用固定分块大小: 50 MB");
        50 * 1024 * 1024
    }
}

/// 统一的文件上传实现
/// 接受一个实现了 AsyncRead 的文件对象
// 参数由各调用点累积而来，改结构体会牵动全部调用方；此处保留平铺签名。
#[allow(clippy::too_many_arguments)]
async fn upload_file_internal<R: tokio::io::AsyncRead + Unpin>(
    app: &tauri::AppHandle,
    state: &State<'_, DbState>,
    peer_state: Option<&State<'_, PeerState>>,
    peer_id: String,
    peer_addr: String,
    file_name: String,
    file_size: usize,
    file_path_for_db: String,
    mut file: R,
    is_online: bool,
    pre_saved_msg_id: Option<i64>, // 消息已提前保存时传入（如 Android FD 缓存场景），不再新建
) -> Result<serde_json::Value, String> {
    // P2P 已连通即视为在线（调用方 is_online 仅看 LAN 心跳位，可能滞后于刚建立的会话）。
    let is_online = is_online || crate::transport::is_connected_global(&peer_id);
    // 决定存入数据库的状态：如果离线，那就是 pending 且不用显示上传中
    let overall_status = if is_online {
        "sent".to_string()
    } else {
        "pending".to_string()
    };
    let file_status = if is_online {
        "uploading".to_string()
    } else {
        "accepted".to_string()
    };

    let message_id = if let Some(existing_id) = pre_saved_msg_id {
        Some(existing_id)
    } else {
        // 建记录失败必须中止：此前 .ok() 吞错后以空 sender_msg_id 匿名上传，
        // 接收端只能按发送者猜最近记录，并发同名文件会串话。
        Some(
            crate::db::save_file_message(
                &state.pool,
                peer_id.clone(),
                file_name.clone(),
                file_size,
                file_path_for_db.clone(),
                file_status,
                overall_status,
            )
            .await
            .map_err(|e| format!("保存文件消息失败: {}", e))?,
        )
    };

    // content:// 发送文件在建记录后登记持久化授权（供后续打开/分享白名单校验）
    if file_path_for_db.starts_with("content://") {
        if let Some(mid) = message_id {
            let _ = crate::db::add_persisted_uri(&state.pool, &file_path_for_db, mid).await;
        }
    }

    // 统一修正 fd: 路径为 fd:{msg_id}（媒体服务器按 msg_id 查 FD 缓存）
    if let Some(mid) = message_id {
        if file_path_for_db.starts_with("fd:") {
            let corrected = format!("fd:{}", mid);
            if let Err(e) = crate::db::update_file_path_by_id(&state.pool, mid, &corrected).await {
                eprintln!("[Command] 修正 FD 路径失败: {}", e);
            }
        }
    }

    // 错误清理：本次新建的记录在任何失败路径上同步删除。pre_saved 的 FD 场景
    // 记录不删（调用方已缓存 fd:{id} 并可能在上传中读它）但必须置失败终态：
    // 调用方（send_file_from_fd）对本函数的 Err 不做清理，若原样保留会留下
    // status=sent/file_status=uploading 的永久幽灵记录。离线路径在下方提前
    // return、不走清理，pending 记录不受影响。替代原先仅网络错误 spawn 删除、
    // 其余 `?` 路径留下永久 uploading 幽灵记录的行为。
    let cleanup_new_record = |pool: sqlx::Pool<sqlx::Sqlite>, mid: Option<i64>| async move {
        if let Some(id) = mid {
            if pre_saved_msg_id.is_none() {
                let _ = crate::db::delete_message_by_id(&pool, id).await;
            } else {
                let _ = crate::db::mark_message_failed(&pool, id).await;
            }
        }
    };

    if !is_online {
        println!("[Command] 对方离线，文件保存为待上线");
        return Ok(serde_json::json!({
            "success": true, "file_name": file_name, "file_size": file_size,
        }));
    }
    if peer_addr.is_empty() {
        cleanup_new_record(state.pool.clone(), message_id).await;
        return Err("目标设备无可达地址（P2P 未连接且无 LAN 地址）".to_string());
    }

    // 获取自己的 ID（发送者 ID）
    let my_id = match crate::db::get_user_id(&state.pool).await {
        Ok(v) => v,
        Err(e) => {
            cleanup_new_record(state.pool.clone(), message_id).await;
            return Err(e);
        }
    };

    // 获取接收方的可用内存（按 device_id 精确查找；旧实现按地址前缀匹配
    // 会误配同前缀 IP 且对 IPv6 永不命中——分块上限已统一 50MiB，
    // 此值仅供日志参考，不再参与分块计算）。
    let receiver_memory_mb = if let Some(ps) = peer_state {
        let peers = ps.manager.get_all_peers();
        peers
            .iter()
            .find(|p| p.id == peer_id)
            .map(|p| p.available_memory_mb)
            .unwrap_or(1024)
    } else {
        1024
    };

    println!("[Command] 接收方可用内存: {} MB", receiver_memory_mb);

    // 分块上传
    let chunk_size = calculate_optimal_chunk_size(file_size);

    // 分块大小：calculate_optimal_chunk_size 已钳制在 [10MiB, 50MiB]，
    // 与接收端 64MiB 请求体上限对齐（旧 max(50MiB, recv/4) 调整恒不生效、已删除）。
    let adjusted_chunk_size = chunk_size;

    println!(
        "[Command] 原始分块大小: {} MB, 调整后: {} MB",
        chunk_size / (1024 * 1024),
        adjusted_chunk_size / (1024 * 1024)
    );

    let total_chunks = std::cmp::max(1, file_size.div_ceil(adjusted_chunk_size));

    println!(
        "[Command] 开始分块上传: 文件大小={}, 分块大小={}, 总分块数={}",
        file_size, adjusted_chunk_size, total_chunks
    );

    // S6：mTLS HTTPS（不再明文 HTTP）
    let client = match crate::tls::https_client_for(&peer_addr) {
        Ok(c) => c,
        Err(e) => {
            cleanup_new_record(state.pool.clone(), message_id).await;
            return Err(e);
        }
    };

    let upload_url = crate::tls::https_url(&peer_addr, "/api/upload");

    // SHA-256 增量哈希：随分块读取累积，在最后一块上声明（接收端收尾强制校验，
    // 也覆盖单块秒传）。不在发送前单独扫一遍文件：SAF 的 fd 可能是不可 seek
    // 的管道，预扫描+seek 会失败（此前本发送路径从不声明 sha256，beta.4 起
    // 被接收端强制校验拒绝，见 web_server 的 sha256_required）。
    use sha2::Digest as _;
    let mut hasher = sha2::Sha256::new();

    let mut offset = 0;
    let mut chunk_index: usize = 0;
    let start_time = std::time::Instant::now();

    loop {
        // 读取分块
        let mut buf = vec![0u8; adjusted_chunk_size];
        let mut bytes_read = 0;

        while bytes_read < adjusted_chunk_size {
            // 最多读到声明剩余字节（防文件在发送期间变大、越界读取尾部）
            let slice_end = std::cmp::min(buf.len(), bytes_read + file_size.saturating_sub(offset));
            if slice_end <= bytes_read {
                break;
            }
            let n = match tokio::io::AsyncReadExt::read(&mut file, &mut buf[bytes_read..slice_end])
                .await
            {
                Ok(n) => n,
                Err(e) => {
                    cleanup_new_record(state.pool.clone(), message_id).await;
                    return Err(format!("读取文件失败: {}", e));
                }
            };

            if n == 0 {
                break;
            }

            bytes_read += n;
        }

        if bytes_read == 0 && !(file_size == 0 && chunk_index == 0) {
            break;
        }

        buf.truncate(bytes_read);
        let n = bytes_read;
        hasher.update(&buf);
        let is_last_chunk = offset + n >= file_size;

        // 构造 multipart 请求
        // 计算当前累计速度（发送给接收端直接展示）
        let speed_mb_s = if chunk_index > 0 {
            let elapsed = start_time.elapsed().as_secs_f64();
            if elapsed > 0.0 {
                (offset as f64 / (1024.0 * 1024.0)) / elapsed
            } else {
                0.0
            }
        } else {
            0.0
        };

        let sender_msg_id_str = message_id.map(|id| id.to_string()).unwrap_or_default();

        let mut form = reqwest::multipart::Form::new()
            .text("peer_id", my_id.clone())
            .text("file_name", file_name.clone())
            .text("file_size", file_size.to_string())
            .text("chunk_index", chunk_index.to_string())
            .text("chunk_total", total_chunks.to_string())
            .text("sender_msg_id", sender_msg_id_str)
            .text("speed_mb_s", format!("{:.1}", speed_mb_s));
        if is_last_chunk {
            form = form.text(
                "sha256",
                data_encoding::HEXLOWER.encode(&hasher.clone().finalize()),
            );
        }
        let chunk_part = match reqwest::multipart::Part::bytes(buf.clone())
            .mime_str("application/octet-stream")
        {
            Ok(p) => p,
            Err(e) => {
                cleanup_new_record(state.pool.clone(), message_id).await;
                return Err(format!("设置 MIME 类型失败: {}", e));
            }
        };
        let form = form.part("chunk", chunk_part);

        println!(
            "[Command] 上传分块 {}/{}, 大小: {} 字节",
            chunk_index.saturating_add(1),
            total_chunks,
            n
        );

        let response = match client.post(&upload_url).multipart(form).send().await {
            Ok(r) => r,
            Err(e) => {
                cleanup_new_record(state.pool.clone(), message_id).await;
                return Err(format!("上传分块失败: {}", describe_reqwest_error(&e)));
            }
        };

        if !response.status().is_success() {
            let error_text = response
                .text()
                .await
                .unwrap_or_else(|_| "无法读取错误信息".to_string());
            eprintln!("[Command] ✗ 上传分块失败: {}", error_text);

            // 与其他失败路径统一走 cleanup：新建记录删除、pre_saved 置失败终态
            //（此前此处直删对 pre_saved 也删，与 cleanup 的豁免语义不一致）
            cleanup_new_record(state.pool.clone(), message_id).await;

            return Err(format!("上传分块失败: {}", error_text));
        }

        // 检查是否秒传命中（接收端已有完整文件，所有分块都检查）
        let resp_text = response.text().await.unwrap_or_default();
        if let Ok(resp_json) = serde_json::from_str::<serde_json::Value>(&resp_text) {
            if resp_json.get("status").and_then(|s| s.as_str()) == Some("already_exists") {
                println!("[Command] ✓ 秒传命中，接收端已有完整文件，停止上传");
                if let Some(id) = message_id {
                    let _ = crate::db::update_file_status_by_id(&state.pool, id, "sent").await;
                }
                return Ok(serde_json::json!({
                    "success": true,
                    "file_name": file_name,
                    "file_size": file_size,
                    "instant_transfer": true,
                }));
            }
        }

        // 如果 body 已在 already_exists 检查中被消耗，后续需要时补充
        // 非秒传情况不需要响应 body

        offset += n;
        chunk_index += 1;

        // 打印进度
        let elapsed = start_time.elapsed().as_secs_f64();
        if elapsed > 0.0 {
            let speed = offset as f64 / (1024.0 * 1024.0) / elapsed;
            println!(
                "[Command] 已上传: {} MB, 速度: {:.2} MB/s",
                offset / (1024 * 1024),
                speed
            );
            let _ = app.emit(
                "upload_progress",
                serde_json::json!({
                    "file_name": file_name.clone(),
                    "speed_mb_s": speed,
                    "sender_msg_id": message_id,
                }),
            );
        }
    }

    // 尺寸不变量：实际发送字节必须与声明一致，否则视为文件已变更/截断，
    // 同步清理本次记录并报错（禁止假成功标 sent）。
    if offset != file_size {
        cleanup_new_record(state.pool.clone(), message_id).await;
        return Err(format!(
            "文件大小已变化（声明 {file_size} 字节，实际发送 {offset} 字节），已取消本次发送"
        ));
    }

    let total_time = start_time.elapsed().as_secs_f64();
    let avg_speed = file_size as f64 / (1024.0 * 1024.0) / total_time;
    println!(
        "[Command] ✓ 文件上传完成，耗时: {:.2}s, 平均速度: {:.2} MB/s",
        total_time, avg_speed
    );

    // 更新数据库状态为 "sent"
    if let Some(id) = message_id {
        if let Err(e) = crate::db::update_file_status_by_id(&state.pool, id, "sent").await {
            eprintln!("[Command] ⚠ 更新数据库状态失败: {}", e);
        } else {
            println!("[Command] ✓ 文件状态已更新为 sent");
        }
    }

    Ok(serde_json::json!({
        "success": true,
        "file_name": file_name,
        "file_size": file_size,
    }))
}

#[cfg(target_os = "android")]
use std::os::unix::io::FromRawFd;

#[tauri::command]
pub async fn close_android_fd(#[allow(unused_variables)] fd: i32) {
    #[cfg(target_os = "android")]
    {
        // 只关闭已登记的共享 fd（未登记的一律拒绝：防脚本关任意进程 fd）。
        if fd >= 3 && crate::android_fd::is_registered_shared_fd(fd) {
            crate::android_fd::unregister_shared_fd(fd);
            // 在 Rust 中，使用 from_raw_fd 接管 FD 的所有权。
            // 当这个 block 结束时，_file 会被 drop，Rust 会自动安全地调用底层的 close(fd)
            unsafe {
                let _file = std::fs::File::from_raw_fd(fd);
            }
            println!("[Rust] 成功释放被取消的共享文件描述符: {}", fd);
        } else if fd >= 3 {
            eprintln!("[Rust] 拒绝关闭未登记的 fd: {}", fd);
        }
    }
}

#[tauri::command]
pub async fn get_my_name(state: State<'_, DbState>) -> Result<String, String> {
    crate::db::get_username(&state.pool).await
}

#[tauri::command]
pub async fn get_my_id(state: State<'_, DbState>) -> Result<String, String> {
    crate::db::get_user_id(&state.pool).await
}

#[tauri::command]
pub async fn get_settings(state: State<'_, DbState>) -> Result<serde_json::Value, String> {
    let download_path = crate::db::get_download_path(&state.pool).await?;
    #[cfg(target_os = "android")]
    let port = crate::db::get_port(&state.pool)
        .await
        .map(|p| p.to_string())
        .unwrap_or_else(|| "8888".to_string());
    #[cfg(not(target_os = "android"))]
    let port = crate::config_file::get_port_from_config()
        .map(|p| p.to_string())
        .unwrap_or_else(|| "8888".to_string());
    let cfg = crate::config_file::read_config();
    let db_path = cfg
        .db_path
        .unwrap_or_else(crate::config_file::get_default_db_path);
    let auto_download = crate::db::get_auto_download(&state.pool).await;

    Ok(serde_json::json!({
        "download_path": download_path,
        "port": port,
        "db_path": db_path,
        "auto_download": auto_download,
    }))
}

#[tauri::command]
pub async fn update_settings(
    state: State<'_, DbState>,
    download_path: Option<String>,
    port: Option<String>,
    db_path: Option<String>,
    auto_download: Option<bool>,
) -> Result<(), String> {
    // ── 先全量校验，再依次落盘（中途失败不留半套新设置）──
    // UNC 判定：反斜杠与正斜杠双形态都拒（//server/share 在 Windows 同样有效）。
    let is_local_abs = |p: &str| -> bool {
        std::path::Path::new(p).is_absolute() && !p.starts_with("\\\\") && !p.starts_with("//")
    };

    if let Some(path) = &download_path {
        if !is_local_abs(path) {
            return Err("下载路径必须是绝对路径（不能是网络共享）".to_string());
        }
    }
    let port_num: Option<u16> = match &port {
        Some(p) => {
            let n: u16 = p.parse().map_err(|_| "Invalid port".to_string())?;
            // 三端口布局 UI/port、mTLS/port+1、内部对等/port+2，上界 65533。
            if !(1..=65533).contains(&n) {
                return Err("端口必须在 1..=65533 之间".to_string());
            }
            Some(n)
        }
        None => None,
    };
    let db_path_validated: Option<Option<String>> = match &db_path {
        Some(path) if !cfg!(target_os = "android") => {
            if path.is_empty() {
                Some(None)
            } else {
                if !is_local_abs(path) {
                    return Err("数据库路径必须是绝对路径（不能是网络共享）".to_string());
                }
                // 目录语义：已存在必须是目录（.db 后缀文件路径交由 resolve_db_dir 取父）
                let pp = std::path::Path::new(path);
                if pp.exists() && !pp.is_dir() && !path.to_ascii_lowercase().ends_with(".db") {
                    return Err("数据库路径已存在且不是目录".to_string());
                }
                Some(Some(path.clone()))
            }
        }
        _ => None,
    };

    // ── 落盘 ──
    if let Some(path) = download_path {
        crate::db::update_download_path(&state.pool, path).await?;
    }
    if let Some(port_num) = port_num {
        #[cfg(target_os = "android")]
        {
            crate::db::set_port(&state.pool, port_num).await?;
        }
        #[cfg(not(target_os = "android"))]
        {
            crate::config_file::save_port_to_config(port_num)?;
        }
    }
    if let Some(validated) = db_path_validated {
        let mut cfg = crate::config_file::read_config();
        cfg.db_path = validated;
        crate::config_file::write_config(&cfg)?;
    }
    if let Some(enabled) = auto_download {
        crate::db::set_auto_download(&state.pool, enabled).await?;
    }

    Ok(())
}

#[tauri::command]
pub fn get_language() -> Result<String, String> {
    Ok(crate::config_file::get_lang_from_config().unwrap_or_else(|| "auto".to_string()))
}

#[tauri::command]
#[allow(unused_variables)]
pub fn set_language(lang: String, app: tauri::AppHandle) -> Result<(), String> {
    crate::config_file::save_lang_to_config(&lang)?;

    // 桌面端托盘菜单热更新
    #[cfg(all(feature = "desktop", not(target_os = "android")))]
    if let Some(state) = app.try_state::<TrayMenuItems>() {
        if lang == "en" {
            let _ = state.show_item.set_text("Show Window");
            let _ = state.toggle_notif.set_text("Enable Notifications");
            let _ = state.quit_item.set_text("Quit");
        } else {
            let _ = state.show_item.set_text("显示窗口");
            let _ = state.toggle_notif.set_text("开启通知");
            let _ = state.quit_item.set_text("退出");
        }
    }

    Ok(())
}

#[tauri::command]
pub async fn update_my_name(state: State<'_, DbState>, new_name: String) -> Result<String, String> {
    // 更新数据库
    crate::db::update_username(&state.pool, new_name.clone()).await?;

    // 数据库更新后，定时广播线程会自动使用新名称
    println!("[Command] 用户名已更新，广播线程将使用新名称");

    // 返回更新后的名字
    Ok(new_name)
}

/// reqwest 错误详情：顶层 Display 只有 "error sending request for url (...)"，
/// 真正原因（握手被拒/连接拒绝/超时）在 source 链里。拼出可读全链便于诊断
/// 与用户反馈（例如 pin 不匹配时 source 会指出证书校验失败）。
fn describe_reqwest_error(e: &reqwest::Error) -> String {
    use std::error::Error as _;
    let mut s = format!("{e}");
    let mut src = e.source();
    while let Some(s2) = src {
        s += &format!(": {s2}");
        src = s2.source();
    }
    s
}

/// 文件传输信任门禁：目标设备须为用户已确认的 Trusted（TOFU 未确认、
/// 已撤销、或无记录一律拒绝）。文本消息不受此限。
async fn ensure_peer_trusted(pool: &sqlx::Pool<sqlx::Sqlite>, peer_id: &str) -> Result<(), String> {
    match crate::trust::get(pool, peer_id).await {
        Ok(Some(rec)) if rec.trust_state.allows_file_transfer() => Ok(()),
        _ => Err("请先在对话中确认对方设备后才能发送文件".to_string()),
    }
}

#[tauri::command]
pub async fn get_peer_trust(
    state: State<'_, DbState>,
    peer_id: String,
) -> Result<serde_json::Value, String> {
    match crate::trust::get(&state.pool, &peer_id).await {
        Ok(Some(rec)) => Ok(serde_json::json!({
            "success": true,
            "state": rec.trust_state.as_str(),
            "device_id": rec.peer_id,
            "short_fingerprint": crate::trust::display_fingerprint(&rec.peer_id),
            "display_name": rec.display_name,
        })),
        Ok(None) => Ok(serde_json::json!({
            "success": false,
            "state": "unknown",
            "error": "未找到该设备的身份记录"
        })),
        Err(e) => Err(e),
    }
}

#[tauri::command]
pub async fn confirm_peer_trust(state: State<'_, DbState>, peer_id: String) -> Result<(), String> {
    if !crate::trust::is_valid_peer_id(&peer_id) {
        return Err("device_id 格式非法".to_string());
    }
    crate::trust::mark_trusted(&state.pool, &peer_id).await
}

#[tauri::command]
pub async fn get_peers(state: State<'_, PeerState>) -> Result<Vec<Peer>, String> {
    Ok(state.manager.get_all_peers())
}

#[tauri::command]
pub async fn send_message(
    state: State<'_, DbState>,
    peer_state: State<'_, PeerState>,
    peer_id: String,
    mut peer_addr: String,
    content: String,
) -> Result<(), String> {
    println!("[Command] 收到发送消息请求: 发送给 {}", peer_id);
    if content.chars().count() > 100_000 {
        return Err("消息过长".to_string());
    }
    let my_id = crate::db::get_user_id(&state.pool).await?;
    let my_name = crate::db::get_username(&state.pool).await?;

    // 提取状态时，顺便把后端内存里最新的 IP 拿出来
    let (is_offline_now, peer_name, backend_addr) = {
        let peers = peer_state.manager.get_all_peers();
        if let Some(p) = peers.iter().find(|p| p.id == peer_id) {
            (p.is_offline, p.name.clone(), Some(p.addr.clone()))
        } else {
            (true, "未知".into(), None)
        }
    };

    // 后端终极校验：如果前端传来的 IP 和后端最新的不一致，强制纠正！
    if let Some(latest_addr) = backend_addr {
        if latest_addr != peer_addr {
            println!(
                "[Command] 🛡️ 拦截到过期 IP，后端强行纠正: {} -> {}",
                peer_addr, latest_addr
            );
            peer_addr = latest_addr;
        }
    }
    // 传输路由：健康 LAN 优先；无 LAN 地址的跨网络设备走 P2P 桥。
    peer_addr = crate::transport::resolve_addr_for(&peer_id, &peer_addr);

    if is_offline_now && !crate::transport::is_connected_global(&peer_id) {
        println!(
            "[Command] 用户 {} 处于离线记录中，直接保存为挂起状态",
            peer_id
        );
        crate::db::save_text_message_with_status(
            &state.pool,
            peer_id,
            content,
            "pending".to_string(),
        )
        .await?;
        return Ok(());
    }

    // 3. 尝试发送（这同时也是一种探测）
    println!("[Command] 尝试发送消息给 {}({})...", peer_name, peer_addr);
    match crate::network::messaging::send_text_message(&peer_addr, my_id, my_name, content.clone())
        .await
    {
        Ok(_) => {
            // 发送成功
            crate::db::save_text_message_with_status(
                &state.pool,
                peer_id,
                content,
                "sent".to_string(),
            )
            .await?;
        }
        Err(e) => {
            // 发送失败（探测到实际已离线或网络故障）
            eprintln!("[Command] 发送失败(网络探测): {}. 消息将转入挂起队列。", e);

            // 立即更新本地状态，避免下次发送再次空转
            peer_state.manager.force_mark_offline(&peer_id);

            // 保存为挂起
            crate::db::save_text_message_with_status(
                &state.pool,
                peer_id,
                content,
                "pending".to_string(),
            )
            .await?;
        }
    }

    Ok(())
}

#[tauri::command]
pub async fn get_chat_history(
    state: State<'_, DbState>,
    peer_id: String,
) -> Result<Vec<serde_json::Value>, String> {
    crate::network::messaging::get_chat_history(&state.pool, &peer_id, 10).await
}

#[tauri::command]
pub async fn get_chat_history_with_offset(
    state: State<'_, DbState>,
    peer_id: String,
    limit: i32,
    offset: i32,
) -> Result<Vec<serde_json::Value>, String> {
    // 钳制分页参数：负数 LIMIT 在 SQLite 语义为不限量，超大 limit 可把全表拉回内存。
    let limit = limit.clamp(1, 500);
    let offset = offset.max(0);
    crate::network::messaging::get_chat_history_with_offset(&state.pool, &peer_id, limit, offset)
        .await
}

#[tauri::command]
pub async fn send_file(
    app: tauri::AppHandle,
    state: State<'_, DbState>,
    peer_state: State<'_, PeerState>,
    peer_id: String,
    mut peer_addr: String,
    file_path: String,
) -> Result<serde_json::Value, String> {
    println!(
        "[Command] 收到发送文件请求: {} -> {} ({})",
        file_path, peer_addr, peer_id
    );

    // 文件门禁：只有用户已确认（Trusted）的对端可被发起文件传输；
    // 离线挂起同样需要先确认（防未确认设备经补发队列绕过门禁）。
    ensure_peer_trusted(&state.pool, &peer_id).await?;

    // 地址纠正：以后端 peer 表为准（与 send_message 同一模式）。
    // 此前 auto_download 探测与 offer 都用前端给的 peer_addr，
    // 与 peer_id 不一致时会向错误端点发起 mTLS 请求/投递 offer。
    {
        let peers = peer_state.manager.get_all_peers();
        if let Some(p) = peers.iter().find(|p| p.id == peer_id) {
            if p.addr != peer_addr {
                println!(
                    "[Command] 🛡️ 拦截到过期文件目标 IP，后端强行纠正: {} -> {}",
                    peer_addr, p.addr
                );
                peer_addr = p.addr.clone();
            }
        }
    }

    // 处理 file:// URI 格式
    let actual_path = if let Some(path_without_prefix) = file_path.strip_prefix("file://") {
        urlencoding::decode(path_without_prefix)
            .map_err(|e| format!("解码 URI 失败: {}", e))?
            .to_string()
    } else {
        file_path.clone()
    };

    println!("[Command] 实际文件路径: {}", actual_path);

    // ── 提取文件元数据（不打开文件） ──
    let (file_name, file_size) = if actual_path.starts_with("content://") {
        #[cfg(target_os = "android")]
        {
            use crate::android_fd::AndroidFile;
            let (name, size) =
                AndroidFile::query_content_uri_info(&actual_path).unwrap_or_default();
            let name = if name.is_empty() {
                let raw_seg = actual_path
                    .split('/')
                    .last()
                    .and_then(|s| urlencoding::decode(s).ok())
                    .map(|s| s.to_string())
                    .unwrap_or_default();
                let name = if let Some(idx) = raw_seg.rfind(':') {
                    raw_seg[idx + 1..].to_string()
                } else {
                    raw_seg
                };
                if !name.contains('.') || name.is_empty() {
                    format!("file_{}.dat", chrono::Utc::now().timestamp())
                } else {
                    name
                }
            } else {
                name
            };
            (name, size as usize)
        }
        #[cfg(not(target_os = "android"))]
        {
            return Err("content:// URI 仅在 Android 上支持".to_string());
        }
    } else {
        let name = std::path::Path::new(&actual_path)
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("无效的文件名")?
            .to_string();
        let metadata =
            std::fs::metadata(&actual_path).map_err(|e| format!("读取文件信息失败: {}", e))?;
        (name, metadata.len() as usize)
    };

    // 部分文件提供方返回百分号编码的文件名，展示/落库前解码一次（接收端另有兜底）。
    let file_name = crate::utils::decode_display_name(&file_name);

    println!("[Command] 文件: {}, 大小: {} 字节", file_name, file_size);

    // ── 检查接收端是否离线 ──
    let is_offline_now = {
        let peers = peer_state.manager.get_all_peers();
        peers
            .iter()
            .find(|p| p.id == peer_id)
            .map(|p| p.is_offline)
            .unwrap_or(true)
    };

    // 传输路由（LAN 优先 / P2P 桥兜底）须在离线判定与 auto_download 探测前完成。
    peer_addr = crate::transport::resolve_addr_for(&peer_id, &peer_addr);

    if is_offline_now && !crate::transport::is_connected_global(&peer_id) {
        println!(
            "[Command] 用户 {} 处于离线记录中，直接保存文件消息为挂起状态",
            peer_id
        );
        crate::db::save_file_message(
            &state.pool,
            peer_id.clone(),
            file_name.clone(),
            file_size,
            actual_path,
            "pending".to_string(),
            "pending".to_string(),
        )
        .await
        .map_err(|e| format!("保存文件消息失败: {}", e))?;
        return Ok(serde_json::json!({
            "success": true,
            "status": "pending",
            "file_name": file_name,
        }));
    }

    // ── 检查接收端的 auto_download 设置（S6：mTLS） ──
    let auto_enabled = {
        let auto_dl_url = crate::tls::https_url(&peer_addr, "/api/auto_download");
        match crate::tls::https_client_for(&peer_addr)?
            .get(&auto_dl_url)
            .send()
            .await
        {
            Ok(resp) => {
                if let Ok(data) = resp.json::<serde_json::Value>().await {
                    data.get("enabled")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true)
                } else {
                    true
                }
            }
            Err(e) => {
                // 探测失败不阻断发送（按开启处理），但把原因记进日志：
                // 握手/pin 类失败会在后续上传以同样的连接错误复现。
                eprintln!(
                    "[Command] auto_download 探测失败（按开启处理）: {}",
                    describe_reqwest_error(&e)
                );
                true
            }
        }
    };

    if !auto_enabled {
        // ── 自动下载关闭：先发 file_offer，不上传 ──
        let msg_id = crate::db::save_file_message(
            &state.pool,
            peer_id.clone(),
            file_name.clone(),
            file_size,
            actual_path.clone(),
            "offering".to_string(),
            "sent".to_string(),
        )
        .await
        .ok();

        // ── Android: 持久化 content URI 权限（auto OFF 场景） ──
        #[cfg(target_os = "android")]
        if actual_path.starts_with("content://") {
            use crate::android_fd::AndroidFile;
            let sender_msg_id_val = msg_id.unwrap_or(0);

            // 1. 如果系统配额将满，FIFO 淘汰最旧的
            let max_limit = if AndroidFile::get_api_level().unwrap_or(30) >= 30 {
                500
            } else {
                120
            };
            let sys_count = AndroidFile::get_persisted_uri_count().unwrap_or(0);
            let need_free = (sys_count as i64) - (max_limit as i64 - 1);
            if need_free > 0 {
                for _ in 0..need_free {
                    match crate::db::get_oldest_persisted_uri(&state.pool)
                        .await
                        .unwrap_or(None)
                    {
                        Some((_id, oldest_uri, _oldest_msg_id)) => {
                            let _ = AndroidFile::release_persistable_uri_permission(&oldest_uri);
                            let _ = crate::db::remove_persisted_uri(&state.pool, &oldest_uri).await;
                            println!("[Command] FIFO 淘汰持久化 URI: {}", oldest_uri);
                        }
                        None => break,
                    }
                }
            }

            // 2. 尝试持久化当前 URI
            match AndroidFile::take_persistable_uri_permission(&actual_path) {
                Ok(_) => {
                    let _ =
                        crate::db::add_persisted_uri(&state.pool, &actual_path, sender_msg_id_val)
                            .await;
                    println!("[Command] ✓ content URI 权限已持久化: {}", actual_path);
                }
                Err(e) => {
                    // 持久化失败（例如 Tauri dialog 未加 FLAG_GRANT_PERSISTABLE_URI_PERMISSION）
                    // 降级方案：趁临时权限还在，立刻提取 FD 入缓存
                    println!("[Command] ⚠ URI 不支持持久化，使用 FD 缓存兜底: {}", e);
                    if let Ok(af) = AndroidFile::from_content_uri(&actual_path) {
                        let raw_fd = af.into_raw_fd();
                        crate::android_fd::cache_fd_for_msg(
                            sender_msg_id_val,
                            raw_fd,
                            file_name.clone(),
                            file_size as u64,
                        );
                        // 更新 DB 文件路径为 "fd:{msg_id}" 标记，让 file_request 走 FD 缓存
                        let _ = crate::db::update_file_path_by_id(
                            &state.pool,
                            sender_msg_id_val,
                            &format!("fd:{}", sender_msg_id_val),
                        )
                        .await;
                        println!(
                            "[Command] ✓ FD 已缓存作为降级: msg_id={}",
                            sender_msg_id_val
                        );
                    }
                }
            }
        }

        let my_id = crate::db::get_user_id(&state.pool)
            .await
            .unwrap_or_default();
        let my_name = crate::db::get_username(&state.pool)
            .await
            .unwrap_or_default();
        let sender_msg_id = msg_id.unwrap_or(0);

        // 通过 WS 向接收端发送 file_offer
        let offer = serde_json::json!({
            "msg_type": "file_offer",
            "from_id": my_id,
            "from_name": my_name,
            "file_name": file_name,
            "file_size": file_size,
            "sender_msg_id": sender_msg_id,
        });
        let _ = crate::network::messaging::send_json_via_ws(&peer_addr, &offer.to_string()).await;

        return Ok(serde_json::json!({
            "success": true,
            "status": "offered",
            "msg_id": sender_msg_id,
            "file_name": file_name,
        }));
    }

    // ── 自动下载开启：现有上传流程 ──
    // 检测是否是 Android content URI
    if actual_path.starts_with("content://") {
        #[cfg(target_os = "android")]
        {
            println!("[Command] 检测到 Android content URI，使用 FD 方式");
            use crate::android_fd::AndroidFile;

            let android_file = AndroidFile::from_content_uri(&actual_path)?;
            let std_file = android_file.into_file();
            let file = tokio::fs::File::from_std(std_file);

            let peer_state = app.try_state::<PeerState>();
            let (is_online, backend_addr) = peer_state
                .as_ref()
                .map(|s| {
                    if let Some(p) = s.manager.get_all_peers().iter().find(|p| p.id == peer_id) {
                        (!p.is_offline, Some(p.addr.clone()))
                    } else {
                        (false, None)
                    }
                })
                .unwrap_or((true, None));

            if let Some(latest_addr) = backend_addr {
                if latest_addr != peer_addr {
                    peer_addr = latest_addr;
                }
            }
            // P2P-only 设备 backend_addr 为空，后端纠正会冲掉桥地址——重新解析。
            peer_addr = crate::transport::resolve_addr_for(&peer_id, &peer_addr);
            return upload_file_internal(
                &app,
                &state,
                peer_state.as_ref(),
                peer_id,
                peer_addr,
                file_name,
                file_size,
                actual_path,
                file,
                is_online,
                None,
            )
            .await;
        }
        #[cfg(not(target_os = "android"))]
        {
            return Err("content:// URI 仅在 Android 上支持".to_string());
        }
    }

    // 普通文件路径
    let file = tokio::fs::File::open(&actual_path)
        .await
        .map_err(|e| format!("打开文件失败: {}", e))?;

    let peer_state = app.try_state::<PeerState>();
    let (is_online, backend_addr) = peer_state
        .as_ref()
        .map(|s| {
            if let Some(p) = s.manager.get_all_peers().iter().find(|p| p.id == peer_id) {
                (!p.is_offline, Some(p.addr.clone()))
            } else {
                (false, None)
            }
        })
        .unwrap_or((true, None));

    if let Some(latest_addr) = backend_addr {
        if latest_addr != peer_addr {
            peer_addr = latest_addr;
        }
    }
    // P2P-only 设备 backend_addr 为空，后端纠正会冲掉桥地址——重新解析。
    peer_addr = crate::transport::resolve_addr_for(&peer_id, &peer_addr);
    upload_file_internal(
        &app,
        &state,
        peer_state.as_ref(),
        peer_id,
        peer_addr,
        file_name,
        file_size,
        actual_path,
        file,
        is_online,
        None,
    )
    .await
}

#[tauri::command]
pub async fn get_theme_list() -> Result<Vec<serde_json::Value>, String> {
    let mut themes = vec![
        serde_json::json!({
            "name": "default",
            "display_name": "Default",
            "is_custom": false,
            "is_builtin": true
        }),
        serde_json::json!({
            "name": "vscode",
            "display_name": "VSCode",
            "is_custom": false,
            "is_builtin": true
        }),
    ];

    // 检查自定义主题目录
    let home_dir = dirs::home_dir().ok_or("无法获取用户主目录")?;
    let theme_dir = home_dir.join(".config").join("lanchat");

    if theme_dir.exists() {
        if let Ok(entries) = std::fs::read_dir(&theme_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() && path.extension().and_then(|s| s.to_str()) == Some("css") {
                    if let Some(file_name) = path.file_stem().and_then(|s| s.to_str()) {
                        themes.push(serde_json::json!({
                            "name": file_name,
                            "display_name": file_name,
                            "is_custom": true,
                            "is_builtin": false,
                            "path": path.to_string_lossy()
                        }));
                    }
                }
            }
        }
    }

    println!("[Command] 找到 {} 个主题", themes.len());
    Ok(themes)
}

#[tauri::command]
pub async fn get_theme_css(theme_name: String) -> Result<String, String> {
    if theme_name == "default" {
        return Ok(String::new()); // 默认主题返回空字符串
    }

    // 检查是否是内置主题
    if theme_name == "vscode" {
        // 从嵌入的资源中读取 vscode.css
        let css_content = include_str!("../../src/css/vscode.css");
        println!(
            "[Command] 加载内置主题: vscode ({} 字节)",
            css_content.len()
        );
        return Ok(css_content.to_string());
    }

    // 自定义主题从用户目录读取
    // 安全：theme_name 来自前端 IPC，直接拼进路径可穿越到任意文件，先净化。
    let home_dir = dirs::home_dir().ok_or("无法获取用户主目录")?;
    let theme_dir = home_dir.join(".config").join("lanchat");
    let safe_name = crate::pathsafe::sanitize_filename(&format!("{}.css", theme_name))
        .map_err(|e| format!("非法主题名: {}", e))?;
    let theme_path = crate::pathsafe::ensure_within(&theme_dir, &safe_name)
        .map_err(|e| format!("主题路径不可访问: {}", e))?;

    if !theme_path.exists() {
        return Err(format!("主题文件不存在: {}", theme_path.display()));
    }

    let css_content =
        std::fs::read_to_string(&theme_path).map_err(|e| format!("读取主题文件失败: {}", e))?;

    println!(
        "[Command] 成功读取主题文件: {} ({} 字节)",
        theme_path.display(),
        css_content.len()
    );
    Ok(css_content)
}

#[tauri::command]
pub async fn save_current_theme(
    state: State<'_, DbState>,
    theme_name: String,
) -> Result<(), String> {
    // 主题名净化（与 get_theme_css 同一闸门）：拒绝路径成分/保留名/超长。
    let theme_name = crate::pathsafe::sanitize_filename(&theme_name)
        .map_err(|e| format!("主题名非法: {}", e))?;
    // 保存当前主题到数据库
    crate::db::save_current_theme(&state.pool, theme_name.clone()).await?;

    println!("[Command] 主题设置已保存: {}", theme_name);
    Ok(())
}

#[tauri::command]
pub async fn get_current_theme(state: State<'_, DbState>) -> Result<String, String> {
    let result = crate::db::get_current_theme(&state.pool).await?;

    let theme = result.unwrap_or_else(|| "default".to_string());
    println!("[Command] 当前主题: {}", theme);
    Ok(theme)
}

#[tauri::command]
pub async fn get_default_download_path() -> Result<String, String> {
    if cfg!(target_os = "android") {
        // Android 的公共下载目录
        let download_path = "/storage/emulated/0/Download/LANChat";
        println!("[Command] Android 默认下载路径: {}", download_path);
        Ok(download_path.to_string())
    } else {
        // 桌面端和 Web 端返回用户下载目录
        let home_dir = dirs::home_dir().ok_or("无法获取用户主目录")?;
        let download_path = home_dir.join("Downloads").join("LANChat");
        println!("[Command] 默认下载路径: {}", download_path.display());
        Ok(download_path.to_string_lossy().to_string())
    }
}

#[tauri::command]
pub async fn request_storage_permission() -> Result<bool, String> {
    #[cfg(target_os = "android")]
    {
        // Android 上需要请求存储权限
        // 注意：这个功能需要 Tauri 的 Android 插件支持
        // 目前先返回 true，假设权限已授予
        println!("[Command] Android 存储权限检查（假设已授予）");
        return Ok(true);
    }

    #[cfg(not(target_os = "android"))]
    {
        // 桌面端不需要权限
        Ok(true)
    }
}

// 注：原 save_file_message IPC 命令已删除——前端无任何调用点，
/// 它却能向任意 peer/路径/状态写入文件消息记录，是无谓的攻击面。
/// 内部记录写入直接走 db::save_file_message（各发送路径已在用）。
#[cfg(feature = "desktop")]
#[tauri::command]
#[cfg_attr(target_os = "android", allow(unused_variables))]
pub async fn open_file_location(
    app: tauri::AppHandle,
    state: State<'_, DbState>,
    file_path: String,
) -> Result<(), String> {
    #[cfg(not(target_os = "android"))]
    {
        use tauri_plugin_opener::OpenerExt;

        // 目录白名单：只能打开下载目录内的文件位置（此前任意路径透传）。
        let download_path = crate::db::get_download_path(&state.pool).await?;
        let root =
            std::fs::canonicalize(&download_path).map_err(|_| "下载目录不可用".to_string())?;
        let canon = std::fs::canonicalize(&file_path).map_err(|_| "文件不存在".to_string())?;
        if !canon.starts_with(&root) {
            return Err("文件不在下载目录内".to_string());
        }

        app.opener()
            .reveal_item_in_dir(&canon)
            .map_err(|e| format!("打开文件位置失败: {}", e))?;

        println!("[Command] ✓ 文件位置已打开");
    }

    // Android 不支持"在文件管理器中显示位置"
    Ok(())
}

#[cfg(feature = "desktop")]
#[tauri::command]
pub async fn set_android_shared_files(
    app: tauri::AppHandle,
    files: Vec<serde_json::Value>,
) -> Result<(), String> {
    println!(
        "[Command] set_android_shared_files 被调用，文件数: {}",
        files.len()
    );

    #[cfg(target_os = "android")]
    {
        use tauri::Manager;

        if let Some(share_state) = app.try_state::<AndroidShareState>() {
            share_state.set_files(files);
            println!("[Command] 文件已保存到状态");
            return Ok(());
        }

        println!("[Command] 没有找到分享状态");
        Err("分享状态未初始化".to_string())
    }

    #[cfg(not(target_os = "android"))]
    {
        let _ = (app, files);
        Err("此功能仅在 Android 上可用".to_string())
    }
}

#[tauri::command]
pub async fn get_android_shared_files(
    app: tauri::AppHandle,
) -> Result<Vec<serde_json::Value>, String> {
    println!("[Command] get_android_shared_files 被调用");

    #[cfg(target_os = "android")]
    {
        // 在 Android 上，从 MainActivity 获取分享文件
        // 通过 Tauri 的事件系统或状态管理获取
        // 这里我们使用一个全局状态来存储分享文件

        use tauri::Manager;

        // 尝试从应用状态获取分享文件
        if let Some(share_state) = app.try_state::<AndroidShareState>() {
            let files = share_state.get_files();
            println!("[Command] 从状态获取到 {} 个文件", files.len());
            return Ok(files);
        }

        println!("[Command] 没有找到分享状态");
        Ok(vec![])
    }

    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
        Err("此功能仅在 Android 上可用".to_string())
    }
}

#[tauri::command]
pub async fn clear_android_shared_files(app: tauri::AppHandle) -> Result<(), String> {
    println!("[Command] clear_android_shared_files 被调用");

    #[cfg(target_os = "android")]
    {
        use tauri::Manager;

        if let Some(share_state) = app.try_state::<AndroidShareState>() {
            share_state.clear_files();
            println!("[Command] 已清除分享文件");
        }

        Ok(())
    }

    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
        Err("此功能仅在 Android 上可用".to_string())
    }
}

// Android 分享状态管理
#[cfg(all(feature = "desktop", target_os = "android"))]
pub struct AndroidShareState {
    files: std::sync::Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
}

#[cfg(target_os = "android")]
impl AndroidShareState {
    pub fn new() -> Self {
        Self {
            files: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }

    pub fn set_files(&self, files: Vec<serde_json::Value>) {
        if let Ok(mut f) = self.files.lock() {
            *f = files;
            println!("[AndroidShareState] 已设置 {} 个文件", f.len());
        }
    }

    pub fn get_files(&self) -> Vec<serde_json::Value> {
        if let Ok(f) = self.files.lock() {
            println!("[AndroidShareState] 获取 {} 个文件", f.len());
            f.clone()
        } else {
            Vec::new()
        }
    }

    pub fn clear_files(&self) {
        if let Ok(mut f) = self.files.lock() {
            f.clear();
            println!("[AndroidShareState] 已清除文件");
        }
    }
}

#[cfg(all(feature = "desktop", not(target_os = "android")))]
pub struct AndroidShareState;

#[cfg(all(feature = "desktop", not(target_os = "android")))]
impl AndroidShareState {
    pub fn new() -> Self {
        Self
    }
}

impl Default for AndroidShareState {
    fn default() -> Self {
        Self::new()
    }
}

#[tauri::command]
pub async fn open_saf_picker() -> Result<(), String> {
    #[cfg(target_os = "android")]
    {
        crate::android_fd::AndroidFile::trigger_saf_picker_jni()
    }
    #[cfg(not(target_os = "android"))]
    {
        Err("该功能仅在 Android 端可用".to_string())
    }
}

#[tauri::command]
#[allow(unused_variables)]
// Tauri IPC 的参数列表由前端 invoke 的命名参数决定，不能合并成结构体。
#[allow(clippy::too_many_arguments)]
pub async fn send_file_from_fd(
    app: tauri::AppHandle,
    state: State<'_, DbState>,
    peer_state: State<'_, PeerState>,
    #[allow(non_snake_case)] peerId: String,
    #[allow(non_snake_case, unused_mut)] mut peerAddr: String,
    #[allow(non_snake_case)] fileName: String,
    #[allow(non_snake_case)] fileSize: usize,
    fd: i32,
    #[allow(non_snake_case)] originalUri: Option<String>,
) -> Result<serde_json::Value, String> {
    println!(
        "[Command] 收到从 FD 发送文件请求: fd={}, name={}, size={}, uri={:?}, to={}",
        fd, fileName, fileSize, originalUri, peerAddr
    );

    #[cfg(target_os = "android")]
    {
        use crate::android_fd::AndroidFile;
        use std::os::unix::io::IntoRawFd;

        // fd < 3 为标准 IO，永不合法；随后接管所有权前先做信任门禁与地址纠正。
        // 注：fd 来源登记表尚不存在（Kotlin 经 evaluateJavascript 直接注入
        // fd 全局变量），完全防伪造需 Kotlin 侧注册改造，属残余风险，
        // 见最终审查报告；此处不设登记门禁以免破坏已验证的 SAF/分享发送。
        if fd < 3 {
            return Err("无效的文件描述符".to_string());
        }
        ensure_peer_trusted(&state.pool, &peerId).await?;
        // fd 来源登记校验：只接受 Kotlin 分享路径登记过的 fd（防 WebView 脚本
        // 提交进程内任意 fd 外泄/关闭）。SAF picker 走 content:// 不经此命令。
        if !crate::android_fd::is_registered_shared_fd(fd) {
            return Err("fd 未登记（来源不可信），已拒绝".to_string());
        }
        let fileName = crate::utils::decode_display_name(&fileName);
        {
            let peers = peer_state.manager.get_all_peers();
            if let Some(p) = peers.iter().find(|p| p.id == peerId) {
                if p.addr != peerAddr {
                    peerAddr = p.addr.clone();
                }
            }
            // 传输路由：LAN 优先，无 LAN 地址时走 P2P 桥。
            peerAddr = crate::transport::resolve_addr_for(&peerId, &peerAddr);
        }

        // ── 检查接收端是否离线 ──
        let is_offline_now = {
            let peers = peer_state.manager.get_all_peers();
            peers
                .iter()
                .find(|p| p.id == peerId)
                .map(|p| p.is_offline)
                .unwrap_or(true)
        };

        if is_offline_now && !crate::transport::is_connected_global(&peerId) {
            println!(
                "[Command] 用户 {} 处于离线记录中，直接保存文件消息为挂起状态",
                peerId
            );
            // 接管 FD 所有权，克隆一份用于缓存
            let android_file = AndroidFile::from_fd(fd)?;
            let std_file = android_file.into_file();
            let dup = std_file
                .try_clone()
                .map_err(|e| format!("FD 克隆失败: {}", e))?;
            let cached_fd = dup.into_raw_fd();
            // 原始 std_file 在此 drop 关闭原始 FD，cached_fd 是独立的新 FD
            drop(std_file);

            // 先保存消息获取 msg_id
            let msg_id = crate::db::save_file_message(
                &state.pool,
                peerId.clone(),
                fileName.clone(),
                fileSize,
                "fd:temp".to_string(),
                "pending".to_string(),
                "pending".to_string(),
            )
            .await
            .map_err(|e| format!("创建记录失败: {}", e))?;

            // 缓存克隆的 FD（用 msg_id 作为 key）
            crate::android_fd::cache_fd_for_msg(
                msg_id,
                cached_fd,
                fileName.clone(),
                fileSize as u64,
            );

            // 更新 DB 路径为 fd:{msg_id}
            let fd_path = format!("fd:{}", msg_id);
            if let Err(e) = crate::db::update_file_path_by_id(&state.pool, msg_id, &fd_path).await {
                eprintln!("[Command] 更新 FD 文件路径失败: {}", e);
            }

            return Ok(serde_json::json!({
                "success": true,
                "status": "pending",
                "msg_id": msg_id,
                "file_name": fileName,
            }));
        }

        // ── 1. 检查接收端的 auto_download 设置（S6：mTLS） ──
        let auto_enabled = {
            let auto_dl_url = crate::tls::https_url(&peerAddr, "/api/auto_download");
            match crate::tls::https_client_for(&peerAddr)?
                .get(&auto_dl_url)
                .send()
                .await
            {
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
            }
        };

        if !auto_enabled {
            // ── 自动下载关闭：发 file_offer，FD 入缓存 ──
            let sender_msg_id = crate::db::save_file_message(
                &state.pool,
                peerId.clone(),
                fileName.clone(),
                fileSize,
                "fd:share".to_string(), // 标记为 FD 缓存文件
                "offering".to_string(),
                "sent".to_string(),
            )
            .await
            .map_err(|e| format!("创建发送记录失败: {}", e))?;

            // 更新 DB 路径为 fd:{msg_id}，使媒体服务器能按 msg_id 查到 FD
            let fd_path = format!("fd:{}", sender_msg_id);
            if let Err(e) =
                crate::db::update_file_path_by_id(&state.pool, sender_msg_id, &fd_path).await
            {
                eprintln!("[Command] 更新 FD 文件路径失败: {}", e);
            }

            // 缓存 FD（用 msg_id 作为 key，供后续 file_request 查找）
            crate::android_fd::cache_fd_for_msg(
                sender_msg_id,
                fd,
                fileName.clone(),
                fileSize as u64,
            );

            let my_id = crate::db::get_user_id(&state.pool)
                .await
                .unwrap_or_default();
            let my_name = crate::db::get_username(&state.pool)
                .await
                .unwrap_or_default();

            // 通过 WS 向接收端发送 file_offer
            let offer = serde_json::json!({
                "msg_type": "file_offer",
                "from_id": my_id,
                "from_name": my_name,
                "file_name": fileName,
                "file_size": fileSize,
                "sender_msg_id": sender_msg_id,
            });
            let _ =
                crate::network::messaging::send_json_via_ws(&peerAddr, &offer.to_string()).await;

            return Ok(serde_json::json!({
                "success": true,
                "status": "offered",
                "msg_id": sender_msg_id,
                "file_name": fileName,
            }));
        }

        // ── 自动下载开启：先保存消息 + 缓存 FD，再上传 ──
        let peer_state = app.try_state::<PeerState>();
        let (is_online, backend_addr) = peer_state
            .as_ref()
            .map(|s| {
                if let Some(p) = s.manager.get_all_peers().iter().find(|p| p.id == peerId) {
                    (!p.is_offline, Some(p.addr.clone()))
                } else {
                    (false, None)
                }
            })
            .unwrap_or((true, None));

        let peer_addr = if let Some(latest_addr) = backend_addr {
            if latest_addr != peerAddr {
                println!(
                    "[Command] 🛡️ 拦截到过期文件传输 IP，后端强行纠正: {} -> {}",
                    peerAddr, latest_addr
                );
                latest_addr
            } else {
                peerAddr
            }
        } else {
            peerAddr
        };
        let peer_addr = crate::transport::resolve_addr_for(&peerId, &peer_addr);

        // 保存消息 + 缓存 FD，再上传
        let overall_status = if is_online { "sent" } else { "pending" };
        let file_path = originalUri.unwrap_or_else(|| format!("fd:{}", fd));
        let android_file = AndroidFile::from_fd(fd)?;
        let std_file = android_file.into_file();
        let dup = std_file
            .try_clone()
            .map_err(|e| format!("FD 克隆失败: {}", e))?;
        let file = tokio::fs::File::from_std(std_file);

        // 先存消息获取 msg_id
        let msg_id = crate::db::save_file_message(
            &state.pool,
            peerId.clone(),
            fileName.clone(),
            fileSize,
            file_path,
            "uploading".to_string(),
            overall_status.to_string(),
        )
        .await
        .map_err(|e| format!("保存消息失败: {}", e))?;

        // 缓存 FD（用 msg_id 作为 key，供媒体服务器 /api/media 读取）
        let raw_fd = dup.into_raw_fd();
        crate::android_fd::cache_fd_for_msg(msg_id, raw_fd, fileName.clone(), fileSize as u64);

        // 修正 DB 路径为 fd:{msg_id}
        let corrected = format!("fd:{}", msg_id);
        if let Err(e) = crate::db::update_file_path_by_id(&state.pool, msg_id, &corrected).await {
            eprintln!("[Command] 修正 FD 路径失败: {}", e);
        }

        upload_file_internal(
            &app,
            &state,
            peer_state.as_ref(),
            peerId,
            peer_addr,
            fileName.clone(),
            fileSize,
            format!("fd:{}", msg_id),
            file,
            is_online,
            Some(msg_id),
        )
        .await
    }

    #[cfg(not(target_os = "android"))]
    {
        let _ = (
            app,
            state,
            peerId,
            peerAddr,
            fileName,
            fileSize,
            fd,
            originalUri,
        );
        Err("此功能仅在 Android 上可用".to_string())
    }
}

/// 解析可分享/可打开的目标：fd: 必须来自 FD 缓存（msg_id 严格解析 +
/// 缓存文件名净化编码）；content:// 透传（SAF 持久化授权由系统管理）；
/// 普通路径必须 canonicalize 后落在下载目录或应用数据目录内。
#[cfg(target_os = "android")]
async fn resolve_shareable_target(
    app: &AppHandle,
    pool: &sqlx::Pool<sqlx::Sqlite>,
    raw: &str,
) -> Result<String, String> {
    if let Some(rest) = raw.strip_prefix("fd:") {
        let msg_id: i64 = rest.parse().map_err(|_| "fd: 路径非法".to_string())?;
        if msg_id <= 0 {
            return Err("fd: 路径非法".to_string());
        }
        let file_name =
            crate::android_fd::get_cached_file_name(msg_id).unwrap_or_else(|| "file".to_string());
        let safe_name = std::path::Path::new(&file_name)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file");
        return Ok(format!(
            "content://com.lanchat.next.fdprovider/{}/{}",
            msg_id,
            urlencoding::encode(safe_name)
        ));
    }
    if raw.starts_with("content://") {
        // 只允许本应用自有 Provider 与已登记持久化授权的 URI（此前任意
        // content:// 透传可借系统应用打开/转发本应用已授权的任意 SAF 文档）。
        let authority = raw
            .strip_prefix("content://")
            .and_then(|r| r.split('/').next())
            .unwrap_or("");
        if authority == "com.lanchat.next.fdprovider" {
            return Ok(raw.to_string());
        }
        let persisted: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM persisted_uris WHERE uri = ?)")
                .bind(raw)
                .fetch_one(pool)
                .await
                .unwrap_or(false);
        if persisted {
            return Ok(raw.to_string());
        }
        if let Some(share_state) = app.try_state::<AndroidShareState>() {
            let known = share_state
                .get_files()
                .iter()
                .any(|f| f.get("uri").and_then(|v| v.as_str()) == Some(raw));
            if known {
                return Ok(raw.to_string());
            }
        }
        return Err("content URI 不在允许范围内（未持久化登记）".to_string());
    }
    let canon = std::fs::canonicalize(raw).map_err(|_| "文件不存在".to_string())?;
    let mut roots: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(dl) = crate::db::get_download_path(pool).await {
        if let Ok(c) = std::fs::canonicalize(&dl) {
            roots.push(c);
        }
    }
    if let Ok(ad) = app.path().app_data_dir() {
        if let Ok(c) = std::fs::canonicalize(&ad) {
            roots.push(c);
        }
    }
    if roots.iter().any(|r| canon.starts_with(r)) {
        Ok(canon.to_string_lossy().to_string())
    } else {
        Err("文件不在应用允许的目录内".to_string())
    }
}

// 分享文件到其他应用（仅 Android）
#[cfg(target_os = "android")]
#[tauri::command]
pub async fn share_file_to_other_app(
    app: AppHandle,
    state: State<'_, DbState>,
    #[allow(non_snake_case)] filePath: String,
) -> Result<(), String> {
    let final_path = resolve_shareable_target(&app, &state.pool, &filePath).await?;

    println!("[Command] 准备分享文件到其他应用: {}", final_path);

    // 必须调用已注册的 MainActivity：ndk_context 的 context 在 tao >= 0.37
    // 下是 Application，对它调用 shareFile 会抛 NoSuchMethodError 并毒化
    // JNIEnv 线程（见 android_fd::call_activity_method 的说明）。
    crate::android_fd::call_activity_method("shareFile", Some(&final_path))?;

    println!("[Command] 分享文件命令已发送到 Android");
    Ok(())
}

// 非 Android 平台的空实现
#[cfg(not(target_os = "android"))]
#[tauri::command]
pub async fn share_file_to_other_app(
    #[allow(non_snake_case)] filePath: String,
) -> Result<(), String> {
    let _ = filePath;
    Err("此功能仅在 Android 上可用".to_string())
}

// 用对应应用打开文件（仅 Android）
#[cfg(target_os = "android")]
#[tauri::command]
pub async fn open_file_in_android(
    app: AppHandle,
    state: State<'_, DbState>,
    #[allow(non_snake_case)] filePath: String,
) -> Result<(), String> {
    // fd:{msg_id} → FdContentProvider URI，与 share_file_to_other_app 对齐
    // （同一白名单校验）；已发送文件的路径存的就是 fd:{msg_id}。
    let final_path = resolve_shareable_target(&app, &state.pool, &filePath).await?;

    println!("[Command] 准备打开文件: {}", final_path);

    // 必须调用已注册的 MainActivity：ndk_context 的 context 在 tao >= 0.37
    // 下是 Application，对它调用 openFile 会抛 NoSuchMethodError 并毒化
    // JNIEnv 线程（见 android_fd::call_activity_method 的说明）。
    crate::android_fd::call_activity_method("openFile", Some(&final_path))?;

    println!("[Command] 打开文件命令已发送到 Android");
    Ok(())
}

#[cfg(not(target_os = "android"))]
#[tauri::command]
pub async fn open_file_in_android(#[allow(non_snake_case)] filePath: String) -> Result<(), String> {
    let _ = filePath;
    Err("此功能仅在 Android 上可用".to_string())
}

/// 获取媒体代理 Token（前端用于构造 /api/media 请求 URL）
#[tauri::command]
pub async fn get_media_token() -> String {
    crate::web_server::get_media_token()
}

// 读取剪贴板中的文件路径（桌面端）
#[cfg(feature = "desktop")]
#[tauri::command]
pub async fn read_clipboard_files() -> Result<Vec<String>, String> {
    println!("[Command] 读取剪贴板文件");

    #[cfg(all(not(target_os = "android"), feature = "clipboard-rs"))]
    {
        use clipboard_rs::common::RustImage;
        // 1. 优先尝试 Wayland (仅 Linux 桌面端)
        #[cfg(all(target_os = "linux", feature = "wl-clipboard-rs"))]
        {
            if let Ok(files) = try_read_wayland_clipboard().await {
                if !files.is_empty() {
                    println!("[Command] ✓ 通过 Wayland 读取到 {} 个文件", files.len());
                    return Ok(files);
                }
            }
        }

        // 2. Fallback: 使用 clipboard-rs
        println!("[Command] 尝试使用 clipboard-rs");
        use clipboard_rs::{Clipboard, ClipboardContext};

        let ctx = ClipboardContext::new().map_err(|e| format!("创建剪贴板上下文失败: {}", e))?;

        // 优先尝试读取本地文件路径
        if let Ok(files) = ctx.get_files() {
            if !files.is_empty() {
                println!(
                    "[Command] ✓ 通过 clipboard-rs 读取到 {} 个文件",
                    files.len()
                );
                return Ok(files);
            }
        }

        // 如果没有文件，尝试读取纯图片(截图)
        if let Ok(img) = ctx.get_image() {
            println!("[Command] 发现剪贴板图片，尝试生成临时文件...");

            let temp_dir = std::env::temp_dir();
            // 生成唯一文件名
            let file_name = format!("screenshot_{}.png", uuid::Uuid::new_v4());
            let temp_path = temp_dir.join(file_name);
            let path_str = temp_path.to_string_lossy().to_string();

            // 借助 clipboard-rs 的 RustImageData 的 save_to_path 写入磁盘
            if img.save_to_path(&path_str).is_ok() {
                println!("[Command] ✓ 图片已保存至临时路径: {}", path_str);
                return Ok(vec![path_str]);
            }
        }

        Ok(vec![])
    }

    #[cfg(not(all(not(target_os = "android"), feature = "clipboard-rs")))]
    {
        Err("剪贴板功能不可用".to_string())
    }
}

// Wayland 剪贴板读取（仅 Linux 桌面端）
#[cfg(all(feature = "desktop", target_os = "linux", feature = "wl-clipboard-rs"))]
async fn try_read_wayland_clipboard() -> Result<Vec<String>, String> {
    use std::io::Read;
    use wl_clipboard_rs::paste::{get_contents, ClipboardType, MimeType, Seat};

    println!("[Command] 尝试通过 Wayland 读取剪贴板");
    // 1. 尝试读取 text/uri-list MIME 类型（文件列表）
    let uri_result = get_contents(
        ClipboardType::Regular,
        Seat::Unspecified,
        MimeType::Specific("text/uri-list"),
    );
    if let Ok((mut pipe, _)) = uri_result {
        let mut contents = String::new();
        if pipe.read_to_string(&mut contents).is_ok() {
            let files: Vec<String> = contents
                .lines()
                .filter(|line| !line.is_empty() && line.starts_with("file://"))
                .map(|line| line.trim_start_matches("file://").to_string()) // 去除 file:// 前缀
                .collect();
            if !files.is_empty() {
                return Ok(files);
            }
        }
    }

    // 2. 尝试读取 image/png 类型（截图）
    let img_result = get_contents(
        ClipboardType::Regular,
        Seat::Unspecified,
        MimeType::Specific("image/png"),
    );
    if let Ok((mut pipe, _)) = img_result {
        let mut buffer = Vec::new();
        if pipe.read_to_end(&mut buffer).is_ok() {
            let temp_dir = std::env::temp_dir();
            let file_name = format!("screenshot_{}.png", uuid::Uuid::new_v4());
            let temp_path = temp_dir.join(file_name);

            if std::fs::write(&temp_path, &buffer).is_ok() {
                println!("[Command] Wayland: 成功读取截图并保存为临时文件");
                return Ok(vec![temp_path.to_string_lossy().to_string()]);
            }
        }
    }

    Err("剪贴板中既没有文件也没有图片".to_string())
}

// Web 端的空实现
#[cfg(not(feature = "desktop"))]
#[tauri::command]
pub async fn read_clipboard_files() -> Result<Vec<String>, String> {
    Err("此功能仅在桌面端可用".to_string())
}

// Web 端的空实现
#[cfg(not(feature = "desktop"))]
pub struct PeerState;

#[cfg(not(feature = "desktop"))]
pub struct AndroidShareState;

#[cfg(not(feature = "desktop"))]
impl AndroidShareState {
    pub fn new() -> Self {
        Self
    }
}

// 批量删除消息
#[tauri::command]
pub async fn delete_messages(
    state: tauri::State<'_, crate::db::DbState>,
    msg_ids: Vec<i64>,
) -> Result<(), String> {
    println!("[Command] 批量删除消息: {:?}", msg_ids);

    // ── 删除前清理关联的资源 ──
    #[cfg(target_os = "android")]
    {
        use crate::android_fd::AndroidFile;
        for &msg_id in &msg_ids {
            // 释放持久化 URI 权限
            if let Ok(Some(uri)) = crate::db::get_uri_by_msg_id(&state.pool, msg_id).await {
                let _ = AndroidFile::release_persistable_uri_permission(&uri);
                let _ = crate::db::remove_persisted_uri(&state.pool, &uri).await;
                println!("[Command] 释放 URI 权限: msg_id={}, uri={}", msg_id, uri);
            }
            // 清理 FD 缓存
            crate::android_fd::remove_cached_fd(msg_id);
        }
    }

    // 分批删除（500/批）：单次 IN 查询参数过多会撞 SQLite 上限报裸错。
    for chunk in msg_ids.chunks(500) {
        crate::db::delete_messages_by_ids(&state.pool, chunk.to_vec()).await?;
    }
    Ok(())
}

#[tauri::command]
pub async fn clear_chat_history(
    state: tauri::State<'_, crate::db::DbState>,
    peer_id: String,
) -> Result<(), String> {
    let my_id = crate::db::get_user_id(&state.pool).await?;
    crate::db::clear_chat_history(&state.pool, &my_id, &peer_id).await
}

#[tauri::command]
pub async fn delete_user_complete(
    state: tauri::State<'_, crate::db::DbState>,
    peer_state: tauri::State<'_, PeerState>, // 必须引入这个来操作内存
    peer_id: String,
) -> Result<(), String> {
    let my_id = crate::db::get_user_id(&state.pool).await?;

    // 0. 关闭并注销该设备的 P2P 会话与跨网络设备记录（表可能不存在，忽略失败）。
    crate::transport::close_session_for(&peer_id);
    let _ = sqlx::query("DELETE FROM p2p_peers WHERE did = ?")
        .bind(&peer_id)
        .execute(&state.pool)
        .await;

    // 1. 删除数据库记录
    crate::db::delete_user_and_history(&state.pool, &my_id, &peer_id).await?;

    // 2. 同步删除内存中的用户状态，否则 apiGetPeers 还会返回它
    peer_state.manager.remove_peer(&peer_id);

    Ok(())
}

// ── 自定义 IP 命令 ──

#[tauri::command]
pub async fn get_custom_peers(
    state: tauri::State<'_, crate::db::DbState>,
) -> Result<Vec<String>, String> {
    Ok(crate::db::get_custom_peers(&state.pool).await)
}

#[tauri::command]
pub async fn add_custom_peer(
    state: tauri::State<'_, crate::db::DbState>,
    peer: String,
) -> Result<(), String> {
    // 后端独立校验（前端校验可被绕过）：非法地址不入库、不发心跳。
    let peer = crate::utils::validate_custom_peer_addr(&peer)?;
    crate::db::add_custom_peer(&state.pool, &peer).await
}

#[tauri::command]
pub async fn remove_custom_peer(
    state: tauri::State<'_, crate::db::DbState>,
    peer: String,
) -> Result<(), String> {
    crate::db::remove_custom_peer(&state.pool, &peer).await
}

#[tauri::command]
pub async fn request_file(
    state: tauri::State<'_, crate::db::DbState>,
    peer_state: State<'_, PeerState>,
    sender_addr: String,
    sender_msg_id: i64,
    sender_id: Option<String>,
) -> Result<(), String> {
    // 地址解析：优先按前端给的发送方 DID（P2P 设备无 LAN 地址时必需）；
    // 否则前端给的发送方地址必须与后端已认证 peer 表中的记录完全一致，
    // 再以该记录的 device_id 过信任门禁（不再直接信任前端地址）。
    let (sender_peer_id, target_addr) = if let Some(sid) = &sender_id {
        if !crate::trust::is_valid_peer_id(sid) {
            return Err("发送方 device_id 格式非法".to_string());
        }
        let known = peer_state.manager.get_peer(sid).is_some()
            || crate::transport::is_connected_global(sid);
        if !known {
            return Err("发送方不在已知设备表中".to_string());
        }
        (
            sid.clone(),
            crate::transport::resolve_addr_for(sid, &sender_addr),
        )
    } else if let Some(did) = crate::transport::bridge_expected_did(&sender_addr) {
        (did, sender_addr.clone())
    } else {
        let sender_peer = peer_state
            .manager
            .get_all_peers()
            .into_iter()
            .find(|p| p.addr == sender_addr && !p.addr.is_empty());
        let Some(sender_peer) = sender_peer else {
            return Err("发送方不在已知设备表中".to_string());
        };
        let addr = crate::transport::resolve_addr_for(&sender_peer.id, &sender_peer.addr);
        (sender_peer.id.clone(), addr)
    };
    if target_addr.is_empty() {
        return Err("发送方无可达地址（P2P 未连接且无 LAN 地址）".to_string());
    }
    if ensure_peer_trusted(&state.pool, &sender_peer_id)
        .await
        .is_err()
    {
        return Err("请先确认对方设备后才能接收文件".to_string());
    }
    println!("[手动下载] 桌面端接收端请求文件: msg_id={}", sender_msg_id);
    let my_id = crate::db::get_user_id(&state.pool).await?;
    let req_msg = serde_json::json!({
        "msg_type": "file_request",
        "sender_msg_id": sender_msg_id,
        "from_id": my_id,
    });
    crate::network::messaging::send_json_via_ws(&target_addr, &req_msg.to_string()).await
}

#[tauri::command]
pub async fn get_notifications_enabled(
    state: tauri::State<'_, crate::db::DbState>,
) -> Result<bool, String> {
    Ok(crate::db::get_notifications_enabled(&state.pool).await)
}

#[tauri::command]
pub async fn set_notifications_enabled(
    state: tauri::State<'_, crate::db::DbState>,
    enabled: bool,
) -> Result<(), String> {
    crate::db::set_notifications_enabled(&state.pool, enabled).await
}

// ── P2P 命令（跨网络直连；设置即时生效） ──

fn p2p_mgr() -> Result<std::sync::Arc<crate::transport::TransportManager>, String> {
    crate::transport::global()
        .cloned()
        .ok_or_else(|| "P2P 服务未就绪".to_string())
}

#[tauri::command]
pub fn get_p2p_settings() -> Result<crate::transport::P2pSettings, String> {
    Ok(p2p_mgr()?.settings())
}

#[tauri::command]
pub async fn update_p2p_settings(
    enabled: bool,
    signaling_url: String,
    stun_urls: String,
    mode: String,
    allow_loopback: bool,
) -> Result<crate::transport::P2pSettings, String> {
    let settings = crate::transport::P2pSettings {
        enabled,
        signaling_url: signaling_url.trim().to_string(),
        stun_urls: stun_urls
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        mode: if mode == "force_p2p" {
            "force_p2p".to_string()
        } else {
            "auto".to_string()
        },
        allow_loopback,
    };
    p2p_mgr()?.update_settings(settings).await
}

#[tauri::command]
pub async fn create_p2p_invite(intended_did: Option<String>) -> Result<String, String> {
    p2p_mgr()?.create_invite(intended_did).await
}

#[tauri::command]
pub async fn import_p2p_invite(invite: String) -> Result<serde_json::Value, String> {
    p2p_mgr()?.import_invite(&invite).await
}

#[tauri::command]
pub async fn connect_p2p_peer(peer_id: String) -> Result<(), String> {
    p2p_mgr()?.connect_peer(&peer_id).await
}

#[tauri::command]
pub async fn disconnect_p2p_peer(peer_id: String) -> Result<(), String> {
    p2p_mgr()?.disconnect_peer(&peer_id).await
}

#[tauri::command]
pub async fn remove_p2p_peer(peer_id: String) -> Result<(), String> {
    p2p_mgr()?.remove_peer(&peer_id).await
}

#[tauri::command]
pub async fn get_p2p_statuses() -> Result<Vec<crate::transport::P2pStatusView>, String> {
    Ok(p2p_mgr()?.list_statuses().await)
}

#[tauri::command]
pub fn request_permission_on_android(app: tauri::AppHandle) -> Result<String, String> {
    #[cfg(target_os = "android")]
    {
        use tauri_plugin_notification::NotificationExt;
        let result = app
            .notification()
            .request_permission()
            .map_err(|e| e.to_string())?;
        return Ok(format!("{:?}", result));
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
        Ok("granted".to_string())
    }
}

/// 将 from_id 字符串哈希为固定的正数 i32（用作通知 ID）
#[allow(dead_code)]
fn get_notification_id(from_id: &str) -> i32 {
    if from_id.is_empty() {
        return 0;
    }
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut hasher = DefaultHasher::new();
    from_id.hash(&mut hasher);
    (hasher.finish() & 0x7FFFFFFF) as i32
}

#[tauri::command]
pub fn show_notification(
    _app: tauri::AppHandle,
    title: String,
    body: String,
    #[allow(unused_variables)] from_id: String,
) {
    // 全平台统一截断+去控制字符（Windows/macOS/Android 分支此前不截断，
    // Linux 分支内部再截断一次无害）。
    let title: String = title
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect();
    let body: String = body.chars().filter(|c| !c.is_control()).take(500).collect();
    #[cfg(any(windows, target_os = "macos", target_os = "android"))]
    {
        // 安全：不再调用 PowerShell（-ExecutionPolicy Bypass 会被 EDR 视为可疑行为，
        // 且字符串拼接存在命令注入面）。统一走 tauri-plugin-notification。
        use tauri_plugin_notification::NotificationExt;
        let app = _app;
        let mut builder = app.notification().builder().title(&title).body(&body);
        if !from_id.is_empty() {
            let notif_id = get_notification_id(&from_id);
            builder = builder.id(notif_id);
        }
        let _ = builder.show();
    }

    #[cfg(target_os = "linux")]
    {
        // Linux 用 notify-send，参数以 argv 方式传入，不经过 shell，无注入面。
        // 标题/正文先截断并去掉控制字符；加 "--" 分隔，防止以 "-" 开头时
        // 被解析成选项。
        let title: String = title
            .chars()
            .filter(|c| !c.is_control())
            .take(200)
            .collect();
        let body: String = body.chars().filter(|c| !c.is_control()).take(500).collect();
        let _ = std::process::Command::new("notify-send")
            .arg("--")
            .arg(&title)
            .arg(&body)
            .spawn();
    }
}

/// 清除某个用户的所有通知（按 from_id）
#[tauri::command]
pub fn clear_notification(_app: tauri::AppHandle, #[allow(unused_variables)] from_id: String) {
    #[cfg(target_os = "android")]
    {
        if from_id.is_empty() {
            return;
        }
        use tauri_plugin_notification::NotificationExt;
        let notif_id = get_notification_id(&from_id);
        let _ = _app.notification().cancel(vec![notif_id]);
    }
    // Windows / macOS / Linux：系统通知栏没有可撤回的句柄，不做处理。
    // 桌面端 tauri-plugin-notification 也不提供 cancel（仅移动端有）。
}

// ═══════════════════════════════════════════════════════════════
// 托盘图标闪烁（桌面端 real，Android 空实现）
// ═══════════════════════════════════════════════════════════════

#[cfg(not(target_os = "android"))]
const ICON_EMPTY: &[u8] = include_bytes!("../icons/icon_empty.png");
#[cfg(not(target_os = "android"))]
const ICON_NORMAL: &[u8] = include_bytes!("../icons/32x32.png");

/// 开始托盘闪烁
#[tauri::command]
pub fn start_tray_flash(
    #[allow(unused_variables)] app: AppHandle,
    #[allow(unused_variables)] state: State<'_, TrayFlashState>,
) {
    #[cfg(not(target_os = "android"))]
    {
        use tauri::image::Image;

        println!("[TrayFlash] start_tray_flash 被调用");
        if state.is_flashing.load(Ordering::Relaxed) {
            println!("[TrayFlash] 已在闪烁中，跳过");
            return;
        }
        state.is_flashing.store(true, Ordering::Relaxed);
        println!("[TrayFlash] 开始闪烁");

        let flashing = state.is_flashing.clone();
        let app = app.clone();

        std::thread::spawn(move || {
            let normal_img = match Image::from_bytes(ICON_NORMAL) {
                Ok(img) => img,
                Err(e) => {
                    eprintln!("[TrayFlash] 无法加载正常图标: {}", e);
                    return;
                }
            };
            let empty_img = match Image::from_bytes(ICON_EMPTY) {
                Ok(img) => img,
                Err(e) => {
                    eprintln!("[TrayFlash] 无法加载空白图标: {}", e);
                    return;
                }
            };

            let mut toggle = false;
            while flashing.load(Ordering::Relaxed) {
                if let Some(tray) = app.tray_by_id("main") {
                    let icon = if toggle { &normal_img } else { &empty_img };
                    let _ = tray.set_icon(Some(icon.clone() as tauri::image::Image));
                } else {
                    eprintln!("[TrayFlash] 找不到托盘 'main'");
                }
                toggle = !toggle;
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
            // 停止闪烁，恢复为正常图标
            println!("[TrayFlash] 停止闪烁，恢复图标");
            if let Some(tray) = app.tray_by_id("main") {
                let _ = tray.set_icon(Some(normal_img as tauri::image::Image));
            }
        });
    }
    #[cfg(target_os = "android")]
    println!("[TrayFlash] Android 无系统托盘，忽略 start_tray_flash");
}

/// 停止托盘闪烁
#[tauri::command]
pub fn stop_tray_flash(#[allow(unused_variables)] state: State<'_, TrayFlashState>) {
    #[cfg(not(target_os = "android"))]
    {
        println!("[TrayFlash] stop_tray_flash 被调用");
        state.is_flashing.store(false, Ordering::Relaxed);
    }
    #[cfg(target_os = "android")]
    println!("[TrayFlash] Android 无系统托盘，忽略 stop_tray_flash");
}
