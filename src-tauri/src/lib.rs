// lib.rs
#[cfg(feature = "desktop")]
pub mod commands;

#[cfg(feature = "desktop")]
use std::sync::OnceLock;
#[cfg(feature = "desktop")]
use tauri::AppHandle;

/// 全局 AppHandle 缓存，供 JNI 回调发射 Tauri 事件
#[cfg(feature = "desktop")]
pub static APP_HANDLE: OnceLock<AppHandle> = OnceLock::new();

pub mod android_fd;
pub mod auth;
pub mod config_file;
pub mod db;
pub mod file_auth;
pub mod file_integrity;
pub mod heartbeat;
pub mod identity;
pub mod models;
pub mod network;
#[cfg(feature = "p2p")]
pub mod p2p;
pub mod pathsafe;
pub mod peers;
#[cfg(feature = "p2p")]
pub mod signaling;
pub mod signaling_proto;
pub mod tls;
pub mod tls_proxy;
#[cfg(feature = "p2p")]
pub mod transport;
#[cfg(not(feature = "p2p"))]
#[path = "transport_disabled.rs"]
pub mod transport;
pub mod trust;
pub mod utils;
pub mod web_server;

/// 设备身份目录。
///
/// 桌面端沿用 `dirs::data_dir()/com.lanchat.next`，保持既有身份不变；
/// 移动端（Android/iOS）没有 HOME / XDG_DATA_HOME 环境变量，`dirs::data_dir()`
/// 会返回 `None`，旧逻辑会退化成相对路径 `./data`，在 Android 上不可写并导致
/// 启动期 panic。移动端改用 Tauri 提供的应用私有数据目录。
#[cfg(feature = "desktop")]
fn identity_data_dir(handle: &AppHandle) -> std::path::PathBuf {
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        use tauri::Manager;
        match handle.path().app_data_dir() {
            Ok(dir) => {
                println!("[Lib] 移动端身份目录: {}", dir.display());
                dir
            }
            Err(e) => {
                eprintln!("[Lib] 无法获取移动端应用数据目录: {}", e);
                crate::config_file::get_default_db_dir()
            }
        }
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        let _ = handle;
        crate::config_file::get_default_db_dir()
    }
}

// 仅在桌面端编译时包含 Tauri 运行函数
#[cfg(feature = "desktop")]
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    use std::sync::Arc;
    use tauri::Manager;

    // 安全：前端从未使用 tauri-plugin-sql / shell，故不注册（能力清单中对应权限也已移除）。
    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_fs::init())
        .plugin(tauri_plugin_dialog::init());

    #[cfg(any(windows, target_os = "macos", target_os = "android"))]
    let builder = builder.plugin(tauri_plugin_notification::init());

    builder
        .invoke_handler(tauri::generate_handler![
            commands::close_android_fd,
            commands::get_my_name,
            commands::get_my_id,
            commands::update_my_name,
            commands::get_peers,
            commands::get_peer_trust,
            commands::confirm_peer_trust,
            commands::send_message,
            commands::get_chat_history,
            commands::get_chat_history_with_offset,
            commands::send_file,
            commands::get_settings,
            commands::update_settings,
            commands::get_language,
            commands::set_language,
            commands::get_theme_list,
            commands::get_theme_css,
            commands::save_current_theme,
            commands::get_current_theme,
            commands::get_default_download_path,
            commands::request_storage_permission,
            commands::open_file_location,
            commands::set_android_shared_files,
            commands::get_android_shared_files,
            commands::clear_android_shared_files,
            commands::send_file_from_fd,
            commands::share_file_to_other_app,
            commands::open_file_in_android,
            commands::get_media_token,
            commands::read_clipboard_files,
            commands::delete_messages,
            commands::clear_chat_history,
            commands::request_file,
            commands::delete_user_complete,
            commands::get_custom_peers,
            commands::add_custom_peer,
            commands::remove_custom_peer,
            commands::show_notification,
            commands::clear_notification,
            commands::get_notifications_enabled,
            commands::set_notifications_enabled,
            commands::get_p2p_settings,
            commands::update_p2p_settings,
            commands::create_p2p_invite,
            commands::import_p2p_invite,
            commands::connect_p2p_peer,
            commands::disconnect_p2p_peer,
            commands::remove_p2p_peer,
            commands::get_p2p_statuses,
            commands::request_permission_on_android,
            commands::start_tray_flash,
            commands::stop_tray_flash,
            commands::open_saf_picker,
        ])
        .setup(|app| {
            let handle = app.handle().clone();
            APP_HANDLE.set(handle.clone()).ok();

            // 启动期的错误必须写进日志再返回，移动端 panic 会被 Tauri 的
            // stop_unwind 转成 abort，logcat 里只剩一条难以定位的 signal。
            let result: Result<(), String> = tauri::async_runtime::block_on(async move {
                println!("[Lib] 正在初始化数据库...");
                let pool = match db::init_db(&handle).await {
                    Ok(pool) => pool,
                    Err(e) => {
                        eprintln!("[Lib] FATAL: 数据库初始化失败: {}", e);
                        return Err(format!("database init failed: {e}"));
                    }
                };
                let my_name = db::get_username(&pool)
                    .await
                    .unwrap_or_else(|_| "Unknown".into());

                let my_id = match db::get_user_id(&pool).await {
                    Ok(id) => id,
                    Err(e) => {
                        eprintln!("[Lib] FATAL: 无法获取或生成用户 ID: {}", e);
                        return Err(format!("user id init failed: {e}"));
                    }
                };

                // 设备身份：Ed25519 私钥 + 自签证书，进程级单例。
                // 移动端必须使用应用私有数据目录（见 identity_data_dir）。
                println!("[Lib] 正在加载设备身份...");
                let identity =
                    match crate::identity::Identity::load_or_create(&identity_data_dir(&handle)) {
                        Ok(id) => std::sync::Arc::new(id),
                        Err(e) => {
                            eprintln!("[Lib] FATAL: 设备身份加载失败: {}", e);
                            return Err(format!("identity load failed: {e}"));
                        }
                    };
                println!("[Lib] 我的设备指纹: {}", identity.display_id());
                // S5：设置进程级身份单例，供 WS 认证帧构造使用。
                let _ = crate::identity::set_global(identity.clone());

                // 读端口：Android 端走数据库，其他平台走配置文件（统一钳制到三端口安全范围）
                #[cfg(target_os = "android")]
                let port: u16 = crate::config_file::sanitize_port(
                    crate::db::get_port(&pool).await.unwrap_or(8888),
                );
                #[cfg(not(target_os = "android"))]
                let port: u16 = crate::config_file::sanitize_port(
                    crate::config_file::get_port_from_config().unwrap_or(8888),
                );
                println!("[Lib] 服务端口: {}", port);

                handle.manage(db::DbState { pool: pool.clone() });
                println!("[Lib] 我的用户名: {}", my_name);
                println!("[Lib] 我的 ID: {}", my_id);

                // 创建全局用户管理器
                let peer_manager = Arc::new(peers::PeerManager::new());

                // 从数据库加载历史用户
                if let Err(e) = peer_manager.load_from_db(&pool).await {
                    eprintln!("[Lib] 加载历史用户失败: {}", e);
                }

                // 将 PeerManager 注册到 Tauri 状态管理
                handle.manage(commands::PeerState {
                    manager: peer_manager.clone(),
                });

                // 注册 Android 分享状态
                handle.manage(commands::AndroidShareState::new());
                handle.manage(commands::TrayFlashState::default());

                let h1 = handle.clone();
                let name1 = my_name.clone();
                let peer_manager_clone = peer_manager.clone();
                let pool_for_discovery = pool.clone();
                let identity_for_listen = identity.clone();
                // S6：心跳端口即 mTLS 入口端口（UI 端口 + 1）。
                let tls_port = port.saturating_add(1);
                tokio::spawn(async move {
                    println!("[Lib] 开启监听线程...");
                    network::discovery::start_listening(
                        identity_for_listen,
                        name1,
                        tls_port,
                        peer_manager_clone,
                        pool_for_discovery,
                        Some(h1),
                    )
                    .await;
                });

                let pool2 = pool.clone();
                let identity_for_announce = identity.clone();
                tokio::spawn(async move {
                    println!("[Lib] 开启广播线程...");
                    network::discovery::start_announcing(identity_for_announce, tls_port, pool2)
                        .await;
                });

                // 启动 HTTP 服务器（用于接收文件和 WebSocket 消息）
                let pool_clone = pool.clone();
                let peer_manager_clone = peer_manager.clone();
                let handle_clone = handle.clone();
                tokio::spawn(async move {
                    println!("[Lib] 启动 HTTP 服务器在端口 {}...", port);
                    web_server::start_server(
                        port,
                        port,
                        pool_clone,
                        peer_manager_clone,
                        identity.clone(),
                        Some(handle_clone),
                    )
                    .await;
                });
                Ok(())
            });
            result.map_err(|e| -> Box<dyn std::error::Error> { e.into() })
        })
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
