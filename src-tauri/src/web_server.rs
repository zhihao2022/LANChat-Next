use axum::extract::ws::{Message, WebSocket};
use axum::{
    body::Body,
    extract::{ConnectInfo, Json, Multipart, Path, Query, Request, State, WebSocketUpgrade},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use futures_util::{SinkExt, StreamExt};
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};
use sqlx::{Pool, Sqlite};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::fs;
use tokio::sync::broadcast;

use crate::auth::{self, WsPeer};
use crate::heartbeat::ReplayCache;
use crate::identity::Identity;
use crate::peers::PeerManager;

// 全局媒体 Token（仅 Android 使用）
static MEDIA_TOKEN: Mutex<String> = Mutex::new(String::new());

#[derive(RustEmbed)]
#[folder = "../src/"]
struct Asset;

#[derive(Serialize)]
struct NameResponse {
    name: String,
}

#[derive(Deserialize)]
struct UpdateNameRequest {
    name: String,
}

#[derive(Serialize)]
struct ErrorResponse {
    error: String,
}

#[derive(Deserialize)]
struct SendMessageRequest {
    peer_id: String,
    peer_addr: String,
    content: String,
}

#[derive(Deserialize)]
struct PeerIdRequest {
    peer_id: String,
}

// Web 服务器的状态
#[derive(Clone)]
pub struct AppState {
    pub pool: Pool<Sqlite>,
    pub peer_manager: Arc<PeerManager>,
    pub media_token: String,
    pub ws_broadcast: broadcast::Sender<String>,
    /// S5：本机 UI 会话令牌。仅本机回环请求由 `GET /` 下发 Cookie。
    pub session_token: String,
    /// S5：是否允许局域网 Web UI 访问（需显式开启 + 口令）。
    pub lan_web_enabled: bool,
    /// S5：WS 认证帧的重放缓存。
    pub ws_nonces: Arc<ReplayCache>,
    /// 进程内随机密钥：mTLS 代理与对等面之间以此签名 DID 头。
    /// 只接受签名头（裸头拒绝），使 keep-alive 伪造与直连内部端口
    /// 伪造都无法进入对等面。每次启动重新生成，不落盘。
    pub internal_did_key: [u8; 32],
    /// 设备身份（供 WS 首包签名）。
    pub identity: Arc<Identity>,
    /// 传输管理（LAN 优先 / P2P 兜底）。
    pub transport: Arc<crate::transport::TransportManager>,
    /// S6：true 表示此 AppState 服务于经 mTLS 的对等端口，
    /// 只允许 peer_router 的路由，且 WS 必须走签名认证。
    pub peer_mode: bool,
    #[cfg(feature = "desktop")]
    pub app_handle: Option<tauri::AppHandle>,
}

pub async fn start_server(
    port: u16,
    _udp_port: u16,
    pool: Pool<Sqlite>,
    peer_manager: Arc<PeerManager>,
    identity: Arc<Identity>,
    #[cfg(feature = "desktop")] app_handle: Option<tauri::AppHandle>,
) {
    let media_token = uuid::Uuid::new_v4().to_string();
    // 安全：媒体 token 不打印到任何日志（stdout/logcat 可被本地进程读取）。

    // 将 token 存入全局，供 Tauri command 读取（仅 Android）
    #[cfg(target_os = "android")]
    {
        let mut guard = MEDIA_TOKEN.lock().unwrap();
        *guard = media_token.clone();
    }

    let (ws_broadcast, _) = broadcast::channel::<String>(128);

    // S5：会话令牌每次启动重新生成；局域网 Web UI 访问必须显式开启。
    let session_token = auth::generate_session_token();
    let lan_web_enabled = std::env::var("LANCHAT_WEB_ACCESS")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if lan_web_enabled {
        eprintln!(
            "[Web Server] ⚠ 局域网 Web UI 访问已开启：须用访问口令登录（LANCHAT_WEB_PASSWORD）"
        );
    }

    // S8：启动清理上次异常退出遗留的 *.downloading 半成品。
    // 桌面端与 Web 端都经过 start_server，因此这里一处即可覆盖两个入口，
    // 无需改动 lib.rs / main.rs / server_main.rs。
    let startup_dir = get_download_dir(&pool).await;
    let stale = crate::file_integrity::cleanup_downloading_files(&startup_dir).await;
    if stale > 0 {
        println!("[S8] 启动清理完成：删除 {} 个 *.downloading 残留", stale);
    }

    // Android fd: 记录的 FD 只存在于进程内存，重启后必然失效：
    // 把遗留的 fd: 在途记录置失败终态，避免永久 pending + 补发永远未命中。
    let fd_stale = sqlx::query(
        "UPDATE messages SET file_status = 'invalid', status = 'failed' \
         WHERE file_path LIKE 'fd:%' AND file_status IN ('pending', 'uploading', 'offering')",
    )
    .execute(&pool)
    .await
    .map(|r| r.rows_affected())
    .unwrap_or(0);
    if fd_stale > 0 {
        println!(
            "[S8] 启动清理完成：{} 条重启后失效的 fd: 记录已标记失败",
            fd_stale
        );
    }

    // 进程内 DID 签名密钥：每次启动随机生成，不落盘、不出进程。
    let internal_did_key: [u8; 32] = {
        use rand::RngCore;
        let mut k = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut k);
        k
    };

    // P2P 传输管理：mTLS acceptor 与内部对等地址在此就绪后构造，
    // 全局注册供 commands/messaging 等无 AppState 的路径使用。
    let internal_port_early = port.saturating_add(2);
    let acceptor_early = {
        let cfg = match crate::tls::make_server_config(&identity) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("[Web Server] 构造 mTLS 配置失败: {}", e);
                return;
            }
        };
        tokio_rustls::TlsAcceptor::from(Arc::new(cfg))
    };
    let emit_ws = ws_broadcast.clone();
    #[cfg(feature = "desktop")]
    let emit_app = app_handle.clone();
    let emit: Arc<dyn Fn(serde_json::Value) + Send + Sync> = Arc::new(move |v| {
        #[cfg(feature = "desktop")]
        if let Some(h) = &emit_app {
            use tauri::Emitter as _;
            let _ = h.emit("p2p-status-changed", v.clone());
        }
        let _ = emit_ws.send(v.to_string());
    });
    let transport = Arc::new(crate::transport::TransportManager::new(
        identity.clone(),
        pool.clone(),
        peer_manager.clone(),
        crate::transport::TransportContext {
            internal_did_key,
            tls_acceptor: acceptor_early.clone(),
            upstream: format!("127.0.0.1:{}", internal_port_early),
            emit,
        },
    ));
    let _ = crate::transport::set_global(transport.clone());

    let state = Arc::new(AppState {
        pool,
        peer_manager,
        media_token,
        ws_broadcast,
        session_token,
        lan_web_enabled,
        ws_nonces: Arc::new(ReplayCache::new()),
        internal_did_key,
        identity: identity.clone(),
        transport: transport.clone(),
        peer_mode: false,
        #[cfg(feature = "desktop")]
        app_handle,
    });

    // ── 路由分层 ─────────────────────────────────────────────
    // 公开面：静态资源由 `GET /` 下发会话 Cookie（仅回环）；媒体端点自带
    // 独立 token；登录端点用于显式开启的局域网 Web 访问。
    let public_router = Router::new()
        .route("/", get(serve_index))
        .route("/*path", get(serve_assets))
        .route("/api/media", get(serve_media_http))
        .route("/api/login", post(login_http));

    // UI 面（本机控制面）：必须回环 + 有效会话 Cookie。
    let ui_router = Router::new()
        .route("/api/get_my_name", get(get_name_http))
        .route("/api/get_my_id", get(get_id_http))
        .route("/api/update_my_name", post(update_name_http))
        .route("/api/get_settings", get(get_settings_http))
        .route("/api/update_settings", post(update_settings_http))
        .route("/api/get_language", get(get_language_http))
        .route("/api/set_language", post(set_language_http))
        .route("/api/get_custom_peers", get(get_custom_peers_http))
        .route("/api/add_custom_peer", post(add_custom_peer_http))
        .route("/api/remove_custom_peer", post(remove_custom_peer_http))
        .route("/api/get_peers", get(get_peers_http))
        .route("/api/send_message", post(send_message_http))
        .route("/api/chat_history/:peer_id", get(get_chat_history_http))
        .route("/api/accept_file/:file_id", post(accept_file_http))
        .route("/api/download/:file_id", get(download_file_http))
        .route("/api/create_upload_record", post(create_upload_record_http))
        .route("/api/update_upload_status", post(update_upload_status_http))
        .route("/api/mark_upload_complete", post(mark_upload_complete_http))
        .route("/api/delete_upload_record", post(delete_upload_record_http))
        .route("/api/clear_chat_history", post(clear_chat_history_http))
        .route("/api/delete_user", post(delete_user_http))
        .route("/api/delete_messages", post(delete_messages_http))
        .route("/api/get_theme_list", get(get_theme_list_http))
        .route("/api/get_theme_css/:theme_name", get(get_theme_css_http))
        .route("/api/save_current_theme", post(save_current_theme_http))
        .route("/api/get_current_theme", get(get_current_theme_http))
        .route("/api/offer_file", post(offer_file_http))
        .route("/api/request_file", post(request_file_http))
        .route("/api/peer_trust", post(peer_trust_http))
        .route("/api/confirm_peer", post(confirm_peer_http))
        .route("/api/p2p_settings", get(get_p2p_settings_http))
        .route("/api/p2p_settings", post(update_p2p_settings_http))
        .route("/api/p2p_statuses", get(get_p2p_statuses_http))
        .route("/api/p2p_create_invite", post(create_p2p_invite_http))
        .route("/api/p2p_import_invite", post(import_p2p_invite_http))
        .route("/api/p2p_connect", post(p2p_connect_http))
        .route("/api/p2p_disconnect", post(p2p_disconnect_http))
        .route("/api/p2p_remove", post(p2p_remove_http))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            ui_auth_middleware,
        ));

    // 对等面：需要 0.0.0.0 监听，供对端上传文件 / WS 消息。
    // 认证由 WS 首帧签名与（S6 的）mTLS 承担，这里不再套 UI 会话校验。
    let peer_router = Router::new()
        .route("/api/upload", post(upload_file_http))
        .route("/api/auto_download", get(auto_download_http))
        .route("/api/start_send", post(start_send_http))
        .route("/ws", get(websocket_handler));

    // S6：控制面与对等面物理分层。
    //  - UI 面：只绑 127.0.0.1:<port>，浏览器/Tauri 直接访问。
    //  - 对等面：只绑 127.0.0.1:<port+2>，外部不可直达。
    //  - mTLS 代理：绑 0.0.0.0:<port+1>，完成证书 + pin 校验后转发到内部端口。
    //  UDP 心跳广播的端口是 <port+1>（由三个入口传入），因此 peer_addr 中的
    //  端口恰好就是 mTLS 入口端口。
    let ui_app = Router::new()
        .merge(public_router)
        .merge(ui_router)
        .layer(axum::extract::DefaultBodyLimit::disable())
        .with_state(state.clone())
        .into_make_service_with_connect_info::<SocketAddr>();

    let peer_state = Arc::new(AppState {
        peer_mode: true,
        ..(*state).clone()
    });
    let peer_app = Router::new()
        .merge(peer_router)
        // 对等面请求体上限：单个上传分块 50MiB + multipart 开销，取 64MiB。
        // 此前完全禁用限制，任意 mTLS 连接可发数 GB body 耗尽内存。
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024 * 1024))
        .with_state(peer_state)
        .into_make_service_with_connect_info::<SocketAddr>();

    let ui_listener = match tokio::net::TcpListener::bind(format!("127.0.0.1:{}", port)).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[Web Server] 无法绑定 UI 端口 {}: {}", port, e);
            return;
        }
    };
    let internal_port = port.saturating_add(2);
    let peer_listener =
        match tokio::net::TcpListener::bind(format!("127.0.0.1:{}", internal_port)).await {
            Ok(l) => l,
            Err(e) => {
                eprintln!("[Web Server] 无法绑定内部对等端口 {}: {}", internal_port, e);
                return;
            }
        };

    let tls_port = port.saturating_add(1);
    // acceptor 复用启动期为 P2P 构造的那一份（同一 ServerConfig）。
    let acceptor = acceptor_early;

    println!(
        "[Web Server] UI 127.0.0.1:{} | mTLS 0.0.0.0:{} | 内部对等 127.0.0.1:{}",
        port, tls_port, internal_port
    );

    let ui_service = axum::serve(ui_listener, ui_app);
    let peer_service = axum::serve(peer_listener, peer_app);
    let tls_bind = format!("0.0.0.0:{}", tls_port);
    let tls_upstream = format!("127.0.0.1:{}", internal_port);
    let proxy = crate::tls_proxy::run(&tls_bind, &tls_upstream, acceptor, state.internal_did_key);

    // P2P 传输层初始化（建表/设置/信令/保活），不阻塞服务启动路径失败面。
    {
        let t = transport.clone();
        tokio::spawn(async move { t.init().await });
    }

    let (ui_res, peer_res, proxy_res) = tokio::join!(ui_service, peer_service, proxy);
    if let Err(e) = ui_res {
        eprintln!("[Web Server] UI 服务异常退出: {}", e);
    }
    if let Err(e) = peer_res {
        eprintln!("[Web Server] 内部对等服务异常退出: {}", e);
    }
    if let Err(e) = proxy_res {
        eprintln!("[Web Server] mTLS 代理异常退出: {}", e);
    }
}

/// UI 面 Host 白名单（防 DNS 重绑定）：回环部署时 Host 必须是本机名/回环
/// 地址（含 Tauri WebView 的 tauri.localhost）。显式开启 LAN Web 时放行
/// 任意 Host，远程访问另由口令登录门禁把关。
fn host_name_allowed(host: &str, lan_web_enabled: bool) -> bool {
    if lan_web_enabled {
        return true;
    }
    let name = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else {
        host.split(':').next().unwrap_or(host)
    };
    matches!(
        name,
        "127.0.0.1" | "127.0.0.2" | "localhost" | "::1" | "tauri.localhost"
    )
}

fn request_host_allowed(headers: &HeaderMap, lan_web_enabled: bool) -> bool {
    match headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
        Some(h) => host_name_allowed(h, lan_web_enabled),
        None => false,
    }
}

/// 登录失败限速（防远程口令在线猜测）：同一 IP 60 秒内失败 ≥10 次拒绝。
static LOGIN_FAILURES: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, (u32, std::time::Instant)>>,
> = std::sync::OnceLock::new();

fn login_failures_map(
) -> &'static std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, (u32, std::time::Instant)>>
{
    LOGIN_FAILURES.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn login_rate_limited(ip: std::net::IpAddr) -> bool {
    let Ok(map) = login_failures_map().lock() else {
        return false;
    };
    let now = std::time::Instant::now();
    match map.get(&ip) {
        Some((count, since)) if now.duration_since(*since) < std::time::Duration::from_secs(60) => {
            *count >= 10
        }
        _ => false,
    }
}

fn record_login_failure(ip: std::net::IpAddr) {
    if let Ok(mut map) = login_failures_map().lock() {
        let now = std::time::Instant::now();
        let entry = map.entry(ip).or_insert((0, now));
        if now.duration_since(entry.1) >= std::time::Duration::from_secs(60) {
            *entry = (0, now);
        }
        entry.0 += 1;
    }
}

fn clear_login_failures(ip: std::net::IpAddr) {
    if let Ok(mut map) = login_failures_map().lock() {
        map.remove(&ip);
    }
}

/// 判定一个 UI 面请求是否授权。拆成纯函数便于回归测试。
///
/// 规则：本机回环 或 显式开启的 LAN Web 访问 时，要求会话 Cookie 与
/// 进程令牌恒定时间比对通过；其余情况一律拒绝。
fn is_ui_authorized(
    ip: std::net::IpAddr,
    lan_web_enabled: bool,
    cookie_token: &str,
    session_token: &str,
) -> bool {
    if ip.is_loopback() || lan_web_enabled {
        auth::constant_time_eq(cookie_token, session_token)
    } else {
        false
    }
}

/// S5 UI 面 middleware：仅回环地址 + 有效会话 Cookie 可访问。
///
/// Cookie 由 `GET /` 在回环访问时下发（`HttpOnly; SameSite=Strict`），
/// 跨站页面既读不到、也不会在跨站请求里带上它，从而同时防住 CSRF。
async fn ui_auth_middleware(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    request: Request,
    next: Next,
) -> Response {
    let token = headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|cookies| {
            cookies.split(';').find_map(|part| {
                let part = part.trim();
                part.strip_prefix(auth::SESSION_COOKIE)
                    .and_then(|rest| rest.strip_prefix('='))
            })
        })
        .unwrap_or("");

    let authorized = is_ui_authorized(
        addr.ip(),
        state.lan_web_enabled,
        token,
        &state.session_token,
    ) && request_host_allowed(&headers, state.lan_web_enabled);

    if !authorized {
        return (
            StatusCode::FORBIDDEN,
            "拒绝访问：本机 UI 接口仅允许本机访问（或显式开启局域网访问并登录）",
        )
            .into_response();
    }
    next.run(request).await
}

/// 判定登录口令是否通过。拆成纯函数便于回归测试。
///
/// 规则：本机回环无需口令；远程须显式开启 LAN 访问（调用方保证）且
/// 配置了非空口令并恒定时间比对通过。
fn is_password_authorized(
    ip: std::net::IpAddr,
    expected_password: &str,
    supplied_password: &str,
) -> bool {
    if ip.is_loopback() {
        return true;
    }
    !expected_password.is_empty() && auth::constant_time_eq(supplied_password, expected_password)
}

/// 显式开启 LAN Web 访问时的登录端点：口令正确则下发会话 Cookie。
async fn login_http(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<serde_json::Value>,
) -> Response {
    // 本机回环不需要登录；远程必须已显式开启且口令匹配。
    if !addr.ip().is_loopback() && !state.lan_web_enabled {
        return StatusCode::FORBIDDEN.into_response();
    }
    if !request_host_allowed(&headers, state.lan_web_enabled) {
        return StatusCode::FORBIDDEN.into_response();
    }
    // 远程登录限速：失败过多直接 429，不再校验口令（防在线猜测）。
    if !addr.ip().is_loopback() && login_rate_limited(addr.ip()) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let expected = std::env::var("LANCHAT_WEB_PASSWORD").unwrap_or_default();
    let supplied = payload
        .get("password")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if is_password_authorized(addr.ip(), &expected, supplied) {
        // 本机回环直接放行；远程须显式开启 LAN 访问且口令匹配。
        clear_login_failures(addr.ip());
    } else if expected.is_empty() {
        // 未配置口令：远程无法登录（本机回环已在上一步放行）。
        return StatusCode::FORBIDDEN.into_response();
    } else {
        // 配置了口令但口令不匹配（仅远程可达此分支）。
        record_login_failure(addr.ip());
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let mut resp = StatusCode::OK.into_response();
    set_session_cookie(resp.headers_mut(), &state.session_token);
    resp
}

fn set_session_cookie(headers: &mut HeaderMap, token: &str) {
    let value = format!(
        "{}={}; Path=/; HttpOnly; SameSite=Strict",
        auth::SESSION_COOKIE,
        token
    );
    if let Ok(v) = HeaderValue::from_str(&value) {
        headers.insert(header::SET_COOKIE, v);
    }
}

async fn get_name_http(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    println!("[Web Server] 收到获取用户名请求");

    match crate::db::get_username(&state.pool).await {
        Ok(name) => Json(NameResponse { name }).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("读取用户名失败: {}", e),
            }),
        )
            .into_response(),
    }
}

async fn get_id_http(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    println!("[Web Server] 收到获取用户 ID 请求");

    match crate::db::get_user_id(&state.pool).await {
        Ok(id) => Json(serde_json::json!({ "id": id })).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("读取用户 ID 失败: {}", e),
            }),
        )
            .into_response(),
    }
}

async fn get_settings_http(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    println!("[Web Server] 收到获取设置请求");

    let download_path = crate::db::get_download_path(&state.pool)
        .await
        .unwrap_or_else(|_| {
            std::env::temp_dir()
                .join("lanchat_downloads")
                .to_str()
                .unwrap()
                .to_string()
        });

    let port = crate::config_file::get_port_from_config()
        .map(|p| p.to_string())
        .unwrap_or_else(|| "8888".to_string());

    let cfg = crate::config_file::read_config();
    let db_path = cfg
        .db_path
        .unwrap_or_else(crate::config_file::get_default_db_path);

    let auto_download = crate::db::get_auto_download(&state.pool).await;

    Json(serde_json::json!({
        "download_path": download_path,
        "port": port,
        "db_path": db_path,
        "auto_download": auto_download,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct UpdateSettingsRequest {
    download_path: Option<String>,
    port: Option<String>,
    db_path: Option<String>,
    auto_download: Option<bool>,
}

async fn update_settings_http(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<UpdateSettingsRequest>,
) -> impl IntoResponse {
    println!("[Web Server] 收到更新设置请求");

    if let Some(ref path) = payload.download_path {
        if let Err(e) = crate::db::update_download_path(&state.pool, path.clone()).await {
            return (StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e })).into_response();
        }
    }
    if let Some(ref p) = payload.port {
        let port_num: u16 = match p.parse() {
            Ok(n) if n > 0 => n,
            _ => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ErrorResponse {
                        error: "invalid port".to_string(),
                    }),
                )
                    .into_response();
            }
        };
        if let Err(e) = crate::config_file::save_port_to_config(port_num) {
            return (StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e })).into_response();
        }
    }
    if let Some(path) = payload.db_path {
        if !cfg!(target_os = "android") {
            let mut cfg = crate::config_file::read_config();
            if path.is_empty() {
                cfg.db_path = None;
            } else {
                cfg.db_path = Some(path);
            }
            if let Err(e) = crate::config_file::write_config(&cfg) {
                return (StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e })).into_response();
            }
        }
    }
    if let Some(enabled) = payload.auto_download {
        let _ = crate::db::set_auto_download(&state.pool, enabled).await;
    }

    Json(serde_json::json!({ "success": true })).into_response()
}

async fn get_language_http() -> impl IntoResponse {
    Json(serde_json::json!({
        "lang": crate::config_file::get_lang_from_config().unwrap_or_else(|| "auto".to_string())
    }))
}

#[derive(Deserialize)]
struct SetLanguageRequest {
    lang: String,
}

async fn set_language_http(Json(payload): Json<SetLanguageRequest>) -> impl IntoResponse {
    match crate::config_file::save_lang_to_config(&payload.lang) {
        Ok(()) => Json(serde_json::json!({ "success": true })).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct CustomPeerRequest {
    peer: String,
}

async fn get_custom_peers_http(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let peers = crate::db::get_custom_peers(&state.pool).await;
    Json(serde_json::json!({ "peers": peers })).into_response()
}

async fn add_custom_peer_http(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<CustomPeerRequest>,
) -> impl IntoResponse {
    println!("[Web Server] 添加自定义 IP: {}", payload.peer);
    // 后端独立校验地址格式（前端校验可被绕过）；非法地址不入库、不发送心跳。
    let peer = match crate::utils::validate_custom_peer_addr(&payload.peer) {
        Ok(p) => p,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e })).into_response();
        }
    };
    if let Err(e) = crate::db::add_custom_peer(&state.pool, &peer).await {
        return (StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e })).into_response();
    }
    Json(serde_json::json!({ "success": true })).into_response()
}

async fn remove_custom_peer_http(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<CustomPeerRequest>,
) -> impl IntoResponse {
    println!("[Web Server] 删除自定义 IP: {}", payload.peer);
    if let Err(e) = crate::db::remove_custom_peer(&state.pool, &payload.peer).await {
        return (StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e })).into_response();
    }
    Json(serde_json::json!({ "success": true })).into_response()
}

// ── 对端信任确认（UI 面，文件传输门禁的前置）──
#[derive(Deserialize)]
struct PeerTrustRequest {
    peer_id: String,
}

/// 设备指纹分组展示形式（每 4 字符一组），供用户在两台设备间比对确认。
fn short_fingerprint(did: &str) -> String {
    crate::trust::display_fingerprint(did)
}

/// 查询某对端的信任状态与指纹（前端确认弹窗用）。
async fn peer_trust_http(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<PeerTrustRequest>,
) -> impl IntoResponse {
    match crate::trust::get(&state.pool, &payload.peer_id).await {
        Ok(Some(rec)) => Json(serde_json::json!({
            "success": true,
            "state": rec.trust_state.as_str(),
            "device_id": rec.peer_id,
            "short_fingerprint": short_fingerprint(&rec.peer_id),
            "display_name": rec.display_name,
        }))
        .into_response(),
        Ok(None) => Json(serde_json::json!({
            "success": false,
            "state": "unknown",
            "error": "未找到该设备的身份记录"
        }))
        .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse { error: e }),
        )
            .into_response(),
    }
}

/// 用户在前端比对指纹后确认信任（tofu/revoked → trusted）。
async fn confirm_peer_http(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<PeerTrustRequest>,
) -> impl IntoResponse {
    if !crate::trust::is_valid_peer_id(&payload.peer_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "device_id 格式非法".to_string(),
            }),
        )
            .into_response();
    }
    match crate::trust::mark_trusted(&state.pool, &payload.peer_id).await {
        Ok(()) => Json(serde_json::json!({"success": true})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e })).into_response(),
    }
}

#[derive(Deserialize)]
struct P2pSettingsRequest {
    enabled: bool,
    signaling_url: String,
    /// 逗号分隔的 STUN 地址（空字符串表示无）。
    #[serde(default)]
    stun_urls: String,
    #[serde(default = "default_p2p_mode")]
    mode: String,
    #[serde(default)]
    allow_loopback: bool,
}

fn default_p2p_mode() -> String {
    "auto".to_string()
}

#[derive(Deserialize)]
struct P2pInviteRequest {
    #[serde(default)]
    intended_did: Option<String>,
}

#[derive(Deserialize)]
struct P2pImportRequest {
    invite: String,
}

async fn get_p2p_settings_http(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.transport.settings()).into_response()
}

async fn update_p2p_settings_http(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<P2pSettingsRequest>,
) -> impl IntoResponse {
    let settings = crate::transport::P2pSettings {
        enabled: payload.enabled,
        signaling_url: payload.signaling_url.trim().to_string(),
        stun_urls: payload
            .stun_urls
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        mode: if payload.mode == "force_p2p" {
            "force_p2p".to_string()
        } else {
            "auto".to_string()
        },
        allow_loopback: payload.allow_loopback,
    };
    match state.transport.update_settings(settings).await {
        Ok(s) => Json(s).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e })).into_response(),
    }
}

async fn get_p2p_statuses_http(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.transport.list_statuses().await).into_response()
}

async fn create_p2p_invite_http(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<P2pInviteRequest>,
) -> impl IntoResponse {
    match state.transport.create_invite(payload.intended_did).await {
        Ok(invite) => Json(serde_json::json!({"invite": invite})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e })).into_response(),
    }
}

async fn import_p2p_invite_http(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<P2pImportRequest>,
) -> impl IntoResponse {
    match state.transport.import_invite(&payload.invite).await {
        Ok(info) => Json(info).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e })).into_response(),
    }
}

async fn p2p_connect_http(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<PeerIdRequest>,
) -> impl IntoResponse {
    // connect 为异步发起：立即返回已受理，会话结果经状态轮询可见。
    match state.transport.connect_peer(&payload.peer_id).await {
        Ok(()) => Json(serde_json::json!({"success": true})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e })).into_response(),
    }
}

async fn p2p_disconnect_http(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<PeerIdRequest>,
) -> impl IntoResponse {
    match state.transport.disconnect_peer(&payload.peer_id).await {
        Ok(()) => Json(serde_json::json!({"success": true})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e })).into_response(),
    }
}

async fn p2p_remove_http(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<PeerIdRequest>,
) -> impl IntoResponse {
    match state.transport.remove_peer(&payload.peer_id).await {
        Ok(()) => Json(serde_json::json!({"success": true})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e })).into_response(),
    }
}

/// 文件传输信任门禁（UI 面发起 offer/request 时用）：只有 Trusted 放行。
async fn peer_is_trusted_for_file(pool: &Pool<Sqlite>, peer_id: &str) -> bool {
    matches!(
        crate::trust::get(pool, peer_id).await,
        Ok(Some(rec)) if rec.trust_state.allows_file_transfer()
    )
}

/// 解析对等目标地址：优先按 peer_id 从后端 peer 表取唯一可信地址；
/// 无 peer_id 时要求前端给的地址必须与某已知 peer 的地址完全一致。
/// 返回 (地址, 对端 device_id)。
fn resolve_peer_target(
    state: &AppState,
    peer_id: Option<&str>,
    supplied_addr: &str,
) -> Option<(String, String)> {
    let peers = state.peer_manager.get_all_peers();
    if let Some(pid) = peer_id {
        if let Some(p) = peers.iter().find(|p| p.id == pid) {
            // LAN 优先、P2P 桥兜底（transport 解析；桥地址不落入 peer 记录）。
            let resolved = state.transport.effective_addr(pid, &p.addr);
            if resolved.is_empty() {
                return None;
            }
            return Some((resolved, p.id.clone()));
        }
        // peer 不在内存表但有已连通 P2P 会话（导入后保活）时以桥地址解析。
        if let Some(bridge) = state.transport.bridge_addr_for(pid) {
            return Some((bridge, pid.to_string()));
        }
        return None;
    }
    // 无 peer_id 的旧路径：空地址不得匹配（防任意 addr="" peer 被误命中）。
    if supplied_addr.is_empty() {
        return None;
    }
    let p = peers
        .iter()
        .find(|p| !p.addr.is_empty() && p.addr == supplied_addr)?;
    Some((p.addr.clone(), p.id.clone()))
}

// ── 自动下载状态 ──
// 对等面：必须带代理签名的 DID 头，否则 403（此前无任何身份校验，
// 任意结构合法证书持有者可读取本机设置）。
async fn auto_download_http(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if crate::file_auth::did_from_headers(&headers, &state.internal_did_key).is_none() {
        return (
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "缺少可信设备身份（请经 mTLS 访问）".to_string(),
            }),
        )
            .into_response();
    }
    let enabled = crate::db::get_auto_download(&state.pool).await;
    Json(serde_json::json!({"enabled": enabled})).into_response()
}

// ── 本端前端发送 file_offer（POST /api/offer_file） ──
#[derive(Deserialize)]
struct OfferFileRequest {
    peer_addr: String,
    /// 目标对端 DID（新前端必带）；后端据此从 peer 表取可信地址，
    /// 前端给的 peer_addr 仅作无 peer_id 时的兼容校验。
    #[serde(default)]
    peer_id: Option<String>,
    file_name: String,
    file_size: u64,
    sender_msg_id: i64,
}

async fn offer_file_http(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<OfferFileRequest>,
) -> impl IntoResponse {
    // 地址解析：只认后端 peer 表（防前端过期/被篡改地址把 offer 发往任意主机）。
    let (target_addr, target_peer_id) =
        match resolve_peer_target(&state, payload.peer_id.as_deref(), &payload.peer_addr) {
            Some(v) => v,
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ErrorResponse {
                        error: "目标设备不在已知设备表中".to_string(),
                    }),
                )
                    .into_response();
            }
        };
    // 文件门禁：接收方须为用户已确认的 Trusted，否则拒绝发起。
    if !peer_is_trusted_for_file(&state.pool, &target_peer_id).await {
        return (
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "请先在对话中确认对方设备后才能发送文件".to_string(),
            }),
        )
            .into_response();
    }
    println!(
        "[Web Server] file_offer: {} -> {}",
        payload.file_name, target_addr
    );
    let my_id = crate::db::get_user_id(&state.pool)
        .await
        .unwrap_or_default();
    let my_name = crate::db::get_username(&state.pool)
        .await
        .unwrap_or_default();
    let offer = serde_json::json!({
        "msg_type": "file_offer",
        "from_id": my_id,
        "from_name": my_name,
        "file_name": payload.file_name,
        "file_size": payload.file_size,
        "sender_msg_id": payload.sender_msg_id,
    });
    match crate::network::messaging::send_json_via_ws(&target_addr, &offer.to_string()).await {
        Ok(_) => Json(serde_json::json!({"success": true})).into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({
                "error": format!("发送 file_offer 失败: {}", e)
            })),
        )
            .into_response(),
    }
}

// ── 对方请求开始发送文件（POST /api/start_send） ──
// S7：删除 receiver_addr 入参，目标地址一律取自已认证 peer 记录。
#[derive(Deserialize)]
struct StartSendRequest {
    sender_msg_id: i64,
}

async fn start_send_http(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<StartSendRequest>,
) -> impl IntoResponse {
    // S7：从 mTLS 代理注入的签名头取对端 DID；缺失或签名无效 → 403。
    let did = match crate::file_auth::did_from_headers(&headers, &state.internal_did_key) {
        Some(d) => d,
        None => {
            eprintln!("[S7] /api/start_send 拒绝：缺少可信设备身份头");
            return (
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "缺少可信设备身份（请经 mTLS 访问）".to_string(),
                }),
            )
                .into_response();
        }
    };

    // S7：信任表 + 可信来源地址 + 速率限制 + 幂等。
    let trusted_ip = match crate::file_auth::authorize(
        &state.pool,
        &did,
        payload.sender_msg_id,
        &state.peer_manager,
    )
    .await
    {
        Ok(ip) => ip,
        Err(e) => {
            eprintln!("[S7] /api/start_send 拒绝 did={}: {}", did, e.as_str());
            return (
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: e.as_str().to_string(),
                }),
            )
                .into_response();
        }
    };

    // 用已认证 DID 反查可信来源地址（唯一合法地址来源）；P2P-only 设备
    // 无 LAN 地址时经 transport 解析桥地址，仍不出本机可信记录之外。
    let receiver_addr = {
        let fallback = state
            .peer_manager
            .get_all_peers()
            .iter()
            .find(|p| p.id == did)
            .map(|p| p.addr.clone())
            .unwrap_or_default();
        let resolved = state.transport.effective_addr(&did, &fallback);
        if resolved.is_empty() {
            return (
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "对端不在已知设备表中".to_string(),
                }),
            )
                .into_response();
        }
        resolved
    };

    println!(
        "[手动下载] HTTP请求开始发送文件: msg_id={}, 已认证接收端={} ({})",
        payload.sender_msg_id, did, trusted_ip
    );

    // S7：查询文件时额外校验 receiver_id == 已认证 DID。
    // 攻击者枚举他人 sender_msg_id 会因 receiver_id 不匹配而 403。
    match crate::db::get_sender_file_by_msg_id_for_peer(&state.pool, payload.sender_msg_id, &did)
        .await
    {
        Ok((file_path, file_name, file_size)) => {
            if file_path.is_empty() || !std::path::Path::new(&file_path).exists() {
                if file_path.is_empty() {
                    // Web 端：文件在浏览器中 → 通知浏览器开始上传
                    let start_evt = serde_json::json!({
                        "msg_type": "start_upload",
                        "sender_msg_id": payload.sender_msg_id,
                        "file_name": file_name,
                        "file_size": file_size,
                        "receiver_addr": receiver_addr,
                    });
                    let _ = state.ws_broadcast.send(start_evt.to_string());
                    #[cfg(feature = "desktop")]
                    if let Some(ref app) = state.app_handle {
                        use tauri::Emitter;
                        let _ = app.emit("new-message", start_evt);
                    }
                    // 通知发送端前端显示上传中
                    let upload_notice = serde_json::json!({
                        "msg_type": "file_status_update",
                        "sender_msg_id": payload.sender_msg_id,
                        "file_status": "uploading",
                    });
                    let _ = state.ws_broadcast.send(upload_notice.to_string());
                    #[cfg(feature = "desktop")]
                    if let Some(ref app) = state.app_handle {
                        use tauri::Emitter;
                        let _ = app.emit("new-message", upload_notice);
                    }
                    return (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "success": true, "status": "notifying_browser"
                        })),
                    )
                        .into_response();
                }
                // 文件丢失 → 通知接收端
                let notice = serde_json::json!({
                    "msg_type": "file_not_found",
                    "sender_msg_id": payload.sender_msg_id,
                });
                let _ = crate::network::messaging::send_json_via_ws(
                    &receiver_addr,
                    &notice.to_string(),
                )
                .await;
                return (
                    StatusCode::NOT_FOUND,
                    Json(serde_json::json!({
                        "error": "文件不存在",
                        "not_found": true,
                    })),
                )
                    .into_response();
            }

            // 文件存在，开始上传
            let file = match tokio::fs::File::open(&file_path).await {
                Ok(f) => f,
                Err(e) => {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(serde_json::json!({
                            "error": format!("打开文件失败: {}", e)
                        })),
                    )
                        .into_response();
                }
            };

            // 通知发送端前端显示上传中
            let upload_notice = serde_json::json!({
                "msg_type": "file_status_update",
                "sender_msg_id": payload.sender_msg_id,
                "file_status": "uploading",
            });
            let _ = state.ws_broadcast.send(upload_notice.to_string());
            #[cfg(feature = "desktop")]
            if let Some(ref app) = state.app_handle {
                use tauri::Emitter;
                let _ = app.emit("new-message", upload_notice);
            }

            // 调用同步的上传函数
            let _ = state.pool.clone();
            let pool = state.pool.clone();
            let receiver_addr = receiver_addr.clone();
            let fname = file_name.clone();
            let fsize = file_size as usize;
            let fpath = file_path.clone();

            let sm_id = payload.sender_msg_id;
            let ws_tx = state.ws_broadcast.clone();
            #[cfg(feature = "desktop")]
            let app_clone = state.app_handle.clone();
            tokio::spawn(async move {
                let upload_res = upload_to_receiver(
                    &pool,
                    &receiver_addr,
                    &fname,
                    fsize,
                    &fpath,
                    file,
                    sm_id,
                    #[cfg(feature = "desktop")]
                    app_clone.clone(),
                )
                .await;
                let final_status = match &upload_res {
                    Ok(()) => "sent",
                    Err(e) => {
                        eprintln!("[手动下载] 上传失败: {}", e);
                        "invalid"
                    }
                };
                // 上传完成 → 更新发送端 DB 状态
                let _ = crate::db::update_file_status_by_id(&pool, sm_id, final_status).await;
                // 通知发送端前端更新 UI
                let update = serde_json::json!({
                    "msg_type": "file_status_update",
                    "sender_msg_id": sm_id,
                    "file_status": final_status,
                });
                let _ = ws_tx.send(update.to_string());
                #[cfg(feature = "desktop")]
                if let Some(ref app_ref) = app_clone {
                    use tauri::Emitter;
                    let _ = app_ref.emit("new-message", update);
                }
            });

            (
                StatusCode::OK,
                Json(serde_json::json!({"success": true, "status": "sending"})),
            )
                .into_response()
        }
        Err(e) => (
            // S7：文件不属于该已认证接收者（枚举他人 msg_id）→ 403。
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": format!("无权限访问该文件记录: {}", e),
            })),
        )
            .into_response(),
    }
}

// 非 Tauri 环境下的文件上传（web 端用）
// 参数由上传上下文累积而来，抽取结构体收益不大；保留平铺签名。
#[allow(clippy::too_many_arguments)]
async fn upload_to_receiver(
    _pool: &sqlx::Pool<sqlx::Sqlite>,
    _receiver_addr: &str,
    _file_name: &str,
    _file_size: usize,
    _file_path: &str,
    file: tokio::fs::File,
    _sender_msg_id: i64,
    #[cfg(feature = "desktop")] _app: Option<tauri::AppHandle>,
) -> Result<(), String> {
    // 获取自己的 ID
    let my_id = crate::db::get_user_id(_pool).await.unwrap_or_default();

    let file_size = _file_size;
    let file_name = _file_name.to_string();
    let peer_addr = _receiver_addr.to_string();

    // 分块上传到接收端。固定 50MB：必须小于接收端请求体上限（64MiB），
    // 否则大分块会被限流层截断（连接中途关闭 → 发送失败）。
    let chunk_size = 50 * 1024 * 1024;
    let total_chunks = std::cmp::max(1, file_size.div_ceil(chunk_size));

    let mut reader = tokio::io::BufReader::new(file);
    let mut offset: usize = 0;
    let start_time = std::time::Instant::now();
    // S6：mTLS HTTPS（不再明文 HTTP）
    let client = match crate::tls::https_client_for(&peer_addr) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[File] mTLS 客户端创建失败: {}", e);
            return Err(e);
        }
    };
    let upload_url = crate::tls::https_url(&peer_addr, "/api/upload");

    // S8：先流式算出整个文件的 SHA-256（64 KiB 缓冲，RSS 有界），供接收端
    // 在最后一块做完整性校验；随后 seek 回开头开始上传。
    let sha256_hex = {
        use sha2::Digest;
        let mut hasher = sha2::Sha256::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = match tokio::io::AsyncReadExt::read(&mut reader, &mut buf).await {
                Ok(0) => break,
                Ok(n) => n,
                // 预扫描读错必须报错（此前吞错后按 EOF 继续，会把截断内容当完整文件发出）
                Err(e) => return Err(format!("预扫描读取文件失败: {e}")),
            };
            hasher.update(&buf[..n]);
        }
        // seek 失败（不可 seek 的管道型 fd）必须中止：从 EOF 处续读只会发出空内容
        if let Err(e) =
            tokio::io::AsyncSeekExt::seek(&mut reader, std::io::SeekFrom::Start(0)).await
        {
            return Err(format!("定位文件失败（来源不可 seek）: {e}"));
        }
        data_encoding::HEXLOWER.encode(&hasher.finalize())
    };

    // S8：resume 探测。服务端若已有 `.downloading` 残留会回报 received，
    // 客户端 seek 到该偏移重发，避免从头重传。探测失败按 0 处理（全新上传）。
    let probe_form = reqwest::multipart::Form::new()
        .text("peer_id", my_id.clone())
        .text("file_name", file_name.clone())
        .text("file_size", file_size.to_string())
        .text("chunk_index", "0")
        .text("chunk_total", total_chunks.to_string())
        .text("sender_msg_id", _sender_msg_id.to_string())
        .text("resume", "true");
    eprintln!("[S8] resume 探测发送中…");
    if let Ok(resp) = client.post(&upload_url).multipart(probe_form).send().await {
        eprintln!("[S8] resume 探测响应: HTTP {}", resp.status());
        if let Ok(body) = resp.json::<serde_json::Value>().await {
            let received = body.get("received").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            if received > 0 && received < file_size {
                offset = received;
                if let Err(e) = tokio::io::AsyncSeekExt::seek(
                    &mut reader,
                    std::io::SeekFrom::Start(received as u64),
                )
                .await
                {
                    return Err(format!("断点续传定位失败: {e}"));
                }
                println!("[S8] 断点续传: 从 {} 字节处继续", received);
            }
        }
    }

    eprintln!("[S8] resume 探测完成, offset={}", offset);

    // 空文件：单块零字节 + 空文件 SHA-256（接收端按声明收尾建空文件）。
    // 此前循环入口 offset>=file_size 直接退出、什么都不发却由调用方标已发送。
    if file_size == 0 {
        use sha2::Digest as _;
        let empty_sha = data_encoding::HEXLOWER.encode(&sha2::Sha256::new().finalize());
        let form = reqwest::multipart::Form::new()
            .text("peer_id", my_id.clone())
            .text("file_name", file_name.clone())
            .text("file_size", "0")
            .text("chunk_index", "0")
            .text("chunk_total", "1")
            .text("sender_msg_id", _sender_msg_id.to_string())
            .text("sha256", empty_sha)
            .text("resume", "true")
            .text("offset", "0")
            .part(
                "chunk",
                reqwest::multipart::Part::bytes(Vec::<u8>::new())
                    .mime_str("application/octet-stream")
                    .map_err(|e| format!("设置 MIME 类型失败: {e}"))?,
            );
        let resp = client
            .post(&upload_url)
            .multipart(form)
            .send()
            .await
            .map_err(|e| format!("空文件发送失败: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("空文件发送被拒: HTTP {}", resp.status()));
        }
        println!("[WebServer] ✓ 空文件已发送: {}", file_name);
        return Ok(());
    }

    let mut retries = 0usize;
    let mut server_complete = false;
    'upload: loop {
        if offset >= file_size {
            break;
        }
        let chunk_start = offset;
        let chunk_index = chunk_start / chunk_size;
        let mut buf = vec![0u8; chunk_size];
        let mut bytes_read = 0usize;
        while bytes_read < chunk_size {
            let n = match tokio::io::AsyncReadExt::read(&mut reader, &mut buf[bytes_read..]).await {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) => break,
            };
            if n == 0 {
                break;
            }
            bytes_read += n;
        }
        if bytes_read == 0 {
            break;
        }
        buf.truncate(bytes_read);
        eprintln!(
            "[S8] 分块 {} 读取完成 {} 字节, 开始发送",
            chunk_index, bytes_read
        );

        let speed_mb_s = if chunk_start > 0 {
            let elapsed = start_time.elapsed().as_secs_f64();
            if elapsed > 0.0 {
                (offset as f64 / (1024.0 * 1024.0)) / elapsed
            } else {
                0.0
            }
        } else {
            0.0
        };

        let form = reqwest::multipart::Form::new()
            .text("peer_id", my_id.clone())
            .text("file_name", file_name.clone())
            .text("file_size", file_size.to_string())
            .text("chunk_index", chunk_index.to_string())
            .text("chunk_total", total_chunks.to_string())
            .text("sender_msg_id", _sender_msg_id.to_string())
            .text("speed_mb_s", format!("{:.1}", speed_mb_s))
            .text("sha256", sha256_hex.clone())
            .text("resume", "true")
            .text("offset", chunk_start.to_string())
            .part(
                "chunk",
                reqwest::multipart::Part::bytes(buf.clone())
                    .mime_str("application/octet-stream")
                    .unwrap(),
            );

        let sent = match client.post(&upload_url).multipart(form).send().await {
            Ok(resp) if resp.status().is_success() => {
                println!(
                    "[WebServer] ✓ 分块 {}/{}",
                    chunk_index.saturating_add(1),
                    total_chunks
                );
                // 用服务端回报的 received 为准，兼容重试与偏移修正。
                match resp.json::<serde_json::Value>().await {
                    Ok(body) => {
                        let confirmed = body
                            .get("received")
                            .and_then(|v| v.as_u64())
                            .unwrap_or((chunk_start + bytes_read) as u64)
                            as usize;
                        if confirmed >= file_size {
                            offset = file_size;
                        } else if confirmed > chunk_start {
                            offset = confirmed;
                        } else {
                            offset = chunk_start + bytes_read;
                        }
                    }
                    Err(_) => offset = chunk_start + bytes_read,
                }
                if let Err(e) = tokio::io::AsyncSeekExt::seek(
                    &mut reader,
                    std::io::SeekFrom::Start(offset as u64),
                )
                .await
                {
                    return Err(format!("分块后定位失败: {e}"));
                }
                true
            }
            Ok(resp) => {
                eprintln!(
                    "[S8] 分块 {} 被拒: HTTP {}",
                    chunk_index.saturating_add(1),
                    resp.status()
                );
                // 409 时读取服务端正确偏移；其他错误直接重试。
                if resp.status() == reqwest::StatusCode::CONFLICT {
                    if let Ok(body) = resp.json::<serde_json::Value>().await {
                        if let Some(received) = body.get("received").and_then(|v| v.as_u64()) {
                            let received = received as usize;
                            if received >= file_size {
                                offset = file_size;
                                server_complete = true; // 服务端已确认完整，失败分支据此直接退出（替代 retries=MAX 溢出技巧）
                            } else if received > chunk_start {
                                offset = received;
                            }
                        }
                    }
                }
                false
            }
            Err(e) => {
                eprintln!(
                    "[S8] 分块 {} 发送失败: {:?}",
                    chunk_index.saturating_add(1),
                    e
                );
                false
            }
        };

        if sent {
            retries = 0;
        } else {
            if server_complete {
                break 'upload;
            }
            retries += 1;
            if retries > 5 {
                eprintln!("[S8] 上传重试次数耗尽，放弃: {}", file_name);
                break 'upload;
            }
            // 重新探测服务端已有字节数，seek 后从该偏移重发。
            let probe = reqwest::multipart::Form::new()
                .text("peer_id", my_id.clone())
                .text("file_name", file_name.clone())
                .text("file_size", file_size.to_string())
                .text("chunk_index", "0")
                .text("chunk_total", total_chunks.to_string())
                .text("sender_msg_id", _sender_msg_id.to_string())
                .text("resume", "true");
            if let Ok(resp) = client.post(&upload_url).multipart(probe).send().await {
                if let Ok(body) = resp.json::<serde_json::Value>().await {
                    if let Some(received) = body.get("received").and_then(|v| v.as_u64()) {
                        let received = received as usize;
                        if received >= file_size {
                            // 服务端已收全：同步 offset 到声明大小，否则下方
                            // offset==file_size 不变量会把这次已完成上传误判失败
                            offset = file_size;
                            break 'upload;
                        }
                        if received > offset {
                            offset = received;
                        }
                    }
                }
            }
            if let Err(e) =
                tokio::io::AsyncSeekExt::seek(&mut reader, std::io::SeekFrom::Start(offset as u64))
                    .await
            {
                return Err(format!("重试定位失败: {e}"));
            }
            continue 'upload;
        }

        // 发送进度到发送端前端
        let elapsed = start_time.elapsed().as_secs_f64();
        if elapsed > 0.0 {
            #[cfg(feature = "desktop")]
            if let Some(ref app_ref) = _app {
                use tauri::Emitter;
                let speed = offset as f64 / (1024.0 * 1024.0) / elapsed;
                let _ = app_ref.emit(
                    "upload_progress",
                    serde_json::json!({
                        "file_name": _file_name,
                        "speed_mb_s": speed,
                        "sender_msg_id": _sender_msg_id,
                    }),
                );
            }
        }
    }

    if offset != file_size {
        return Err(format!(
            "上传未完成: 已发送 {offset} / 声明 {file_size} 字节（重试耗尽或提前 EOF）"
        ));
    }

    println!("[WebServer] ✓ 文件上传完成: {}", file_name);
    Ok(())
}

// ── 接收端通过本地服务器发送 file_request（POST /api/request_file） ──
#[derive(Deserialize)]
struct RequestFilePayload {
    sender_addr: String,
    sender_msg_id: i64,
    /// 发送方对端 DID（新前端必带）；后端据此解析可信地址并过信任门禁。
    #[serde(default)]
    sender_id: Option<String>,
}

async fn request_file_http(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<RequestFilePayload>,
) -> impl IntoResponse {
    // 地址解析与文件门禁：发送方须为已知 peer 且已被用户确认 Trusted。
    let (target_addr, sender_peer_id) =
        match resolve_peer_target(&state, payload.sender_id.as_deref(), &payload.sender_addr) {
            Some(v) => v,
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ErrorResponse {
                        error: "发送方不在已知设备表中".to_string(),
                    }),
                )
                    .into_response();
            }
        };
    if !peer_is_trusted_for_file(&state.pool, &sender_peer_id).await {
        return (
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "请先在对话中确认对方设备后才能接收文件".to_string(),
            }),
        )
            .into_response();
    }
    println!(
        "[手动下载] 接收端请求文件: msg_id={}, 发送端地址={}",
        payload.sender_msg_id, target_addr
    );

    let my_id = crate::db::get_user_id(&state.pool)
        .await
        .unwrap_or_default();

    let req_msg = serde_json::json!({
        "msg_type": "file_request",
        "sender_msg_id": payload.sender_msg_id,
        "from_id": my_id,
    });

    match crate::network::messaging::send_json_via_ws(&target_addr, &req_msg.to_string()).await {
        Ok(_) => Json(serde_json::json!({"success": true})).into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({
                "error": format!("发送 file_request 失败: {}", e)
            })),
        )
            .into_response(),
    }
}

async fn update_name_http(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<UpdateNameRequest>,
) -> impl IntoResponse {
    println!("[Web Server] 收到改名请求: {}", payload.name);

    // 使用数据库的更新函数（包含验证逻辑）
    match crate::db::update_username(&state.pool, payload.name.clone()).await {
        Ok(_) => {
            // 数据库更新后，定时广播线程会自动使用新名称
            println!("[Web Server] 用户名已更新，广播线程将使用新名称");

            Json(NameResponse { name: payload.name }).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e })).into_response(),
    }
}

async fn get_peers_http(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    // 不打印日志,避免刷屏
    let peers = state.peer_manager.get_all_peers();
    Json(peers).into_response()
}

async fn serve_index(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    let mut resp = serve_assets(axum::extract::Path("index.html".to_string()))
        .await
        .into_response();
    // 仅回环访问自动下发会话 Cookie；远程访问必须走 /api/login。
    // Host 白名单防 DNS 重绑定：恶意域名解析到回环时不下发 Cookie。
    if addr.ip().is_loopback() && request_host_allowed(&headers, state.lan_web_enabled) {
        set_session_cookie(resp.headers_mut(), &state.session_token);
    }
    resp
}

async fn serve_assets(axum::extract::Path(path): axum::extract::Path<String>) -> impl IntoResponse {
    match Asset::get(&path) {
        Some(content) => {
            let mime = mime_guess::from_path(&path).first_or_octet_stream();
            Response::builder()
                .header(header::CONTENT_TYPE, mime.as_ref())
                .body(Body::from(content.data))
                .unwrap()
        }
        None => Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::from("404"))
            .unwrap(),
    }
}

async fn send_message_http(
    State(state): State<Arc<AppState>>,
    Json(mut payload): Json<SendMessageRequest>,
) -> impl IntoResponse {
    println!("[Web Server] 收到发送消息请求");

    // 获取自己的信息
    let my_id = match crate::db::get_user_id(&state.pool).await {
        Ok(id) => id,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse { error: e }),
            )
                .into_response();
        }
    };

    let my_name = match crate::db::get_username(&state.pool).await {
        Ok(name) => name,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse { error: e }),
            )
                .into_response();
        }
    };

    // 检查用户状态的同时，执行后端 IP 二次校验
    let peers = state.peer_manager.get_all_peers();
    let mut is_online = false;

    if let Some(p) = peers.iter().find(|p| p.id == payload.peer_id) {
        if !p.is_offline {
            is_online = true;
            // 后端地址二次校验：LAN 优先，无健康 LAN 时走 P2P 桥。
            let resolved = state.transport.effective_addr(&payload.peer_id, &p.addr);
            if resolved != payload.peer_addr {
                payload.peer_addr = resolved;
            }
        }
    }
    if !is_online && state.transport.is_connected(&payload.peer_id) {
        is_online = true;
        payload.peer_addr = state
            .transport
            .effective_addr(&payload.peer_id, &payload.peer_addr);
    }

    if is_online {
        // 用户在线，尝试发送（这也是一种网络探测）
        match crate::network::messaging::send_text_message(
            &payload.peer_addr,
            my_id,
            my_name,
            payload.content.clone(),
        )
        .await
        {
            Ok(_) => {
                // 发送成功，保存到数据库(标记为已发送)
                if let Err(e) = crate::db::save_text_message_with_status(
                    &state.pool,
                    payload.peer_id,
                    payload.content,
                    "sent".to_string(),
                )
                .await
                {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(ErrorResponse { error: e }),
                    )
                        .into_response();
                }
            }
            Err(e) => {
                // 发送失败（探测到实际已离线或网络故障，比如 IP 刚变但心跳还没发）
                eprintln!(
                    "[Web Server] 发送失败(网络探测): {}. 消息将转入挂起队列。",
                    e
                );

                // 1. 立即更新 Web Server 内存中的状态，标记为离线
                state.peer_manager.force_mark_offline(&payload.peer_id);

                // 2. 保存为挂起状态 (pending)
                if let Err(db_e) = crate::db::save_text_message_with_status(
                    &state.pool,
                    payload.peer_id.clone(),
                    payload.content,
                    "pending".to_string(),
                )
                .await
                {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(ErrorResponse { error: db_e }),
                    )
                        .into_response();
                }
            }
        }
    } else {
        // 用户本来就在离线记录中，直接保存为挂起状态
        println!(
            "[Web Server] 用户 {} 离线，消息保存为挂起状态",
            payload.peer_id
        );
        if let Err(e) = crate::db::save_text_message_with_status(
            &state.pool,
            payload.peer_id,
            payload.content,
            "pending".to_string(),
        )
        .await
        {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse { error: e }),
            )
                .into_response();
        }
    }

    Json(serde_json::json!({ "success": true })).into_response()
}

async fn get_chat_history_http(
    State(state): State<Arc<AppState>>,
    Path(peer_id): Path<String>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> impl IntoResponse {
    // 从查询参数获取 limit 和 offset
    let limit = params
        .get("limit")
        .and_then(|s| s.parse::<i32>().ok())
        .unwrap_or(10);

    let offset = params
        .get("offset")
        .and_then(|s| s.parse::<i32>().ok())
        .unwrap_or(0);

    match crate::network::messaging::get_chat_history_with_offset(
        &state.pool,
        &peer_id,
        limit,
        offset,
    )
    .await
    {
        Ok(messages) => Json(serde_json::json!({ "messages": messages })).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse { error: e }),
        )
            .into_response(),
    }
}

/// 校验浏览器 WS 升级请求的 `Origin` 是否与 `Host` 同源。拆成纯函数便于测试。
///
/// 无 `Origin`（原生客户端）由 [`websocket_handler`] 直接放行，靠首帧认证帧鉴权；
/// 这里只处理带 `Origin` 的情况：要求 scheme 后的 host:port 与 `Host` 完全一致。
fn ws_origin_allowed(origin: &str, host: &str) -> bool {
    let origin_host = origin
        .split("://")
        .nth(1)
        .unwrap_or("")
        .split('/')
        .next()
        .unwrap_or("");
    !origin_host.is_empty() && origin_host == host
}

// WebSocket 处理器
async fn websocket_handler(
    ws: WebSocketUpgrade,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
) -> axum::response::Response {
    // S5：跨站浏览器的 WS 升级请求会带 Origin。要求它与 Host 一致，
    // 防止 evil.example 打开本地 WS 订阅广播（信息泄露）。
    // 原生客户端（tokio-tungstenite）不带 Origin，不做此限制，靠首包认证。
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        let host = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !ws_origin_allowed(origin, host) {
            return StatusCode::FORBIDDEN.into_response();
        }
    }
    // S6：对等面经 mTLS 代理后源地址是 127.0.0.1，不能只看 IP。
    let is_local = !state.peer_mode && addr.ip().is_loopback();
    // 经 mTLS 代理的连接带有签名 DID 头；据此判定「对等连接」并与首帧
    // 认证身份做通道绑定（防认证帧跨端重放）；无签名头、非本机 UI 的
    // 连接按未认证对端处理。
    let proxy_did = crate::file_auth::did_from_headers(&headers, &state.internal_did_key);
    ws.on_upgrade(move |socket| handle_websocket(socket, state, is_local, proxy_did))
}

// 处理 WebSocket 连接
async fn handle_websocket(
    socket: WebSocket,
    state: Arc<AppState>,
    is_local: bool,
    proxy_did: Option<String>,
) {
    let (mut sender, mut receiver) = socket.split();

    println!("[WebSocket] 新的 WebSocket 连接 (本机 UI: {})", is_local);

    // S5：对等端的首帧必须是签名认证帧；本机 UI 只订阅、不发帧。
    // 未认证的对等端不能发送任何业务消息。
    let mut peer_identity: Option<WsPeer> = None;

    // 广播订阅门禁（此前任何连接建立即订阅，未认证即可被动接收全部消息）：
    // - 经代理的对等连接：永不订阅 UI 广播（对端不需要本机 UI 事件，
    //   订阅即跨会话信息泄露）；
    // - 本机 UI 直连：订阅广播（原有行为）；
    // - 其余（直连内部端口的非本机连接）：不订阅，按对等端要求首帧认证。
    let forward_handle = if is_local && proxy_did.is_none() {
        let mut broadcast_rx: broadcast::Receiver<String> = state.ws_broadcast.subscribe();
        Some(tokio::spawn(async move {
            loop {
                match broadcast_rx.recv().await {
                    Ok(msg) => {
                        if sender.send(Message::Text(msg)).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => {
                        // Lagged（滞后）或 Closed（不会发生）：继续接收
                        continue;
                    }
                }
            }
        }))
    } else {
        None
    };

    // 接收消息
    while let Some(msg) = receiver.next().await {
        match msg {
            Ok(Message::Text(text)) => {
                // S5：解析后先处理认证帧，再放行业务消息。
                let val = match serde_json::from_str::<serde_json::Value>(&text) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("[WebSocket] 非法 JSON 帧已丢弃: {}", e);
                        continue;
                    }
                };

                if peer_identity.is_none() && auth::is_ws_auth_frame(&val) {
                    // 首个认证帧：校验签名 / TOFU / 重放。
                    match auth::verify_ws_auth(
                        &val,
                        &state.pool,
                        &state.ws_nonces,
                        crate::heartbeat::now_secs(),
                    )
                    .await
                    {
                        Ok(peer) => {
                            // 通道绑定：经 mTLS 代理的连接，认证帧身份必须
                            // 与证书派生的签名 DID 一致。否则攻击者可在
                            // 120 秒窗口内把截获的他人认证帧重放到本端
                            // （nonce 缓存是本进程的，必然未见过该 nonce）。
                            if let Some(expected_did) = &proxy_did {
                                if peer.device_id != *expected_did {
                                    eprintln!(
                                        "[WebSocket] 认证帧身份与 mTLS 证书不一致 —— 关闭连接"
                                    );
                                    break;
                                }
                            }
                            println!("[WebSocket] 对端身份认证通过: {}", peer.device_id);
                            peer_identity = Some(peer);
                            continue; // 认证帧本身不转发
                        }
                        Err(e) => {
                            eprintln!("[WebSocket] 对端认证失败: {} —— 关闭连接", e);
                            break;
                        }
                    }
                }

                if peer_identity.is_none() && !is_local {
                    // 非本机客户端在认证前不得发送任何业务消息。
                    eprintln!("[WebSocket] 未认证对端发送业务帧 —— 关闭连接");
                    break;
                }

                if let Some(ref peer) = peer_identity {
                    let mut val = val;
                    auth::bind_identity(&mut val, peer);
                    // 显示名同样不信任对端自述：按已认证 DID 从 peer 表反查
                    // 已知名称覆盖，查不到则用 DID 前 8 位占位。
                    if let Some(obj) = val.as_object_mut() {
                        let safe_name = state
                            .peer_manager
                            .get_peer(&peer.device_id)
                            .map(|p| p.name.clone())
                            .filter(|n| !n.is_empty())
                            .unwrap_or_else(|| peer.device_id.chars().take(8).collect::<String>());
                        obj.insert("from_name".to_string(), serde_json::json!(safe_name));
                    }
                    let stream_id = val
                        .get("stream_id")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    let stream_final = val
                        .get("stream_final")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true);
                    let msg_type = val
                        .get("msg_type")
                        .and_then(|v| v.as_str())
                        .unwrap_or("text")
                        .to_string();

                    if let Some(ref sid) = stream_id {
                        // ── 流式消息 ──
                        // 构建广播消息（保留原字段，统一注入 is_streaming）
                        let mut broadcast_val = val.clone();
                        if let Some(obj) = broadcast_val.as_object_mut() {
                            obj.insert(
                                "is_streaming".to_string(),
                                serde_json::json!(!stream_final),
                            );
                            obj.remove("stream_final");
                        }
                        let broadcast_msg = broadcast_val.to_string();

                        // 流式消息不存 DB（除了 text 类型的 stream_final）
                        if stream_final && msg_type == "text" {
                            if let Ok(message) = serde_json::from_value::<
                                crate::network::messaging::TextMessage,
                            >(val.clone())
                            {
                                match save_message_to_db(&state.pool, &message).await {
                                    Ok(msg_id) => {
                                        // 安全：不把消息正文打进日志，仅记长度与 id。
                                        println!(
                                            "[WebSocket] 流式完成: len={} (id={})",
                                            message.content.chars().count(),
                                            msg_id
                                        );
                                        // 重新广播（带 id）
                                        let mut final_val = val.clone();
                                        if let Some(obj) = final_val.as_object_mut() {
                                            obj.insert("id".to_string(), serde_json::json!(msg_id));
                                            obj.insert(
                                                "is_streaming".to_string(),
                                                serde_json::json!(false),
                                            );
                                            obj.remove("stream_final");
                                        }
                                        let final_msg = final_val.to_string();
                                        let _ = state.ws_broadcast.send(final_msg);
                                        #[cfg(feature = "desktop")]
                                        if let Some(ref app) = state.app_handle {
                                            use tauri::Emitter;
                                            let _ = app.emit("new-message", final_val);
                                        }
                                    }
                                    Err(e) => {
                                        eprintln!("[WebSocket] 保存流式最终消息失败: {}", e)
                                    }
                                }
                            }
                        } else {
                            // 非 final 或非 text 类型：直接广播
                            println!("[WebSocket] 流式块 ({}, stream={})", msg_type, sid);
                            let _ = state.ws_broadcast.send(broadcast_msg.clone());
                            #[cfg(feature = "desktop")]
                            if let Some(ref app) = state.app_handle {
                                use tauri::Emitter;
                                if let Ok(v) =
                                    serde_json::from_str::<serde_json::Value>(&broadcast_msg)
                                {
                                    let _ = app.emit("new-message", v);
                                }
                            }
                        }
                    } else if msg_type == "file_offer" {
                        // ── 收到文件邀请 ──
                        let file_name = crate::utils::decode_display_name(
                            val.get("file_name")
                                .and_then(|v| v.as_str())
                                .unwrap_or("unknown"),
                        );
                        let file_name = file_name.as_str();
                        let file_size = val.get("file_size").and_then(|v| v.as_u64()).unwrap_or(0);
                        let from_id = val.get("from_id").and_then(|v| v.as_str()).unwrap_or("");
                        let sender_msg_id = val
                            .get("sender_msg_id")
                            .and_then(|v| v.as_i64())
                            .unwrap_or(0);
                        let from_name = val
                            .get("from_name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();

                        // 文件门禁：自动接受仅对用户已确认的 Trusted 发送方生效；
                        // TOFU 发送方走 offered 待确认分支，用户确认设备后才可接收。
                        let sender_trusted = matches!(
                            crate::trust::get(&state.pool, from_id).await,
                            Ok(Some(rec)) if rec.trust_state.allows_file_transfer()
                        );
                        let auto_dl =
                            sender_trusted && crate::db::get_auto_download(&state.pool).await;
                        if auto_dl {
                            // 自动下载开启 → 通知发送端开始上传
                            let accept = serde_json::json!({
                                "msg_type": "file_accept",
                                "sender_msg_id": sender_msg_id,
                            });
                            // 需要知道对方的地址来回复，用 from_id 查找 peer（P2P 桥兜底）
                            let peer_fallback = state
                                .peer_manager
                                .get_all_peers()
                                .iter()
                                .find(|p| p.id == from_id)
                                .map(|p| p.addr.clone())
                                .unwrap_or_default();
                            let peer_addr = state.transport.effective_addr(from_id, &peer_fallback);
                            if !peer_addr.is_empty() {
                                let addr = peer_addr;
                                let _ = crate::network::messaging::send_json_via_ws(
                                    &addr,
                                    &accept.to_string(),
                                )
                                .await;
                            }
                        } else {
                            // 自动下载关闭 → 创建 offered 记录并通知前端
                            let timestamp = crate::heartbeat::now_secs();
                            if let Ok(msg_id) = crate::db::create_offered_file_record(
                                &state.pool,
                                from_id,
                                file_name,
                                file_size,
                                &sender_msg_id.to_string(),
                                timestamp,
                            )
                            .await
                            {
                                let broadcast_msg = serde_json::json!({
                                    "id": msg_id,
                                    "from_id": from_id,
                                    "from_name": from_name,
                                    "content": file_name,
                                    "msg_type": "file",
                                    "file_status": "offered",
                                    "file_size": file_size,
                                    "sender_msg_id": sender_msg_id,
                                    "timestamp": timestamp,
                                });
                                let _ = state.ws_broadcast.send(broadcast_msg.to_string());
                                #[cfg(feature = "desktop")]
                                if let Some(ref app) = state.app_handle {
                                    use tauri::Emitter;
                                    let _ = app.emit("new-message", broadcast_msg);
                                }
                            }
                        }
                    } else if msg_type == "file_accept" {
                        // ── 对方确认接受（auto_download=ON），开始上传 ──
                        let sender_msg_id = val
                            .get("sender_msg_id")
                            .and_then(|v| v.as_i64())
                            .unwrap_or(0);
                        eprintln!(
                            "[WebSocket] 收到 file_accept for msg_id={}, 开始上传",
                            sender_msg_id
                        );
                        // 记录归属绑定：只有记录接收方等于已认证 DID 时才允许
                        // 状态迁移（此前任意已认证对端可篡改任意记录状态）。
                        let accept_from_id =
                            val.get("from_id").and_then(|v| v.as_str()).unwrap_or("");
                        let owned = !accept_from_id.is_empty()
                            && crate::db::get_sender_file_by_msg_id_for_peer(
                                &state.pool,
                                sender_msg_id,
                                accept_from_id,
                            )
                            .await
                            .is_ok();
                        if owned {
                            let _ = crate::db::update_file_status_by_id(
                                &state.pool,
                                sender_msg_id,
                                "uploading",
                            )
                            .await;
                        } else {
                            eprintln!("[S7] WS file_accept 拒绝：记录不属于已认证对端");
                        }
                    } else if msg_type == "file_request" {
                        // ── 对方请求开始发送文件（手动下载） ──
                        let sender_msg_id = val
                            .get("sender_msg_id")
                            .and_then(|v| v.as_i64())
                            .unwrap_or(0);
                        let from_id = val.get("from_id").and_then(|v| v.as_str()).unwrap_or("");
                        println!(
                            "[手动下载] 发送端收到下载请求: msg_id={}, from={}",
                            sender_msg_id, from_id
                        );

                        // 从 peer manager 查找对方地址（P2P-only 时经桥解析）
                        let receiver_addr = {
                            let fallback = state
                                .peer_manager
                                .get_all_peers()
                                .iter()
                                .find(|p| p.id == from_id)
                                .map(|p| p.addr.clone())
                                .unwrap_or_default();
                            state.transport.effective_addr(from_id, &fallback)
                        };

                        if receiver_addr.is_empty() {
                            eprintln!("[WebSocket] file_request: 找不到对方地址");
                            break;
                        }

                        // S7：WS 路径已由 S5 的 bind_identity 绑定身份，from_id
                        // 就是已认证 device_id。校验 sender_msg_id 属于发给该
                        //  peer 的文件（枚举他人 msg_id → 丢弃请求），并做幂等。
                        if !crate::trust::is_valid_peer_id(from_id)
                            || crate::file_auth::claim_once(from_id, sender_msg_id).is_err()
                        {
                            eprintln!("[S7] WS file_request 拒绝：身份无效或重复请求");
                            continue;
                        }

                        // 文件门禁：请求方须为用户已确认的 Trusted 设备。
                        let requester_trusted = matches!(
                            crate::trust::get(&state.pool, from_id).await,
                            Ok(Some(rec)) if rec.trust_state.allows_file_transfer()
                        );
                        if !requester_trusted {
                            eprintln!("[S7] WS file_request 拒绝：请求方未确认信任");
                            continue;
                        }

                        // S7：查询文件记录时要求 receiver_id == 已认证 DID。
                        match crate::db::get_sender_file_by_msg_id_for_peer(
                            &state.pool,
                            sender_msg_id,
                            from_id,
                        )
                        .await
                        {
                            Ok((file_path, fname, fsize)) => {
                                // 立即更新为 uploading，前端显示「上传中」
                                let _ = crate::db::update_file_status_by_id(
                                    &state.pool,
                                    sender_msg_id,
                                    "uploading",
                                )
                                .await;
                                let update = serde_json::json!({
                                    "msg_type": "file_status_update",
                                    "sender_msg_id": sender_msg_id,
                                    "file_status": "uploading",
                                });
                                let _ = state.ws_broadcast.send(update.to_string());
                                #[cfg(feature = "desktop")]
                                if let Some(ref app) = state.app_handle {
                                    use tauri::Emitter;
                                    let _ = app.emit("new-message", update);
                                }

                                if file_path.is_empty() {
                                    // ── Web 端：文件在浏览器中，通知浏览器上传 ──
                                    println!(
                                        "[手动下载] Web端文件在浏览器中，通知浏览器上传: msg_id={}",
                                        sender_msg_id
                                    );
                                    let start_evt = serde_json::json!({
                                        "msg_type": "start_upload",
                                        "sender_msg_id": sender_msg_id,
                                        "file_name": fname,
                                        "file_size": fsize,
                                        "receiver_addr": receiver_addr,
                                    });
                                    let _ = state.ws_broadcast.send(start_evt.to_string());
                                    #[cfg(feature = "desktop")]
                                    if let Some(ref app) = state.app_handle {
                                        use tauri::Emitter;
                                        let _ = app.emit("new-message", start_evt);
                                    }
                                } else if file_path.starts_with("content://") {
                                    // ── Android SAF 文件（URI 已持久化权限） ──
                                    println!(
                                        "[手动下载] Android content URI 文件: msg_id={}, uri={}",
                                        sender_msg_id, file_path
                                    );
                                    #[cfg(target_os = "android")]
                                    {
                                        use crate::android_fd::AndroidFile;
                                        match AndroidFile::from_content_uri(&file_path) {
                                            Ok(af) => {
                                                let file =
                                                    tokio::fs::File::from_std(af.into_file());
                                                let pool = state.pool.clone();
                                                let raddr = receiver_addr.clone();
                                                let ws_tx = state.ws_broadcast.clone();
                                                #[cfg(feature = "desktop")]
                                                let app_clone = state.app_handle.clone();
                                                let fname2 = fname.clone();
                                                tokio::spawn(async move {
                                                    let upload_res = upload_to_receiver(
                                                        &pool,
                                                        &raddr,
                                                        &fname2,
                                                        fsize as usize,
                                                        &file_path,
                                                        file,
                                                        sender_msg_id,
                                                        #[cfg(feature = "desktop")]
                                                        app_clone.clone(),
                                                    )
                                                    .await;
                                                    let final_status = match &upload_res {
                                                        Ok(()) => "sent",
                                                        Err(e) => {
                                                            eprintln!("[手动下载] 上传失败: {}", e);
                                                            "invalid"
                                                        }
                                                    };
                                                    let _ = crate::db::update_file_status_by_id(
                                                        &pool,
                                                        sender_msg_id,
                                                        final_status,
                                                    )
                                                    .await;
                                                    let update = serde_json::json!({
                                                        "msg_type": "file_status_update",
                                                        "sender_msg_id": sender_msg_id,
                                                        "file_status": final_status,
                                                    });
                                                    let _ = ws_tx.send(update.to_string());
                                                    #[cfg(feature = "desktop")]
                                                    if let Some(ref app_ref) = app_clone {
                                                        use tauri::Emitter;
                                                        let _ = app_ref.emit("new-message", update);
                                                    }
                                                });
                                            }
                                            Err(e) => {
                                                eprintln!("[手动下载] content URI 打开失败: {}", e);
                                                let notice = serde_json::json!({
                                                    "msg_type": "file_not_found",
                                                    "sender_msg_id": sender_msg_id,
                                                });
                                                let _ =
                                                    crate::network::messaging::send_json_via_ws(
                                                        &receiver_addr,
                                                        &notice.to_string(),
                                                    )
                                                    .await;
                                            }
                                        }
                                    }
                                    #[cfg(not(target_os = "android"))]
                                    {
                                        let notice = serde_json::json!({
                                            "msg_type": "file_not_found",
                                            "sender_msg_id": sender_msg_id,
                                        });
                                        let _ = crate::network::messaging::send_json_via_ws(
                                            &receiver_addr,
                                            &notice.to_string(),
                                        )
                                        .await;
                                    }
                                } else if file_path.starts_with("fd:") {
                                    // ── Android Share Intent 文件（FD 缓存） ──
                                    println!(
                                        "[手动下载] Share Intent FD 缓存文件: msg_id={}",
                                        sender_msg_id
                                    );
                                    #[cfg(target_os = "android")]
                                    {
                                        match crate::android_fd::duplicate_cached_file(
                                            sender_msg_id,
                                        ) {
                                            Some((file, cached_name, cached_size)) => {
                                                let pool = state.pool.clone();
                                                let raddr = receiver_addr.clone();
                                                let ws_tx = state.ws_broadcast.clone();
                                                #[cfg(feature = "desktop")]
                                                let app_clone = state.app_handle.clone();
                                                let fname2 = cached_name;
                                                tokio::spawn(async move {
                                                    let upload_res = upload_to_receiver(
                                                        &pool,
                                                        &raddr,
                                                        &fname2,
                                                        cached_size as usize,
                                                        &file_path,
                                                        file,
                                                        sender_msg_id,
                                                        #[cfg(feature = "desktop")]
                                                        app_clone.clone(),
                                                    )
                                                    .await;
                                                    let final_status = match &upload_res {
                                                        Ok(()) => "sent",
                                                        Err(e) => {
                                                            eprintln!("[手动下载] 上传失败: {}", e);
                                                            "invalid"
                                                        }
                                                    };
                                                    let _ = crate::db::update_file_status_by_id(
                                                        &pool,
                                                        sender_msg_id,
                                                        final_status,
                                                    )
                                                    .await;
                                                    let update = serde_json::json!({
                                                        "msg_type": "file_status_update",
                                                        "sender_msg_id": sender_msg_id,
                                                        "file_status": final_status,
                                                    });
                                                    let _ = ws_tx.send(update.to_string());
                                                    #[cfg(feature = "desktop")]
                                                    if let Some(ref app_ref) = app_clone {
                                                        use tauri::Emitter;
                                                        let _ = app_ref.emit("new-message", update);
                                                    }
                                                });
                                            }
                                            None => {
                                                eprintln!("[手动下载] FD 缓存未命中 (app 可能已被杀): msg_id={}", sender_msg_id);
                                                let notice = serde_json::json!({
                                                    "msg_type": "file_not_found",
                                                    "sender_msg_id": sender_msg_id,
                                                });
                                                let _ =
                                                    crate::network::messaging::send_json_via_ws(
                                                        &receiver_addr,
                                                        &notice.to_string(),
                                                    )
                                                    .await;
                                            }
                                        }
                                    }
                                    #[cfg(not(target_os = "android"))]
                                    {
                                        let notice = serde_json::json!({
                                            "msg_type": "file_not_found",
                                            "sender_msg_id": sender_msg_id,
                                        });
                                        let _ = crate::network::messaging::send_json_via_ws(
                                            &receiver_addr,
                                            &notice.to_string(),
                                        )
                                        .await;
                                    }
                                } else if !std::path::Path::new(&file_path).exists() {
                                    // ── 普通文件不存在 ──
                                    println!(
                                        "[手动下载] 文件已丢失: msg_id={}, path={}",
                                        sender_msg_id, file_path
                                    );
                                    let notice = serde_json::json!({
                                        "msg_type": "file_not_found",
                                        "sender_msg_id": sender_msg_id,
                                    });
                                    let _ = crate::network::messaging::send_json_via_ws(
                                        &receiver_addr,
                                        &notice.to_string(),
                                    )
                                    .await;
                                } else {
                                    // ── 普通文件存在，开始上传 ──
                                    println!(
                                        "[手动下载] 文件存在，开始上传: msg_id={}, file={}, to={}",
                                        sender_msg_id, file_path, receiver_addr
                                    );
                                    match tokio::fs::File::open(&file_path).await {
                                        Ok(file) => {
                                            let pool = state.pool.clone();
                                            let raddr = receiver_addr.clone();
                                            let ws_tx = state.ws_broadcast.clone();
                                            #[cfg(feature = "desktop")]
                                            let app_clone = state.app_handle.clone();
                                            let fname2 = fname.clone();
                                            tokio::spawn(async move {
                                                let upload_res = upload_to_receiver(
                                                    &pool,
                                                    &raddr,
                                                    &fname2,
                                                    fsize as usize,
                                                    &file_path,
                                                    file,
                                                    sender_msg_id,
                                                    #[cfg(feature = "desktop")]
                                                    app_clone.clone(),
                                                )
                                                .await;
                                                let final_status = match &upload_res {
                                                    Ok(()) => "sent",
                                                    Err(e) => {
                                                        eprintln!("[手动下载] 上传失败: {}", e);
                                                        "invalid"
                                                    }
                                                };
                                                // 上传完成 → 更新发送端 DB 状态
                                                let _ = crate::db::update_file_status_by_id(
                                                    &pool,
                                                    sender_msg_id,
                                                    final_status,
                                                )
                                                .await;
                                                // 通知发送端前端更新 UI
                                                let update = serde_json::json!({
                                                    "msg_type": "file_status_update",
                                                    "sender_msg_id": sender_msg_id,
                                                    "file_status": final_status,
                                                });
                                                let _ = ws_tx.send(update.to_string());
                                                #[cfg(feature = "desktop")]
                                                if let Some(ref app_ref) = app_clone {
                                                    use tauri::Emitter;
                                                    let _ = app_ref.emit("new-message", update);
                                                }
                                            });
                                        }
                                        Err(_) => {
                                            println!("[手动下载] 打开文件失败(打开时错误): msg_id={}, path={}", sender_msg_id, file_path);
                                            let notice = serde_json::json!({
                                                "msg_type": "file_not_found",
                                                "sender_msg_id": sender_msg_id,
                                            });
                                            let _ = crate::network::messaging::send_json_via_ws(
                                                &receiver_addr,
                                                &notice.to_string(),
                                            )
                                            .await;
                                        }
                                    }
                                }
                            }
                            Err(e) => {
                                println!(
                                    "[手动下载] 查询文件记录失败: msg_id={}, err={}",
                                    sender_msg_id, e
                                );
                                let notice = serde_json::json!({
                                    "msg_type": "file_not_found",
                                    "sender_msg_id": sender_msg_id,
                                });
                                let _ = crate::network::messaging::send_json_via_ws(
                                    &receiver_addr,
                                    &notice.to_string(),
                                )
                                .await;
                            }
                        }
                    } else if msg_type == "file_not_found" {
                        // ── 发送端告知文件已丢失 ──
                        let sender_msg_id = val
                            .get("sender_msg_id")
                            .and_then(|v| v.as_i64())
                            .unwrap_or(0);
                        println!("[WebSocket] 收到 file_not_found: msg_id={}", sender_msg_id);
                        // 记录归属绑定：仅当记录发送方等于已认证 DID 时才允许
                        // 置 invalid（此前任意对端可令任意传输记录失效）。
                        let owned: bool = sqlx::query_scalar::<_, bool>(
                            "SELECT EXISTS(SELECT 1 FROM messages \
                             WHERE sender_msg_id = ? AND sender_id = ?)",
                        )
                        .bind(sender_msg_id.to_string())
                        .bind(&peer.device_id)
                        .fetch_one(&state.pool)
                        .await
                        .unwrap_or(false);
                        if !owned {
                            eprintln!("[S7] WS file_not_found 拒绝：记录不属于已认证对端");
                            continue;
                        }
                        let _ = crate::db::update_file_status_by_sender_msg_id(
                            &state.pool,
                            &sender_msg_id.to_string(),
                            "invalid",
                        )
                        .await;

                        // 通知前端更新状态
                        let update = serde_json::json!({
                            "msg_type": "file_status_update",
                            "sender_msg_id": sender_msg_id,
                            "file_status": "invalid",
                        });
                        let _ = state.ws_broadcast.send(update.to_string());
                        #[cfg(feature = "desktop")]
                        if let Some(ref app) = state.app_handle {
                            use tauri::Emitter;
                            let _ = app.emit("new-message", update);
                        }
                    } else {
                        // ── 非流式消息：尝试作为 TextMessage 存 DB ──
                        if let Ok(message) = serde_json::from_value::<
                            crate::network::messaging::TextMessage,
                        >(val.clone())
                        {
                            match save_message_to_db(&state.pool, &message).await {
                                Ok(msg_id) => {
                                    // 安全：日志不含发言者真实显示名与正文，仅记长度与 id。
                                    println!(
                                        "[WebSocket] 消息已保存: len={} (id={})",
                                        message.content.chars().count(),
                                        msg_id
                                    );
                                    let broadcast_msg = serde_json::json!({
                                        "id": msg_id,
                                        "from_id": message.from_id,
                                        "from_name": message.from_name,
                                        "content": message.content,
                                        "timestamp": message.timestamp,
                                        "msg_type": message.msg_type,
                                    })
                                    .to_string();
                                    let _ = state.ws_broadcast.send(broadcast_msg);
                                    #[cfg(feature = "desktop")]
                                    if let Some(ref app) = state.app_handle {
                                        use tauri::Emitter;
                                        let _ = app.emit(
                                            "new-message",
                                            serde_json::json!({
                                                "id": msg_id,
                                                "from_id": message.from_id,
                                                "from_name": message.from_name,
                                                "content": message.content,
                                                "timestamp": message.timestamp,
                                                "msg_type": message.msg_type,
                                            }),
                                        );
                                    }
                                }
                                Err(e) => eprintln!("[WebSocket] 保存消息失败: {}", e),
                            }
                        } else {
                            // 按字符数截取（字节切片在多字节字符边界会 panic；
                            // release 下 panic=abort 即远程单包崩溃）。
                            eprintln!(
                                "[WebSocket] 无法解析消息: {}",
                                text.chars().take(100).collect::<String>()
                            );
                        }
                    }
                }
            }
            Ok(Message::Close(_)) => {
                println!("[WebSocket] 连接关闭");
                break;
            }
            Err(e) => {
                eprintln!("[WebSocket] 错误: {}", e);
                break;
            }
            _ => {}
        }
    }

    if let Some(h) = forward_handle {
        h.abort();
    }
}

// 保存消息到数据库
async fn save_message_to_db(
    pool: &Pool<Sqlite>,
    message: &crate::network::messaging::TextMessage,
) -> Result<i64, String> {
    crate::db::save_received_text_message(
        pool,
        message.from_id.clone(),
        message.content.clone(),
        message.msg_type.clone(),
        message.timestamp as i64,
    )
    .await
}

/// S8：定位一次上传对应的 `.downloading` 临时文件。
///
/// 优先用 sender_msg_id 从 DB 找到服务端解析后的最终文件名（可能因重名冲突
/// 被改为 `foo(1)`），再回退到客户端声明的文件名。所有路径都来自已净化的
/// 文件名与已 canonicalize 的下载目录，避免路径穿越。
async fn existing_downloading_path(
    pool: &Pool<Sqlite>,
    download_dir: &std::path::Path,
    sender_msg_id: &str,
    sender_id: &str,
    file_name: &str,
) -> Option<std::path::PathBuf> {
    let mut name = String::new();
    if !sender_msg_id.is_empty() {
        if let Ok(Some(n)) =
            crate::db::get_downloading_file_by_sender_msg_id(pool, sender_id, sender_msg_id).await
        {
            name = n;
        }
    }
    if name.is_empty() && !sender_id.is_empty() {
        if let Ok(Some(n)) = crate::db::get_downloading_file(pool, sender_id).await {
            name = n;
        }
    }
    if name.is_empty() {
        name = file_name.to_string();
    }
    if name.is_empty() {
        return None;
    }
    // 只接受单层文件名，防止 DB/网络输入把路径带出来。
    let clean = crate::pathsafe::sanitize_filename(&name).ok()?;
    let candidate = download_dir.join(format!("{}.downloading", clean));
    match tokio::fs::metadata(&candidate).await {
        Ok(m) if m.is_file() => Some(candidate),
        _ => None,
    }
}

/// 从 `<name>.downloading` 路径还原最终文件名。
fn name_from_downloading(path: &std::path::Path) -> Option<String> {
    let file_name = path.file_name()?.to_str()?;
    path_extension_strip(file_name).map(|s| s.to_string())
}

fn path_extension_strip(name: &str) -> Option<&str> {
    name.strip_suffix(".downloading")
}

async fn upload_file_http(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> impl IntoResponse {
    println!("[Web Server] 收到文件上传请求");

    // S7：发送者身份一律取自 mTLS 代理注入的可信 DID，不再信任 multipart
    // 里客户端自带的 peer_id 字段（攻击者可伪造）。
    let trusted_did = match crate::file_auth::did_from_headers(&headers, &state.internal_did_key) {
        Some(d) => d,
        None => {
            eprintln!("[S7] /api/upload 拒绝：缺少可信设备身份头");
            return (
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "缺少可信设备身份（请经 mTLS 访问）".to_string(),
                }),
            )
                .into_response();
        }
    };
    // 信任表门禁：撤销/换钥的对端不得上传。
    let identity = match crate::trust::get(&state.pool, &trusted_did).await {
        Ok(Some(i)) if i.trust_state.allows_file_transfer() => i,
        _ => {
            eprintln!("[S7] /api/upload 拒绝：对端未被信任或已撤销");
            return (
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "对端未被信任".to_string(),
                }),
            )
                .into_response();
        }
    };
    let _ = identity; // 保留绑定，便于审计

    let mut sender_id = String::new();
    let mut file_name = String::new();
    let mut file_size: u64 = 0;
    let mut chunk_index: usize = 0;
    let mut chunk_total: usize = 0;
    let mut chunk_data: Option<Vec<u8>> = None;
    let mut sender_msg_id = String::new();
    let mut speed_mb_s: f64 = 0.0;
    // S8：完整性校验与断点续传字段（均为可选，缺失时走兼容/宽松路径）。
    let mut declared_sha256: Option<String> = None;
    let mut resume = false;
    let mut offset: u64 = 0;

    // 获取下载目录
    let download_dir = get_download_dir(&state.pool).await;
    if let Err(e) = fs::create_dir_all(&download_dir).await {
        eprintln!("[Web Server] 创建目录失败: {}", e);
    }

    // 解析 multipart 字段
    println!("[Web Server] 开始解析 multipart 字段");
    while let Some(mut field) = multipart.next_field().await.ok().flatten() {
        let field_name = field.name().map(|s| s.to_string()).unwrap_or_default();

        match field_name.as_str() {
            "peer_id" => {
                if let Ok(text) = field.text().await {
                    sender_id = text;
                    println!("[Web Server] sender_id (发送者): {}", sender_id);
                }
            }
            "file_name" => {
                if let Ok(text) = field.text().await {
                    file_name = text;
                    println!("[Web Server] 文件名: {}", file_name);
                }
            }
            "file_size" => {
                if let Ok(text) = field.text().await {
                    file_size = text.parse().unwrap_or(0);
                    println!("[Web Server] 文件总大小: {}", file_size);
                }
            }
            "chunk_index" => {
                if let Ok(text) = field.text().await {
                    chunk_index = text.parse().unwrap_or(0);
                }
            }
            "chunk_total" => {
                if let Ok(text) = field.text().await {
                    chunk_total = text.parse().unwrap_or(0);
                    println!(
                        "[Web Server] 分块信息: {}/{}",
                        chunk_index.saturating_add(1),
                        chunk_total
                    );
                }
            }
            "sender_msg_id" => {
                if let Ok(text) = field.text().await {
                    sender_msg_id = text;
                }
            }
            "speed_mb_s" => {
                if let Ok(text) = field.text().await {
                    speed_mb_s = text.parse().unwrap_or(0.0);
                }
            }
            "sha256" => {
                if let Ok(text) = field.text().await {
                    declared_sha256 = Some(text.trim().to_string());
                }
            }
            "resume" => {
                if let Ok(text) = field.text().await {
                    resume = text.eq_ignore_ascii_case("true") || text.trim() == "1";
                }
            }
            "offset" => {
                if let Ok(text) = field.text().await {
                    offset = text.trim().parse().unwrap_or(0);
                }
            }
            "chunk" => {
                // 读取分块数据（硬上限守卫：与对等面 64MiB 请求体限制对齐，
                // 分块编码时请求头无 CL 也不能绕过内存上限）。
                const MAX_CHUNK_BYTES: usize = 64 * 1024 * 1024;
                let mut data = Vec::new();
                while let Ok(Some(chunk)) = field.chunk().await {
                    if data.len() + chunk.len() > MAX_CHUNK_BYTES {
                        return (
                            StatusCode::PAYLOAD_TOO_LARGE,
                            Json(ErrorResponse {
                                error: "分块超过大小上限".to_string(),
                            }),
                        )
                            .into_response();
                    }
                    data.extend_from_slice(&chunk);
                }
                chunk_data = Some(data);
                println!(
                    "[Web Server] 收到分块数据，大小: {} 字节",
                    chunk_data.as_ref().map(|d| d.len()).unwrap_or(0)
                );
            }
            _ => {
                println!("[Web Server] 忽略未知字段: {}", field_name);
            }
        }
    }

    // 验证必需字段
    // 第一块需要所有字段，后续块只需要 chunk_index 和 chunk
    println!(
        "[Web Server] 验证字段: file_name={}, chunk_index={}, chunk_total={}, has_chunk={}",
        file_name,
        chunk_index,
        chunk_total,
        chunk_data.is_some()
    );

    // S8：resume 探测请求刻意不带 chunk，单独走断点续传分支（见下）。
    if chunk_data.is_none() && !resume {
        eprintln!("[Web Server] ✗ 缺少 chunk 数据");
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "缺少 chunk 数据".to_string(),
            }),
        )
            .into_response();
    }

    if chunk_index == 0 && file_name.is_empty() {
        eprintln!("[Web Server] ✗ 第一块缺少 file_name");
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "第一块缺少 file_name".to_string(),
            }),
        )
            .into_response();
    }

    // 安全：文件名来自网络，必须净化后才能参与路径拼接。
    // 只允许单层文件名，拒绝 ../、绝对路径、盘符、NUL、Windows 保留名。
    // 先解码一层百分号编码（部分Android提供方返回编码名），再净化。
    if !file_name.is_empty() {
        file_name = crate::utils::decode_display_name(&file_name);
    }
    if !file_name.is_empty() {
        match crate::pathsafe::sanitize_filename(&file_name) {
            Ok(clean) => {
                if clean != file_name {
                    println!("[Web Server] 文件名已净化: {:?} -> {:?}", file_name, clean);
                }
                file_name = clean;
            }
            Err(e) => {
                eprintln!("[Web Server] ✗ 非法文件名被拒绝: {:?} ({})", file_name, e);
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ErrorResponse {
                        error: format!("非法文件名: {}", e),
                    }),
                )
                    .into_response();
            }
        }
    }

    // S7：发送者 DID 以可信头为准；multipart 里的 peer_id 仅供参考日志，
    // 绝不参与身份判定。
    if !sender_id.is_empty() && sender_id != trusted_did {
        println!(
            "[S7] 忽略客户端自称的 peer_id={}（可信 DID={}）",
            sender_id, trusted_did
        );
    }
    sender_id = trusted_did.clone();

    // ── S8：断点续传探测 ──────────────────────────────────────────────────
    // 重连后的客户端先发一个「不带 chunk 的 resume 探测请求」，服务端返回
    // 已有临时文件的字节数；客户端据此 seek 到正确偏移重发后续分块。
    // 探测不写盘、不改名、不触碰 DB。
    let existing_temp = if resume {
        existing_downloading_path(
            &state.pool,
            &download_dir,
            &sender_msg_id,
            &sender_id,
            &file_name,
        )
        .await
    } else {
        None
    };
    if resume && chunk_data.is_none() {
        let received = match &existing_temp {
            Some(p) => tokio::fs::metadata(p).await.map(|m| m.len()).unwrap_or(0),
            None => 0,
        };
        let resolved_name = existing_temp
            .as_deref()
            .and_then(name_from_downloading)
            .unwrap_or_else(|| file_name.clone());
        println!(
            "[S8] resume 探测: sender_msg_id={}, received={} 字节",
            sender_msg_id, received
        );
        return Json(serde_json::json!({
            "status": "resume",
            "received": received,
            "file_name": resolved_name,
        }))
        .into_response();
    }

    let chunk_data = chunk_data.unwrap_or_default();
    let resuming = existing_temp.is_some();
    if let Some(ref temp) = existing_temp {
        let have = tokio::fs::metadata(temp)
            .await
            .map(|m| m.len())
            .unwrap_or(0);
        if offset != have {
            eprintln!(
                "[S8] 续传偏移不匹配: 客户端 offset={}, 服务端已有={} 字节",
                offset, have
            );
            return (
                StatusCode::CONFLICT,
                Json(serde_json::json!({
                    "status": "resume",
                    "error": "续传偏移不匹配，请从 received 处重发",
                    "received": have,
                })),
            )
                .into_response();
        }
    }

    // ── 第一块：智能命名协商 ──────────────────────────────────────────────
    // 最终写入的文件名（可能因重命名而与 file_name 不同）
    let final_file_name: String;

    if resuming {
        // S8：续传必须复用已有临时文件对应的最终名，否则会因冲突重命名
        // 写到新文件，导致先前已收的字节全部作废。
        final_file_name = existing_temp
            .as_deref()
            .and_then(name_from_downloading)
            .unwrap_or_else(|| file_name.clone());
        println!("[S8] 续传复用文件名: {}", final_file_name);
    } else if chunk_index == 0 {
        // 拆分主文件名和扩展名
        let (stem, ext) = {
            let p = std::path::Path::new(&file_name);
            let s = p
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or(&file_name)
                .to_string();
            let e = p
                .extension()
                .and_then(|s| s.to_str())
                .map(|e| format!(".{}", e))
                .unwrap_or_default();
            (s, e)
        };

        // 检查目标路径是否存在完整文件（无 .downloading 后缀）
        let candidate = download_dir.join(&file_name);
        let downloading_path = download_dir.join(format!("{}.downloading", file_name));

        if candidate.exists() && !downloading_path.exists() {
            // 目标文件存在且完整，比较大小
            let existing_size = tokio::fs::metadata(&candidate)
                .await
                .map(|m| m.len())
                .unwrap_or(0);

            // 秒传必须同时校验内容哈希：仅凭文件名+大小相同即可冒领
            // 既有文件的来源记录（知道对方目录内文件名与字节数即可）。
            let sha_matches = matches!(declared_sha256.as_deref(), Some(exp) if crate::file_integrity::verify_sha256_file(&candidate, exp).await.unwrap_or(false));
            if existing_size == file_size && sha_matches {
                // 大小与 SHA-256 完全相同 → 秒传：直接复用已有文件，写入数据库记录
                println!(
                    "[Web Server] ✓ 秒传命中: {:?} (大小相同: {} 字节)",
                    candidate, file_size
                );

                let timestamp = crate::heartbeat::now_secs();

                // 秒传路径：先检查 offered 记录
                let instant_path = candidate.to_str().unwrap_or("").to_string();
                let updated_offered = crate::db::find_and_update_offered_record(
                    &state.pool,
                    &sender_id,
                    &file_name,
                    &instant_path,
                )
                .await
                .unwrap_or(None);

                if let Some((existing_id, _)) = updated_offered {
                    // 立即标记为 accepted（文件已完整）
                    let _ =
                        crate::db::update_file_status_by_id(&state.pool, existing_id, "accepted")
                            .await;
                    println!(
                        "[Web Server] ✓ 秒传: 已更新 offered 记录(ID={}) 为 accepted",
                        existing_id
                    );

                    let sender_name = state
                        .peer_manager
                        .get_all_peers()
                        .iter()
                        .find(|p| p.id == sender_id)
                        .map(|p| p.name.clone())
                        .unwrap_or_default();

                    // 通知前端替换消息元素（完整 file 消息，触发图片渲染）
                    let full_msg = serde_json::json!({
                        "id": existing_id,
                        "from_id": sender_id,
                        "from_name": sender_name,
                        "content": file_name,
                        "msg_type": "file",
                        "file_status": "accepted",
                        "file_path": instant_path,
                        "file_size": file_size,
                        "file_id": instant_path.split('/').next_back().unwrap_or(&file_name),
                        "file_name": file_name,
                        "sender_msg_id": sender_msg_id,
                        "timestamp": crate::heartbeat::now_secs(),
                    });
                    let _ = state.ws_broadcast.send(full_msg.to_string());
                    #[cfg(feature = "desktop")]
                    if let Some(ref app) = state.app_handle {
                        use tauri::Emitter;
                        let _ = app.emit("new-message", full_msg);
                    }
                } else {
                    match crate::db::create_received_file_record(
                        &state.pool,
                        sender_id.clone(),
                        file_name.clone(),
                        instant_path.clone(),
                        file_size,
                        timestamp,
                        &sender_msg_id,
                    )
                    .await
                    {
                        Ok(msg_id) => {
                            // 立即标记为 accepted（文件已完整）
                            let _ = crate::db::update_file_status_by_id(
                                &state.pool,
                                msg_id,
                                "accepted",
                            )
                            .await;
                            println!(
                                "[Web Server] ✓ 秒传记录已创建并标记为 accepted，ID: {}",
                                msg_id
                            );
                            let sender_name = state
                                .peer_manager
                                .get_all_peers()
                                .iter()
                                .find(|p| p.id == sender_id)
                                .map(|p| p.name.clone())
                                .unwrap_or_default();
                            // 通知前端替换消息元素（完整 file 消息，触发图片渲染）
                            let full_msg = serde_json::json!({
                                "id": msg_id,
                                "from_id": sender_id,
                                "from_name": sender_name,
                                "content": file_name,
                                "msg_type": "file",
                                "file_status": "accepted",
                                "file_path": instant_path,
                                "file_size": file_size,
                                "file_id": instant_path.split('/').next_back().unwrap_or(&file_name),
                                "file_name": file_name,
                                "sender_msg_id": sender_msg_id,
                                "timestamp": crate::heartbeat::now_secs(),
                            });
                            let _ = state.ws_broadcast.send(full_msg.to_string());
                            #[cfg(feature = "desktop")]
                            if let Some(ref app) = state.app_handle {
                                use tauri::Emitter;
                                let _ = app.emit("new-message", full_msg);
                            }
                        }
                        Err(e) => {
                            eprintln!("[Web Server] ✗ 秒传记录创建失败: {}", e);
                            return (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                Json(ErrorResponse {
                                    error: format!("秒传记录创建失败: {}", e),
                                }),
                            )
                                .into_response();
                        }
                    }
                }

                println!("[Web Server] ========== 秒传完成，通知发送端停止 ==========");
                return Json(serde_json::json!({
                    "status": "already_exists",
                    "file_name": file_name,
                    "file_size": file_size,
                    "message": "文件已存在且完整，秒传成功",
                }))
                .into_response();
            } else {
                // 大小不同 → 冲突，需要重命名
                println!(
                    "[Web Server] 同名文件大小不同 (已有: {}, 新: {})，触发重命名",
                    existing_size, file_size
                );
            }
        }

        // 需要找一个不冲突的文件名（原名冲突 或 存在 .downloading 残留）
        let mut resolved_name = file_name.clone();
        if candidate.exists() || downloading_path.exists() {
            let mut i = 1usize;
            loop {
                let candidate_name = format!("{}({}){}", stem, i, ext);
                let candidate_path = download_dir.join(&candidate_name);
                let candidate_dl = download_dir.join(format!("{}.downloading", candidate_name));
                if !candidate_path.exists() && !candidate_dl.exists() {
                    resolved_name = candidate_name;
                    println!("[Web Server] 重命名为: {}", resolved_name);
                    break;
                }
                i += 1;
                if i > 9999 {
                    // 极端情况兜底
                    resolved_name = format!("{}_{}{}", stem, chrono::Utc::now().timestamp(), ext);
                    break;
                }
            }
        }

        final_file_name = resolved_name;
    } else {
        // 后续块：从数据库按 sender_msg_id 查询正在下载的文件名（多文件并发隔离）
        let target = if !sender_msg_id.is_empty() {
            crate::db::get_downloading_file_by_sender_msg_id(
                &state.pool,
                &sender_id,
                &sender_msg_id,
            )
            .await
        } else {
            crate::db::get_downloading_file(&state.pool, &sender_id).await
        };
        if file_name.is_empty() {
            match target {
                Ok(Some(name)) => {
                    final_file_name = name;
                    println!(
                        "[Web Server] 后续块从数据库查询到文件名: {}",
                        final_file_name
                    );
                }
                Ok(None) => {
                    // DB 中没有 downloading 记录 → 文件可能已秒传完成
                    // 返回 success 让发送端停止上传
                    println!(
                        "[Web Server] 后续块无可下载记录 (sender_msg_id={})，假定已完成，通知发送端停止",
                        sender_msg_id
                    );
                    return Json(serde_json::json!({
                        "status": "already_exists",
                        "file_name": file_name,
                        "file_size": file_size,
                    }))
                    .into_response();
                }
                Err(e) => {
                    eprintln!("[Web Server] ✗ 数据库查询失败: {}", e);
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(ErrorResponse {
                            error: format!("数据库查询失败: {}", e),
                        }),
                    )
                        .into_response();
                }
            }
        } else {
            // 发送端传来了 file_name，但后续块应以数据库中的 resolved 名为准
            match target {
                Ok(Some(name)) => final_file_name = name,
                Ok(None) => {
                    // 无可下载记录 → 文件已秒传完成，通知发送端停止
                    return Json(serde_json::json!({
                        "status": "already_exists",
                        "file_name": file_name,
                        "file_size": file_size,
                    }))
                    .into_response();
                }
                _ => final_file_name = file_name.clone(),
            }
        }
    }

    // 临时文件路径（写入期间使用 .downloading 后缀）
    // 安全：落盘前缀校验。download_dir 与最终路径都 canonicalize 后确认在下载目录内，
    // 防止通过符号链接或畸形名称写出目录（pathsafe::ensure_within 内部处理）。
    let root = match crate::pathsafe::ensure_root(&download_dir).await {
        Ok(r) => r,
        Err(e) => {
            eprintln!(
                "[Web Server] ✗ 下载目录不可用: {} ({})",
                download_dir.display(),
                e
            );
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "下载目录不可用".to_string(),
                }),
            )
                .into_response();
        }
    };
    let temp_path =
        match crate::pathsafe::ensure_within(&root, format!("{}.downloading", final_file_name)) {
            Ok(p) => p,
            Err(e) => {
                eprintln!(
                    "[Web Server] ✗ 临时文件路径越界: {} ({})",
                    final_file_name, e
                );
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ErrorResponse {
                        error: format!("非法文件名: {}", e),
                    }),
                )
                    .into_response();
            }
        };
    let final_path = match crate::pathsafe::ensure_within(&root, &final_file_name) {
        Ok(p) => p,
        Err(e) => {
            eprintln!(
                "[Web Server] ✗ 最终文件路径越界: {} ({})",
                final_file_name, e
            );
            return (
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: format!("非法文件名: {}", e),
                }),
            )
                .into_response();
        }
    };

    // 第一块：创建/截断临时文件（不触碰已有的完整文件）
    // S8：resume 续传时绝不能截断，否则先前接收的字节全部丢失。
    if chunk_index == 0 && !resuming {
        println!("[Web Server] 创建临时文件: {:?}", temp_path);
        let _ = tokio::fs::remove_file(&temp_path).await;
    }

    // 以追加模式写入临时文件
    let file = match tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&temp_path)
        .await
    {
        Ok(f) => f,
        Err(e) => {
            eprintln!("[Web Server] ✗ 打开临时文件失败: {}", e);
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("打开文件失败: {}", e),
                }),
            )
                .into_response();
        }
    };

    let mut writer = tokio::io::BufWriter::new(file);

    if let Err(e) = tokio::io::AsyncWriteExt::write_all(&mut writer, &chunk_data).await {
        eprintln!("[Web Server] ✗ 写入文件失败: {}", e);
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("写入文件失败: {}", e),
            }),
        )
            .into_response();
    }

    if let Err(e) = tokio::io::AsyncWriteExt::flush(&mut writer).await {
        eprintln!("[Web Server] ✗ 刷新缓冲区失败: {}", e);
    }
    // S8：Windows 上持有打开文件句柄会阻止 rename，先释放再校验/改名。
    drop(writer);

    println!(
        "[Web Server] ✓ 分块 {}/{} 已写入临时文件，大小: {} 字节",
        chunk_index.saturating_add(1),
        chunk_total,
        chunk_data.len()
    );

    // 第一块时创建/更新数据库记录，并广播初始消息给前端
    if chunk_index == 0 {
        let timestamp = crate::heartbeat::now_secs();

        let file_path = final_path.to_str().unwrap_or("").to_string();

        // 先检查是否存在 offered 记录（手动下载场景），更新它而非新建
        let updated_offered = crate::db::find_and_update_offered_record(
            &state.pool,
            &sender_id,
            &final_file_name,
            &file_path,
        )
        .await
        .unwrap_or(None);

        let record_id = if let Some((found_id, _)) = updated_offered {
            println!("[Web Server] ✓ 已更新 offered 记录为 downloading，无需新建");
            found_id
        } else {
            // 没有 offered 记录 → 新建接收记录（含 sender_msg_id，用于 DOM 查找）
            match crate::db::create_received_file_record(
                &state.pool,
                sender_id.clone(),
                final_file_name.clone(),
                file_path,
                file_size,
                timestamp,
                &sender_msg_id,
            )
            .await
            {
                Ok(msg_id) => {
                    println!(
                        "[Web Server] ✓ 文件消息已创建，ID: {}, 最终名: {}",
                        msg_id, final_file_name
                    );
                    msg_id
                }
                Err(e) => {
                    eprintln!("[Web Server] ✗ 创建文件消息失败: {}", e);
                    0
                }
            }
        };

        // 查询发送者名称
        let sender_name = state
            .peer_manager
            .get_all_peers()
            .iter()
            .find(|p| p.id == sender_id)
            .map(|p| p.name.clone())
            .unwrap_or_default();

        // 广播初始消息（使前端创建 DOM 元素，data-sender-msg-id 供进度查找）
        if record_id > 0 && !sender_msg_id.is_empty() {
            let init_msg = serde_json::json!({
                "id": record_id,
                "from_id": sender_id,
                "from_name": sender_name,
                "content": final_file_name,
                "msg_type": "file",
                "file_status": "downloading",
                "file_size": file_size,
                "file_name": final_file_name,
                "sender_msg_id": sender_msg_id,
                "timestamp": timestamp,
            });
            let _ = state.ws_broadcast.send(init_msg.to_string());
            #[cfg(feature = "desktop")]
            if let Some(ref app) = state.app_handle {
                use tauri::Emitter;
                let _ = app.emit("new-message", init_msg);
            }
        }
    }

    // 广播发送端速度给前端（用 sender_msg_id 查找 DOM 元素，无需查 DB）
    if !sender_msg_id.is_empty() {
        let progress_msg = serde_json::json!({
            "msg_type": "file_download_progress",
            "sender_msg_id": sender_msg_id,
            "speed_mb_s": speed_mb_s,
            "received": chunk_data.len(),
            "total": file_size,
        });
        let _ = state.ws_broadcast.send(progress_msg.to_string());
        #[cfg(feature = "desktop")]
        if let Some(ref app) = state.app_handle {
            use tauri::Emitter;
            let _ = app.emit("new-message", progress_msg);
        }
    }

    // 检查是否是最后一块
    let temp_size = tokio::fs::metadata(&temp_path)
        .await
        .map(|m| m.len())
        .unwrap_or(0);

    // 空文件（file_size==0）同样走收尾：声明的空文件 SHA 已在上方强制校验，
    // temp_size==0 时完成重命名与建记录（此前 >0 守卫使空文件永远不收尾）。
    if temp_size >= file_size {
        // S8：SHA-256 校验。客户端声明了 hex 才严格比对，不符则拒绝并删除
        // 临时文件；未声明时走宽松模式，仅记日志（兼容旧客户端）。
        match declared_sha256.as_deref() {
            Some(expected) => {
                match crate::file_integrity::verify_sha256_file(&temp_path, expected).await {
                    Ok(true) => println!("[S8] ✓ SHA-256 校验通过"),
                    Ok(false) => {
                        eprintln!("[S8] ✗ SHA-256 校验失败，删除临时文件并拒绝");
                        let _ = tokio::fs::remove_file(&temp_path).await;
                        return (
                            StatusCode::CONFLICT,
                            Json(serde_json::json!({
                                "status": "sha256_mismatch",
                                "error": "SHA-256 校验失败",
                            })),
                        )
                            .into_response();
                    }
                    Err(e) => {
                        eprintln!("[S8] ✗ 无法读取临时文件完成校验: {}", e);
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(ErrorResponse {
                                error: format!("SHA-256 校验失败: {}", e),
                            }),
                        )
                            .into_response();
                    }
                }
            }
            None => {
                // 对等面强制完整性：未声明哈希的上传在收尾时拒绝并删临时文件，
                // 不再宽松放行（配合发送者绑定防跨发送者篡改后无校验落盘）。
                eprintln!(
                    "[S8] 客户端未声明 sha256，拒绝完成，file={}",
                    final_file_name
                );
                let _ = tokio::fs::remove_file(&temp_path).await;
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "status": "sha256_required",
                        "error": "缺少 sha256 声明",
                    })),
                )
                    .into_response();
            }
        }

        // 最后一块写完：将临时文件重命名为最终文件（原子操作）。
        // Windows 上 rename 无法覆盖已存在文件，先移除目标再改名。
        if final_path.exists() {
            if let Err(e) = tokio::fs::remove_file(&final_path).await {
                eprintln!("[Web Server] ✗ 移除同名旧文件失败: {}", e);
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse {
                        error: "无法覆盖同名文件".to_string(),
                    }),
                )
                    .into_response();
            }
        }
        match tokio::fs::rename(&temp_path, &final_path).await {
            Ok(_) => {
                println!(
                    "[Web Server] ✓ 临时文件已重命名为最终文件: {:?}",
                    final_path
                );
                match crate::db::update_file_status(&state.pool, &final_file_name, "accepted").await
                {
                    Ok(_) => {
                        println!("[Web Server] ✓ 文件状态已更新为 accepted");

                        // 通知前端刷新（广播完整消息对象，让前端重新渲染）
                        let msg_id = crate::db::get_latest_msg_id_by_file(
                            &state.pool,
                            &sender_id,
                            &final_file_name,
                        )
                        .await
                        .unwrap_or(0);
                        let sender_msg_id = crate::db::get_sender_msg_id_by_file(
                            &state.pool,
                            &sender_id,
                            &final_file_name,
                        )
                        .await
                        .unwrap_or_default();
                        let file_id = std::path::Path::new(&final_file_name)
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or(&final_file_name)
                            .to_string();
                        let sender_name = state
                            .peer_manager
                            .get_all_peers()
                            .iter()
                            .find(|p| p.id == sender_id)
                            .map(|p| p.name.clone())
                            .unwrap_or_default();
                        let full_msg = serde_json::json!({
                            "id": msg_id,
                            "from_id": sender_id,
                            "from_name": sender_name,
                            "content": final_file_name,
                            "msg_type": "file",
                            "file_status": "accepted",
                            "file_path": final_path.to_str().unwrap_or(""),
                            "file_size": file_size,
                            "file_id": file_id,
                            "file_name": final_file_name,
                            "sender_msg_id": sender_msg_id,
                            "timestamp": crate::heartbeat::now_secs(),
                        });
                        let _ = state.ws_broadcast.send(full_msg.to_string());
                        #[cfg(feature = "desktop")]
                        if let Some(app) = &state.app_handle {
                            // 查一下这条消息的 ID
                            let msg_id = crate::db::get_latest_msg_id_by_file(
                                &state.pool,
                                &sender_id,
                                &final_file_name,
                            )
                            .await;
                            #[cfg(feature = "desktop")]
                            use tauri::Emitter;
                            let sender_name = state
                                .peer_manager
                                .get_all_peers()
                                .iter()
                                .find(|p| p.id == sender_id)
                                .map(|p| p.name.clone())
                                .unwrap_or_default();
                            let _ = app.emit(
                                "new-message",
                                serde_json::json!({
                                    "id": msg_id,
                                    "from_id": sender_id,
                                    "from_name": sender_name,
                                    "msg_type": "file",
                                    "file_status": "accepted",
                                    "file_path": final_path.to_str().unwrap_or(""),
                                    "file_size": file_size,
                                    "content": final_file_name,
                                    "file_name": final_file_name,
                                    "timestamp": crate::heartbeat::now_secs()
                                }),
                            );
                        }
                    }
                    Err(e) => eprintln!("[Web Server] ✗ 更新文件状态失败: {}", e),
                }
            }
            Err(e) => {
                eprintln!("[Web Server] ✗ 重命名临时文件失败: {}", e);
            }
        }
    }

    println!("[Web Server] ========== 文件上传处理完成 ==========");
    // S8：始终回报服务端已接收字节数，供客户端在失败后据此 seek 续传。
    let received_now = tokio::fs::metadata(&temp_path)
        .await
        .map(|m| m.len())
        .unwrap_or(temp_size);
    Json(serde_json::json!({
        "status": "success",
        "file_name": final_file_name,
        "file_size": file_size,
        "chunk_index": chunk_index,
        "chunk_total": chunk_total,
        "received": received_now,
    }))
    .into_response()
}

// 接受文件（手动接收模式）
#[derive(Deserialize)]
struct AcceptFileRequest {
    save_path: Option<String>,
}

async fn accept_file_http(
    State(state): State<Arc<AppState>>,
    Path(file_id): Path<String>,
    Json(payload): Json<AcceptFileRequest>,
) -> impl IntoResponse {
    println!("[Web Server] ========== 开始处理文件接收 ==========");
    println!("[Web Server] 收到接受文件请求: file_id={}", file_id);
    println!("[Web Server] save_path: {:?}", payload.save_path);

    // 安全：file_id 来自 URL 路径，先净化并转义 LIKE 通配符（%/_），
    // 防止扩大命中范围到任意 pending 记录。（旧调试代码会把全部文件
    // 消息路径打到日志，已删除。）
    let safe_id = match crate::pathsafe::sanitize_filename(&file_id) {
        Ok(id) => id,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: format!("非法文件标识: {}", e),
                }),
            )
                .into_response();
        }
    };
    let escaped = safe_id
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    let query_pattern = format!("%{}%", escaped);

    let row = match crate::db::get_pending_file_by_path(&state.pool, &query_pattern).await {
        Ok(Some((path, name, sender))) => (path, name, sender),
        Ok(None) => {
            println!("[Web Server] ✗ 未找到匹配的 pending 文件");
            println!("[Web Server] 可能原因:");
            println!("[Web Server]   1. file_id 不匹配任何文件路径");
            println!("[Web Server]   2. 文件状态不是 'pending'");
            println!("[Web Server]   3. 文件已被接收或删除");
            return (
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: format!("文件不存在或已接收 (file_id={})", file_id),
                }),
            )
                .into_response();
        }
        Err(e) => {
            println!("[Web Server] ✗ 数据库查询失败: {}", e);
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("查询文件失败: {}", e),
                }),
            )
                .into_response();
        }
    };

    let temp_path = row.0;
    let file_name = row.1;
    let sender_id = row.2;

    // 文件门禁：仅已确认 Trusted 的发送方文件可被手动接受落盘。
    if !peer_is_trusted_for_file(&state.pool, &sender_id).await {
        return (
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "请先确认对方设备后才能接收文件".to_string(),
            }),
        )
            .into_response();
    }

    // 安全：文件名最终来自对端，参与路径拼接前必须净化。
    let file_name = match crate::pathsafe::sanitize_filename(&file_name) {
        Ok(name) => name,
        Err(e) => {
            eprintln!("[Web Server] ✗ 非法文件名被拒绝: {:?} ({})", file_name, e);
            return (
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: format!("非法文件名: {}", e),
                }),
            )
                .into_response();
        }
    };

    // 检查文件是否存在（可能还在上传中）
    if !std::path::Path::new(&temp_path).exists() {
        println!("[Web Server] ⏳ 文件还在下载中");
        return (
            StatusCode::ACCEPTED, // 202 表示请求已接受但还在处理中
            Json(serde_json::json!({
                "downloading": true,
                "message": "文件正在下载中，请稍候..."
            })),
        )
            .into_response();
    }

    // 确定最终保存目录
    let target_dir = if let Some(path) = payload.save_path {
        std::path::PathBuf::from(path)
    } else {
        let download_path = crate::db::get_download_path(&state.pool)
            .await
            .unwrap_or_else(|_| {
                std::env::temp_dir()
                    .join("lanchat_downloads")
                    .to_str()
                    .unwrap()
                    .to_string()
            });
        println!("[Web Server] 使用默认下载路径: {}", download_path);
        std::path::PathBuf::from(download_path)
    };

    // 安全：目标目录必须存在，最终路径必须落在该目录内（阻止 `..` 与绝对路径逃逸）。
    if !target_dir.is_dir() {
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "目标目录不存在".to_string(),
            }),
        )
            .into_response();
    }
    let final_path = match crate::pathsafe::ensure_within(&target_dir, &file_name) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("[Web Server] ✗ 保存路径越界: {:?} ({})", file_name, e);
            return (
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: format!("非法保存路径: {}", e),
                }),
            )
                .into_response();
        }
    };

    println!("[Web Server] 最终路径: {:?}", final_path);

    // 确保目标目录存在
    if let Some(parent) = final_path.parent() {
        if let Err(e) = std::fs::create_dir_all(parent) {
            println!("[Web Server] ✗ 创建目录失败: {}", e);
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("创建目录失败: {}", e),
                }),
            )
                .into_response();
        }
    }

    // 移动文件 - 使用复制+删除来支持跨文件系统
    println!("[Web Server] 开始移动文件...");
    if let Err(e) = std::fs::rename(&temp_path, &final_path) {
        // rename 失败（可能是跨文件系统），尝试复制+删除
        println!("[Web Server] rename 失败 ({}), 尝试复制+删除", e);

        if let Err(e) = std::fs::copy(&temp_path, &final_path) {
            println!("[Web Server] ✗ 复制文件失败: {}", e);
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("复制文件失败: {}", e),
                }),
            )
                .into_response();
        }

        // 复制成功后删除临时文件
        if let Err(e) = std::fs::remove_file(&temp_path) {
            println!("[Web Server] ⚠ 删除临时文件失败: {}", e);
            // 不返回错误，因为文件已经复制成功了
        }

        println!("[Web Server] ✓ 文件已复制到目标位置");
    } else {
        println!("[Web Server] ✓ 文件已移动到目标位置");
    }

    // 更新数据库状态
    if let Err(e) = crate::db::update_file_status_by_path(
        &state.pool,
        &temp_path,
        final_path.to_str().unwrap_or(""),
        "accepted",
    )
    .await
    {
        println!("[Web Server] ✗ 更新数据库失败: {}", e);
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("更新数据库失败: {}", e),
            }),
        )
            .into_response();
    }

    println!("[Web Server] ✓ 文件已接受并保存到: {:?}", final_path);
    Json(serde_json::json!({
        "success": true,
        "path": final_path.to_str().unwrap_or("")
    }))
    .into_response()
}

// 下载文件
async fn download_file_http(
    State(state): State<Arc<AppState>>,
    Path(file_id): Path<String>,
) -> impl IntoResponse {
    println!("[Web Server] 下载文件请求: {}", file_id);

    // 安全：file_id 来自 URL 路径，必须净化后才能拼进 SQL 的 LIKE 与磁盘路径。
    let safe_id = match crate::pathsafe::sanitize_filename(&file_id) {
        Ok(id) => id,
        Err(e) => {
            eprintln!("[Web Server] ✗ 非法 file_id 被拒绝: {:?} ({})", file_id, e);
            return (
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: format!("非法文件标识: {}", e),
                }),
            )
                .into_response();
        }
    };

    // 下载目录是唯一允许读取的根，所有候选路径都必须落在其中（P0-3 任意文件读取）。
    let download_dir = get_download_dir(&state.pool).await;
    let root = match crate::pathsafe::ensure_root(&download_dir).await {
        Ok(r) => r,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "下载目录不可用".to_string(),
                }),
            )
                .into_response();
        }
    };

    // 首先尝试从数据库查询文件路径（只落地于下载目录内的记录才可信）
    let db_path: Option<String> = sqlx::query_scalar::<_, String>(
        "SELECT file_path FROM messages \
         WHERE file_path IS NOT NULL \
         AND (file_path LIKE ? OR content = ?) \
         ORDER BY timestamp DESC LIMIT 1",
    )
    .bind(format!("%/{}", safe_id)) // 匹配路径末尾的文件名
    .bind(&safe_id)
    .fetch_optional(&state.pool)
    .await
    .ok()
    .flatten();

    let file_path = match db_path {
        Some(path) => {
            let candidate = std::path::PathBuf::from(&path);
            match crate::pathsafe::ensure_within(&root, &candidate) {
                Ok(p) => {
                    println!("[Web Server] 从数据库找到文件路径: {}", p.display());
                    p
                }
                Err(_) => {
                    // 数据库里的路径在下载目录外：可能是历史脏数据或被篡改的记录，拒绝。
                    eprintln!("[Web Server] ✗ 数据库路径越界，拒绝读取: {}", path);
                    return (
                        StatusCode::FORBIDDEN,
                        Json(ErrorResponse {
                            error: "文件路径不可访问".to_string(),
                        }),
                    )
                        .into_response();
                }
            }
        }
        None => match crate::pathsafe::ensure_within(&root, &safe_id) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("[Web Server] ✗ 下载路径越界: {:?} ({})", safe_id, e);
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ErrorResponse {
                        error: format!("非法文件标识: {}", e),
                    }),
                )
                    .into_response();
            }
        },
    };

    println!("[Web Server] 尝试读取文件: {}", file_path.display());

    match tokio::fs::File::open(&file_path).await {
        Ok(file) => {
            // 根据文件扩展名设置 Content-Type（用净化后的标识判断）
            let lower = safe_id.to_ascii_lowercase();
            let content_type = if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
                "image/jpeg"
            } else if lower.ends_with(".png") {
                "image/png"
            } else if lower.ends_with(".gif") {
                "image/gif"
            } else if lower.ends_with(".webp") {
                "image/webp"
            } else {
                "application/octet-stream"
            };

            // 流式返回（此前整文件读入内存，大文件在低内存设备上可耗尽）。
            // 文件名走 RFC 5987 编码，避免引号/控制字符破坏响应头
            // （此前 builder().unwrap() 在非法头值时 panic）。
            let disposition = format!("inline; filename*=UTF-8''{}", urlencoding::encode(&safe_id));
            let stream = tokio_util::io::ReaderStream::new(file);
            match Response::builder()
                .header(header::CONTENT_TYPE, content_type)
                .header(header::CONTENT_DISPOSITION, disposition)
                .body(Body::from_stream(stream))
            {
                Ok(resp) => resp,
                Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "响应构造失败").into_response(),
            }
        }
        Err(e) => {
            // 安全：不把完整磁盘路径回显给调用方。
            eprintln!("[Web Server] 文件不存在: {} - {}", file_path.display(), e);
            (StatusCode::NOT_FOUND, "文件不存在").into_response()
        }
    }
}

// 获取下载目录
async fn get_download_dir(pool: &Pool<Sqlite>) -> std::path::PathBuf {
    // 从数据库读取配置
    match crate::db::get_download_path(pool).await {
        Ok(path) => std::path::PathBuf::from(path),
        Err(_) => {
            // 默认路径
            std::env::temp_dir().join("lanchat_downloads")
        }
    }
}

// 创建上传记录（Web 端发送文件时）
#[derive(Deserialize)]
struct CreateUploadRecordRequest {
    file_name: String,
    file_size: u64,
    timestamp: i64,
    receiver_id: String,
    auto_download: Option<bool>,
}

async fn create_upload_record_http(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<CreateUploadRecordRequest>,
) -> impl IntoResponse {
    let is_online = state
        .peer_manager
        .get_active_peers()
        .iter()
        .any(|p| p.id == payload.receiver_id);

    let auto_dl = payload.auto_download.unwrap_or(true);
    let (file_status, overall_status) = if is_online {
        if auto_dl {
            ("uploading".to_string(), "sent".to_string())
        } else {
            ("offering".to_string(), "sent".to_string())
        }
    } else {
        ("pending".to_string(), "pending".to_string())
    };

    match crate::db::create_upload_record(
        &state.pool,
        payload.receiver_id.clone(),
        payload.file_name.clone(),
        payload.file_size,
        payload.timestamp,
        file_status.clone(),
        overall_status.clone(),
    )
    .await
    {
        Ok(msg_id) => Json(serde_json::json!({
            "success": true,
            "msg_id": msg_id,
            "is_online": is_online,
            "file_status": file_status,
            "status": overall_status,
        }))
        .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e})),
        )
            .into_response(),
    }
}

// 更新上传状态
#[derive(Deserialize)]
struct UpdateUploadStatusRequest {
    file_name: String,
    status: String,
}

async fn update_upload_status_http(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<UpdateUploadStatusRequest>,
) -> impl IntoResponse {
    println!(
        "[Web Server] 更新上传状态: {} -> {}",
        payload.file_name, payload.status
    );

    match crate::db::update_upload_status(
        &state.pool,
        payload.file_name.clone(),
        payload.status.clone(),
    )
    .await
    {
        Ok(_) => {
            println!("[Web Server] ✓ 上传状态已更新");
            Json(serde_json::json!({ "success": true })).into_response()
        }
        Err(e) => {
            eprintln!("[Web Server] ✗ 更新上传状态失败: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("更新状态失败: {}", e),
                }),
            )
                .into_response()
        }
    }
}

// 秒传完成标记（web 端发送者收到 already_exists 后更新本地状态）
#[derive(Deserialize)]
struct MarkUploadCompleteRequest {
    msg_id: i64,
    status: String,
}

async fn mark_upload_complete_http(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<MarkUploadCompleteRequest>,
) -> impl IntoResponse {
    println!(
        "[Web Server] 标记上传完成: msg_id={}, status={}",
        payload.msg_id, payload.status
    );

    match crate::db::update_file_status_by_id(&state.pool, payload.msg_id, &payload.status).await {
        Ok(_) => Json(serde_json::json!({"success": true})).into_response(),
        Err(e) => {
            eprintln!("[Web Server] ✗ 标记上传完成失败: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("标记失败: {}", e),
                }),
            )
                .into_response()
        }
    }
}

// 删除上传记录（上传失败时）
#[derive(Deserialize)]
struct DeleteUploadRecordRequest {
    file_name: String,
    timestamp: i64,
}

async fn delete_upload_record_http(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<DeleteUploadRecordRequest>,
) -> impl IntoResponse {
    println!("[Web Server] 删除上传记录: {}", payload.file_name);

    match crate::db::delete_upload_record(&state.pool, payload.file_name.clone(), payload.timestamp)
        .await
    {
        Ok(_) => {
            println!("[Web Server] ✓ 上传记录已删除");
            Json(serde_json::json!({ "success": true })).into_response()
        }
        Err(e) => {
            eprintln!("[Web Server] ✗ 删除上传记录失败: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("删除记录失败: {}", e),
                }),
            )
                .into_response()
        }
    }
}

// 主题相关的 HTTP 处理函数
async fn get_theme_list_http() -> impl IntoResponse {
    println!("[Web Server] 收到获取主题列表请求");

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
    if let Some(home_dir) = dirs::home_dir() {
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
    }

    println!("[Web Server] 找到 {} 个主题", themes.len());
    Json(themes).into_response()
}

async fn get_theme_css_http(Path(theme_name): Path<String>) -> impl IntoResponse {
    println!("[Web Server] 收到获取主题CSS请求: {}", theme_name);

    if theme_name == "default" {
        return Response::builder()
            .header(header::CONTENT_TYPE, "text/css")
            .body(Body::from(""))
            .unwrap()
            .into_response();
    }

    // 检查是否是内置主题 vscode
    if theme_name == "vscode" {
        // 从嵌入的资源中读取 vscode.css
        if let Some(content) = Asset::get("css/vscode.css") {
            let css_content = String::from_utf8_lossy(&content.data).to_string();
            println!(
                "[Web Server] 加载内置主题: vscode ({} 字节)",
                css_content.len()
            );
            return Response::builder()
                .header(header::CONTENT_TYPE, "text/css")
                .body(Body::from(css_content))
                .unwrap()
                .into_response();
        } else {
            eprintln!("[Web Server] 内置主题 vscode.css 未找到");
        }
    }

    // 自定义主题从用户目录读取
    // 安全：theme_name 来自 URL 路径，直接拼进磁盘路径可以穿越到 $HOME 任意位置，
    // 因此先净化成单层文件名。
    if let Some(home_dir) = dirs::home_dir() {
        let theme_path = match crate::pathsafe::sanitize_filename(&format!("{}.css", theme_name)) {
            Ok(name) => {
                let theme_dir = home_dir.join(".config").join("lanchat");
                match crate::pathsafe::ensure_within(&theme_dir, &name) {
                    Ok(p) => p,
                    Err(_) => {
                        eprintln!("[Web Server] ✗ 主题名越界，拒绝读取: {}", theme_name);
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(ErrorResponse {
                                error: "非法主题名".to_string(),
                            }),
                        )
                            .into_response();
                    }
                }
            }
            Err(_) => {
                eprintln!("[Web Server] ✗ 非法主题名，拒绝读取: {}", theme_name);
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ErrorResponse {
                        error: "非法主题名".to_string(),
                    }),
                )
                    .into_response();
            }
        };

        if theme_path.exists() {
            match std::fs::read_to_string(&theme_path) {
                Ok(css_content) => {
                    println!(
                        "[Web Server] 成功读取主题文件: {} ({} 字节)",
                        theme_path.display(),
                        css_content.len()
                    );
                    return Response::builder()
                        .header(header::CONTENT_TYPE, "text/css")
                        .body(Body::from(css_content))
                        .unwrap()
                        .into_response();
                }
                Err(e) => {
                    eprintln!("[Web Server] 读取主题文件失败: {}", e);
                }
            }
        }
    }

    (
        StatusCode::NOT_FOUND,
        Json(ErrorResponse {
            error: format!("主题文件不存在: {}", theme_name),
        }),
    )
        .into_response()
}

#[derive(Deserialize)]
struct SaveThemeRequest {
    theme_name: String,
}

async fn save_current_theme_http(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SaveThemeRequest>,
) -> impl IntoResponse {
    println!("[Web Server] 收到保存主题请求: {}", req.theme_name);

    match crate::db::save_current_theme(&state.pool, req.theme_name.clone()).await {
        Ok(_) => {
            println!("[Web Server] 主题设置已保存: {}", req.theme_name);
            Json(serde_json::json!({"success": true})).into_response()
        }
        Err(e) => {
            eprintln!("[Web Server] 保存主题设置失败: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("保存主题设置失败: {}", e),
                }),
            )
                .into_response()
        }
    }
}

async fn get_current_theme_http(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    println!("[Web Server] 收到获取当前主题请求");

    match crate::db::get_current_theme(&state.pool).await {
        Ok(result) => {
            let theme = result.unwrap_or_else(|| "default".to_string());
            println!("[Web Server] 当前主题: {}", theme);
            Json(serde_json::json!({"theme": theme})).into_response()
        }
        Err(e) => {
            eprintln!("[Web Server] 查询主题设置失败: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("查询主题设置失败: {}", e),
                }),
            )
                .into_response()
        }
    }
}

// 批量删除消息
async fn delete_messages_http(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<serde_json::Value>,
) -> impl IntoResponse {
    let msg_ids: Vec<i64> = match payload.get("msg_ids").and_then(|v| v.as_array()) {
        Some(arr) => arr.iter().filter_map(|v| v.as_i64()).collect(),
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: "缺少 msg_ids 参数".to_string(),
                }),
            )
                .into_response();
        }
    };

    match crate::db::delete_messages_by_ids(&state.pool, msg_ids).await {
        Ok(_) => (StatusCode::OK, Json(serde_json::json!({ "success": true }))).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse { error: e }),
        )
            .into_response(),
    }
}

async fn clear_chat_history_http(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<PeerIdRequest>,
) -> impl IntoResponse {
    println!(
        "[Web Server] 收到清空聊天记录请求: peer_id={}",
        payload.peer_id
    );

    // 获取自己的 ID
    let my_id = match crate::db::get_user_id(&state.pool).await {
        Ok(id) => id,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse { error: e }),
            )
                .into_response()
        }
    };

    match crate::db::clear_chat_history(&state.pool, &my_id, &payload.peer_id).await {
        Ok(_) => (StatusCode::OK, Json(serde_json::json!({ "success": true }))).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse { error: e }),
        )
            .into_response(),
    }
}

async fn delete_user_http(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<PeerIdRequest>,
) -> impl IntoResponse {
    println!("[Web Server] 收到删除用户请求: peer_id={}", payload.peer_id);

    // 获取自己的 ID
    let my_id = match crate::db::get_user_id(&state.pool).await {
        Ok(id) => id,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse { error: e }),
            )
                .into_response()
        }
    };

    // P2P 清理（与桌面 delete_user_complete 对齐）：关会话、删跨网络设备记录，
    // 防保活复活已删联系人、防 auto_reconnect 在重启后重连已删设备。
    crate::transport::close_session_for(&payload.peer_id);
    let _ = sqlx::query("DELETE FROM p2p_peers WHERE did = ?")
        .bind(&payload.peer_id)
        .execute(&state.pool)
        .await;

    match crate::db::delete_user_and_history(&state.pool, &my_id, &payload.peer_id).await {
        Ok(_) => {
            // 同步删除 Web Server 内存中的用户状态，防止轮询再次下发
            state.peer_manager.remove_peer(&payload.peer_id);

            (StatusCode::OK, Json(serde_json::json!({ "success": true }))).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse { error: e }),
        )
            .into_response(),
    }
}

/// 获取媒体访问 Token（供 Tauri command 读取后传给前端）
pub fn get_media_token() -> String {
    MEDIA_TOKEN.lock().unwrap().clone()
}

/// 媒体代理请求参数
#[derive(Deserialize)]
#[allow(dead_code)]
struct MediaQuery {
    uri: String,
    token: String,
}

/// GET /api/media?uri=<content_uri>&token=<token>
/// 仅允许本机（127.0.0.1）访问，并校验 token
#[cfg(target_os = "android")]
async fn serve_media_http(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    State(state): State<Arc<AppState>>,
    Query(params): Query<MediaQuery>,
) -> impl IntoResponse {
    // 防线 A：IP 白名单，只允许本机回环地址
    if !addr.ip().is_loopback() {
        println!("[Media] 拒绝非本机请求: {}", addr.ip());
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }

    // 防线 B：Token 校验（恒定时间比较）
    if !crate::auth::constant_time_eq(&params.token, &state.media_token) {
        println!("[Media] Token 校验失败");
        return (StatusCode::FORBIDDEN, "Invalid token").into_response();
    }

    println!("[Media] 请求媒体: {}", params.uri);

    // 获取 MIME 类型（用于 Content-Type header）
    let mime = mime_guess::from_path(params.uri.split('/').last().unwrap_or("file"))
        .first_or_octet_stream();

    // 支持 fd: 路径：从 FD 缓存获取文件句柄
    let tokio_file: tokio::fs::File;
    if params.uri.starts_with("fd:") {
        let msg_id_str = &params.uri["fd:".len()..];
        match msg_id_str.parse::<i64>() {
            Ok(msg_id) => match crate::android_fd::duplicate_cached_file(msg_id) {
                Some((f, _name, _size)) => {
                    tokio_file = f;
                }
                None => {
                    println!("[Media] FD 缓存未命中: msg_id={}", msg_id);
                    return (StatusCode::GONE, "FD cache miss").into_response();
                }
            },
            Err(_) => {
                println!("[Media] 无效的 fd: 路径: {}", params.uri);
                return (StatusCode::BAD_REQUEST, "Invalid fd: path").into_response();
            }
        }
    } else {
        // content:// URI：通过 JNI 获取 FD
        use crate::android_fd::AndroidFile;
        let android_file = match AndroidFile::from_content_uri(&params.uri) {
            Ok(f) => f,
            Err(e) => {
                println!("[Media] 获取 FD 失败（权限过期或文件不存在）: {}", e);
                return (StatusCode::FORBIDDEN, e).into_response();
            }
        };
        let std_file = android_file.into_file();
        tokio_file = tokio::fs::File::from_std(std_file);
    }

    // 流式返回
    let stream = tokio_util::io::ReaderStream::new(tokio_file);
    let body = Body::from_stream(stream);

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, mime.as_ref())
        .header(header::CACHE_CONTROL, "private, max-age=3600")
        .body(body)
        .unwrap()
        .into_response()
}

/// 非 Android 平台的空实现
#[cfg(not(target_os = "android"))]
async fn serve_media_http(
    ConnectInfo(_addr): ConnectInfo<SocketAddr>,
    State(_state): State<Arc<AppState>>,
    Query(_params): Query<MediaQuery>,
) -> impl IntoResponse {
    (StatusCode::NOT_FOUND, "仅 Android 支持").into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    /// S5 回归：本机 UI 必须有正确会话令牌；无令牌/错令牌一律拒绝。
    #[test]
    fn ui_auth_requires_valid_session_token_on_loopback() {
        let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50));
        let session = "correct-session-token-0123456789abcdef";

        // 本机 + 正确令牌 → 放行
        assert!(is_ui_authorized(loopback, false, session, session));
        // 本机 + 无令牌 / 错令牌 → 拒绝
        assert!(!is_ui_authorized(loopback, false, "", session));
        assert!(!is_ui_authorized(loopback, false, "wrong-token", session));

        // 非回环 + 未开启 LAN Web → 即便令牌正确也拒绝
        assert!(!is_ui_authorized(lan_ip, false, session, session));

        // 显式开启 LAN Web + 正确令牌 → 放行；错令牌 → 拒绝
        assert!(is_ui_authorized(lan_ip, true, session, session));
        assert!(!is_ui_authorized(lan_ip, true, "wrong-token", session));
    }

    /// Host 白名单回归（防 DNS 重绑定）：回环部署只认本机 Host；
    /// 显式开启 LAN Web 时放行（另有口令门禁）。
    #[test]
    fn host_allowlist_blocks_rebinding_names_on_loopback() {
        assert!(host_name_allowed("127.0.0.1:8888", false));
        assert!(host_name_allowed("localhost:8888", false));
        assert!(host_name_allowed("[::1]:8888", false));
        assert!(host_name_allowed("tauri.localhost", false));
        assert!(!host_name_allowed("evil.example:8888", false));
        assert!(!host_name_allowed("192.168.1.50:8888", false));
        assert!(host_name_allowed("evil.example:8888", true));
    }

    /// 登录限速回归：同 IP 失败满 10 次后进入限速；回环语义不受影响。
    #[test]
    fn login_rate_limit_trips_after_ten_failures() {
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
        clear_login_failures(ip);
        assert!(!login_rate_limited(ip));
        for _ in 0..10 {
            record_login_failure(ip);
        }
        assert!(login_rate_limited(ip));
        clear_login_failures(ip);
        assert!(!login_rate_limited(ip));
    }

    /// S9 回归：登录口令必须在真实入口生效，回环免登录、远程须口令匹配。
    #[test]
    fn login_password_is_enforced_for_remote_access() {
        let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50));
        let expected = "secret123";

        // 本机回环：无论口令如何都放行（Cookie 由 GET / 下发）。
        assert!(is_password_authorized(loopback, expected, ""));
        assert!(is_password_authorized(loopback, expected, "wrong"));
        assert!(is_password_authorized(loopback, "", ""));

        // 远程 + 未配置口令：拒绝。
        assert!(!is_password_authorized(lan_ip, "", ""));
        assert!(!is_password_authorized(lan_ip, "", "anything"));

        // 远程 + 配置口令：只有匹配才放行；错误/空/大小写差异都拒绝。
        assert!(is_password_authorized(lan_ip, expected, "secret123"));
        assert!(!is_password_authorized(lan_ip, expected, ""));
        assert!(!is_password_authorized(lan_ip, expected, "wrong"));
        assert!(!is_password_authorized(lan_ip, expected, "Secret123"));
    }

    /// S5 回归：跨站 WS 的 Origin 必须与 Host 完全一致；同源/无 Origin 放行。
    #[test]
    fn ws_origin_must_match_host() {
        // 同源：http://127.0.0.1:8888 对应 Host 127.0.0.1:8888
        assert!(ws_origin_allowed("http://127.0.0.1:8888", "127.0.0.1:8888"));
        // 端口不同 → 拒绝
        assert!(!ws_origin_allowed(
            "http://127.0.0.1:9999",
            "127.0.0.1:8888"
        ));
        // 跨站域名 → 拒绝
        assert!(!ws_origin_allowed("http://evil.example", "127.0.0.1:8888"));
        // 缺少 scheme / 空 host → 拒绝
        assert!(!ws_origin_allowed("null", "127.0.0.1:8888"));
        assert!(!ws_origin_allowed("http://", "127.0.0.1:8888"));
    }

    /// 与 middleware 完全一致的 cookie 提取函数（带显式生命周期）。
    fn extract_session_cookie(cookies: &str) -> &str {
        cookies
            .split(';')
            .find_map(|part| {
                let part = part.trim();
                part.strip_prefix(auth::SESSION_COOKIE)
                    .and_then(|rest| rest.strip_prefix('='))
            })
            .unwrap_or("")
    }

    /// S5 回归：会话 Cookie 解析边界。
    #[test]
    fn session_cookie_is_extracted_from_header() {
        assert_eq!(
            extract_session_cookie(&format!("foo=bar; {}=abc123", auth::SESSION_COOKIE)),
            "abc123"
        );
        assert_eq!(extract_session_cookie("foo=bar; baz=qux"), "");
        // 相似但不同的 cookie 名不能匹配
        assert_eq!(extract_session_cookie("lanchat_session_fake=abc"), "");
    }
}

/// S8 文件传输字节完整性回归：直接调用真实 `/api/upload` handler，
/// 不依赖 Web 前端或第二台真机，验证收发两端 SHA-256 一致、字节逐字节相同。
#[cfg(test)]
mod transfer_integrity_tests {
    use super::*;
    use axum::extract::FromRequest;

    const BOUNDARY: &str = "----LANChatTransferTestBoundary7f3a9c";

    struct Field {
        name: &'static str,
        filename: Option<&'static str>,
        value: Vec<u8>,
    }

    fn text(name: &'static str, value: &str) -> Field {
        Field {
            name,
            filename: None,
            value: value.as_bytes().to_vec(),
        }
    }

    fn file_field(name: &'static str, filename: &'static str, value: Vec<u8>) -> Field {
        Field {
            name,
            filename: Some(filename),
            value,
        }
    }

    fn build_multipart(fields: &[Field]) -> Vec<u8> {
        let mut out = Vec::new();
        for f in fields {
            out.extend_from_slice(format!("--{}\r\n", BOUNDARY).as_bytes());
            match f.filename {
                Some(name) => out.extend_from_slice(
                    format!(
                        "Content-Disposition: form-data; name=\"{}\"; filename=\"{}\"\r\nContent-Type: application/octet-stream\r\n\r\n",
                        f.name, name
                    )
                    .as_bytes(),
                ),
                None => out.extend_from_slice(
                    format!("Content-Disposition: form-data; name=\"{}\"\r\n\r\n", f.name)
                        .as_bytes(),
                ),
            }
            out.extend_from_slice(&f.value);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(format!("--{}--\r\n", BOUNDARY).as_bytes());
        out
    }

    /// 测试临时目录：本机 `%TEMP%` 被安全软件限制（os error 5），
    /// 与 identity.rs / pathsafe.rs 测试一致，改用 `target/test-tmp`。
    fn temp_dir() -> std::path::PathBuf {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("test-tmp");
        std::fs::create_dir_all(&base).expect("创建 test-tmp 失败");
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("transfer-test-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("创建测试目录失败");
        dir
    }

    /// 确定性伪随机字节，避免全 0 / 重复文本的平凡通过。
    fn sample_bytes(len: usize) -> Vec<u8> {
        let mut seed = 0x1234_5678u32;
        (0..len)
            .map(|_| {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                (seed >> 24) as u8
            })
            .collect()
    }

    /// 构造最小 AppState：内存 DB + 已信任的对端 DID + 临时下载目录。
    async fn new_test_state(dir: &std::path::Path) -> (Arc<AppState>, String) {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:")
            .await
            .expect("打开内存数据库失败");
        // 只建 handler 触及的表；trust::observe 会自建 peer_identity。
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender_id TEXT, receiver_id TEXT, content TEXT, msg_type TEXT,
                timestamp INTEGER, file_path TEXT, file_status TEXT,
                file_size INTEGER, status TEXT DEFAULT 'sent', sender_msg_id TEXT
            )",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)")
            .execute(&pool)
            .await
            .unwrap();
        crate::db::update_download_path(&pool, dir.to_string_lossy().to_string())
            .await
            .expect("设置下载目录失败");

        let identity = Identity::generate_ephemeral();
        let did = identity.device_id();
        crate::trust::observe(&pool, &did, identity.spki_sha256(), Some("测试对端"), 1000).await;
        // 上传门禁要求 Trusted（TOFU 未确认不可传文件）：种子化为已确认状态，
        // 与真实「用户已在前端确认」路径一致。
        crate::trust::mark_trusted(&pool, &did)
            .await
            .expect("标记信任失败");
        let trusted = crate::trust::get(&pool, &did)
            .await
            .unwrap()
            .expect("信任记录应已写入");
        assert!(trusted.trust_state.allows_file_transfer());

        let pm = PeerManager::new();
        pm.add_or_update(
            did.clone(),
            "测试对端".to_string(),
            "192.168.1.20:7777".to_string(),
        );

        let (tx, _rx) = broadcast::channel(64);
        let identity_arc = Arc::new(identity);
        let pm_arc = Arc::new(pm);
        let transport = Arc::new(crate::transport::TransportManager::new(
            identity_arc.clone(),
            pool.clone(),
            pm_arc.clone(),
            crate::transport::TransportContext {
                internal_did_key: [7u8; 32],
                tls_acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(
                    crate::tls::make_server_config(&identity_arc).expect("测试 TLS 配置"),
                )),
                upstream: "127.0.0.1:1".to_string(),
                emit: Arc::new(|_| {}),
            },
        ));
        let state = AppState {
            pool: pool.clone(),
            peer_manager: pm_arc,
            media_token: String::new(),
            ws_broadcast: tx,
            session_token: "test-session-token".to_string(),
            lan_web_enabled: false,
            ws_nonces: Arc::new(ReplayCache::new()),
            internal_did_key: [7u8; 32],
            identity: identity_arc,
            transport,
            peer_mode: true,
            #[cfg(feature = "desktop")]
            app_handle: None,
        };
        (Arc::new(state), did)
    }

    async fn call_upload(state: Arc<AppState>, did: &str, fields: &[Field]) -> Response {
        let bytes = build_multipart(fields);
        let mut headers = HeaderMap::new();
        // 与生产一致：DID 头必须经内部密钥签名（裸 DID 会被拒绝）。
        let signed = crate::tls_proxy::sign_peer_did_value(
            &[7u8; 32],
            did,
            crate::heartbeat::now_secs(),
            &[5u8; 16],
        );
        headers.insert(
            crate::tls_proxy::PEER_DID_HEADER,
            HeaderValue::from_str(&signed).unwrap(),
        );
        let req = Request::builder()
            .method("POST")
            .uri("/api/upload")
            .header(
                "content-type",
                format!("multipart/form-data; boundary={}", BOUNDARY),
            )
            .body(Body::from(bytes))
            .unwrap();
        let multipart = Multipart::from_request(req, &())
            .await
            .expect("构造 multipart 失败");
        upload_file_http(State(state), headers, multipart)
            .await
            .into_response()
    }

    #[tokio::test]
    async fn multipart_roundtrip_preserves_chunk_bytes() {
        let source = sample_bytes(64 * 1024);
        let fields = vec![
            text("file_name", "rt.bin"),
            text("file_size", &source.len().to_string()),
            text("chunk_index", "0"),
            text("chunk_total", "1"),
            text("sha256", &crate::file_integrity::sha256_hex(&source)),
            file_field("chunk", "chunk.bin", source.clone()),
        ];
        let bytes = build_multipart(&fields);
        let req = Request::builder()
            .method("POST")
            .uri("/api/upload")
            .header(
                "content-type",
                format!("multipart/form-data; boundary={}", BOUNDARY),
            )
            .body(Body::from(bytes))
            .unwrap();
        let mut multipart = Multipart::from_request(req, &()).await.unwrap();
        let mut got: Vec<u8> = Vec::new();
        while let Some(mut field) = multipart.next_field().await.unwrap() {
            if field.name() == Some("chunk") {
                while let Ok(Some(chunk)) = field.chunk().await {
                    got.extend_from_slice(&chunk);
                }
            }
        }
        assert_eq!(got, source, "multipart 往返应逐字节保持");
    }

    #[tokio::test]
    async fn upload_single_chunk_preserves_bytes_and_sha256() {
        let dir = temp_dir();
        let (state, did) = new_test_state(&dir).await;
        let source = sample_bytes(64 * 1024);
        let expected = crate::file_integrity::sha256_hex(&source);

        let fields = vec![
            text("peer_id", "spoofed-peer-id"), // 必须被可信 DID 覆盖
            text("file_name", "single.bin"),
            text("file_size", &source.len().to_string()),
            text("chunk_index", "0"),
            text("chunk_total", "1"),
            text("sender_msg_id", "msg-single"),
            text("sha256", &expected),
            file_field("chunk", "chunk.bin", source.clone()),
        ];
        let resp = call_upload(state, &did, &fields).await;
        assert_eq!(resp.status(), StatusCode::OK, "单块上传应成功");

        let received = tokio::fs::read(dir.join("single.bin"))
            .await
            .expect("读取接收文件失败");
        assert_eq!(received.len(), source.len(), "接收长度不一致");
        assert_eq!(received, source, "接收字节与发送不一致");
        assert_eq!(crate::file_integrity::sha256_hex(&received), expected);
    }

    #[tokio::test]
    async fn upload_multiple_chunks_preserve_bytes_and_sha256() {
        let dir = temp_dir();
        let (state, did) = new_test_state(&dir).await;
        let source = sample_bytes(200_000);
        let expected = crate::file_integrity::sha256_hex(&source);
        let chunk_size = 45_000;
        let chunks: Vec<Vec<u8>> = source.chunks(chunk_size).map(|c| c.to_vec()).collect();
        let total = chunks.len();
        assert!(total > 1, "测试应产生多个分块");

        for (i, chunk) in chunks.iter().enumerate() {
            let fields = vec![
                text("file_name", "multi.bin"),
                text("file_size", &source.len().to_string()),
                text("chunk_index", &i.to_string()),
                text("chunk_total", &total.to_string()),
                text("sender_msg_id", "msg-multi"),
                text("sha256", &expected),
                file_field("chunk", "chunk.bin", chunk.clone()),
            ];
            let resp = call_upload(state.clone(), &did, &fields).await;
            assert_eq!(resp.status(), StatusCode::OK, "第 {} 块上传应成功", i);
        }

        let received = tokio::fs::read(dir.join("multi.bin"))
            .await
            .expect("读取接收文件失败");
        assert_eq!(received.len(), source.len(), "多块重组长度不一致");
        assert_eq!(received, source, "多块重组后字节不一致");
        assert_eq!(crate::file_integrity::sha256_hex(&received), expected);
    }

    #[tokio::test]
    async fn upload_rejects_sha256_mismatch_and_removes_temp_file() {
        let dir = temp_dir();
        let (state, did) = new_test_state(&dir).await;
        let source = sample_bytes(1024);
        let wrong_sha = "00".repeat(32);

        let fields = vec![
            text("file_name", "mismatch.bin"),
            text("file_size", &source.len().to_string()),
            text("chunk_index", "0"),
            text("chunk_total", "1"),
            text("sender_msg_id", "msg-mismatch"),
            text("sha256", &wrong_sha),
            file_field("chunk", "chunk.bin", source),
        ];
        let resp = call_upload(state, &did, &fields).await;
        assert_eq!(
            resp.status(),
            StatusCode::CONFLICT,
            "SHA-256 不符必须被拒绝"
        );
        assert!(
            !dir.join("mismatch.bin.downloading").exists(),
            "校验失败后临时文件应被删除"
        );
        assert!(
            !dir.join("mismatch.bin").exists(),
            "校验失败后不得产出最终文件"
        );
    }

    #[tokio::test]
    async fn upload_empty_file_creates_zero_byte_record() {
        // 回归：收尾条件原为 temp_size>=file_size && file_size>0，零字节文件
        // 永远不收尾、不建最终文件；去掉 >0 守卫后应建空文件并通过空 SHA 校验。
        let dir = temp_dir();
        let (state, did) = new_test_state(&dir).await;
        let empty_sha = crate::file_integrity::sha256_hex(&[]);

        let fields = vec![
            text("file_name", "empty.bin"),
            text("file_size", "0"),
            text("chunk_index", "0"),
            text("chunk_total", "1"),
            text("sender_msg_id", "msg-empty"),
            text("sha256", &empty_sha),
            file_field("chunk", "chunk.bin", Vec::new()),
        ];
        let resp = call_upload(state, &did, &fields).await;
        assert_eq!(resp.status(), StatusCode::OK, "空文件上传应成功");

        let meta = tokio::fs::metadata(dir.join("empty.bin"))
            .await
            .expect("空文件应在接收目录建出最终文件");
        assert_eq!(meta.len(), 0, "空文件最终大小应为 0");
        assert!(
            !dir.join("empty.bin.downloading").exists(),
            "收尾后不应残留 .downloading 临时文件"
        );
    }
}
