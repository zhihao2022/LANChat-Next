use clap::Parser;
use std::sync::Arc;
use std::time::Duration;

use lanchat::peers::PeerManager;

#[derive(Parser, Debug)]
struct Args {
    #[arg(short, long)]
    port: Option<u16>, // 改为 Option，优先用 DB 中的值

    #[arg(long)]
    db_path: Option<String>, // 可选的数据库路径
}

#[tokio::main]
async fn main() {
    let args = Args::parse();

    // Step 2: 若 --db-path 没传，读 config.json
    let db_dir = if let Some(ref p) = args.db_path {
        // CLI 参数优先级最高
        Some(std::path::PathBuf::from(p))
    } else {
        // 读配置文件的 db_path
        let cfg = lanchat::config_file::read_config();
        cfg.db_path
            .map(|p| lanchat::config_file::resolve_db_dir(&p))
    };

    // Step 3: 打开数据库
    println!("[Server Main] 正在初始化数据库...");
    // 身份目录与数据库同目录，必须在 db_dir 被 move 进 init_db_standalone 前算出。
    let identity_dir = db_dir
        .clone()
        .unwrap_or_else(lanchat::config_file::get_default_db_dir);
    let pool = lanchat::db::init_db_standalone(db_dir)
        .await
        .expect("数据库初始化失败");

    // 从数据库读取用户名
    let my_name = lanchat::db::get_username(&pool)
        .await
        .unwrap_or_else(|_| "Web-User".to_string());

    // 设备身份：与数据库放在同一目录（CLI 指定了 db_path 时跟随它）
    let identity = Arc::new(
        lanchat::identity::Identity::load_or_create(&identity_dir).expect("设备身份加载失败"),
    );

    println!("[Server Main] 我的用户名: {}", my_name);
    println!("[Server Main] 我的设备指纹: {}", identity.display_id());
    // S5：设置进程级身份单例，供 WS 认证帧构造使用。
    let _ = lanchat::identity::set_global(identity.clone());

    // Step 4: 若 --port 没传，读配置文件取 port
    let port: u16 = lanchat::config_file::sanitize_port(
        args.port
            .unwrap_or_else(|| lanchat::config_file::get_port_from_config().unwrap_or(8888)),
    );

    // 创建全局用户管理器
    let peer_manager = Arc::new(PeerManager::new());

    // 从数据库加载历史用户
    if let Err(e) = peer_manager.load_from_db(&pool).await {
        eprintln!("[Server Main] 加载历史用户失败: {}", e);
    }

    // Step 5: 以 port 启动服务
    // 1. 启动 Web 服务 (TCP)
    let pool_clone = pool.clone();
    let peer_manager_clone = peer_manager.clone();
    let identity_for_server = identity.clone();
    tokio::spawn(async move {
        lanchat::web_server::start_server(
            port,
            port,
            pool_clone,
            peer_manager_clone,
            identity_for_server,
        )
        .await;
    });

    // S6：心跳端口即 mTLS 入口端口（UI 端口 + 1）。
    let tls_port = port.saturating_add(1);

    // 2. 启动 UDP 监听
    let listen_name = my_name.clone();
    let peer_manager_clone = peer_manager.clone();
    let pool_for_discovery = pool.clone();
    let identity_for_listen = identity.clone();
    tokio::spawn(async move {
        lanchat::network::discovery::start_listening(
            identity_for_listen,
            listen_name,
            tls_port,
            peer_manager_clone,
            pool_for_discovery,
        )
        .await;
    });

    // 3. 启动 UDP 广播
    let identity_for_announce = identity.clone();
    let announce_pool = pool.clone();
    tokio::spawn(async move {
        lanchat::network::discovery::start_announcing(
            identity_for_announce,
            tls_port,
            announce_pool,
        )
        .await;
    });

    println!("[Server Main] ========================================");
    println!("[Server Main] Web UI: http://localhost:{}", port);
    println!("[Server Main] mTLS 对等端口: {}", tls_port);
    println!("[Server Main] UDP 广播端口: {}", tls_port);
    println!("[Server Main] ========================================");

    // 防止主线程退出
    loop {
        tokio::time::sleep(Duration::from_secs(3600)).await;
    }
}
