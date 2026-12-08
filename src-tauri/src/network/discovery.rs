//! UDP 发现：v2 签名心跳的收发。
//!
//! 本文件只做两件事：发心跳、收心跳。**所有校验都在
//! [`crate::heartbeat`] 里**，这里不复刻判定逻辑。
//!
//! 收包流程（每一步都对应一条安全不变量）：
//!
//! 1. `heartbeat::parse_and_verify` —— 验签 + 公钥与 `device_id` 绑定 +
//!    时间窗口 + nonce 防重放。任一不过直接丢包。
//! 2. `trust::observe` —— 把观测到的公钥写进 TOFU 表。**同 id 换钥即
//!    revoked**，这是「设备被克隆/身份被冒用」的唯一可靠信号。
//! 3. 地址采纳策略 —— 签名只证明包是谁发的，不证明地址没被劫持：
//!    已有活跃连接的对端，包内地址一律忽略（防连接劫持）。
//! 4. 入库 + 通知前端；只在收到的**不是应答**时才回一条应答，
//!    否则两台机器会互相应答到天荒地老（对答风暴）。

use socket2::{Domain, Protocol, Socket, Type};
use std::net::{Ipv4Addr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "desktop")]
use tauri::{AppHandle, Emitter};

use crate::heartbeat::{self, AddressPolicy, ReplayCache, VerifiedHeartbeat};
use crate::identity;
use crate::peers::PeerManager;
use rand::RngCore;

const MULTICAST_IP: &str = "224.0.0.167";

// 创建支持广播和组播的 UDP socket
fn create_discovery_socket(
    bind_addr: &str,
    is_listener: bool,
) -> Result<UdpSocket, std::io::Error> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;

    #[cfg(target_os = "windows")]
    socket.set_reuse_address(true)?;

    #[cfg(not(target_os = "windows"))]
    {
        socket.set_reuse_address(true)?;
        socket.set_reuse_port(true)?;
    }

    let addr: std::net::SocketAddr = bind_addr
        .parse()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    socket.bind(&addr.into())?;

    let std_socket: UdpSocket = socket.into();

    if is_listener {
        let multi_addr: Ipv4Addr = MULTICAST_IP.parse().unwrap();
        let interface: Ipv4Addr = "0.0.0.0".parse().unwrap();
        let _ = std_socket.join_multicast_v4(&multi_addr, &interface);
    } else {
        std_socket.set_broadcast(true)?;
        let _ = std_socket.set_multicast_ttl_v4(1);
    }

    Ok(std_socket)
}

// 核心黑科技：生成全网段广播地址（绕过 Android 网卡读取限制）
fn get_smart_broadcast_addresses(port: u16) -> Vec<String> {
    let mut addrs = Vec::with_capacity(260);

    // 1. 全局受限广播 (应对普通路由器)
    addrs.push(format!("255.255.255.255:{}", port));
    // 2. 组播 (PC端互联完美生效)
    addrs.push(format!("{}:{}", MULTICAST_IP, port));
    // 3. 苹果 iOS 热点固定广播地址
    addrs.push(format!("172.20.10.15:{}", port));
    // 4. 常见企业路由器网段
    addrs.push(format!("10.0.0.255:{}", port));

    // 5. Android 随机热点网段 "暴力"覆盖 (192.168.0.255 ~ 192.168.255.255)
    // 那些没有对应网卡的地址会在微秒级被内核路由表直接丢弃，不会产生网络风暴
    for i in 0..=255 {
        addrs.push(format!("192.168.{}.255:{}", i, port));
    }

    addrs
}

/// 每轮心跳的 nonce。OsRng 直接来自操作系统，不经过用户态 PRNG。
fn random_nonce() -> [u8; 16] {
    let mut nonce = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    nonce
}

/// 持续对外发送 v2 心跳。
///
/// `identity` 由调用方持有（进程级单例），本函数只借用签名能力。
pub async fn start_announcing(
    identity: Arc<identity::Identity>,
    port: u16,
    pool: sqlx::Pool<sqlx::Sqlite>,
) {
    let socket = match create_discovery_socket("0.0.0.0:0", false) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[UDP] 创建发送 socket 失败: {}", e);
            return;
        }
    };

    println!("[UDP] 开始通过智能路由遍历发送心跳（v2 签名）...");

    use std::collections::HashMap;
    use std::time::Instant;
    use sysinfo::System;
    let mut sys = System::new();
    let target_addrs = get_smart_broadcast_addresses(port);

    // DNS 缓存：hostname → (解析结果, 过期时间)，TTL 60 秒
    let mut dns_cache: HashMap<String, (Vec<std::net::SocketAddr>, Instant)> = HashMap::new();
    const DNS_TTL: Duration = Duration::from_secs(60);

    loop {
        let username = match crate::db::get_username(&pool).await {
            Ok(name) => name,
            Err(_) => "Unknown".to_string(),
        };

        sys.refresh_memory();
        let available_memory_mb = sys.available_memory() / (1024 * 1024);

        // 明文部分只剩名字，其余字段全部由签名覆盖
        let msg = match heartbeat::build(
            &identity,
            &username,
            port,
            available_memory_mb,
            random_nonce(),
            false,
        ) {
            Ok(m) => m,
            Err(e) => {
                // 名字非法只可能是本地用户名被改坏了，重试下一轮
                eprintln!("[UDP] 构造心跳失败: {}", e);
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        };

        // 核心：遍历所有可能地址，仅路由存在的网卡能发送成功
        for addr in &target_addrs {
            let _ = socket.send_to(msg.as_bytes(), addr);
        }

        // 发送单播到自定义设备（支持 IP 和 域名/主机名）
        let custom_peers = crate::db::get_custom_peers(&pool).await;
        let now = Instant::now();
        for peer in &custom_peers {
            if peer.contains(':') {
                // IP 路径：直接发送
                let _ = socket.send_to(msg.as_bytes(), peer);
            } else {
                // DNS 路径：域名/主机名
                let with_port = if peer.contains(':') {
                    peer.clone()
                } else {
                    format!("{}:{}", peer, port)
                };

                // 查缓存
                let addrs = if let Some((cached, expiry)) = dns_cache.get(&with_port) {
                    if *expiry > now {
                        Some(cached.clone())
                    } else {
                        None
                    }
                } else {
                    None
                };

                let addrs = match addrs {
                    Some(a) => a,
                    None => {
                        // DNS 解析
                        match tokio::net::lookup_host(&with_port).await {
                            Ok(resolved) => {
                                let list: Vec<_> = resolved.collect();
                                if !list.is_empty() {
                                    dns_cache
                                        .insert(with_port.clone(), (list.clone(), now + DNS_TTL));
                                }
                                list
                            }
                            Err(e) => {
                                eprintln!("[UDP] DNS 解析失败 ({}): {}", peer, e);
                                Vec::new()
                            }
                        }
                    }
                };

                for addr in &addrs {
                    let _ = socket.send_to(msg.as_bytes(), addr);
                }
            }
        }

        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// 处理一条已验证心跳：写 TOFU、按策略采纳地址、入库、通知、必要时应答。
///
/// 桌面版与 Web 版共用这一份实现，唯一的差异是 `app`（emit 与补发要带
/// AppHandle）。此前两份 `start_listening` 几乎逐行重复，改一处漏一处的
/// 风险很高，现在合并。
#[allow(clippy::too_many_arguments)]
async fn handle_heartbeat(
    hb: &VerifiedHeartbeat,
    from_ip: std::net::IpAddr,
    socket: &UdpSocket,
    identity: &identity::Identity,
    my_name: &str,
    port: u16,
    peer_manager: &Arc<PeerManager>,
    pool: &sqlx::Pool<sqlx::Sqlite>,
    #[cfg(feature = "desktop")] app: Option<&AppHandle>,
) {
    // ① 写 TOFU 表。公钥 → SPKI SHA-256，与心跳里声明的 device_id 同源。
    let spki_sha = match identity::spki_sha256_of_public_key(&hb.public_key) {
        Some(s) => s,
        None => {
            eprintln!("[UDP][WARN] 公钥无法解析: {}", hb.device_id);
            return;
        }
    };

    let outcome = crate::trust::observe(
        pool,
        &hb.device_id,
        &spki_sha,
        Some(&hb.name),
        heartbeat::now_secs(),
    )
    .await;

    // 换钥或已撤销的设备：心跳可以收下（便于用户看到告警），但不采纳任何状态。
    if !outcome.allows_connection() {
        eprintln!(
            "[UDP][WARN] 对端 {} 已被撤销（{}），忽略其心跳",
            hb.device_id,
            match &outcome {
                crate::trust::ObserveOutcome::KeyChanged { previous } => {
                    format!("公钥变更，原指纹 {}", previous)
                }
                crate::trust::ObserveOutcome::StillRevoked => "此前已撤销".to_string(),
                _ => "未知".to_string(),
            }
        );
        return;
    }

    // ② 地址采纳策略（P0-5 的另一半）。
    //
    // `has_active_connection` = 我们已经为该设备记录了一个地址。已有地址时
    // 忽略包内端口：否则攻击者重放一条旧心跳就能把在线对端的地址改到别处，
    // 后续消息全部发往攻击者。
    let existing = peer_manager.get_peer(&hb.device_id);
    let has_active_connection = existing
        .as_ref()
        .map(|p| !p.addr.is_empty())
        .unwrap_or(false);
    let policy = heartbeat::address_policy(outcome.trust_state(), has_active_connection);

    let peer_addr = match policy {
        AddressPolicy::Ignore => existing.map(|p| p.addr).unwrap_or_default(),
        // Adopt 与 Reject 的区别已在上面处理（Reject 不会走到这里）
        _ => format!("{}:{}", from_ip, hb.port),
    };

    if peer_addr.is_empty() {
        return;
    }

    // S6：为该地址固定心跳声明的 TLS 身份。后续 WSS / HTTPS 握手会用
    // 这个 pin 校验 leaf 证书的 SPKI 指纹；未通过心跳学习的地址一律拒绝。
    crate::tls::set_pin(&peer_addr, &hb.device_id);

    let is_new_or_reconnected = peer_manager.add_or_update_with_memory(
        hb.device_id.clone(),
        hb.name.clone(),
        peer_addr.clone(),
        hb.available_memory_mb,
    );

    // 保存或更新用户到数据库
    let _ = crate::db::save_or_update_user(
        pool,
        hb.device_id.clone(),
        hb.name.clone(),
        peer_addr.clone(),
        false,
        hb.available_memory_mb,
    )
    .await;

    // 只在新用户或重新上线时打印日志并触发补发
    if is_new_or_reconnected {
        println!(
            "[UDP] 发现用户: {} ({}) at {} (可用内存: {} MB)，准备检查补发队列...",
            hb.name, hb.device_id, peer_addr, hb.available_memory_mb
        );

        let pool_clone = pool.clone();
        let peer_id_clone = hb.device_id.clone();
        let peer_addr_clone = peer_addr.clone();
        #[cfg(feature = "desktop")]
        let app_clone = app.cloned();
        #[cfg(not(feature = "desktop"))]
        let app_clone: Option<()> = None;

        // 扔进后台执行，不要阻挡 UDP 监听其他用户的广播！
        tokio::spawn(async move {
            if let Err(e) = crate::network::messaging::resend_pending_messages(
                &pool_clone,
                &peer_id_clone,
                &peer_addr_clone,
                app_clone,
            )
            .await
            {
                eprintln!("[UDP] 补发消息严重失败: {}", e);
            }
        });
    }

    #[cfg(feature = "desktop")]
    if let Some(app_handle) = app {
        let _ = app_handle.emit(
            "new-peer",
            serde_json::json!({
                "id": hb.device_id,
                "name": hb.name,
                "addr": peer_addr,
                "available_memory_mb": hb.available_memory_mb
            }),
        );
    }

    // ③ 应答：只在收到的不是应答时回一条应答。
    // reply 标记被签名覆盖，两步内必然收敛，不会对答风暴。
    if !hb.reply {
        let reply_name = match crate::db::get_username(pool).await {
            Ok(name) => name,
            Err(_) => my_name.to_string(),
        };
        if let Ok(reply) = heartbeat::build(
            identity,
            &reply_name,
            port,
            hb.available_memory_mb,
            random_nonce(),
            true,
        ) {
            let target = format!("{}:{}", from_ip, hb.port);
            let _ = socket.send_to(reply.as_bytes(), &target);
        }
    }
}

/// 监听邻居的 v2 签名心跳（桌面版与 Web 版共用，差异仅在 `app`）。
pub async fn start_listening(
    identity: Arc<identity::Identity>,
    my_name: String,
    port: u16,
    peer_manager: Arc<PeerManager>,
    pool: sqlx::Pool<sqlx::Sqlite>,
    #[cfg(feature = "desktop")] app: Option<AppHandle>,
) {
    let bind_addr = format!("0.0.0.0:{}", port);
    let socket = match create_discovery_socket(&bind_addr, true) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[UDP] 创建监听 socket 失败: {}", e);
            return;
        }
    };

    let mut buf = [0u8; 1024];
    // 重放缓存按进程共享：同一台机器只有一个监听循环，但缓存与校验逻辑
    // 放在一起便于将来多端口监听时复用。
    let nonces = Arc::new(ReplayCache::new());
    println!("[UDP] 正在端口 {} 监听邻居（v2 签名心跳）...", port);

    loop {
        if let Ok((size, addr)) = socket.recv_from(&mut buf) {
            let msg = String::from_utf8_lossy(&buf[..size]);
            let hb = match heartbeat::parse_and_verify(&msg, &nonces) {
                Ok(h) => h,
                Err(e) => {
                    // 可疑报文（错配/坏签名/重放）单独告警，其余只记丢弃原因。
                    if e.is_suspicious() {
                        eprintln!("[UDP][WARN] 丢弃可疑心跳: {} (来自 {})", e, addr);
                    } else {
                        eprintln!("[UDP] 丢弃无效报文: {} (来自 {})", e, addr);
                    }
                    continue;
                }
            };

            // 自己发出的心跳（多网卡时会收到自己的回包）
            if hb.device_id == identity.device_id() {
                continue;
            }

            handle_heartbeat(
                &hb,
                addr.ip(),
                &socket,
                &identity,
                &my_name,
                port,
                &peer_manager,
                &pool,
                #[cfg(feature = "desktop")]
                app.as_ref(),
            )
            .await;
        }
    }
}

/// 向全网段发一次心跳（供手动触发「重新发现」）。
///
/// `identity` 由调用方持有；`username` 由调用方从数据库读好，
/// 这样本函数不必再摸数据库。
pub async fn send_single_broadcast(
    identity: Arc<identity::Identity>,
    port: u16,
    username: String,
) -> Result<(), String> {
    let socket = create_discovery_socket("0.0.0.0:0", false)
        .map_err(|e| format!("创建 socket 失败: {}", e))?;

    let msg = heartbeat::build(&identity, &username, port, 0, random_nonce(), false)
        .map_err(|e| format!("构造心跳失败: {}", e))?;

    for addr in get_smart_broadcast_addresses(port) {
        let _ = socket.send_to(msg.as_bytes(), &addr);
    }
    Ok(())
}
