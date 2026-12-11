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
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs, UdpSocket as StdUdpSocket};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;

#[cfg(feature = "desktop")]
use tauri::{AppHandle, Emitter};

use crate::heartbeat::{self, AddressPolicy, ReplayCache, VerifiedHeartbeat};
use crate::identity;
use crate::peers::{PeerManager, HEARTBEAT_OFFLINE_TIMEOUT, HEARTBEAT_PERIOD};
use rand::RngCore;

const MULTICAST_IP: &str = "224.0.0.167";
/// 管理范围组播（239.255.0.0/16），家用路由器转发更可靠。
const ADMIN_MULTICAST_IP: &str = "239.255.0.1";
/// 心跳发送周期，与 `peers::HEARTBEAT_PERIOD` 保持一致。
const ANNOUNCE_INTERVAL: Duration = Duration::from_secs(2);
/// 单个目标最多发送次数：首次立即，随后指数退避。
const MAX_SEND_ATTEMPTS: u32 = 3;
const BACKOFF_BASE_MS: u64 = 250;
const BACKOFF_CAP_MS: u64 = 2_000;
const MAX_BACKOFF_SHIFT: u32 = 8;

/// 计算第 `attempt` 次发送的等待时长：0 表示首次立即发送（不等待），
/// 1 起为第一次失败后的重发等待，指数增长并封顶。
/// 纯函数，便于单测覆盖退避曲线。
fn broadcast_backoff(attempt: u32) -> Duration {
    if attempt == 0 {
        return Duration::ZERO;
    }
    let shift = (attempt - 1).min(MAX_BACKOFF_SHIFT);
    let factor = 1u64 << shift;
    Duration::from_millis(BACKOFF_BASE_MS.saturating_mul(factor).min(BACKOFF_CAP_MS))
}

/// 发送抖动：把 2s 周期随机提前 0–199ms，避免多机同步广播碰撞。
/// 只提前不延后，保证 3 次丢失仍落在 6s 判定阈值内。
fn announce_delay(jitter_byte: u8) -> Duration {
    let jitter = Duration::from_millis(u64::from(jitter_byte) % 200);
    ANNOUNCE_INTERVAL.saturating_sub(jitter)
}

/// 仅接受常见 LAN 网段；公网/环回/组播地址不参与子网广播推导。
fn is_lan_ip(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 169 && o[1] == 254)
}

fn lan_v4(addr: IpAddr) -> Option<Ipv4Addr> {
    match addr {
        IpAddr::V4(v4) if is_lan_ip(v4) => Some(v4),
        _ => None,
    }
}

/// 由网卡 IPv4 推导 /24 子网定向广播地址；非 LAN 地址返回 None。
fn subnet_broadcast(ip: Ipv4Addr) -> Option<Ipv4Addr> {
    if !is_lan_ip(ip) {
        return None;
    }
    let o = ip.octets();
    Some(Ipv4Addr::new(o[0], o[1], o[2], 255))
}

/// 尽力发现本机各网卡的 LAN IPv4。
/// 优先解析机器名（Windows COMPUTERNAME / Linux HOSTNAME 通常返回全部网卡地址），
/// 再用 UDP connect 探测常见网关段补齐；connect 不发包，只让内核选路。
fn local_subnet_ips() -> Vec<Ipv4Addr> {
    let mut ips = Vec::new();
    let hostname = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "localhost".to_string());
    if let Ok(addrs) = (hostname.as_str(), 0).to_socket_addrs() {
        ips.extend(addrs.filter_map(|addr| lan_v4(addr.ip())));
    }

    const PROBES: [&str; 5] = [
        "192.168.0.1",
        "192.168.1.1",
        "10.0.0.1",
        "172.16.0.1",
        "169.254.1.1",
    ];
    for probe in PROBES {
        let Ok(sock) = StdUdpSocket::bind("0.0.0.0:0") else {
            continue;
        };
        if sock.connect((probe, 9)).is_err() {
            continue;
        }
        let Ok(local) = sock.local_addr() else {
            continue;
        };
        if let Some(v4) = lan_v4(local.ip()) {
            ips.push(v4);
        }
    }

    ips.sort();
    ips.dedup();
    ips
}

/// 按各网卡子网生成定向广播地址 + 全局受限广播 + 组播。
/// 端口沿用既有约定：UI 端口 + 1。
fn get_smart_broadcast_addresses(port: u16) -> Vec<String> {
    let mut addrs = Vec::with_capacity(32);
    addrs.push(format!("255.255.255.255:{}", port));
    addrs.push(format!("{}:{}", MULTICAST_IP, port));
    addrs.push(format!("{}:{}", ADMIN_MULTICAST_IP, port));
    // iOS 个人热点固定网段（无法从本机网卡推导）
    addrs.push(format!("172.20.10.15:{}", port));
    addrs.push(format!("10.0.0.255:{}", port));

    let local_ips = local_subnet_ips();
    for ip in &local_ips {
        if let Some(bcast) = subnet_broadcast(*ip) {
            addrs.push(format!("{}:{}", bcast, port));
        }
    }
    // 网卡枚举失败时的兜底：保留旧版常见热点网段扫描
    if local_ips.is_empty() {
        for i in 0..=255u8 {
            addrs.push(format!("192.168.{}.255:{}", i, port));
        }
    }

    addrs.sort();
    addrs.dedup();
    addrs
}

// 创建支持广播和组播的 UDP socket
fn create_discovery_socket(
    bind_addr: &str,
    is_listener: bool,
) -> Result<StdUdpSocket, std::io::Error> {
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

    let std_socket: StdUdpSocket = socket.into();

    if is_listener {
        let interface = Ipv4Addr::UNSPECIFIED;
        for group in [MULTICAST_IP, ADMIN_MULTICAST_IP] {
            if let Ok(multi_addr) = group.parse::<Ipv4Addr>() {
                let _ = std_socket.join_multicast_v4(&multi_addr, &interface);
            }
        }
    } else {
        std_socket.set_broadcast(true)?;
        let _ = std_socket.set_multicast_ttl_v4(1);
    }

    Ok(std_socket)
}

/// 监听 socket 用 tokio 版本：`recv_from` 不阻塞 runtime，
/// 才能与 2s 巡检定时器在同一个 `select!` 里并行。
fn create_tokio_discovery_socket(bind_addr: &str) -> Result<UdpSocket, std::io::Error> {
    let std_socket = create_discovery_socket(bind_addr, true)?;
    std_socket.set_nonblocking(true)?;
    UdpSocket::from_std(std_socket)
}

/// 单目标发送：首次立即，失败后按 `broadcast_backoff` 指数退避重试。
async fn send_with_backoff(socket: &StdUdpSocket, msg: &[u8], target: &str) {
    let mut attempt = 0u32;
    loop {
        match socket.send_to(msg, target) {
            Ok(_) => return,
            Err(e) => {
                attempt += 1;
                if attempt >= MAX_SEND_ATTEMPTS {
                    eprintln!(
                        "[discovery] 心跳发送失败（已重试 {} 次）: {} - {}",
                        attempt - 1,
                        target,
                        e
                    );
                    return;
                }
                tokio::time::sleep(broadcast_backoff(attempt)).await;
            }
        }
    }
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
            eprintln!("[discovery] 创建发送 socket 失败: {}", e);
            return;
        }
    };

    println!("[discovery] 开始按网卡子网定向广播 + 组播发送心跳（v2 签名）...");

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
        let nonce = random_nonce();
        let msg = match heartbeat::build(
            &identity,
            &username,
            port,
            available_memory_mb,
            nonce,
            false,
        ) {
            Ok(m) => m,
            Err(e) => {
                // 名字非法只可能是本地用户名被改坏了，重试下一轮
                eprintln!("[discovery] 构造心跳失败: {}", e);
                tokio::time::sleep(ANNOUNCE_INTERVAL).await;
                continue;
            }
        };

        // 按各网卡子网定向广播 + 受限广播 + 双组播；失败按退避重试。
        for addr in &target_addrs {
            send_with_backoff(&socket, msg.as_bytes(), addr).await;
        }

        // 发送单播到自定义设备（支持 IP 和 域名/主机名）
        let custom_peers = crate::db::get_custom_peers(&pool).await;
        let now = Instant::now();
        for peer in &custom_peers {
            if peer.contains(':') {
                // IP 路径：直接发送
                send_with_backoff(&socket, msg.as_bytes(), peer).await;
            } else {
                // DNS 路径：域名/主机名
                let with_port = format!("{}:{}", peer, port);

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
                                eprintln!("[discovery] DNS 解析失败 ({}): {}", peer, e);
                                Vec::new()
                            }
                        }
                    }
                };

                for addr in &addrs {
                    let target = addr.to_string();
                    send_with_backoff(&socket, msg.as_bytes(), &target).await;
                }
            }
        }

        // 只提前不延后的抖动，维持 2s 心跳节奏且不撑破 6s 离线阈值。
        tokio::time::sleep(announce_delay(nonce[0])).await;
    }
}

/// 地址探测节流：同一 (did, candidate) 10 秒内只探测一次，防心跳周期
/// (2s) 反复对不可达/伪造地址发起连接。
fn address_probe_throttle_allows(key: &str) -> bool {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};
    static LAST: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
    let map = LAST.get_or_init(|| Mutex::new(HashMap::new()));
    let Ok(mut m) = map.lock() else {
        return false;
    };
    let now = Instant::now();
    if let Some(t) = m.get(key) {
        if now.duration_since(*t) < Duration::from_secs(10) {
            return false;
        }
    }
    if m.len() > 1024 {
        m.retain(|_, t| now.duration_since(*t) < Duration::from_secs(60));
    }
    m.insert(key.to_string(), now);
    true
}

/// 对候选新地址做 mTLS 探测并在校验通过后采纳（见 handle_heartbeat 内说明）。
fn spawn_address_probe(
    did: String,
    candidate: String,
    name: String,
    available_memory_mb: u64,
    peer_manager: Arc<PeerManager>,
    pool: sqlx::Pool<sqlx::Sqlite>,
) {
    let throttle_key = format!("{did}|{candidate}");
    if !address_probe_throttle_allows(&throttle_key) {
        return;
    }
    tokio::spawn(async move {
        match crate::tls::probe_peer_identity(&candidate, &did).await {
            Ok(()) => {
                crate::tls::set_pin(&candidate, &did);
                peer_manager.add_or_update_with_memory(
                    did.clone(),
                    name.clone(),
                    candidate.clone(),
                    available_memory_mb,
                );
                let _ = crate::db::save_or_update_user(
                    &pool,
                    did.clone(),
                    name,
                    candidate.clone(),
                    false,
                    available_memory_mb,
                )
                .await;
                println!(
                    "[discovery] 对端 {} 地址已更新为 {}（mTLS 探测校验通过）",
                    did, candidate
                );
            }
            Err(e) => {
                eprintln!(
                    "[discovery][WARN] 对端 {} 新地址 {} 探测失败: {}",
                    did, candidate, e
                );
            }
        }
    });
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
            eprintln!("[discovery][WARN] 公钥无法解析: {}", hb.device_id);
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

    // 数据库错误（observe Failed）：不采纳地址、不写 pin、不触发补发。
    // 此前 Failed 被映射为 Tofu 继续采纳，忙锁/竞态时会对端无记录却已上线。
    if matches!(outcome, crate::trust::ObserveOutcome::Failed(_)) {
        eprintln!(
            "[discovery][WARN] 对端 {} 信任表写入失败，忽略其心跳",
            hb.device_id
        );
        return;
    }

    // 换钥或已撤销的设备：心跳可以收下（便于用户看到告警），但不采纳任何状态。
    if !outcome.allows_connection() {
        eprintln!(
            "[discovery][WARN] 对端 {} 已被撤销（{}），忽略其心跳",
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

    // Ignore 策略的地址僵局修复：已知设备自旧地址持续以新源地址发来已验签
    // 心跳时（DHCP 换址），旧地址已不可达，但直接采纳包内地址会被重放劫持。
    // 改走异步 mTLS 探测：仅当新地址上的证书 SPKI 与已知 DID 一致（持有私钥）
    // 才采纳新地址并更新 pin。重放旧包的攻击者没有私钥，探测必然失败。
    // 不处理则旧地址被心跳无限续命、发送永远连向失效地址（实测故障）。
    if policy == AddressPolicy::Ignore {
        let candidate = format!("{}:{}", from_ip, hb.port);
        if candidate != peer_addr && candidate.parse::<std::net::SocketAddr>().is_ok() {
            spawn_address_probe(
                hb.device_id.clone(),
                candidate,
                hb.name.clone(),
                hb.available_memory_mb,
                peer_manager.clone(),
                pool.clone(),
            );
        }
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
    // S8：一条有效心跳就清零连续丢失计数（并刷新 last_seen）。
    // 单包迟到/抖动不会让对端被误判离线。
    peer_manager.mark_heartbeat(&hb.device_id);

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
            "[discovery] 发现用户: {} ({}) at {} (可用内存: {} MB)，准备检查补发队列...",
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
            // 经 transport 解析（force_p2p 时走桥，auto 时健康 LAN 优先）。
            let peer_addr_clone =
                crate::transport::resolve_addr_for(&peer_id_clone, &peer_addr_clone);
            if let Err(e) = crate::network::messaging::resend_pending_messages(
                &pool_clone,
                &peer_id_clone,
                &peer_addr_clone,
                app_clone,
            )
            .await
            {
                eprintln!("[discovery] 补发消息严重失败: {}", e);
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
            let _ = socket.send_to(reply.as_bytes(), &target).await;
        }
    }
}

/// 监听邻居的 v2 签名心跳（桌面版与 Web 版共用，差异仅在 `app`）。
///
/// 收到有效心跳交给 `handle_heartbeat`；同时每 2s 跑一次 `tick_heartbeats`，
/// 连续 3 个周期（≈6s）没心跳的 peer 才从内存移除并写回 DB `is_offline`。
pub async fn start_listening(
    identity: Arc<identity::Identity>,
    my_name: String,
    port: u16,
    peer_manager: Arc<PeerManager>,
    pool: sqlx::Pool<sqlx::Sqlite>,
    #[cfg(feature = "desktop")] app: Option<AppHandle>,
) {
    let bind_addr = format!("0.0.0.0:{}", port);
    let socket = match create_tokio_discovery_socket(&bind_addr) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[discovery] 创建监听 socket 失败: {}", e);
            return;
        }
    };

    let mut buf = [0u8; 1024];
    // 重放缓存按进程共享：同一台机器只有一个监听循环，但缓存与校验逻辑
    // 放在一起便于将来多端口监听时复用。
    let nonces = Arc::new(ReplayCache::new());
    let mut ticker = tokio::time::interval(HEARTBEAT_PERIOD);
    ticker.tick().await; // 消费 interval 的第一次立即触发
    let mut tick_count: u64 = 0;
    println!("[discovery] 正在端口 {} 监听邻居（v2 签名心跳）...", port);

    loop {
        tokio::select! {
            recv = socket.recv_from(&mut buf) => {
                let (size, addr) = match recv {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("[discovery] 接收心跳失败: {}", e);
                        continue;
                    }
                };
                let msg = String::from_utf8_lossy(&buf[..size]);
                let hb = match heartbeat::parse_and_verify(&msg, &nonces) {
                    Ok(h) => h,
                    Err(e) => {
                        // 可疑报文（错配/坏签名/重放）单独告警，其余只记丢弃原因。
                        if e.is_suspicious() {
                            eprintln!("[discovery][WARN] 丢弃可疑心跳: {} (来自 {})", e, addr);
                        } else {
                            eprintln!("[discovery] 丢弃无效报文: {} (来自 {})", e, addr);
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
            _ = ticker.tick() => {
                tick_count += 1;
                // 周期清理过期 nonce 条目（此前仅在缓存满时惰性清理）。
                nonces.prune(heartbeat::now_secs());
                let offline_ids = peer_manager.tick_heartbeats(HEARTBEAT_OFFLINE_TIMEOUT);
                for id in offline_ids {
                    // 先取快照写 DB，再从内存彻底移除：历史记录仍可见 is_offline。
                    if let Some(peer) = peer_manager.get_peer(&id) {
                        let _ = crate::db::save_or_update_user(
                            &pool,
                            id.clone(),
                            peer.name.clone(),
                            peer.addr.clone(),
                            true,
                            peer.available_memory_mb,
                        )
                        .await;
                    }
                    peer_manager.remove_peer(&id);
                    println!("[discovery] peer 超时离线并从内存移除: {}", id);
                }
                // 在线停滞补发重试：补发只在重连边沿触发时，对端保持在线而
                // 补发失败（握手/投递失败）后永远不再重试。约每 60 秒对在线
                // 对端再扫一轮 pending（在途互斥防重入）。
                if tick_count.is_multiple_of(30) {
                    for peer in peer_manager.get_all_peers() {
                        if peer.is_offline {
                            continue;
                        }
                        // 经 transport 解析：P2P-only（addr 空）周期补发同样覆盖。
                        let paddr =
                            crate::transport::resolve_addr_for(&peer.id, &peer.addr);
                        if paddr.is_empty() {
                            continue;
                        }
                        let pool_c = pool.clone();
                        let pid = peer.id.clone();
                        #[cfg(feature = "desktop")]
                        let app_c = app.clone();
                        #[cfg(not(feature = "desktop"))]
                        let app_c: Option<()> = None;
                        tokio::spawn(async move {
                            let _ = crate::network::messaging::resend_pending_messages(
                                &pool_c, &pid, &paddr, app_c,
                            )
                            .await;
                        });
                    }
                }
            }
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
        send_with_backoff(&socket, msg.as_bytes(), &addr).await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_first_send_is_immediate() {
        assert_eq!(broadcast_backoff(0), Duration::ZERO);
    }

    #[test]
    fn backoff_grows_exponentially_and_is_capped() {
        assert_eq!(broadcast_backoff(1), Duration::from_millis(250));
        assert_eq!(broadcast_backoff(2), Duration::from_millis(500));
        assert_eq!(broadcast_backoff(3), Duration::from_millis(1000));
        assert_eq!(broadcast_backoff(4), Duration::from_millis(2000));
        assert_eq!(broadcast_backoff(5), Duration::from_millis(2000));
        assert_eq!(broadcast_backoff(u32::MAX), Duration::from_millis(2000));
    }

    #[test]
    fn jitter_only_shortens_the_interval() {
        assert_eq!(announce_delay(0), ANNOUNCE_INTERVAL);
        assert!(announce_delay(255) <= ANNOUNCE_INTERVAL);
        assert!(announce_delay(255) >= ANNOUNCE_INTERVAL - Duration::from_millis(199));
    }

    #[test]
    fn subnet_broadcast_only_for_lan() {
        assert_eq!(
            subnet_broadcast(Ipv4Addr::new(192, 168, 1, 50)),
            Some(Ipv4Addr::new(192, 168, 1, 255))
        );
        assert_eq!(
            subnet_broadcast(Ipv4Addr::new(10, 0, 3, 7)),
            Some(Ipv4Addr::new(10, 0, 3, 255))
        );
        assert_eq!(subnet_broadcast(Ipv4Addr::LOCALHOST), None);
        assert_eq!(subnet_broadcast(Ipv4Addr::new(8, 8, 8, 8)), None);
    }
}
