// 在线用户管理模块
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// 心跳周期：广播端每 2 秒发一条 v2 签名心跳。
pub const HEARTBEAT_PERIOD: Duration = Duration::from_secs(2);
/// 连续丢失 3 次心跳才判定离线（3 × 2s ≈ 6s），单包抖动不掉线。
pub const HEARTBEAT_MISSED_LIMIT: u32 = 3;
/// 判定离线允许的最大静默时长。
pub const HEARTBEAT_OFFLINE_TIMEOUT: Duration = Duration::from_secs(6);

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Peer {
    pub id: String, // UUID
    pub name: String,
    pub addr: String,
    pub last_seen: u64,           // Unix 时间戳
    pub is_offline: bool,         // 是否离线
    pub available_memory_mb: u64, // 可用内存（MB）
    /// 连续未收到心跳的周期数；收到心跳即清零。不序列化给前端。
    #[serde(skip)]
    pub missed_beats: u32,
    /// 实际连接类型："lan" | "p2p"（由 transport 填充，序列化给前端）。
    #[serde(default)]
    pub transport_type: String,
    /// P2P 会话状态代码（无会话时为空）。
    #[serde(default)]
    pub p2p_state: String,
    /// P2P 失败原因代码（后端稳定枚举）。
    #[serde(default)]
    pub p2p_reason: String,
    /// P2P 会话是否连通（双通道存活分离：LAN 心跳存活与 P2P 存活互不覆盖，
    /// 见 effective_addr 的 LAN 健康判定）。不序列化给前端。
    #[serde(skip)]
    pub p2p_connected: bool,
}

// 全局在线用户列表
pub struct PeerManager {
    peers: Arc<RwLock<HashMap<String, Peer>>>, // key 是 UUID
}

impl PeerManager {
    pub fn new() -> Self {
        Self {
            peers: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn remove_peer(&self, id: &str) {
        if let Ok(mut peers) = self.peers.write() {
            if peers.remove(id).is_some() {
                println!("[peers] 已从内存中彻底移除用户: {}", id);
            }
        }
    }

    // 从数据库加载历史用户
    pub async fn load_from_db(&self, pool: &sqlx::Pool<sqlx::Sqlite>) -> Result<(), String> {
        println!("[peers] 从数据库加载历史用户...");

        let users = crate::db::get_all_users(pool).await?;

        let mut peers = self
            .peers
            .write()
            .map_err(|_| "peer 表锁中毒".to_string())?;
        for (id, name, addr, _last_seen, is_offline, available_memory_mb) in users {
            // S6 fail-closed 配套：用持久化地址为 TLS pin 表种子化，
            // 使重启后首个心跳到达前也能校验对端证书（不依赖内存 pin 的运气）。
            if !addr.is_empty() {
                crate::tls::set_pin(&addr, &id);
            }
            let peer = Peer {
                id: id.clone(),
                name,
                addr,
                // DB 里的负时间戳钳为 0，避免回绕成永不 stale 的「幽灵 peer」。
                last_seen: u64::try_from(_last_seen).unwrap_or(0),
                is_offline,
                available_memory_mb,
                missed_beats: 0,
                transport_type: "lan".to_string(),
                p2p_state: String::new(),
                p2p_reason: String::new(),
                p2p_connected: false,
            };
            peers.insert(id, peer);
        }

        println!("[peers] 已加载 {} 个历史用户", peers.len());
        Ok(())
    }

    // 添加或更新用户
    pub fn add_or_update(&self, id: String, name: String, addr: String) -> bool {
        self.add_or_update_with_memory(id, name, addr, 0)
    }

    // 添加或更新用户（包含内存信息）
    // 返回 true 表示是新用户或重新上线，false 表示只是更新
    pub fn add_or_update_with_memory(
        &self,
        id: String,
        name: String,
        addr: String,
        available_memory_mb: u64,
    ) -> bool {
        let now = now_secs();
        // 纵深防御：调用方（discovery）已在验签后限制字段，这里再设上限，
        // 防止未来新增调用方把未校验的网络字段直接写入内存表。
        if id.is_empty() || id.len() > 128 || addr.len() > 256 {
            return false;
        }
        let name: String = name.chars().take(128).collect();

        let mut peers = match self.peers.write() {
            Ok(p) => p,
            Err(_) => return false,
        };

        if let Some(peer) = peers.get_mut(&id) {
            // 已存在,更新信息
            let was_offline = peer.is_offline;
            peer.name = name;
            peer.addr = addr;
            peer.last_seen = now;
            peer.is_offline = false;
            peer.available_memory_mb = available_memory_mb;
            peer.missed_beats = 0;

            // 只在用户重新上线时打印日志
            if was_offline {
                println!(
                    "[peers] 用户重新上线: {} ({}) - 可用内存: {} MB",
                    peer.name, peer.id, available_memory_mb
                );
                return true; // 重新上线，返回 true
            }
            false // 只是更新，返回 false
        } else {
            // 新用户
            let peer = Peer {
                id: id.clone(),
                name: name.clone(),
                addr,
                last_seen: now,
                is_offline: false,
                available_memory_mb,
                missed_beats: 0,
                transport_type: "lan".to_string(),
                p2p_state: String::new(),
                p2p_reason: String::new(),
                p2p_connected: false,
            };
            println!(
                "[peers] 添加新用户: {} ({}) - 可用内存: {} MB",
                name, id, available_memory_mb
            );
            peers.insert(id, peer);
            true // 新用户，返回 true
        }
    }

    /// 查询单个 peer 的快照。锁中毒或不存在时返回 `None`。
    ///
    /// 供心跳层的地址采纳策略使用：判断「该设备是否已有活跃地址」，
    /// 从而决定是否忽略包内端口（见 `heartbeat::address_policy`）。
    pub fn get_peer(&self, id: &str) -> Option<Peer> {
        self.peers
            .read()
            .ok()
            .and_then(|peers| peers.get(id).cloned())
            .map(|mut p| {
                enrich_peer_transport(&mut p);
                p
            })
    }

    /// 收到一条有效心跳：刷新 last_seen、清零连续丢失计数。
    /// 若此前已被判离线，顺带恢复在线状态。
    pub fn mark_heartbeat(&self, peer_id: &str) {
        let now = now_secs();
        if let Ok(mut peers) = self.peers.write() {
            if let Some(peer) = peers.get_mut(peer_id) {
                peer.last_seen = now;
                peer.missed_beats = 0;
                if peer.is_offline {
                    peer.is_offline = false;
                    println!("[peers] 心跳恢复在线: {} ({})", peer.name, peer.id);
                }
            }
        }
    }

    /// 心跳定时巡检。
    ///
    /// `timeout` 为允许的最大静默时长（默认 `HEARTBEAT_OFFLINE_TIMEOUT`，
    /// 即 3 × 心跳周期 ≈ 6s）。静默不足 3 个周期只累计丢失次数，不判离线；
    /// 达到阈值才标记离线，并返回需要由调用方移除 + 写 DB 的 peer id。
    pub fn tick_heartbeats(&self, timeout: Duration) -> Vec<String> {
        let now = now_secs();
        let timeout_secs = timeout.as_secs().max(1);
        let period_secs = HEARTBEAT_PERIOD.as_secs().max(1);
        let mut offline = Vec::new();

        if let Ok(mut peers) = self.peers.write() {
            for (id, peer) in peers.iter_mut() {
                if peer.is_offline {
                    continue;
                }
                // P2P-only 在线不总是伴随心跳；已连通 P2P 会话跳过心跳离线判定
                // （在线可见性由 p2p_connected 镜像负责，不刷新 LAN 时间戳）。
                if peer.p2p_connected || crate::transport::is_connected_global(id) {
                    peer.missed_beats = 0;
                    continue;
                }
                let silent_secs = now.saturating_sub(peer.last_seen);
                let missed = (silent_secs / period_secs).min(u64::from(u32::MAX)) as u32;
                peer.missed_beats = missed;

                if silent_secs >= timeout_secs || missed >= HEARTBEAT_MISSED_LIMIT {
                    peer.is_offline = true;
                    println!(
                        "[peers] 连续丢失 {} 次心跳，判定离线: {} ({})",
                        peer.missed_beats, peer.name, peer.id
                    );
                    offline.push(id.clone());
                }
            }
        }
        offline
    }

    /// 设置 P2P 通道连通镜像（不触碰 LAN 心跳时间戳；双通道存活分离）。
    /// 连通时同时清离线位（对端可见在线），断开后离线判定恢复心跳语义。
    pub fn set_p2p_connected(&self, id: &str, connected: bool) {
        if let Ok(mut peers) = self.peers.write() {
            if let Some(peer) = peers.get_mut(id) {
                peer.p2p_connected = connected;
                if connected {
                    peer.is_offline = false;
                }
            }
        }
    }

    pub fn force_mark_offline(&self, id: &str) {
        if let Ok(mut peers) = self.peers.write() {
            if let Some(peer) = peers.get_mut(id) {
                if !peer.is_offline {
                    println!("[peers] 探测发现用户确已离线: {} ({})", peer.name, peer.id);
                    peer.is_offline = true;
                    peer.missed_beats = HEARTBEAT_MISSED_LIMIT;
                }
            }
        }
    }

    // 标记所有用户为"待确认"状态,然后检查哪些用户离线
    // 阈值与 tick_heartbeats 一致：3 × 心跳周期（6s），避免单包抖动误判。
    pub fn mark_stale_as_offline(&self) {
        let now = now_secs();
        let timeout_secs = HEARTBEAT_OFFLINE_TIMEOUT.as_secs();

        if let Ok(mut peers) = self.peers.write() {
            for peer in peers.values_mut() {
                if peer.p2p_connected || crate::transport::is_connected_global(&peer.id) {
                    continue;
                }
                let time_since_seen = now.saturating_sub(peer.last_seen);
                if time_since_seen >= timeout_secs && !peer.is_offline {
                    println!(
                        "[peers] 用户离线: {} ({}) - {}秒未见",
                        peer.name, peer.id, time_since_seen
                    );
                    peer.is_offline = true;
                    peer.missed_beats = HEARTBEAT_MISSED_LIMIT;
                }
            }
        }
    }

    // 获取所有用户（包括离线的）
    pub fn get_all_peers(&self) -> Vec<Peer> {
        // 先标记离线用户
        self.mark_stale_as_offline();

        match self.peers.read() {
            Ok(peers) => {
                let mut out: Vec<Peer> = peers.values().cloned().collect();
                for p in out.iter_mut() {
                    enrich_peer_transport(p);
                }
                out
            }
            Err(_) => Vec::new(),
        }
    }

    // 获取所有在线用户（过滤掉离线的）
    pub fn get_active_peers(&self) -> Vec<Peer> {
        match self.peers.read() {
            Ok(peers) => {
                let mut out: Vec<Peer> =
                    peers.values().filter(|p| !p.is_offline).cloned().collect();
                for p in out.iter_mut() {
                    enrich_peer_transport(p);
                }
                out
            }
            Err(_) => Vec::new(),
        }
    }
}

/// 用 transport 状态富化 peer 的连接类型展示字段（LAN 在线且非强制 P2P 时
/// 显示 lan；否则有 P2P 会话时显示 p2p）。
fn enrich_peer_transport(peer: &mut Peer) {
    if let Some(status) = crate::transport::status_for_global(&peer.id) {
        // 与 effective_addr 同口径：LAN 标签只给心跳新鲜的 LAN（防列表显示与实际路径不符）。
        let now = crate::heartbeat::now_secs().max(0) as u64;
        let lan_fresh =
            now.saturating_sub(peer.last_seen) <= HEARTBEAT_OFFLINE_TIMEOUT.as_secs() + 4;
        let lan_online = !peer.is_offline && !peer.addr.is_empty() && lan_fresh;
        peer.transport_type = if lan_online && !crate::transport::force_p2p_global() {
            "lan".to_string()
        } else {
            "p2p".to_string()
        };
        peer.p2p_state = status.state;
        peer.p2p_reason = status.reason;
    } else {
        peer.transport_type = "lan".to_string();
    }
}

impl Default for PeerManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn insert_peer(manager: &PeerManager, id: &str, last_seen: u64) {
        let mut peers = manager.peers.write().expect("test lock");
        peers.insert(
            id.to_string(),
            Peer {
                id: id.to_string(),
                name: id.to_string(),
                addr: "192.168.1.2:8889".to_string(),
                last_seen,
                is_offline: false,
                available_memory_mb: 0,
                missed_beats: 0,
                transport_type: "lan".to_string(),
                p2p_state: String::new(),
                p2p_reason: String::new(),
                p2p_connected: false,
            },
        );
    }

    #[test]
    fn mark_heartbeat_resets_missed_beats() {
        let manager = PeerManager::new();
        insert_peer(&manager, "dev-a", now_secs().saturating_sub(4));
        {
            let mut peers = manager.peers.write().expect("test lock");
            peers.get_mut("dev-a").expect("peer").missed_beats = 2;
            peers.get_mut("dev-a").expect("peer").is_offline = true;
        }
        manager.mark_heartbeat("dev-a");
        let peer = manager.get_peer("dev-a").expect("peer");
        assert_eq!(peer.missed_beats, 0);
        assert!(!peer.is_offline);
        assert!(now_secs().saturating_sub(peer.last_seen) <= 1);
    }

    #[test]
    fn tick_heartbeats_ignores_short_gaps() {
        let manager = PeerManager::new();
        insert_peer(&manager, "dev-b", now_secs().saturating_sub(4));
        let offline = manager.tick_heartbeats(HEARTBEAT_OFFLINE_TIMEOUT);
        assert!(offline.is_empty());
        let peer = manager.get_peer("dev-b").expect("peer");
        assert!(!peer.is_offline);
        assert_eq!(peer.missed_beats, 2);
    }

    #[test]
    fn tick_heartbeats_marks_offline_after_threshold() {
        let manager = PeerManager::new();
        insert_peer(&manager, "dev-c", now_secs().saturating_sub(7));
        let offline = manager.tick_heartbeats(HEARTBEAT_OFFLINE_TIMEOUT);
        assert_eq!(offline, vec!["dev-c".to_string()]);
        let peer = manager.get_peer("dev-c").expect("peer");
        assert!(peer.is_offline);
        assert!(peer.missed_beats >= HEARTBEAT_MISSED_LIMIT);
    }
}
