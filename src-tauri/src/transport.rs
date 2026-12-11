//! TransportManager：LAN 优先、P2P 兜底的连接管理层。
//!
//! 设计见 docs/P2P_DESIGN.md。核心不变量：
//! - 按设备 DID 管理会话；同一 DID 至多一个当前代次会话。
//! - 健康 LAN 路径优先（mode=auto）；force_p2p 仅测试强制走桥。
//! - 临时桥地址永不写入持久化 peer 地址；pin 仅经注册表+临时 pin 表。
//! - P2P 关闭/信令不可达时，本模块全部回退为 LAN 原路径（effective_addr
//!   在无桥时返回原地址），现有功能不受影响。
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{Pool, Sqlite};
use tokio::sync::{mpsc, Mutex as AsyncMutex, Notify};
use uuid::Uuid;

use webrtc::data_channel::{DataChannel, RTCDataChannelInit};
use webrtc::peer_connection::{
    PeerConnection, PeerConnectionBuilder, RTCConfigurationBuilder, RTCIceCandidateInit,
    RTCIceServer,
};

use crate::identity::Identity;
use crate::peers::PeerManager;
use crate::signaling::SignalingHandle;
use crate::signaling_proto::{
    b64d, b64e, decode_and_verify_invite, encode_invite, make_invite, validate_candidate,
    validate_sdp, validate_signaling_url, validate_stun_url, verify_envelope, Envelope, SeqTracker,
};

// ── 设置 ──────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct P2pSettings {
    pub enabled: bool,
    pub signaling_url: String,
    pub stun_urls: Vec<String>,
    /// auto | force_p2p
    pub mode: String,
    pub allow_loopback: bool,
}

impl Default for P2pSettings {
    fn default() -> Self {
        P2pSettings {
            enabled: false,
            signaling_url: String::new(),
            stun_urls: Vec::new(),
            mode: "auto".to_string(),
            allow_loopback: false,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct P2pStatusView {
    pub did: String,
    pub state: String,
    pub reason: String,
    pub transport: String,
    pub ice_pair: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum P2pState {
    Disabled,
    Signaling,
    IceNegotiating,
    DirectVerified,
    Authenticating,
    Connected,
    Failed,
    Disconnected,
    Closing,
}

impl P2pState {
    pub fn as_str(&self) -> &'static str {
        match self {
            P2pState::Disabled => "disabled",
            P2pState::Signaling => "signaling",
            P2pState::IceNegotiating => "ice_negotiating",
            P2pState::DirectVerified => "direct_verified",
            P2pState::Authenticating => "authenticating",
            P2pState::Connected => "connected",
            P2pState::Failed => "failed",
            P2pState::Disconnected => "disconnected",
            P2pState::Closing => "closing",
        }
    }
    fn is_terminal(&self) -> bool {
        matches!(
            self,
            P2pState::Failed | P2pState::Disconnected | P2pState::Closing
        )
    }
}

// ── 构造上下文 ────────────────────────────────────────────────────────────

pub struct TransportContext {
    pub internal_did_key: [u8; 32],
    pub tls_acceptor: tokio_rustls::TlsAcceptor,
    /// 内部对等面地址（127.0.0.1:port+2）。
    pub upstream: String,
    /// 状态事件出口（桌面 Tauri 事件 + Web 广播由调用方组装）
    pub emit: Arc<dyn Fn(Value) + Send + Sync>,
}

// ── 会话 ──────────────────────────────────────────────────────────────────

struct Session {
    did: String,
    // 对端公钥（准入校验已用，保留作会话绑定记录）。
    #[allow(dead_code)]
    pubkey: [u8; 32],
    generation: u64,
    session_id: String,
    initiator: bool,
    state: AsyncMutex<P2pState>,
    reason: AsyncMutex<String>,
    /// 发起方携带的邀请哈希（首次连接时 offer 须回带以供消耗核验）。
    invite_hash: Option<String>,
    seq_out: AtomicU64,
    last_seq_in: AsyncMutex<u64>,
    pc: AsyncMutex<Option<Arc<dyn PeerConnection>>>,
    /// 我方 offer 的签名（供 answer 的 bind 校验），base64。用 RwLock 以便
    /// 同步的候选回调（handler）也能读取 bind。
    offer_sig: RwLock<String>,
    /// 当前 bind（offer 签名哈希），base64；协商前全零
    bind: RwLock<String>,
    /// 同步镜像（无锁读路径用）
    eq_state: AtomicU64,
    eq_reason: RwLock<String>,
    eq_pair: RwLock<Option<String>>,
    pending_candidates: AsyncMutex<VecDeque<RTCIceCandidateInit>>,
    remote_desc_set: AtomicBool,
    candidate_count: AtomicUsize,
    bridge_addr: AsyncMutex<Option<String>>,
    bridge_task: AsyncMutex<Option<tokio::task::AbortHandle>>,
    dc_in_task: AsyncMutex<Option<tokio::task::AbortHandle>>,
    cancelled: AtomicBool,
    probe_dc: AsyncMutex<Option<crate::p2p::DcStream>>,
    auth_flag: AtomicBool,
    auth_notify: Arc<Notify>,
    ice_pair: AsyncMutex<Option<String>>,
    dc_counter: AtomicU64,
    signaling_url: String,
}

impl Session {
    fn next_seq(&self) -> u64 {
        self.seq_out.fetch_add(1, Ordering::SeqCst) + 1
    }
    async fn set_state(&self, s: P2pState, reason: &str) {
        *self.state.lock().await = s;
        *self.reason.lock().await = reason.to_string();
    }
}

// ── Manager ───────────────────────────────────────────────────────────────

pub struct TransportManager {
    identity: Arc<Identity>,
    pool: Pool<Sqlite>,
    peer_manager: Arc<PeerManager>,
    ctx: TransportContext,
    settings: RwLock<P2pSettings>,
    // std RwLock：同步入队路径（sign_and_send 的候选回调）必须无 await 取句柄，
    // 保证信令严格按 seq 顺序入队（spawn-per-envelope 会重排）。
    clients: RwLock<HashMap<String, SignalingHandle>>,
    sessions: AsyncMutex<HashMap<String, Arc<Session>>>,
    /// 待消耗邀请：invite_id_sha256(b64) → exp。
    pending_invites: AsyncMutex<HashMap<String, i64>>,
    bridge_registry: RwLock<HashMap<String, (String, u64)>>,
    gen_counter: AtomicU64,
    seq_tracker: AsyncMutex<SeqTracker>,
    inbound_started: AtomicBool,
    inbound_tx: AsyncMutex<Option<mpsc::Sender<Envelope>>>,
    /// 操作员主动断开/移除的 DID 抑制集：自动重连与延迟重试不得复活，
    /// 仅手动 connect_peer 清除。
    suppressed: AsyncMutex<std::collections::HashSet<String>>,
    /// 跨代次重试记账：did → (连续失败次数, 末次失败時刻)，成功连通清零。
    retry_state: AsyncMutex<HashMap<String, (usize, i64)>>,
    my_did: String,
}

static GLOBAL_TRANSPORT: OnceLock<Arc<TransportManager>> = OnceLock::new();

pub fn set_global(mgr: Arc<TransportManager>) -> Result<(), Arc<TransportManager>> {
    GLOBAL_TRANSPORT.set(mgr)
}

pub fn global() -> Option<&'static Arc<TransportManager>> {
    GLOBAL_TRANSPORT.get()
}

/// 自由函数：按 DID 解析有效地址（无 manager 时原样返回 fallback）。
pub fn resolve_addr_for(did: &str, fallback: &str) -> String {
    match global() {
        Some(m) => m.effective_addr(did, fallback),
        None => fallback.to_string(),
    }
}

pub fn is_connected_global(did: &str) -> bool {
    global().map(|m| m.is_connected(did)).unwrap_or(false)
}

pub fn force_p2p_global() -> bool {
    global()
        .map(|m| {
            let s = m.settings();
            s.enabled && s.mode == "force_p2p"
        })
        .unwrap_or(false)
}

pub fn bridge_expected_did(addr: &str) -> Option<String> {
    global().and_then(|m| m.bridge_expected_did(addr))
}

pub fn status_for_global(did: &str) -> Option<P2pStatusView> {
    global().and_then(|m| m.status_for(did))
}

/// 关闭指定 DID 的 P2P 会话（trust 撤销/删除用户钩子）。
pub fn close_session_for(did: &str) {
    if let Some(m) = global() {
        let mgr = m.clone();
        let did = did.to_string();
        tokio::spawn(async move { mgr.close_session(&did, true).await });
    }
}

const KV_ENABLED: &str = "p2p_enabled";
const KV_SIGNALING: &str = "p2p_signaling_url";
const KV_STUN: &str = "p2p_stun_urls";
const KV_MODE: &str = "p2p_mode";
const KV_ALLOW_LOOPBACK: &str = "p2p_allow_loopback";

async fn kv_get(pool: &Pool<Sqlite>, key: &str) -> Option<String> {
    sqlx::query_scalar("SELECT value FROM settings WHERE key = ?")
        .bind(key)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
}

async fn kv_set(pool: &Pool<Sqlite>, key: &str, value: &str) -> Result<(), String> {
    sqlx::query(
        "INSERT INTO settings(key,value) VALUES(?,?) \
         ON CONFLICT(key) DO UPDATE SET value=excluded.value",
    )
    .bind(key)
    .bind(value)
    .execute(pool)
    .await
    .map_err(|e| format!("保存 P2P 设置失败: {e}"))?;
    Ok(())
}

/// 环境变量覆盖只接受合法值；非法值忽略并告警（保留 DB 值），避免静默误配置。
fn env_override(s: &mut P2pSettings) {
    fn parse_bool(v: &str) -> Option<bool> {
        match v.trim().to_ascii_lowercase().as_str() {
            "1" | "true" => Some(true),
            "0" | "false" => Some(false),
            _ => None,
        }
    }
    if let Ok(v) = std::env::var("LANCHAT_P2P_ENABLED") {
        match parse_bool(&v) {
            Some(b) => s.enabled = b,
            None => eprintln!("[P2P] 环境变量 LANCHAT_P2P_ENABLED 非法，已忽略: {v}"),
        }
    }
    if let Ok(v) = std::env::var("LANCHAT_P2P_SIGNALING_URL") {
        let v = v.trim();
        if !v.is_empty() {
            if validate_signaling_url(v).is_ok() {
                s.signaling_url = v.to_string();
            } else {
                eprintln!("[P2P] 环境变量 LANCHAT_P2P_SIGNALING_URL 非法，已忽略");
            }
        }
    }
    if let Ok(v) = std::env::var("LANCHAT_P2P_STUN_URLS") {
        let mut urls = Vec::new();
        for entry in v.split(',') {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            if validate_stun_url(entry).is_ok() {
                urls.push(entry.to_string());
            } else {
                eprintln!("[P2P] 环境变量 STUN 条目非法，已忽略该条: {entry}");
            }
        }
        s.stun_urls = urls;
    }
    if let Ok(v) = std::env::var("LANCHAT_P2P_MODE") {
        if v == "force_p2p" || v == "auto" {
            s.mode = v;
        }
    }
    if let Ok(v) = std::env::var("LANCHAT_P2P_ALLOW_LOOPBACK") {
        match parse_bool(&v) {
            Some(b) => s.allow_loopback = b,
            None => eprintln!("[P2P] 环境变量 LANCHAT_P2P_ALLOW_LOOPBACK 非法，已忽略: {v}"),
        }
    }
}

impl TransportManager {
    pub fn new(
        identity: Arc<Identity>,
        pool: Pool<Sqlite>,
        peer_manager: Arc<PeerManager>,
        ctx: TransportContext,
    ) -> Self {
        let my_did = identity.device_id();
        TransportManager {
            identity,
            pool,
            peer_manager,
            ctx,
            settings: RwLock::new(P2pSettings::default()),
            clients: RwLock::new(HashMap::new()),
            suppressed: AsyncMutex::new(std::collections::HashSet::new()),
            retry_state: AsyncMutex::new(HashMap::new()),
            sessions: AsyncMutex::new(HashMap::new()),
            pending_invites: AsyncMutex::new(HashMap::new()),
            bridge_registry: RwLock::new(HashMap::new()),
            gen_counter: AtomicU64::new(0),
            seq_tracker: AsyncMutex::new(SeqTracker::new()),
            inbound_started: AtomicBool::new(false),
            inbound_tx: AsyncMutex::new(None),
            my_did,
        }
    }

    pub fn settings(&self) -> P2pSettings {
        self.settings.read().map(|s| s.clone()).unwrap_or_default()
    }

    /// 初始化：建表、加载设置、启信令分发与保活任务。由 start_server spawn
    pub async fn init(self: &Arc<Self>) {
        if let Err(e) = self.ensure_schema().await {
            eprintln!("[P2P] p2p_peers 建表失败: {e}");
            return;
        }
        // peer_identity 为懒建表（observe 时创建）；信令入口的信任复核 fail-closed
        // 依赖该表存在，启动期先建表避免首帧因表缺失被误拒。
        if let Err(e) = crate::trust::ensure_schema(&self.pool).await {
            eprintln!("[P2P] peer_identity 建表失败: {e}");
        }
        let mut s = P2pSettings::default();
        if let Some(v) = kv_get(&self.pool, KV_ENABLED).await {
            s.enabled = v == "1";
        }
        s.signaling_url = kv_get(&self.pool, KV_SIGNALING).await.unwrap_or_default();
        if let Some(v) = kv_get(&self.pool, KV_STUN).await {
            s.stun_urls = v
                .split(',')
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect();
        }
        if let Some(v) = kv_get(&self.pool, KV_MODE).await {
            if v == "force_p2p" || v == "auto" {
                s.mode = v;
            }
        }
        if let Some(v) = kv_get(&self.pool, KV_ALLOW_LOOPBACK).await {
            s.allow_loopback = v == "1";
        }
        env_override(&mut s);
        if let Ok(mut g) = self.settings.write() {
            *g = s;
        }
        self.start_dispatch_loop().await;
        self.spawn_keepalive();
        if self.settings().enabled {
            let urls = self.known_signaling_urls().await;
            for u in urls {
                let _ = self.ensure_client(&u).await;
            }
            // 自动重连已知设备（字典序小者发起）
            self.auto_reconnect_all().await;
        }
        println!(
            "[P2P] TransportManager 初始化完成（enabled={}）",
            self.settings().enabled
        );
    }

    async fn ensure_schema(&self) -> Result<(), String> {
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS p2p_peers (\
             did TEXT PRIMARY KEY, pubkey BLOB NOT NULL, display_name TEXT, \
             signaling_url TEXT NOT NULL, created_at INTEGER NOT NULL)",
        )
        .execute(&self.pool)
        .await
        .map_err(|e| format!("建表失败: {e}"))?;
        Ok(())
    }

    async fn known_signaling_urls(&self) -> Vec<String> {
        let mut urls = Vec::new();
        if !self.settings().signaling_url.is_empty() {
            urls.push(self.settings().signaling_url.clone());
        }
        if let Ok(rows) =
            sqlx::query_scalar::<_, String>("SELECT DISTINCT signaling_url FROM p2p_peers")
                .fetch_all(&self.pool)
                .await
        {
            for u in rows {
                if !urls.contains(&u) {
                    urls.push(u);
                }
            }
        }
        urls
    }

    pub async fn update_settings(
        self: &Arc<Self>,
        new: P2pSettings,
    ) -> Result<P2pSettings, String> {
        // 校验先行：信令 URL 与每条 STUN（拒绝 TURN）。
        if !new.signaling_url.is_empty() {
            validate_signaling_url(&new.signaling_url)?;
        }
        for u in &new.stun_urls {
            validate_stun_url(u)?;
        }
        kv_set(&self.pool, KV_ENABLED, if new.enabled { "1" } else { "0" }).await?;
        kv_set(&self.pool, KV_SIGNALING, &new.signaling_url).await?;
        kv_set(&self.pool, KV_STUN, &new.stun_urls.join(",")).await?;
        kv_set(&self.pool, KV_MODE, &new.mode).await?;
        kv_set(
            &self.pool,
            KV_ALLOW_LOOPBACK,
            if new.allow_loopback { "1" } else { "0" },
        )
        .await?;

        let mut effective = new;
        env_override(&mut effective);
        let old_url = self.settings().signaling_url.clone();
        if let Ok(mut g) = self.settings.write() {
            *g = effective.clone();
        }

        if !effective.enabled {
            self.stop_all_clients().await;
            self.close_all_sessions().await;
            return Ok(effective);
        }
        // 用户重新启用视为新的连接意图：清除主动断开抑制，允许自动重连。
        self.suppressed.lock().await.clear();
        if !effective.signaling_url.is_empty() {
            if effective.signaling_url != old_url {
                // 地址变更：旧客户端停用，新地址重新认证（会话由重连重建）
                self.stop_all_clients().await;
            }
            let _ = self.ensure_client(&effective.signaling_url.clone()).await;
        }
        for u in self.known_signaling_urls().await {
            let _ = self.ensure_client(&u).await;
        }
        self.auto_reconnect_all().await;
        Ok(effective)
    }

    async fn stop_all_clients(&self) {
        let clients: Vec<SignalingHandle> = {
            let mut guard = match self.clients.write() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.drain().map(|(_, c)| c).collect()
        };
        for c in clients {
            c.stop();
        }
    }

    async fn close_all_sessions(&self) {
        let dids: Vec<String> = self.sessions.lock().await.keys().cloned().collect();
        for d in dids {
            self.close_session(&d, false).await;
        }
    }

    // ── 地址解析 ──────────────────────────────────────────────────────

    /// 有效目标地址：健康 LAN 优先（auto），否则桥地址，否则原地址。
    /// LAN 健康按心跳新鲜度判定（last_seen 仅由 LAN 心跳刷新，P2P 保活不触碰），
    /// 双通道存活分离：P2P 连通不会把已死 LAN 伪装成健康。
    /// force_p2p 模式下无桥即返回空（不回退 LAN，保证测试路径真实）。
    pub fn effective_addr(&self, did: &str, fallback: &str) -> String {
        let settings = self.settings();
        let force = settings.enabled && settings.mode == "force_p2p";
        let peer = self.peer_manager.get_peer(did);
        if force {
            return self.bridge_addr_for(did).unwrap_or_default();
        }
        if let Some(p) = &peer {
            let now = crate::heartbeat::now_secs().max(0) as u64;
            let lan_fresh = now.saturating_sub(p.last_seen)
                <= crate::peers::HEARTBEAT_OFFLINE_TIMEOUT.as_secs() + 4;
            if !p.is_offline && !p.addr.is_empty() && lan_fresh {
                return p.addr.clone();
            }
        }
        if let Some(b) = self.bridge_addr_for(did) {
            return b;
        }
        if let Some(p) = &peer {
            if !p.addr.is_empty() {
                return p.addr.clone();
            }
        }
        fallback.to_string()
    }

    pub fn is_connected(&self, did: &str) -> bool {
        // 同步查询：桥注册表即连通镜像（会话关闭先摘桥，见 teardown_bridge）。
        // 状态快照另见 Session 的 eq_state 同步镜像字段。
        if self.bridge_addr_for(did).is_none() {
            return false;
        }
        // bridge 存在即表示已进入 Connected 并启桥；会话关闭先摘桥
        true
    }

    pub fn bridge_addr_for(&self, did: &str) -> Option<String> {
        let reg = self.bridge_registry.read().ok()?;
        reg.iter()
            .find(|(_, (d, _))| d == did)
            .map(|(addr, _)| addr.clone())
    }

    pub fn bridge_expected_did(&self, addr: &str) -> Option<String> {
        self.bridge_registry
            .read()
            .ok()
            .and_then(|r| r.get(addr).map(|(d, _)| d.clone()))
    }

    pub fn status_for(&self, did: &str) -> Option<P2pStatusView> {
        // 同步路径：从 sessions 映射取会话，状态快照在 eq_state 原子镜像中
        let sessions = self.sessions.try_lock().ok()?;
        let s = sessions.get(did)?;
        let st = s.eq_state.load(Ordering::SeqCst);
        Some(P2pStatusView {
            did: did.to_string(),
            state: state_from_code(st).as_str().to_string(),
            reason: s
                .eq_reason
                .read()
                .ok()
                .map(|g| g.clone())
                .unwrap_or_default(),
            transport: "p2p".into(),
            ice_pair: s.eq_pair.read().ok().and_then(|g| g.clone()),
        })
    }

    pub async fn list_statuses(&self) -> Vec<P2pStatusView> {
        let sessions = self.sessions.lock().await;
        let mut out = Vec::new();
        for (did, s) in sessions.iter() {
            out.push(P2pStatusView {
                did: did.clone(),
                state: s.state.lock().await.as_str().to_string(),
                reason: s.reason.lock().await.clone(),
                transport: "p2p".into(),
                ice_pair: s.ice_pair.lock().await.clone(),
            });
        }
        out
    }

    fn emit_status(&self, did: &str, state: &str, reason: &str) {
        let v = json!({
            "peer_id": did,
            "state": state,
            "reason": reason,
        });
        (self.ctx.emit)(v);
    }

    /// 会话仍为该 DID 的当前代次且未取消（异步竞态后的代次复核）。
    async fn session_current(&self, session: &Arc<Session>) -> bool {
        if session.cancelled.load(Ordering::SeqCst) {
            return false;
        }
        let sessions = self.sessions.lock().await;
        sessions
            .get(&session.did)
            .map(|s| Arc::ptr_eq(s, session))
            .unwrap_or(false)
    }

    async fn set_session_state(&self, s: &Session, st: P2pState, reason: &str) {
        s.set_state(st, reason).await;
        s.eq_state.store(state_code(st), Ordering::SeqCst);
        // 双通道存活分离：仅镜像 P2P 通道连通位，不触碰 LAN 心跳时间戳。
        self.peer_manager
            .set_p2p_connected(&s.did, st == P2pState::Connected);
        if let Ok(mut g) = s.eq_reason.write() {
            *g = reason.to_string();
        }
        self.emit_status(&s.did, st.as_str(), reason);
        println!(
            "[P2P] 会话 {} → {} ({})",
            short_did(&s.did),
            st.as_str(),
            reason
        );
    }

    // ── 信令客户端管理 ────────────────────────────────────────────────

    async fn start_dispatch_loop(self: &Arc<Self>) {
        if self.inbound_started.swap(true, Ordering::SeqCst) {
            return;
        }
        // 有界分发队列：洪泛时对信令读取形成背压而非无限积压内存。
        let (tx, mut rx) = mpsc::channel::<Envelope>(1024);
        if let Some(old) = self.inbound_tx.lock().await.replace(tx) {
            drop(old);
        }
        let mgr = self.clone();
        tokio::spawn(async move {
            while let Some(env) = rx.recv().await {
                mgr.handle_signal(env).await;
            }
        });
    }

    async fn ensure_client(&self, url: &str) -> Result<(), String> {
        if url.is_empty() {
            return Err("信令地址未配置".into());
        }
        validate_signaling_url(url)?;
        let tx = {
            let guard = self.inbound_tx.lock().await;
            guard
                .clone()
                .ok_or_else(|| "信令分发未初始化".to_string())?
        };
        // 持写锁跨越创建+插入：杜绝两个并发调用方各生一个 ClientTask
        // （被覆写的句柄若不 stop 会永久重连）。
        let mut clients = match self.clients.write() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if clients.contains_key(url) {
            return Ok(());
        }
        let handle = crate::signaling::spawn_client(self.identity.clone(), url.to_string(), tx);
        clients.insert(url.to_string(), handle);
        Ok(())
    }

    fn client_for(&self, url: &str) -> Option<SignalingHandle> {
        self.clients.read().ok().and_then(|g| g.get(url).cloned())
    }

    /// 同步入队：保证同一会话信令严格按 seq 分配顺序到达信令服务
    /// （每信封一 spawn 会重排，导致对端 seq 单调校验误杀 answer）。
    fn send_envelope(self: &Arc<Self>, url: &str, env: Envelope) {
        match self.client_for(url) {
            Some(c) => {
                if let Err(e) = c.send(env) {
                    eprintln!("[P2P] 信令发送失败: {e}");
                }
            }
            None => {
                eprintln!("[P2P] 无信令客户端（{url}），信令丢失");
            }
        }
    }

    fn sign_and_send(self: &Arc<Self>, session: &Arc<Session>, typ: &str, mut payload: Value) {
        let mut env = Envelope::new(
            typ,
            &session.session_id,
            &self.my_did,
            &session.did,
            &self.identity.public_key_bytes(),
        );
        env.payload = std::mem::take(&mut payload);
        if let Ok(b) = session.bind.read() {
            env.bind = b.clone();
        }
        let seq = session.next_seq();
        let now = crate::heartbeat::now_secs();
        if let Err(e) = env.sign_with_seq(&self.identity, now, 300, seq) {
            eprintln!("[P2P] 信令签名失败（{typ}）: {e}");
            return;
        }
        if typ == "offer" {
            if let Ok(mut g) = session.offer_sig.write() {
                *g = env.sig.clone();
            }
            // 本会话后续 candidate 的 bind 即源于本 offer 签名，发起方同步落盘，
            // 使 trickle 候选自始带正确 bind（接收端强制校验）。
            if let Ok(bind) = crate::signaling_proto::bind_for_offer(&env.sig) {
                if let Ok(mut b) = session.bind.write() {
                    *b = bind;
                }
            }
        }
        let url = session.signaling_url.clone();
        self.send_envelope(&url, env);
    }

    // ── 邀请与设备表 ──────────────────────────────────────────────────

    pub async fn create_invite(&self, intended_did: Option<String>) -> Result<String, String> {
        let settings = self.settings();
        if settings.signaling_url.is_empty() {
            return Err("请先配置信令服务器地址".into());
        }
        if let Some(d) = &intended_did {
            if !crate::trust::is_valid_peer_id(d) {
                return Err("意定设备 DID 格式非法".into());
            }
        }
        let now = crate::heartbeat::now_secs();
        let (inv, invite_id_b64) = make_invite(
            &self.identity,
            &settings.signaling_url,
            intended_did.as_deref(),
            now,
            600,
        )?;
        let hash = crate::signaling_proto::invite_id_hash(&invite_id_b64)?;
        let mut pending = self.pending_invites.lock().await;
        pending.retain(|_, exp| *exp > now);
        pending.insert(hash, inv.exp);
        encode_invite(&inv)
    }

    pub async fn import_invite(&self, invite_str: &str) -> Result<Value, String> {
        let now = crate::heartbeat::now_secs();
        let inv = decode_and_verify_invite(invite_str, now)?;
        if !inv.intended_did.is_empty() && inv.intended_did != self.my_did {
            return Err("该邀请意定其他设备，本机不可导入".into());
        }
        validate_signaling_url(&inv.signaling_url)?;
        let pubkey: [u8; 32] = b64d(&inv.inviter_pub)?
            .try_into()
            .map_err(|_| "邀请公钥非法".to_string())?;
        if inv.inviter_did == self.my_did {
            return Err("不能导入自己的邀请".into());
        }
        // 仅 observe 为 tofu，绝不自动 trusted（指纹须独立渠道核对）。
        let spki = crate::identity::spki_sha256_of_public_key(&pubkey)
            .ok_or_else(|| "邀请公钥非法".to_string())?;
        let outcome = crate::trust::observe(&self.pool, &inv.inviter_did, &spki, None, now).await;
        // fail-closed：换钥/已撤销或 DB 失败（Failed）一律拒绝导入。
        if !matches!(
            outcome,
            crate::trust::ObserveOutcome::FirstSeen | crate::trust::ObserveOutcome::Known
        ) {
            return Err("该设备已被撤销（指纹冲突或已撤销），拒绝导入".into());
        }
        self.upsert_p2p_peer(&inv.inviter_did, &pubkey, &inv.signaling_url, None)
            .await?;
        // 内存 peer：P2P-only，addr 留空（永不写持久化地址）。
        // 已知 LAN 设备不得被空地址覆写（内存 + users 表 + pin 种子都会受损）。
        if !self.has_lan_addr(&inv.inviter_did).await {
            let name = format!("P2P 设备 {}", short_did(&inv.inviter_did));
            let _ = crate::db::save_or_update_user(
                &self.pool,
                inv.inviter_did.clone(),
                name.clone(),
                String::new(),
                true,
                0,
            )
            .await;
            self.peer_manager.add_or_update_with_memory(
                inv.inviter_did.clone(),
                name.clone(),
                String::new(),
                0,
            );
            // 新建即离线，连接成功后由连通镜像标在线
            self.peer_manager.force_mark_offline(&inv.inviter_did);
        }

        let hash = crate::signaling_proto::invite_id_hash(&inv.invite_id)?;
        let info = json!({
            "peer_did": inv.inviter_did,
            "fingerprint": crate::trust::display_fingerprint(&inv.inviter_did),
            "signaling_url": inv.signaling_url,
            "expires_at": inv.exp,
        });
        // 导入方为发起方：确保信令客户端并立即尝试连接
        if self.settings().enabled {
            let _ = self.ensure_client(&inv.signaling_url).await;
            let mgr = GLOBAL_TRANSPORT.get().cloned();
            if let Some(m) = mgr {
                let did = inv.inviter_did.clone();
                tokio::spawn(async move {
                    m.initiate_session(&did, Some(hash), true).await;
                });
            }
        }
        Ok(info)
    }

    async fn upsert_p2p_peer(
        &self,
        did: &str,
        pubkey: &[u8; 32],
        signaling_url: &str,
        display_name: Option<&str>,
    ) -> Result<(), String> {
        sqlx::query(
            "INSERT INTO p2p_peers(did,pubkey,display_name,signaling_url,created_at) \
             VALUES(?,?,?,?,?) \
             ON CONFLICT(did) DO UPDATE SET pubkey=excluded.pubkey, \
               signaling_url=excluded.signaling_url, \
               display_name=COALESCE(excluded.display_name, p2p_peers.display_name)",
        )
        .bind(did)
        .bind(pubkey.as_slice())
        .bind(display_name)
        .bind(signaling_url)
        .bind(crate::heartbeat::now_secs())
        .execute(&self.pool)
        .await
        .map_err(|e| format!("保存跨网络设备失败: {e}"))?;
        Ok(())
    }

    async fn get_p2p_peer(&self, did: &str) -> Result<Option<([u8; 32], String)>, String> {
        let row: Option<(Vec<u8>, String)> =
            sqlx::query_as("SELECT pubkey, signaling_url FROM p2p_peers WHERE did = ?")
                .bind(did)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| e.to_string())?;
        match row {
            Some((pk, url)) => {
                let arr: [u8; 32] = pk
                    .try_into()
                    .map_err(|_| "p2p_peers 公钥损坏".to_string())?;
                Ok(Some((arr, url)))
            }
            None => Ok(None),
        }
    }

    pub async fn connect_peer(&self, did: &str) -> Result<(), String> {
        if !crate::trust::is_valid_peer_id(did) {
            return Err("DID 格式非法".into());
        }
        if !self.settings().enabled {
            return Err("P2P 未启用（请先在设置中开启并配置信令服务器）".into());
        }
        let mgr = GLOBAL_TRANSPORT.get().cloned().ok_or("P2P 服务未就绪")?;
        let did = did.to_string();
        tokio::spawn(async move { mgr.initiate_session(&did, None, true).await });
        Ok(())
    }

    pub async fn disconnect_peer(&self, did: &str) -> Result<(), String> {
        self.close_session(did, true).await;
        Ok(())
    }

    /// 是否已有非空 LAN 地址（内存 peer 或 users 表行）：防 P2P 记录覆写 LAN 地址。
    async fn has_lan_addr(&self, did: &str) -> bool {
        if let Some(p) = self.peer_manager.get_peer(did) {
            if !p.addr.is_empty() {
                return true;
            }
        }
        sqlx::query_scalar::<_, String>("SELECT addr FROM users WHERE id = ?")
            .bind(did)
            .fetch_optional(&self.pool)
            .await
            .ok()
            .flatten()
            .map(|a| !a.is_empty())
            .unwrap_or(false)
    }

    pub async fn remove_peer(&self, did: &str) -> Result<(), String> {
        self.close_session(did, true).await;
        sqlx::query("DELETE FROM p2p_peers WHERE did = ?")
            .bind(did)
            .execute(&self.pool)
            .await
            .map_err(|e| e.to_string())?;
        // 同步删除 users 行防重启复活（聊天历史保留，与删除用户语义区分）；
        // trust 记录一并遗忘（移除跨网络设备即撤销其信任记录）。
        let _ = sqlx::query("DELETE FROM users WHERE id = ?")
            .bind(did)
            .execute(&self.pool)
            .await;
        self.peer_manager.remove_peer(did);
        let _ = crate::trust::forget(&self.pool, did).await;
        Ok(())
    }

    // ── 会话生命周期 ──────────────────────────────────────────────────

    async fn auto_reconnect_all(self: &Arc<Self>) {
        if !self.settings().enabled {
            return;
        }
        let rows: Vec<(String, Vec<u8>, String)> =
            sqlx::query_as("SELECT did, pubkey, signaling_url FROM p2p_peers")
                .fetch_all(&self.pool)
                .await
                .unwrap_or_default();
        let mgr = match GLOBAL_TRANSPORT.get().cloned() {
            Some(m) => m,
            None => return,
        };
        for (did, _, _) in rows {
            // 仅字典序较小的 DID 自动发起（glare 确定性规则），另一方等待 invite。
            if self.my_did.as_str() < did.as_str() {
                let d = did.clone();
                let m = mgr.clone();
                tokio::spawn(async move { m.initiate_session(&d, None, false).await });
            }
        }
    }

    pub async fn initiate_session(
        self: &Arc<Self>,
        did: &str,
        invite_hash: Option<String>,
        manual: bool,
    ) {
        // 操作员主动断开抑制自动复活；手动发起清除抑制与跨代重试计数。
        if manual {
            self.suppressed.lock().await.remove(did);
            self.retry_state.lock().await.remove(did);
        } else if self.suppressed.lock().await.contains(did) {
            return;
        }
        if !self.settings().enabled {
            return;
        }
        // 已撤销设备不发起（防御纵深：demand 路径亦然）。
        if matches!(
            crate::trust::get(&self.pool, did).await,
            Ok(Some(rec)) if rec.trust_state == crate::trust::TrustState::Revoked
        ) {
            return;
        }
        // 已有进行中/已连通会话则不重复发起。
        {
            let sessions = self.sessions.lock().await;
            if let Some(s) = sessions.get(did) {
                let st = s.state.lock().await;
                if !st.is_terminal() {
                    return;
                }
            }
        }
        let (pubkey, url) = match self.get_p2p_peer(did).await {
            Ok(Some(v)) => v,
            Ok(None) => {
                eprintln!("[P2P] 设备 {} 不在跨网络设备表，拒绝发起", short_did(did));
                return;
            }
            Err(e) => {
                eprintln!("[P2P] 查询跨网络设备失败: {e}");
                return;
            }
        };
        // 自动重连的 glare 规则：大 DID 不主动发起（等待对方 invite）。
        if !manual && invite_hash.is_none() && self.my_did.as_str() > did {
            return;
        }
        // pending 全局上限 4（不含已连通）
        {
            let sessions = self.sessions.lock().await;
            let active = sessions
                .values()
                .filter(|s| {
                    !matches!(
                        s.eq_state.load(Ordering::SeqCst),
                        STATE_FAILED | STATE_DISCONNECTED | STATE_CLOSING
                    )
                })
                .count();
            if active >= 8 {
                eprintln!("[P2P] 进行中会话已达上限，跳过发起");
                return;
            }
        }
        let generation = self.gen_counter.fetch_add(1, Ordering::SeqCst) + 1;
        let session = Arc::new(Session {
            did: did.to_string(),
            pubkey,
            generation,
            session_id: Uuid::new_v4().to_string(),
            initiator: true,
            state: AsyncMutex::new(P2pState::Signaling),
            reason: AsyncMutex::new(String::new()),
            invite_hash: invite_hash.clone(),
            seq_out: AtomicU64::new(0),
            last_seq_in: AsyncMutex::new(0),
            pc: AsyncMutex::new(None),
            offer_sig: RwLock::new(String::new()),
            bind: RwLock::new(b64e(&[0u8; 32])),
            pending_candidates: AsyncMutex::new(VecDeque::new()),
            remote_desc_set: AtomicBool::new(false),
            candidate_count: AtomicUsize::new(0),
            bridge_addr: AsyncMutex::new(None),
            bridge_task: AsyncMutex::new(None),
            dc_in_task: AsyncMutex::new(None),
            cancelled: AtomicBool::new(false),
            probe_dc: AsyncMutex::new(None),
            auth_flag: AtomicBool::new(false),
            auth_notify: Arc::new(Notify::new()),
            ice_pair: AsyncMutex::new(None),
            dc_counter: AtomicU64::new(0),
            signaling_url: url.clone(),
            eq_state: AtomicU64::new(state_code(P2pState::Signaling)),
            eq_reason: RwLock::new(String::new()),
            eq_pair: RwLock::new(None),
        });
        // 插入前复查（check 与 insert 之间跨越了多次 await，防并发双生会话）。
        {
            let mut sessions = self.sessions.lock().await;
            if let Some(existing) = sessions.get(did) {
                let st = *existing.state.lock().await;
                if !st.is_terminal() {
                    return;
                }
            }
            sessions.insert(did.to_string(), session.clone());
        }
        let _ = self.ensure_client(&url).await;
        self.set_session_state(&session, P2pState::Signaling, "")
            .await;

        let mut payload = json!({});
        if let Some(h) = &invite_hash {
            payload["invite_id_sha256"] = json!(h);
        }
        self.sign_and_send(&session, "invite", payload);

        // 等 accept 的看门狗。
        let mgr = self.clone();
        let s2 = session.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(30)).await;
            let st = *s2.state.lock().await;
            if st == P2pState::Signaling && !s2.cancelled.load(Ordering::SeqCst) {
                mgr.fail_session(&s2, "signaling_timeout").await;
            }
        });
    }

    fn make_session(
        self: &Arc<Self>,
        did: &str,
        pubkey: [u8; 32],
        url: String,
        initiator: bool,
        session_id: String,
    ) -> Arc<Session> {
        let generation = self.gen_counter.fetch_add(1, Ordering::SeqCst) + 1;
        Arc::new(Session {
            did: did.to_string(),
            pubkey,
            generation,
            session_id,
            initiator,
            state: AsyncMutex::new(P2pState::IceNegotiating),
            reason: AsyncMutex::new(String::new()),
            invite_hash: None,
            seq_out: AtomicU64::new(0),
            last_seq_in: AsyncMutex::new(0),
            pc: AsyncMutex::new(None),
            offer_sig: RwLock::new(String::new()),
            bind: RwLock::new(b64e(&[0u8; 32])),
            pending_candidates: AsyncMutex::new(VecDeque::new()),
            remote_desc_set: AtomicBool::new(false),
            candidate_count: AtomicUsize::new(0),
            bridge_addr: AsyncMutex::new(None),
            bridge_task: AsyncMutex::new(None),
            dc_in_task: AsyncMutex::new(None),
            cancelled: AtomicBool::new(false),
            probe_dc: AsyncMutex::new(None),
            auth_flag: AtomicBool::new(false),
            auth_notify: Arc::new(Notify::new()),
            ice_pair: AsyncMutex::new(None),
            dc_counter: AtomicU64::new(0),
            signaling_url: url,
            eq_state: AtomicU64::new(state_code(P2pState::IceNegotiating)),
            eq_reason: RwLock::new(String::new()),
            eq_pair: RwLock::new(None),
        })
    }

    async fn create_pc(
        self: &Arc<Self>,
        session: &Arc<Session>,
    ) -> Result<Arc<dyn PeerConnection>, String> {
        // 覆写守卫：旧 PC/入站任务先退场再建新（防双 PC 僵尸与旧任务误杀新会话）；
        // auth_flag 按新 PC 重置（防上代认证结论串代）。
        if let Some(old_task) = session.dc_in_task.lock().await.take() {
            old_task.abort();
        }
        let old_pc = { session.pc.lock().await.take() };
        if let Some(old_pc) = old_pc {
            let _ = tokio::time::timeout(Duration::from_secs(5), old_pc.close()).await;
        }
        session.auth_flag.store(false, Ordering::SeqCst);
        let settings = self.settings();
        let ice_servers: Vec<RTCIceServer> = settings
            .stun_urls
            .iter()
            .filter(|u| validate_stun_url(u).is_ok())
            .map(|u| RTCIceServer {
                urls: vec![u.clone()],
                ..Default::default()
            })
            .collect();
        let config = RTCConfigurationBuilder::new()
            .with_ice_servers(ice_servers)
            .build();
        let setting_engine =
            rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder::new()
                .with_multicast_dns_mode(rtc::ice::mdns::MulticastDnsMode::Disabled)
                .build();

        let (dc_in_tx, dc_in_rx) = mpsc::unbounded_channel::<Arc<dyn DataChannel>>();
        let (state_tx, state_rx) = mpsc::unbounded_channel::<String>();
        let mgr_weak = Arc::downgrade(self);
        let session_weak = Arc::downgrade(session);
        let send_candidate = {
            let mgr_weak = mgr_weak.clone();
            let session_weak = session_weak.clone();
            Arc::new(move |init: RTCIceCandidateInit| {
                let (Some(mgr), Some(sess)) = (mgr_weak.upgrade(), session_weak.upgrade()) else {
                    return;
                };
                // relay 候选不出站（PcHandler 已滤第一重，此处再做策略复核）。
                let allow_loop = mgr.settings().allow_loopback;
                if validate_candidate(&init.candidate, allow_loop).is_err() {
                    return;
                }
                let payload =
                    json!({ "candidate": serde_json::to_value(&init).unwrap_or(json!({})) });
                mgr.sign_and_send(&sess, "candidate", payload);
            })
        };
        let handler = crate::p2p::PcHandler {
            send_candidate,
            dc_in_tx,
            state_tx,
        };
        let pc = PeerConnectionBuilder::new()
            .with_configuration(config)
            .with_setting_engine(setting_engine)
            .with_handler(Arc::new(handler))
            .with_udp_addrs(vec!["0.0.0.0:0".to_owned()])
            .with_data_channel_send_buffer_limit(4 * 1024 * 1024)
            .build()
            .await
            .map_err(|e| format!("创建 PeerConnection 失败: {e}"))?;
        let pc: Arc<dyn PeerConnection> = Arc::new(pc);
        *session.pc.lock().await = Some(pc.clone());

        // 入站 DC 消费任务（本会话内所有对端新建通道走同一 mTLS 入口）
        let sess2 = session.clone();
        let mgr2 = self.clone();
        let handle = tokio::spawn(async move {
            mgr2.run_dc_inbound(sess2, dc_in_rx).await;
        });
        *session.dc_in_task.lock().await = Some(handle.abort_handle());

        // PC 状态消费：失败/关闭且非主动取消 → 会话失败。
        let sess3 = session.clone();
        let mgr3 = self.clone();
        tokio::spawn(async move {
            let mut rx = state_rx;
            while let Some(s) = rx.recv().await {
                if sess3.cancelled.load(Ordering::SeqCst) {
                    break;
                }
                match s.as_str() {
                    "failed" | "closed" => {
                        mgr3.fail_session(&sess3, "peer_connection_failed").await;
                        break;
                    }
                    // "disconnected" 仅记录不处置：协商期瞬态断开常见，
                    // 持续路径丢失由 monitor_pair 的选中候选对复查负责。
                    "disconnected" => {}
                    _ => {}
                }
            }
        });
        Ok(pc)
    }

    async fn run_dc_inbound(
        &self,
        session: Arc<Session>,
        mut rx: mpsc::UnboundedReceiver<Arc<dyn DataChannel>>,
    ) {
        let semaphore = Arc::new(tokio::sync::Semaphore::new(16));
        while let Some(dc) = rx.recv().await {
            if session.cancelled.load(Ordering::SeqCst) {
                let _ = dc.close().await;
                continue;
            }
            // 撤销检查：每条新入站通道先查信任表（revoked 立即拒绝）
            match crate::trust::get(&self.pool, &session.did).await {
                Ok(Some(rec)) if rec.trust_state.allows_connection() => {}
                _ => {
                    eprintln!(
                        "[P2P] 入站通道被拒：对端未信任/已撤销 {}",
                        short_did(&session.did)
                    );
                    let _ = dc.close().await;
                    continue;
                }
            }
            let permit = match semaphore.clone().try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    let _ = dc.close().await;
                    continue;
                }
            };
            let stream = crate::p2p::DcStream::new(dc);
            let acceptor = self.ctx.tls_acceptor.clone();
            let upstream = self.ctx.upstream.clone();
            let key = self.ctx.internal_did_key;
            let expected = session.did.clone();
            let sess_cb = session.clone();
            let on_auth: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
                sess_cb.auth_flag.store(true, Ordering::SeqCst);
                sess_cb.auth_notify.notify_waiters();
            });
            tokio::spawn(async move {
                let _permit = permit;
                if let Err(e) = crate::tls_proxy::handle_p2p_stream(
                    stream,
                    acceptor,
                    &upstream,
                    key,
                    &expected,
                    Some(on_auth),
                )
                .await
                {
                    eprintln!("[P2P] 入站 mTLS 代理结束: {e}");
                }
            });
        }
    }

    /// 刷新挂起候选（remote desc 就绪后）
    async fn flush_pending_candidates(&self, session: &Arc<Session>) {
        let pc = match session.pc.lock().await.clone() {
            Some(p) => p,
            None => return,
        };
        loop {
            let next = session.pending_candidates.lock().await.pop_front();
            match next {
                Some(c) => {
                    if let Err(e) = pc.add_ice_candidate(c).await {
                        eprintln!("[P2P] add_ice_candidate 失败: {e}");
                    }
                }
                None => break,
            }
        }
    }

    async fn add_remote_candidate(&self, session: &Arc<Session>, init: RTCIceCandidateInit) {
        if session.candidate_count.load(Ordering::SeqCst)
            >= crate::signaling_proto::MAX_CANDIDATES_PER_SESSION
        {
            return;
        }
        session.candidate_count.fetch_add(1, Ordering::SeqCst);
        if !session.remote_desc_set.load(Ordering::SeqCst) {
            session.pending_candidates.lock().await.push_back(init);
            return;
        }
        if let Some(pc) = session.pc.lock().await.clone() {
            let _ = tokio::time::timeout(Duration::from_secs(5), pc.add_ice_candidate(init)).await;
        }
    }

    /// 等待直连确认（选中候选对非 relay）。成功返回 pair 描述。
    async fn wait_direct_pair(
        &self,
        session: &Arc<Session>,
        timeout: Duration,
    ) -> Result<String, String> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if session.cancelled.load(Ordering::SeqCst) {
                return Err("cancelled".into());
            }
            let pc = session.pc.lock().await.clone();
            if let Some(pc) = pc {
                if let Some((lt, la, rt, ra)) = crate::p2p::selected_pair_info(&pc).await {
                    if lt == "relay" || rt == "relay" {
                        return Err("relay_rejected".into());
                    }
                    let desc = format!("{lt} {la} <-> {rt} {ra}");
                    *session.ice_pair.lock().await = Some(desc.clone());
                    if let Ok(mut g) = session.eq_pair.write() {
                        *g = Some(desc.clone());
                    }
                    return Ok(desc);
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err("ice_timeout_no_direct_pair".into());
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    async fn complete_connected(self: &Arc<Self>, session: &Arc<Session>) {
        match self
            .wait_direct_pair(session, Duration::from_secs(25))
            .await
        {
            Ok(pair) => {
                self.set_session_state(session, P2pState::DirectVerified, &pair)
                    .await;
            }
            Err(reason) => {
                self.fail_session(session, &reason).await;
                return;
            }
        }
        // Authenticating：initiator 做 mTLS 探针；responder 等首条入站 mTLS 认证。
        self.set_session_state(session, P2pState::Authenticating, "")
            .await;
        let ok = if session.initiator {
            self.run_mtls_probe(session).await
        } else {
            self.wait_inbound_auth(session, Duration::from_secs(20))
                .await
        };
        if !ok {
            self.fail_session(session, "mtls_auth_failed").await;
            return;
        }
        // 代次复核：探针宽限期内会话可能已被断开/替换，过期会话不得再启桥。
        if !self.session_current(session).await {
            return;
        }
        self.retry_state.lock().await.remove(&session.did);
        self.set_session_state(session, P2pState::Connected, "direct")
            .await;
        if let Err(e) = self.ensure_bridge(session).await {
            eprintln!("[P2P] 启动回环桥失败: {e}");
            self.fail_session(session, "bridge_failed").await;
            return;
        }
        // 路径复查监控
        {
            let mgr = self.clone();
            let s2 = session.clone();
            tokio::spawn(async move { mgr.monitor_pair(s2).await });
        }
        // 补发 pending：经 effective_addr 解析（auto 遵循 LAN 优先，force 走桥）。
        let bridge = session.bridge_addr.lock().await.clone().unwrap_or_default();
        let target = self.effective_addr(&session.did, &bridge);
        if !target.is_empty() {
            let pool = self.pool.clone();
            let did = session.did.clone();
            tokio::spawn(async move {
                let _ =
                    crate::network::messaging::resend_pending_messages(&pool, &did, &target, None)
                        .await;
            });
        }
    }

    async fn wait_inbound_auth(&self, session: &Arc<Session>, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if session.auth_flag.load(Ordering::SeqCst) {
                return true;
            }
            if session.cancelled.load(Ordering::SeqCst) {
                return false;
            }
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            let notified = session.auth_notify.notified();
            tokio::pin!(notified);
            let _ = tokio::time::timeout(Duration::from_millis(500), &mut notified).await;
        }
    }

    async fn run_mtls_probe(&self, session: &Arc<Session>) -> bool {
        // 取建 offer 时创建的初始 DC 流并在其上完成一次 mTLS 握手；
        // 证书 DID 由 PeerServerVerifier 按期望值同步校验（pin 语义）。
        let stream = {
            let mut g = session.probe_dc.lock().await;
            g.take()
        };
        let Some(stream) = stream else {
            return false;
        };
        if !stream.wait_open(Duration::from_secs(15)).await {
            return false;
        }
        let config = match crate::tls::make_client_config(&self.identity, Some(session.did.clone()))
        {
            Ok(c) => c,
            Err(e) => {
                eprintln!("[P2P] 探针 TLS 配置失败: {e}");
                return false;
            }
        };
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let server_name = match rustls::pki_types::ServerName::try_from("lanchat.local") {
            Ok(n) => n.to_owned(),
            Err(_) => return false,
        };
        let tls = match tokio::time::timeout(
            Duration::from_secs(15),
            connector.connect(server_name, stream),
        )
        .await
        {
            Ok(Ok(t)) => t,
            Ok(Err(e)) => {
                eprintln!("[P2P] mTLS 探针握手失败: {e}");
                return false;
            }
            Err(_) => {
                eprintln!("[P2P] mTLS 探针握手超时");
                return false;
            }
        };
        let negotiated = tls.get_ref().1.alpn_protocol().map(|b| b.to_vec());
        if negotiated.as_deref() != Some(b"lanchat/2") {
            return false;
        }
        // 优雅收尾再丢弃：TLS 1.3 客户端在收到服务端 Finished 后即完成本地
        // 握手，但其自身 Finished 飞行需经 DcStream 写泵送达对端；立即 drop
        // 会与泵任务的异步发送竞态，导致对端在 Finished 到达前 EOF。
        // 先 shutdown（flush close_notify 并推进泵队列），再给泵留排空宽限。
        let mut tls = tls;
        {
            use tokio::io::AsyncWriteExt as _;
            // flush 强迫 rustls 把 TLS1.3 的 client Finished 飞行写入底层流
            // （connect 完成时它可能仍滞留在 rustls 输出缓冲中）。
            // flush 超时 = Finished 未能送出，探针判负（不谎报 Connected）。
            match tokio::time::timeout(Duration::from_secs(3), tls.flush()).await {
                Ok(Ok(())) => {}
                _ => {
                    eprintln!("[P2P] mTLS 探针 flush 失败/超时");
                    return false;
                }
            }
            let _ = tokio::time::timeout(Duration::from_secs(3), tls.shutdown()).await;
        }
        tokio::time::sleep(Duration::from_millis(700)).await;
        true
    }

    async fn monitor_pair(&self, session: Arc<Session>) {
        let mut missing_rounds = 0usize;
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            if session.cancelled.load(Ordering::SeqCst) {
                return;
            }
            let st = *session.state.lock().await;
            if st != P2pState::Connected {
                return;
            }
            let pc = session.pc.lock().await.clone();
            let Some(pc) = pc else {
                self.fail_session(&session, "pc_missing").await;
                return;
            };
            match crate::p2p::selected_pair_info(&pc).await {
                Some((lt, _, rt, _)) if lt == "relay" || rt == "relay" => {
                    self.fail_session(&session, "relay_path_detected").await;
                    return;
                }
                Some(_) => missing_rounds = 0,
                None => {
                    missing_rounds += 1;
                    if missing_rounds >= 6 {
                        self.fail_session(&session, "direct_path_lost").await;
                        return;
                    }
                }
            }
        }
    }

    async fn ensure_bridge(self: &Arc<Self>, session: &Arc<Session>) -> Result<(), String> {
        // 持桥槽锁跨越绑定+注册全程：并发 complete_connected 不会双生监听/注册表条目。
        let mut slot = session.bridge_addr.lock().await;
        if slot.is_some() {
            return Ok(());
        }
        if !self.session_current(session).await {
            return Err("会话已过期（代次复核失败）".into());
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("桥监听绑定失败: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("桥地址获取失败: {e}"))?
            .to_string();
        crate::tls::set_pin(&addr, &session.did);
        let reg_ok = {
            match self.bridge_registry.write() {
                Ok(mut r) => {
                    r.insert(addr.clone(), (session.did.clone(), session.generation));
                    true
                }
                Err(_) => false,
            }
        };
        if !reg_ok {
            crate::tls::remove_pin(&addr);
            return Err("桥注册表锁中毒".to_string());
        }
        *slot = Some(addr.clone());
        drop(slot);
        println!("[P2P] 回环桥已就绪 {} → {}", addr, short_did(&session.did));

        let mgr_weak = Arc::downgrade(self);
        let sess_weak = Arc::downgrade(session);
        let generation = session.generation;
        let handle = tokio::spawn(async move {
            let semaphore = Arc::new(tokio::sync::Semaphore::new(8));
            loop {
                // 带超时 accept：会话被 teardown 后 task 不必等下个连接即可自退，
                // 防 listener/注册表在无人连接时永久泄漏。
                let accepted =
                    tokio::time::timeout(Duration::from_secs(5), listener.accept()).await;
                let (mut tcp, peer) = match accepted {
                    Ok(Ok(v)) => v,
                    Ok(Err(e)) => {
                        eprintln!("[P2P] 桥 accept 失败: {e}");
                        break;
                    }
                    Err(_) => {
                        // 超时轮次：复核会话仍为当前代次，否则退出循环。
                        let alive = match (mgr_weak.upgrade(), sess_weak.upgrade()) {
                            (Some(m), Some(s)) => m.session_current(&s).await,
                            _ => false,
                        };
                        if !alive {
                            break;
                        }
                        continue;
                    }
                };
                let (Some(mgr), Some(sess)) = (mgr_weak.upgrade(), sess_weak.upgrade()) else {
                    break;
                };
                if sess.cancelled.load(Ordering::SeqCst)
                    || sess.generation != generation
                    || !mgr.session_current(&sess).await
                {
                    continue;
                }
                let permit = match semaphore.clone().try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        eprintln!("[P2P] 桥并发已满，拒绝 {peer}");
                        continue;
                    }
                };
                let pc = sess.pc.lock().await.clone();
                let Some(pc) = pc else { continue };
                let label = format!("lanchat-{}", sess.dc_counter.fetch_add(1, Ordering::SeqCst));
                let dc = match tokio::time::timeout(
                    Duration::from_secs(10),
                    pc.create_data_channel(
                        &label,
                        Some(RTCDataChannelInit {
                            ordered: true,
                            ..Default::default()
                        }),
                    ),
                )
                .await
                {
                    Ok(Ok(d)) => d,
                    Ok(Err(e)) => {
                        eprintln!("[P2P] 桥新建 DC 失败: {e}");
                        continue;
                    }
                    Err(_) => {
                        eprintln!("[P2P] 桥新建 DC 超时（10s）");
                        continue;
                    }
                };
                let mut stream = crate::p2p::DcStream::new(dc);
                let opened = stream.opened_flag();
                let copy_handle = tokio::spawn(async move {
                    let _permit = permit;
                    let _ = tokio::io::copy_bidirectional(&mut tcp, &mut stream).await;
                });
                // 20s 内未打开则中止（防半开占用）
                let abort = copy_handle.abort_handle();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(20)).await;
                    if !opened.load(Ordering::SeqCst) {
                        abort.abort();
                    }
                });
                let _ = mgr;
            }
        });
        *session.bridge_task.lock().await = Some(handle.abort_handle());
        Ok(())
    }

    async fn teardown_bridge(&self, session: &Arc<Session>) {
        if let Some(h) = session.bridge_task.lock().await.take() {
            h.abort();
        }
        if let Some(addr) = session.bridge_addr.lock().await.take() {
            // 代次校验后才摘 pin/注册表：旧代次迟到的 teardown 不得摘掉
            // 新代次复用同一临时端口的条目。
            let ours = self
                .bridge_registry
                .read()
                .ok()
                .and_then(|r| r.get(&addr).map(|(_, g)| *g == session.generation))
                .unwrap_or(false);
            if ours {
                crate::tls::remove_pin(&addr);
                if let Ok(mut r) = self.bridge_registry.write() {
                    r.remove(&addr);
                }
            }
        }
    }

    async fn fail_session(&self, session: &Arc<Session>, reason: &str) {
        // 原子置取消：失败与操作员关闭只允许一方进入终态处理。
        if session.cancelled.swap(true, Ordering::SeqCst) {
            return;
        }
        let st = *session.state.lock().await;
        if st.is_terminal() {
            return;
        }
        self.set_session_state(session, P2pState::Failed, reason)
            .await;
        self.teardown_bridge(session).await;
        if let Some(h) = session.dc_in_task.lock().await.take() {
            h.abort();
        }
        let pc = { session.pc.lock().await.take() };
        if let Some(pc) = pc {
            let _ = tokio::time::timeout(Duration::from_secs(5), pc.close()).await;
        }
        // 有限重试：次数跨代次记账（retry_state），上限 3 次、退避 3/10/30s；
        // 操作员主动断开（suppressed）或 P2P 关闭时不重试。
        let suppressed = self.suppressed.lock().await.contains(&session.did);
        if !suppressed && self.settings().enabled {
            let now = crate::heartbeat::now_secs();
            let count = {
                let mut rs = self.retry_state.lock().await;
                let entry = rs.entry(session.did.clone()).or_insert((0, now));
                entry.0 += 1;
                entry.1 = now;
                entry.0
            };
            if count <= 3 {
                let mgr = GLOBAL_TRANSPORT.get().cloned();
                if let Some(m) = mgr {
                    let did = session.did.clone();
                    let delay = Duration::from_secs(match count {
                        1 => 3,
                        2 => 10,
                        _ => 30,
                    });
                    spawn_delayed_initiate(m, did, delay);
                }
            }
        }
    }

    pub async fn close_session(&self, did: &str, send_bye: bool) {
        let session = {
            let mut sessions = self.sessions.lock().await;
            sessions.remove(did)
        };
        let Some(session) = session else { return };
        // 操作员关闭抑制自动复活（手动 connect_peer 才清除）。
        self.suppressed.lock().await.insert(did.to_string());
        if send_bye {
            // bye 在取消前发出（seq 仍可签名）
            if let Some(mgr) = GLOBAL_TRANSPORT.get().cloned() {
                mgr.sign_and_send(&session, "bye", json!({}));
            }
        }
        session.cancelled.store(true, Ordering::SeqCst);
        self.set_session_state(&session, P2pState::Disconnected, "closed")
            .await;
        self.teardown_bridge(&session).await;
        if let Some(h) = session.dc_in_task.lock().await.take() {
            h.abort();
        }
        let pc = { session.pc.lock().await.take() };
        if let Some(pc) = pc {
            let _ = tokio::time::timeout(Duration::from_secs(5), pc.close()).await;
        }
    }

    fn spawn_keepalive(&self) {
        let mgr = match GLOBAL_TRANSPORT.get().cloned() {
            Some(m) => m,
            None => return,
        };
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                let dids: Vec<String> = {
                    let sessions = mgr.sessions.lock().await;
                    sessions
                        .iter()
                        .filter(|(_, s)| s.eq_state.load(Ordering::SeqCst) == STATE_CONNECTED)
                        .map(|(d, _)| d.clone())
                        .collect()
                };
                for did in dids {
                    // 仅保证 peer 记录存在并置 P2P 连通镜像（不刷新 LAN last_seen：
                    // LAN 健康仍由真实心跳决定，见 effective_addr）。
                    if mgr.peer_manager.get_peer(&did).is_none() {
                        mgr.peer_manager.add_or_update_with_memory(
                            did.clone(),
                            format!("P2P 设备 {}", &did[..8.min(did.len())]),
                            String::new(),
                            0,
                        );
                    }
                    mgr.peer_manager.set_p2p_connected(&did, true);
                }
            }
        });
    }

    // ── 信令处理 ──────────────────────────────────────────────────────

    async fn handle_signal(self: &Arc<Self>, env: Envelope) {
        let now = crate::heartbeat::now_secs();
        if env.to_did != self.my_did {
            return;
        }
        if env.from_did == self.my_did {
            return;
        }
        let pubkey = match verify_envelope(&env, now) {
            Ok(pk) => pk,
            Err(e) => {
                eprintln!(
                    "[P2P] 信令验签失败（{} {}）: {e}",
                    env.typ,
                    short_did(&env.from_did)
                );
                return;
            }
        };
        // 撤销检查（所有消息类型）：DB 错误同样 fail-closed 拒绝本帧。
        match crate::trust::get(&self.pool, &env.from_did).await {
            Ok(Some(rec)) if rec.trust_state == crate::trust::TrustState::Revoked => {
                eprintln!("[P2P] 已撤销设备 {} 的信令被拒", short_did(&env.from_did));
                return;
            }
            Ok(_) => {}
            Err(e) => {
                eprintln!("[P2P] 信任表查询失败，拒绝本帧: {e}");
                return;
            }
        }
        // 全局 seq 防重放（所有类型统一前置）：验签通过后、任何有副作用处理前。
        if !self.global_seq_ok(&env).await {
            eprintln!(
                "[P2P] 信令 seq 重放/乱序被拒（{} {} seq={}）",
                env.typ,
                short_did(&env.from_did),
                env.seq
            );
            return;
        }
        match env.typ.as_str() {
            "invite" => self.on_invite(&env, pubkey).await,
            "accept" => self.on_accept(&env, pubkey).await,
            "offer" => self.on_offer(&env, pubkey).await,
            "answer" => self.on_answer(&env, pubkey).await,
            "candidate" => self.on_candidate(&env, pubkey).await,
            "cancel" | "bye" => {
                // 会话绑定：bye 只关闭其所属 session_id 的会话，跨代次迟到 bye 无效。
                let current = { self.sessions.lock().await.get(&env.from_did).cloned() };
                match current {
                    Some(s) if s.session_id == env.session_id => {
                        self.close_session(&env.from_did, false).await;
                    }
                    _ => {
                        eprintln!("[P2P] 迟到/跨代次 bye 被忽略（session 不匹配）");
                    }
                }
            }
            _ => {}
        }
    }

    /// 全局 (DID, session) seq 防重放（验签后插入，防毒化）。
    async fn global_seq_ok(&self, env: &Envelope) -> bool {
        let mut tracker = self.seq_tracker.lock().await;
        tracker.check_and_insert(&env.from_did, &env.session_id, env.seq)
    }

    /// 会话内严格递增复核（全局已在 handle_signal 前置，此处只查会话本地序号）。
    async fn seq_ok(&self, session: &Arc<Session>, env: &Envelope) -> bool {
        let mut last = session.last_seq_in.lock().await;
        if env.seq <= *last {
            return false;
        }
        *last = env.seq;
        true
    }

    async fn observe_peer(&self, did: &str, pubkey: &[u8; 32]) -> bool {
        let spki = match crate::identity::spki_sha256_of_public_key(pubkey) {
            Some(s) => s,
            None => return false,
        };
        let outcome =
            crate::trust::observe(&self.pool, did, &spki, None, crate::heartbeat::now_secs()).await;
        // fail-closed：DB 错误（Failed）同样拒绝准入（重试可恢复，不放行未知状态）。
        matches!(
            outcome,
            crate::trust::ObserveOutcome::FirstSeen | crate::trust::ObserveOutcome::Known
        )
    }

    async fn on_invite(self: &Arc<Self>, env: &Envelope, pubkey: [u8; 32]) {
        let from = env.from_did.clone();
        // 已有会话处理：Connected/协商中则忽略来方 invite（对方将收到我们的既有尝试）
        let existing = { self.sessions.lock().await.get(&from).cloned() };
        if let Some(existing) = existing {
            let st = *existing.state.lock().await;
            if existing.initiator && (st == P2pState::Signaling || st == P2pState::IceNegotiating) {
                // Glare：我方刚发起尚未连通。字典序小者胜：对方 DID 更小则让行
                // 并取消自方；我方更小则忽略来方（对方的 offer 到达时同样规则）。
                if from.as_str() < self.my_did.as_str() {
                    // Glare：让行来方，取消自方会话。
                    self.close_session(&from, true).await;
                } else {
                    return;
                }
            } else if !st.is_terminal() {
                return;
            }
        }
        // 准入先于 observe（防未授权者刷 TOFU 行）：已知跨网络设备，
        // 或携带未过期且未消耗的邀请哈希（消耗在 offer 到达时原子完成）。
        let invite_hash = env
            .payload
            .get("invite_id_sha256")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let known = self.get_p2p_peer(&from).await.ok().flatten().is_some();
        let now = crate::heartbeat::now_secs();
        let invited = {
            let pending = self.pending_invites.lock().await;
            pending
                .get(&invite_hash)
                .map(|exp| *exp >= now)
                .unwrap_or(false)
        };
        if !known && !invited {
            eprintln!(
                "[P2P] invite 被拒：未知设备且无有效邀请 {}",
                short_did(&from)
            );
            return;
        }
        // 入站会话上限先于 observe（防过额请求刷 TOFU 行）。
        {
            let sessions = self.sessions.lock().await;
            let active = sessions
                .values()
                .filter(|s| {
                    !matches!(
                        s.eq_state.load(Ordering::SeqCst),
                        STATE_FAILED | STATE_DISCONNECTED | STATE_CLOSING
                    )
                })
                .count();
            if active >= 8 {
                eprintln!("[P2P] 进行中会话已达上限，拒绝入站 invite");
                return;
            }
        }
        if !self.observe_peer(&from, &pubkey).await {
            return;
        }
        if !known {
            // 首次连接：记录为跨网络设备（tofu，待用户独立核对指纹确认）
            let _ = self
                .upsert_p2p_peer(
                    &from,
                    &pubkey,
                    &self
                        .session_url_for(&env.from_did)
                        .await
                        .unwrap_or_default(),
                    None,
                )
                .await;
            // 已有 LAN 地址的设备不得被空地址覆写（见 import_invite 同款守卫）。
            if !self.has_lan_addr(&from).await {
                let _ = crate::db::save_or_update_user(
                    &self.pool,
                    from.clone(),
                    format!("P2P 设备 {}", short_did(&from)),
                    String::new(),
                    true,
                    0,
                )
                .await;
                self.peer_manager.add_or_update_with_memory(
                    from.clone(),
                    format!("P2P 设备 {}", short_did(&from)),
                    String::new(),
                    0,
                );
            }
        }
        let url = self
            .get_p2p_peer(&from)
            .await
            .ok()
            .flatten()
            .map(|(_, u)| u)
            .unwrap_or_else(|| self.settings().signaling_url.clone());
        let session = self.make_session(&from, pubkey, url, false, env.session_id.clone());
        // 会话内 seq 基线（invite 为该方向首条）。
        if !self.seq_ok(&session, env).await {
            return;
        }
        self.sessions
            .lock()
            .await
            .insert(from.clone(), session.clone());
        self.set_session_state(&session, P2pState::IceNegotiating, "invited")
            .await;
        self.sign_and_send(&session, "accept", json!({}));
        // responder 僵尸回收：30s 内无 offer 则关闭会话（与发起侧看门狗对称）。
        let mgr = self.clone();
        let s2 = session.clone();
        let did2 = from.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(30)).await;
            if !s2.remote_desc_set.load(Ordering::SeqCst) && !s2.cancelled.load(Ordering::SeqCst) {
                mgr.close_session(&did2, false).await;
            }
        });
    }

    async fn session_url_for(&self, _did: &str) -> Option<String> {
        Some(self.settings().signaling_url.clone())
    }

    async fn on_accept(self: &Arc<Self>, env: &Envelope, _pubkey: [u8; 32]) {
        // 找到我方发起的会话并推进到 offer。
        let session = match self.sessions.lock().await.get(&env.from_did).cloned() {
            Some(s) if s.initiator && s.session_id == env.session_id => s,
            _ => return,
        };
        if !self.seq_ok(&session, env).await {
            return;
        }
        let st = *session.state.lock().await;
        if st != P2pState::Signaling {
            return;
        }
        // 建 PC、初始 DC、offer。
        let pc = match self.create_pc(&session).await {
            Ok(p) => p,
            Err(e) => {
                eprintln!("[P2P] 建 PC 失败: {e}");
                self.fail_session(&session, "pc_create_failed").await;
                return;
            }
        };
        let label = format!(
            "lanchat-{}",
            session.dc_counter.fetch_add(1, Ordering::SeqCst)
        );
        let dc = match pc
            .create_data_channel(
                &label,
                Some(RTCDataChannelInit {
                    ordered: true,
                    ..Default::default()
                }),
            )
            .await
        {
            Ok(d) => d,
            Err(e) => {
                eprintln!("[P2P] 建初始 DC 失败: {e}");
                self.fail_session(&session, "dc_create_failed").await;
                return;
            }
        };
        *session.probe_dc.lock().await = Some(crate::p2p::DcStream::new(dc));
        let offer = match pc.create_offer(None).await {
            Ok(o) => o,
            Err(e) => {
                eprintln!("[P2P] create_offer 失败: {e}");
                self.fail_session(&session, "offer_failed").await;
                return;
            }
        };
        if let Err(e) = pc.set_local_description(offer).await {
            eprintln!("[P2P] set_local(offer) 失败: {e}");
            self.fail_session(&session, "offer_failed").await;
            return;
        }
        let local = match pc.local_description().await {
            Some(d) => d,
            None => {
                self.fail_session(&session, "offer_failed").await;
                return;
            }
        };
        self.set_session_state(&session, P2pState::IceNegotiating, "")
            .await;
        let desc = serde_json::to_value(&local).unwrap_or(json!({}));
        // offer 必须回带邀请哈希供 responder 原子消耗（无此则邀请永不消耗、可重用）。
        let mut offer_payload = json!({ "desc": desc });
        if let Some(h) = &session.invite_hash {
            offer_payload["invite_id_sha256"] = json!(h);
        }
        self.sign_and_send(&session, "offer", offer_payload);
        let mgr = self.clone();
        let s2 = session.clone();
        tokio::spawn(async move { mgr.complete_connected(&s2).await });
    }

    async fn on_offer(self: &Arc<Self>, env: &Envelope, pubkey: [u8; 32]) {
        let from = env.from_did.clone();
        // Glare：我方也是 initiator 且已发 offer —— 字典序小者胜。
        let existing = self.sessions.lock().await.get(&from).cloned();
        if let Some(s) = &existing {
            if s.initiator {
                let st = *s.state.lock().await;
                if st == P2pState::IceNegotiating {
                    if self.my_did < from {
                        // 我方胜：拒绝来方（回 bye 忙）
                        self.sign_and_send(s, "bye", json!({ "reason": "glare" }));
                        return;
                    }
                    // 对方胜：取消自方，继续向下按 responder 处理
                    self.close_session(&from, true).await;
                }
            }
        }
        // SDP 校验（整段受签名保护；校验在触碰协议栈与准入副作用前）
        let desc_v = env.payload.get("desc").cloned().unwrap_or(json!({}));
        if desc_v.get("type").and_then(|v| v.as_str()) != Some("offer") {
            eprintln!("[P2P] offer desc.type 非 offer，拒绝");
            return;
        }
        let sdp_text = desc_v
            .get("sdp")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if let Err(e) = validate_sdp(&sdp_text, true) {
            eprintln!("[P2P] offer SDP 被拒（{}）: {e}", short_did(&from));
            return;
        }
        // 准入（先判资格，不消耗）：已知设备，或携带未过期邀请哈希。
        let invite_hash = env
            .payload
            .get("invite_id_sha256")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let known = self.get_p2p_peer(&from).await.ok().flatten().is_some();
        let now = crate::heartbeat::now_secs();
        let invite_valid = {
            let pending = self.pending_invites.lock().await;
            pending
                .get(&invite_hash)
                .map(|exp| *exp >= now)
                .unwrap_or(false)
        };
        if !invite_hash.is_empty() && !invite_valid {
            eprintln!(
                "[P2P] offer 邀请哈希无效/已消耗/已过期 {}",
                short_did(&from)
            );
            return;
        }
        if invite_hash.is_empty() && !known {
            eprintln!("[P2P] offer 被拒：未知设备且无邀请 {}", short_did(&from));
            return;
        }
        if !self.observe_peer(&from, &pubkey).await {
            return;
        }
        // 邀请消耗延后到会话解析/重复守卫/本地 seq 全部通过后原子执行（见下），
        // 防错配 session 的 offer 烧毁一次性邀请。
        // 会话：复用 invite 建的 responder 会话（session_id 必须一致），否则新建。
        let session = match self.sessions.lock().await.get(&from).cloned() {
            Some(s) if !s.initiator && s.session_id == env.session_id => s,
            Some(s) if !s.initiator => {
                eprintln!("[P2P] offer 的 session 与待处理 invite 不一致，拒绝");
                return;
            }
            _ => {
                // 无可复用会话：若有非终态旧会话（如 initiator 已连通）先关闭再新建，
                // 杜绝双 PC/双桥幽灵共存与 registry 任意命中。
                let stale = { self.sessions.lock().await.get(&from).cloned() };
                if let Some(old) = stale {
                    let st = *old.state.lock().await;
                    if !st.is_terminal() {
                        self.close_session(&from, true).await;
                    }
                }
                let url = self.settings().signaling_url.clone();
                let s = self.make_session(&from, pubkey, url, false, env.session_id.clone());
                self.sessions.lock().await.insert(from.clone(), s.clone());
                s
            }
        };
        // 重复 offer 守卫：remote desc 已设置（首 offer 已处理）则丢弃迟到重复。
        if session.remote_desc_set.load(Ordering::SeqCst) {
            eprintln!("[P2P] 重复 offer 被忽略（session 已有 remote desc）");
            return;
        }
        if !self.seq_ok(&session, env).await {
            return;
        }
        // 原子消耗邀请（一次性）：会话与序号均已确认合法后才移除。
        if !invite_hash.is_empty() {
            let mut pending = self.pending_invites.lock().await;
            match pending.get(&invite_hash) {
                Some(exp) if *exp >= now => {
                    pending.remove(&invite_hash);
                }
                _ => {
                    eprintln!("[P2P] offer 邀请哈希已被消耗 {}", short_did(&from));
                    return;
                }
            }
        }
        // 记录 bind（供后续 candidate 校验）
        if let Ok(bind) = crate::signaling_proto::bind_for_offer(&env.sig) {
            if let Ok(mut b) = session.bind.write() {
                *b = bind;
            }
        }
        let pc = match self.create_pc(&session).await {
            Ok(p) => p,
            Err(e) => {
                eprintln!("[P2P] 建 PC 失败: {e}");
                self.fail_session(&session, "pc_create_failed").await;
                return;
            }
        };
        let remote_desc: webrtc::peer_connection::RTCSessionDescription =
            match serde_json::from_value(desc_v) {
                Ok(d) => d,
                Err(_) => {
                    self.fail_session(&session, "offer_parse_failed").await;
                    return;
                }
            };
        if let Err(e) = pc.set_remote_description(remote_desc).await {
            eprintln!("[P2P] set_remote(offer) 失败: {e}");
            self.fail_session(&session, "offer_failed").await;
            return;
        }
        session.remote_desc_set.store(true, Ordering::SeqCst);
        self.flush_pending_candidates(&session).await;
        let answer = match pc.create_answer(None).await {
            Ok(a) => a,
            Err(e) => {
                eprintln!("[P2P] create_answer 失败: {e}");
                self.fail_session(&session, "answer_failed").await;
                return;
            }
        };
        if let Err(e) = pc.set_local_description(answer).await {
            eprintln!("[P2P] set_local(answer) 失败: {e}");
            self.fail_session(&session, "answer_failed").await;
            return;
        }
        let local = match pc.local_description().await {
            Some(d) => d,
            None => {
                self.fail_session(&session, "answer_failed").await;
                return;
            }
        };
        let desc = serde_json::to_value(&local).unwrap_or(json!({}));
        self.sign_and_send(&session, "answer", json!({ "desc": desc }));
        let mgr = self.clone();
        let s2 = session.clone();
        tokio::spawn(async move { mgr.complete_connected(&s2).await });
    }

    async fn on_answer(self: &Arc<Self>, env: &Envelope, _pubkey: [u8; 32]) {
        let session = match self.sessions.lock().await.get(&env.from_did).cloned() {
            Some(s) if s.initiator && s.session_id == env.session_id => s,
            _ => return,
        };
        if !self.seq_ok(&session, env).await {
            return;
        }
        // bind 必须等于对我方 offer 签名的绑定。
        let offer_sig = session
            .offer_sig
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let expected_bind = crate::signaling_proto::bind_for_offer(&offer_sig).unwrap_or_default();
        if env.bind != expected_bind {
            eprintln!("[P2P] answer bind 与本机 offer 不匹配，拒绝");
            return;
        }
        let desc_v = env.payload.get("desc").cloned().unwrap_or(json!({}));
        if desc_v.get("type").and_then(|v| v.as_str()) != Some("answer") {
            eprintln!("[P2P] answer desc.type 非 answer，拒绝");
            return;
        }
        let sdp_text = desc_v
            .get("sdp")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if let Err(e) = validate_sdp(&sdp_text, false) {
            eprintln!("[P2P] answer SDP 被拒: {e}");
            return;
        }
        let pc = match session.pc.lock().await.clone() {
            Some(p) => p,
            None => return,
        };
        let remote_desc: webrtc::peer_connection::RTCSessionDescription =
            match serde_json::from_value(desc_v) {
                Ok(d) => d,
                Err(_) => return,
            };
        if let Err(e) = pc.set_remote_description(remote_desc).await {
            eprintln!("[P2P] set_remote(answer) 失败: {e}");
            self.fail_session(&session, "answer_failed").await;
            return;
        }
        session.remote_desc_set.store(true, Ordering::SeqCst);
        if let Ok(mut b) = session.bind.write() {
            *b = expected_bind;
        }
        self.flush_pending_candidates(&session).await;
    }

    async fn on_candidate(self: &Arc<Self>, env: &Envelope, _pubkey: [u8; 32]) {
        let session = match self.sessions.lock().await.get(&env.from_did).cloned() {
            Some(s) if s.session_id == env.session_id => s,
            _ => return,
        };
        if !self.seq_ok(&session, env).await {
            return;
        }
        // bind 强制：候选必须绑定到本会话 offer（防跨会话候选拼接注入）。
        let expected_bind = session.bind.read().map(|g| g.clone()).unwrap_or_default();
        if env.bind != expected_bind {
            eprintln!("[P2P] candidate bind 与本会话 offer 不匹配，拒绝");
            return;
        }
        let cand_v = env.payload.get("candidate").cloned().unwrap_or(json!({}));
        let init: RTCIceCandidateInit = match serde_json::from_value(cand_v) {
            Ok(i) => i,
            Err(_) => return,
        };
        let allow_loop = self.settings().allow_loopback;
        if let Err(e) = validate_candidate(&init.candidate, allow_loop) {
            eprintln!("[P2P] 候选被策略拒绝: {e}");
            return;
        }
        self.add_remote_candidate(&session, init).await;
    }
}

// eq_* 同步镜像（供无锁读路径：peers 富化、is_connected）：
// eq_state 用状态码，eq_reason/eq_pair 为短字符串。
const STATE_CONNECTED: u64 = 5;
const STATE_FAILED: u64 = 6;
const STATE_DISCONNECTED: u64 = 7;
const STATE_CLOSING: u64 = 8;

fn state_code(s: P2pState) -> u64 {
    match s {
        P2pState::Disabled => 0,
        P2pState::Signaling => 1,
        P2pState::IceNegotiating => 2,
        P2pState::DirectVerified => 3,
        P2pState::Authenticating => 4,
        P2pState::Connected => STATE_CONNECTED,
        P2pState::Failed => STATE_FAILED,
        P2pState::Disconnected => STATE_DISCONNECTED,
        P2pState::Closing => STATE_CLOSING,
    }
}

fn state_from_code(c: u64) -> P2pState {
    match c {
        1 => P2pState::Signaling,
        2 => P2pState::IceNegotiating,
        3 => P2pState::DirectVerified,
        4 => P2pState::Authenticating,
        5 => P2pState::Connected,
        6 => P2pState::Failed,
        7 => P2pState::Disconnected,
        8 => P2pState::Closing,
        _ => P2pState::Disabled,
    }
}

/// 延迟重连的非 async 入口（隔离 async 递归类型环）。
fn spawn_delayed_initiate(mgr: Arc<TransportManager>, did: String, delay: Duration) {
    tokio::spawn(async move {
        tokio::time::sleep(delay).await;
        mgr.initiate_session(&did, None, false).await;
    });
}

fn short_did(did: &str) -> String {
    did.chars().take(8).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_codes_roundtrip() {
        for s in [
            P2pState::Signaling,
            P2pState::IceNegotiating,
            P2pState::DirectVerified,
            P2pState::Authenticating,
            P2pState::Connected,
            P2pState::Failed,
            P2pState::Disconnected,
            P2pState::Closing,
        ] {
            assert_eq!(state_from_code(state_code(s)), s);
        }
    }

    #[test]
    fn settings_default_disabled() {
        let s = P2pSettings::default();
        assert!(!s.enabled);
        assert_eq!(s.mode, "auto");
    }
}
