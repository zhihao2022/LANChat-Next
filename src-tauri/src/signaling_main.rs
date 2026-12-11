//! 独立 P2P 信令服务（`lanchat-signaling`）：挑战响应认证 + 已签名信封的
//! 在线路由。不处理聊天/文件/RPC，无业务载荷。设计见 `docs/P2P_DESIGN.md` §4。
//!
//! 安全要点：帧大小先于解析、限速先于验签（廉价拒绝）；seq 防重放只在
//! 验签通过后插入；转发原文（不重序列化，签名覆盖字段）；日志只记短 DID、
//! 消息类型与拒绝代码，绝不记 SDP/nonce/公钥/invite_id/载荷。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use clap::Parser;
use futures_util::stream::SplitSink;
use futures_util::{SinkExt, StreamExt};
use rand::RngCore;
use serde::Deserialize;
use serde_json::json;
use tokio::sync::{mpsc, Notify};
use tokio::time::Instant;

use lanchat::identity::device_id_of_public_key;
use lanchat::signaling_proto::{
    b64d, b64e, verify_auth_response, verify_envelope, AuthResponse, Envelope, SeqTracker,
    MAX_CANDIDATES_PER_SESSION, MAX_FRAME_BYTES, MAX_SDP_BYTES, PROTO_VERSION,
};
use lanchat::trust::is_valid_peer_id;

// ── 上限（设计 §4.2/§7） ──────────────────────────────────────────────────

const MAX_CONNECTIONS: usize = 256;
const MAX_SESSIONS: usize = 512;
/// 单身份（任一端 DID）会话上限：全局上限防不住单身份 Sybil 配额耗尽。
const MAX_SESSIONS_PER_DID: usize = 16;
const SESSION_TTL_SECS: i64 = 180;
const AUTH_TIMEOUT: Duration = Duration::from_secs(10);
const CHALLENGE_TTL_SECS: i64 = 120;
/// payload JSON 序列化上限（字节）。
const MAX_PAYLOAD_BYTES: usize = 32 * 1024;
/// 令牌桶：突发上限与填充速率（约 120 条/分钟）。
const RATE_BURST: f64 = 60.0;
const RATE_PER_SEC: f64 = 120.0 / 60.0;
const PRUNE_INTERVAL: Duration = Duration::from_secs(30);

// ── CLI ───────────────────────────────────────────────────────────────────

#[derive(Parser, Debug)]
#[command(about = "LANChat P2P signaling server", version)]
struct Args {
    /// 绑定地址。优先级：--bind > $SIGNALING_BIND > 127.0.0.1:19090。
    #[arg(
        long,
        help = "Bind address, e.g. 127.0.0.1:19090 (env: SIGNALING_BIND)"
    )]
    bind: Option<String>,
}

// ── 共享状态 ──────────────────────────────────────────────────────────────

/// 发往某条连接的出站消息（writer 任务串行写出，保证 FIFO）。
#[derive(Clone)]
enum OutMsg {
    Text(String),
    Pong(Vec<u8>),
    Close,
}

#[derive(Clone)]
struct ConnHandle {
    id: u64,
    #[allow(dead_code)] // 保留已认证公钥备查；逐消息比对用连接本地状态
    pubkey: [u8; 32],
    tx: mpsc::UnboundedSender<OutMsg>,
    close_flag: Arc<AtomicBool>,
    close_notify: Arc<Notify>,
}

impl ConnHandle {
    fn request_close(&self) {
        self.close_flag.store(true, Ordering::SeqCst);
        self.close_notify.notify_waiters();
        let _ = self.tx.send(OutMsg::Close);
    }
}

struct Session {
    initiator_did: String,
    responder_did: String,
    created_unix: i64,
}

#[derive(Default)]
struct Inner {
    by_did: HashMap<String, ConnHandle>,
    sessions: HashMap<String, Session>,
    seq: SeqTracker,
    /// (session_id, from_did) → 已发出的 candidate 数。
    candidates: HashMap<(String, String), usize>,
}

struct ServerState {
    inner: Mutex<Inner>,
    conn_count: AtomicUsize,
    next_conn_id: AtomicU64,
}

impl ServerState {
    fn new() -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            conn_count: AtomicUsize::new(0),
            next_conn_id: AtomicU64::new(1),
        }
    }
    fn lock(&self) -> MutexGuard<'_, Inner> {
        // 锁中毒时取回内部数据继续服务，请求路径不 panic。
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// 连接数计数守卫：任务结束（drop）时递减。
struct ConnGuard {
    state: Arc<ServerState>,
}
impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.state.conn_count.fetch_sub(1, Ordering::SeqCst);
    }
}

fn prune_expired(inner: &mut Inner, now: i64) {
    let expired: Vec<String> = inner
        .sessions
        .iter()
        .filter(|(_, s)| now - s.created_unix >= SESSION_TTL_SECS)
        .map(|(id, _)| id.clone())
        .collect();
    for id in expired {
        inner.sessions.remove(&id);
        inner
            .candidates
            .retain(|(sess, _), _| sess.as_str() != id.as_str());
    }
}

// ── 小工具 ────────────────────────────────────────────────────────────────

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 日志专用短 DID（仅格式合法时截取前 8 字符）。
fn short_did(did: &str) -> String {
    if is_valid_peer_id(did) {
        did.chars().take(8).collect()
    } else {
        "invalid".to_string()
    }
}

/// 日志专用消息类型（未签名帧的类型不可信，只记枚举内值）。
fn log_type(typ: &str) -> &str {
    match typ {
        "invite" | "accept" | "offer" | "answer" | "candidate" | "cancel" | "bye" => typ,
        _ => "unknown",
    }
}

fn log_drop(did: &str, typ: &str, reason: &str) {
    println!(
        "[Signaling] drop did={} type={} reason={}",
        short_did(did),
        log_type(typ),
        reason
    );
}

fn error_json(code: &str) -> String {
    json!({ "type": "error", "code": code }).to_string()
}

// ── 令牌桶限速 ────────────────────────────────────────────────────────────

struct TokenBucket {
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    fn new() -> Self {
        Self {
            tokens: RATE_BURST,
            last: Instant::now(),
        }
    }
    fn allow(&mut self) -> bool {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + elapsed * RATE_PER_SEC).min(RATE_BURST);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

// ── 认证阶段 ──────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct Hello {
    #[serde(rename = "type")]
    typ: String,
    did: String,
    pubkey: String,
}

struct PendingAuth {
    did: String,
    pubkey: [u8; 32],
    nonce_b64: String,
    exp: i64,
}

enum Stage {
    AwaitingHello,
    AwaitingResponse(PendingAuth),
    Done,
}

enum RouteOutcome {
    Routed,
    Offline,
    Drop(&'static str),
}

/// hello 校验：类型 + DID 格式 + 公钥↔DID 双绑定。通过返回 (did, pubkey)。
fn parse_hello(text: &str) -> Option<(String, [u8; 32])> {
    let hello: Hello = serde_json::from_str(text).ok()?;
    if hello.typ != "hello" || !is_valid_peer_id(&hello.did) {
        return None;
    }
    let pubkey: [u8; 32] = b64d(&hello.pubkey).ok()?.try_into().ok()?;
    if device_id_of_public_key(&pubkey).as_deref() != Some(hello.did.as_str()) {
        return None;
    }
    Some((hello.did, pubkey))
}

/// auth_response 校验：时效 + 双绑定 + 验签（verify_auth_response），
/// 再核对 did/pubkey 与 hello 一致、nonce 与挑战一致。
fn validate_auth_response(text: &str, pending: &PendingAuth, now: i64) -> Result<[u8; 32], ()> {
    if now > pending.exp {
        return Err(());
    }
    let resp: AuthResponse = serde_json::from_str(text).map_err(|_| ())?;
    let proven = verify_auth_response(&resp, now).map_err(|_| ())?;
    if resp.did != pending.did || proven != pending.pubkey || resp.nonce != pending.nonce_b64 {
        return Err(());
    }
    Ok(proven)
}

// ── writer 任务 ───────────────────────────────────────────────────────────

async fn writer_loop(
    mut sink: SplitSink<WebSocket, WsMessage>,
    mut rx: mpsc::UnboundedReceiver<OutMsg>,
    _close_flag: Arc<AtomicBool>,
    close_notify: Arc<Notify>,
) {
    // 队列优先于关闭通知：保证已入队的文本（如 auth_failed 错误帧）在
    // Close 之前送达。每次 request_close 都同时入队 OutMsg::Close，
    // 未命中的 notify_waiters 不会让 writer 挂起（Close 帧或通道关闭
    // 都会唤醒 rx.recv）。
    loop {
        tokio::select! {
            biased;
            msg = rx.recv() => {
                match msg {
                    None => break,
                    Some(OutMsg::Text(t)) => {
                        if sink.send(WsMessage::Text(t)).await.is_err() { break; }
                    }
                    Some(OutMsg::Pong(d)) => {
                        if sink.send(WsMessage::Pong(d)).await.is_err() { break; }
                    }
                    Some(OutMsg::Close) => {
                        let _ = sink.send(WsMessage::Close(None)).await;
                        break;
                    }
                }
            }
            _ = close_notify.notified() => {
                let _ = sink.send(WsMessage::Close(None)).await;
                break;
            }
        }
    }
}

// ── 单连接处理 ────────────────────────────────────────────────────────────

async fn handle_ws(socket: WebSocket, state: Arc<ServerState>, _guard: ConnGuard) {
    let conn_id = state.next_conn_id.fetch_add(1, Ordering::SeqCst);
    let (sender, mut receiver) = socket.split();

    let (out_tx, out_rx) = mpsc::unbounded_channel::<OutMsg>();
    let close_flag = Arc::new(AtomicBool::new(false));
    let close_notify = Arc::new(Notify::new());
    tokio::spawn(writer_loop(
        sender,
        out_rx,
        close_flag.clone(),
        close_notify.clone(),
    ));

    println!("[Signaling] connection accepted id={}", conn_id);

    let mut stage = Stage::AwaitingHello;
    let mut auth_did: Option<String> = None;
    let mut auth_pubkey = [0u8; 32];
    let mut bucket = TokenBucket::new();
    let deadline = Instant::now() + AUTH_TIMEOUT;

    'outer: loop {
        if close_flag.load(Ordering::SeqCst) {
            break;
        }

        // 取下一帧：未认证受 10s 总超时约束；已认证同时监听本地强制关闭
        // （单 DID 单连接替换旧连接时触发）。
        let msg = if auth_did.is_none() {
            let remaining = match deadline.checked_duration_since(Instant::now()) {
                Some(d) => d,
                None => {
                    println!("[Signaling] auth_timeout id={}", conn_id);
                    break 'outer;
                }
            };
            match tokio::time::timeout(remaining, receiver.next()).await {
                Ok(Some(Ok(m))) => m,
                Ok(Some(Err(_))) | Ok(None) => break 'outer,
                Err(_) => {
                    println!("[Signaling] auth_timeout id={}", conn_id);
                    let _ = out_tx.send(OutMsg::Close);
                    break 'outer;
                }
            }
        } else {
            tokio::select! {
                biased;
                _ = close_notify.notified() => break 'outer,
                m = receiver.next() => match m {
                    Some(Ok(m)) => m,
                    _ => break 'outer,
                }
            }
        };

        let text = match msg {
            WsMessage::Text(t) => t,
            WsMessage::Ping(data) => {
                let _ = out_tx.send(OutMsg::Pong(data));
                continue;
            }
            WsMessage::Pong(_) => continue,
            WsMessage::Binary(b) => {
                if b.len() > MAX_FRAME_BYTES {
                    log_drop(auth_did.as_deref().unwrap_or(""), "-", "frame_too_large");
                } else {
                    log_drop(auth_did.as_deref().unwrap_or(""), "-", "binary_frame");
                }
                continue;
            }
            WsMessage::Close(_) => break,
        };

        // 帧大小上限：先于解析。
        if text.len() > MAX_FRAME_BYTES {
            log_drop(auth_did.as_deref().unwrap_or(""), "-", "frame_too_large");
            continue;
        }

        if auth_did.is_none() {
            // ── 认证阶段：只允许 hello → auth_response ──
            if matches!(stage, Stage::AwaitingHello) {
                match parse_hello(&text) {
                    Some((did, pubkey)) => {
                        let mut nonce = [0u8; 32];
                        rand::rngs::OsRng.fill_bytes(&mut nonce);
                        let exp = now_unix() + CHALLENGE_TTL_SECS;
                        let nonce_b64 = b64e(&nonce);
                        stage = Stage::AwaitingResponse(PendingAuth {
                            did,
                            pubkey,
                            nonce_b64: nonce_b64.clone(),
                            exp,
                        });
                        let _ = out_tx.send(OutMsg::Text(
                            json!({
                                "type": "auth_challenge",
                                "nonce": nonce_b64,
                                "exp": exp,
                            })
                            .to_string(),
                        ));
                    }
                    None => {
                        println!("[Signaling] auth_failed stage=hello id={}", conn_id);
                        let _ = out_tx.send(OutMsg::Text(error_json("auth_failed")));
                        let _ = out_tx.send(OutMsg::Close);
                        break 'outer;
                    }
                }
                continue;
            }

            // 取走 pending（nonce 一次性消费），再验签；失败即关闭。
            let pending = match std::mem::replace(&mut stage, Stage::Done) {
                Stage::AwaitingResponse(p) => p,
                _ => {
                    let _ = out_tx.send(OutMsg::Text(error_json("auth_failed")));
                    let _ = out_tx.send(OutMsg::Close);
                    break 'outer;
                }
            };
            match validate_auth_response(&text, &pending, now_unix()) {
                Ok(proven) => {
                    let handle = ConnHandle {
                        id: conn_id,
                        pubkey: proven,
                        tx: out_tx.clone(),
                        close_flag: close_flag.clone(),
                        close_notify: close_notify.clone(),
                    };
                    {
                        let mut inner = state.lock();
                        if let Some(old) = inner.by_did.insert(pending.did.clone(), handle) {
                            if old.id != conn_id {
                                old.request_close();
                            }
                        }
                        // 持锁入队 auth_ok：保证它先于任何路由到本连接
                        // 的信封（路由同样持锁取 tx 并入队）。
                        let _ = out_tx.send(OutMsg::Text(json!({ "type": "auth_ok" }).to_string()));
                    }
                    println!(
                        "[Signaling] authenticated did={} id={}",
                        short_did(&pending.did),
                        conn_id
                    );
                    auth_pubkey = proven;
                    auth_did = Some(pending.did);
                }
                Err(()) => {
                    println!(
                        "[Signaling] auth_failed did={} id={}",
                        short_did(&pending.did),
                        conn_id
                    );
                    let _ = out_tx.send(OutMsg::Text(error_json("auth_failed")));
                    let _ = out_tx.send(OutMsg::Close);
                    break 'outer;
                }
            }
        } else {
            let auth_owned = auth_did.clone().unwrap_or_default();
            let auth = auth_owned.as_str();
            // ── 已认证阶段：签名信封 ──
            let env: Envelope = match serde_json::from_str(&text) {
                Ok(e) => e,
                Err(_) => {
                    log_drop(auth, "-", "parse_failed");
                    continue;
                }
            };
            if env.v != PROTO_VERSION {
                log_drop(&env.from_did, &env.typ, "bad_version");
                continue;
            }
            if env.from_did != auth {
                log_drop(&env.from_did, &env.typ, "sender_mismatch");
                continue;
            }
            if env.from_did == env.to_did {
                log_drop(&env.from_did, &env.typ, "reflection");
                continue;
            }
            if !bucket.allow() {
                log_drop(&env.from_did, &env.typ, "rate_limited");
                continue;
            }
            let now = now_unix();
            let proven = match verify_envelope(&env, now) {
                Ok(p) => p,
                Err(_) => {
                    log_drop(&env.from_did, &env.typ, "verify_failed");
                    continue;
                }
            };
            if proven != auth_pubkey {
                log_drop(&env.from_did, &env.typ, "pubkey_mismatch");
                continue;
            }

            // seq 防重放：只在验签通过后插入（防未签名洪泛毒化序号）。
            let seq_ok = {
                let mut inner = state.lock();
                prune_expired(&mut inner, now);
                inner
                    .seq
                    .check_and_insert(&env.from_did, &env.session_id, env.seq)
            };
            if !seq_ok {
                log_drop(&env.from_did, &env.typ, "replay");
                continue;
            }

            // 载荷尺寸。
            let payload_len = serde_json::to_string(&env.payload)
                .map(|s| s.len())
                .unwrap_or(usize::MAX);
            if payload_len > MAX_PAYLOAD_BYTES {
                log_drop(&env.from_did, &env.typ, "payload_too_large");
                continue;
            }
            if matches!(env.typ.as_str(), "offer" | "answer") {
                // 客户端实际形态为 payload.desc.sdp（desc 为完整 RTCSessionDescription）。
                let sdp_val = env
                    .payload
                    .get("desc")
                    .and_then(|d| d.get("sdp"))
                    .or_else(|| env.payload.get("sdp"));
                match sdp_val {
                    Some(sdp) => {
                        let ok = matches!(sdp.as_str(), Some(s) if s.len() <= MAX_SDP_BYTES);
                        if !ok {
                            log_drop(&env.from_did, &env.typ, "sdp_too_large");
                            continue;
                        }
                    }
                    None => {
                        // offer/answer 缺 SDP 直接丢弃（客户端侧 validate_sdp 为主防线）。
                        log_drop(&env.from_did, &env.typ, "sdp_missing");
                        continue;
                    }
                }
            }

            // 会话表 + 候选计数 + 路由（同一临界区完成，防竞态）。
            let outcome = {
                let mut inner = state.lock();
                prune_expired(&mut inner, now);

                let is_create = matches!(env.typ.as_str(), "invite" | "offer");
                let mut drop_reason: Option<&'static str> = None;
                match inner.sessions.get(&env.session_id) {
                    Some(s) => {
                        let pair_matches = (s.initiator_did == env.from_did
                            && s.responder_did == env.to_did)
                            || (s.initiator_did == env.to_did && s.responder_did == env.from_did);
                        if !pair_matches {
                            drop_reason = Some("session_mismatch");
                        }
                    }
                    None => {
                        if !is_create {
                            drop_reason = Some("session_unknown");
                        } else if inner.sessions.len() >= MAX_SESSIONS {
                            drop_reason = Some("session_limit");
                        } else if inner
                            .sessions
                            .values()
                            .filter(|s| {
                                s.initiator_did == env.from_did || s.responder_did == env.from_did
                            })
                            .count()
                            >= MAX_SESSIONS_PER_DID
                        {
                            drop_reason = Some("session_limit_per_did");
                        } else {
                            inner.sessions.insert(
                                env.session_id.clone(),
                                Session {
                                    initiator_did: env.from_did.clone(),
                                    responder_did: env.to_did.clone(),
                                    created_unix: now,
                                },
                            );
                        }
                    }
                }

                if drop_reason.is_none() && env.typ == "candidate" {
                    let count = inner
                        .candidates
                        .entry((env.session_id.clone(), env.from_did.clone()))
                        .or_insert(0);
                    *count += 1;
                    if *count > MAX_CANDIDATES_PER_SESSION {
                        drop_reason = Some("too_many_candidates");
                    }
                }

                match drop_reason {
                    Some(code) => RouteOutcome::Drop(code),
                    None => {
                        let target = inner.by_did.get(&env.to_did).cloned();
                        let mut outcome = RouteOutcome::Offline;
                        if let Some(t) = target {
                            if t.tx.send(OutMsg::Text(text.clone())).is_ok() {
                                outcome = RouteOutcome::Routed;
                            } else if inner.by_did.get(&env.to_did).map(|h| h.id) == Some(t.id) {
                                // 通道已关：清理陈旧注册，按离线处理。
                                inner.by_did.remove(&env.to_did);
                            }
                        }
                        // bye/cancel：路由后删会话（target tx 已克隆入队）。
                        if matches!(env.typ.as_str(), "bye" | "cancel") {
                            inner.sessions.remove(&env.session_id);
                            let sid = env.session_id.as_str();
                            inner.candidates.retain(|(sess, _), _| sess.as_str() != sid);
                        }
                        outcome
                    }
                }
            };

            match outcome {
                RouteOutcome::Routed => {
                    println!(
                        "[Signaling] routed did={} type={}",
                        short_did(&env.from_did),
                        log_type(&env.typ)
                    );
                }
                RouteOutcome::Offline => {
                    log_drop(&env.from_did, &env.typ, "peer_offline");
                    let reply = json!({
                        "type": "error",
                        "code": "peer_offline",
                        "session_id": env.session_id,
                    })
                    .to_string();
                    let _ = out_tx.send(OutMsg::Text(reply));
                }
                RouteOutcome::Drop(code) => {
                    log_drop(&env.from_did, &env.typ, code);
                }
            }
        }
    }

    // ── 清理：仅当注册仍指向本连接时移除；pending 认证随本地状态销毁 ──
    if let Some(did) = auth_did.clone() {
        {
            let mut inner = state.lock();
            if inner.by_did.get(&did).map(|h| h.id) == Some(conn_id) {
                inner.by_did.remove(&did);
            }
        }
        println!(
            "[Signaling] disconnected did={} id={}",
            short_did(&did),
            conn_id
        );
    }
    close_flag.store(true, Ordering::SeqCst);
    close_notify.notify_waiters();
    let _ = out_tx.send(OutMsg::Close);
    // _guard 在此 drop：conn_count 递减；out_tx 在此 drop：writer 收尾。
}

// ── HTTP 路由 ─────────────────────────────────────────────────────────────

async fn ws_handler(ws: WebSocketUpgrade, State(state): State<Arc<ServerState>>) -> Response {
    let prev = state.conn_count.fetch_add(1, Ordering::SeqCst);
    if prev >= MAX_CONNECTIONS {
        state.conn_count.fetch_sub(1, Ordering::SeqCst);
        println!("[Signaling] reject reason=connection_limit");
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let guard = ConnGuard {
        state: state.clone(),
    };
    // 库层帧上限（应用层 64KiB 检查在缓冲整帧之后才生效，此处前置）。
    ws.max_message_size(64 * 1024)
        .max_frame_size(64 * 1024)
        .on_upgrade(move |socket| handle_ws(socket, state, guard))
}

async fn healthz(State(state): State<Arc<ServerState>>) -> Json<serde_json::Value> {
    Json(json!({
        "ok": true,
        "connections": state.conn_count.load(Ordering::SeqCst),
    }))
}

// ── 入口 ──────────────────────────────────────────────────────────────────

#[tokio::main]
async fn main() {
    let args = Args::parse();
    let bind_str = args
        .bind
        .or_else(|| std::env::var("SIGNALING_BIND").ok())
        .unwrap_or_else(|| "127.0.0.1:19090".to_string());
    let addr: SocketAddr = match bind_str.parse() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("[Signaling] invalid bind address: {e}");
            std::process::exit(2);
        }
    };
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[Signaling] bind {} failed: {}", addr, e);
            std::process::exit(1);
        }
    };

    let state = Arc::new(ServerState::new());

    // 周期清理过期会话（另有访问时惰性清理）。
    {
        let st = state.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(PRUNE_INTERVAL).await;
                let mut inner = st.lock();
                prune_expired(&mut inner, now_unix());
            }
        });
    }

    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/ws", get(ws_handler))
        .route("/", get(ws_handler))
        .with_state(state);

    println!("[Signaling] listening on {}", addr);
    // 注：tokio 未启用 "signal" feature，不做优雅退出（直接终止进程即可）。
    if let Err(e) = axum::serve(listener, app).await {
        eprintln!("[Signaling] serve error: {}", e);
        std::process::exit(1);
    }
    println!("[Signaling] shutdown complete");
}
