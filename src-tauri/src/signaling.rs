//! 信令客户端：单条 WS 到信令服务，完成挑战响应认证后双向转发已签名信封。
//!
//! 只负责连接与认证，不理解会话语义（收到的 Envelope 原样交给 transport）。
//! 公网用 wss（rustls + webpki roots，与 reqwest 同根源）；本地回环允许 ws。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::protocol::Message as WsMessage;

use crate::identity::Identity;
use crate::signaling_proto::{b64e, sign_auth_response, Envelope, MAX_FRAME_BYTES};

/// 客户端句柄（transport 持有）。
#[derive(Clone)]
pub struct SignalingHandle {
    tx: mpsc::Sender<Envelope>,
    enabled: Arc<AtomicBool>,
    alive: Arc<AtomicBool>,
}

impl SignalingHandle {
    pub fn send(&self, env: Envelope) -> Result<(), String> {
        if !self.enabled.load(Ordering::SeqCst) {
            return Err("P2P 未启用".into());
        }
        // 有界队列 try_send：满时显式失败而非无限积压（失序/过期信令无意义）。
        self.tx.try_send(env).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => "信令发送队列已满".to_string(),
            mpsc::error::TrySendError::Closed(_) => "信令连接已关闭".to_string(),
        })
    }

    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    pub fn stop(&self) {
        self.enabled.store(false, Ordering::SeqCst);
    }
}

/// 启动信令客户端任务（自带重连退避）。inbound 通道收到的每个 Envelope
/// 都已通过帧大小检查，但**签名/状态校验由 transport 做**。
pub fn spawn_client(
    identity: Arc<Identity>,
    url: String,
    inbound_tx: mpsc::Sender<Envelope>,
) -> SignalingHandle {
    let (tx, rx) = mpsc::channel::<Envelope>(256);
    let enabled = Arc::new(AtomicBool::new(true));
    let alive = Arc::new(AtomicBool::new(false));
    let handle = SignalingHandle {
        tx,
        enabled: enabled.clone(),
        alive: alive.clone(),
    };
    let task = ClientTask {
        identity,
        url,
        inbound_tx,
        out_rx: rx,
        enabled: enabled.clone(),
        alive: alive.clone(),
        ever_authenticated: Arc::new(AtomicBool::new(false)),
    };
    tokio::spawn(async move { task.run().await });
    handle
}

struct ClientTask {
    identity: Arc<Identity>,
    url: String,
    inbound_tx: mpsc::Sender<Envelope>,
    out_rx: mpsc::Receiver<Envelope>,
    enabled: Arc<AtomicBool>,
    alive: Arc<AtomicBool>,
    ever_authenticated: Arc<AtomicBool>,
}

impl ClientTask {
    async fn run(mut self) {
        let mut backoff = Duration::from_secs(1);
        while self.enabled.load(Ordering::SeqCst) {
            let started = std::time::Instant::now();
            let result = self.run_once().await;
            let was_authenticated = self.ever_authenticated.swap(false, Ordering::SeqCst);
            // 仅当连接真正存活过（认证后 ≥5s）才重置退避；auth 后瞬断不重置，
            // 避免 1s 频率的空转重连风暴。
            if was_authenticated && started.elapsed() >= Duration::from_secs(5) {
                backoff = Duration::from_secs(1);
            }
            match result {
                Ok(()) => {}
                Err(e) => {
                    eprintln!(
                        "[P2P-Sig] 信令连接中断: {e}（{}s 后重试）",
                        backoff.as_secs()
                    );
                }
            }
            self.alive.store(false, Ordering::SeqCst);
            // 退避睡眠，分片检查停用标志。
            let mut slept = Duration::ZERO;
            while slept < backoff && self.enabled.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(250)).await;
                slept += Duration::from_millis(250);
            }
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
        self.alive.store(false, Ordering::SeqCst);
    }

    async fn run_once(&mut self) -> Result<(), String> {
        // 库层帧上限前置（默认 64MiB，应用层检查在其缓冲整帧后才生效）。
        let ws_config = tokio_tungstenite::tungstenite::protocol::WebSocketConfig {
            max_message_size: Some(MAX_FRAME_BYTES),
            max_frame_size: Some(MAX_FRAME_BYTES),
            ..Default::default()
        };
        let connect_fut =
            tokio_tungstenite::connect_async_with_config(&self.url, Some(ws_config), false);
        let (mut ws, _) = tokio::time::timeout(Duration::from_secs(15), connect_fut)
            .await
            .map_err(|_| "信令连接超时".to_string())?
            .map_err(|e| format!("信令连接失败: {e}"))?;

        // hello → auth_challenge → auth_response → auth_ok
        let hello = serde_json::json!({
            "type": "hello",
            "did": self.identity.device_id(),
            "pubkey": b64e(&self.identity.public_key_bytes()),
        });
        ws.send(WsMessage::Text(hello.to_string()))
            .await
            .map_err(|e| format!("发送 hello 失败: {e}"))?;
        let (nonce, exp) = self.recv_auth_stage(&mut ws, "auth_challenge").await?;
        let resp = sign_auth_response(&self.identity, &nonce, exp);
        ws.send(WsMessage::Text(
            serde_json::to_string(&resp).map_err(|e| e.to_string())?,
        ))
        .await
        .map_err(|e| format!("发送认证响应失败: {e}"))?;
        // auth_ok 必须确立：失败即断开重试，不得在未认证状态进入泵循环。
        self.recv_auth_stage(&mut ws, "auth_ok").await?;
        self.alive.store(true, Ordering::SeqCst);
        self.ever_authenticated.store(true, Ordering::SeqCst);
        println!("[P2P-Sig] 信令认证完成（已连接）");

        let mut ping = tokio::time::interval(Duration::from_secs(20));
        ping.tick().await;
        let mut last_rx = std::time::Instant::now();
        loop {
            if !self.enabled.load(Ordering::SeqCst) {
                let _ = ws.close(None).await;
                return Ok(());
            }
            // 半开连接读超时：60s 无任何入站帧即断开重连（不依赖对端配合）。
            if last_rx.elapsed() > Duration::from_secs(60) {
                return Err("信令无响应超时（60s）".into());
            }
            tokio::select! {
                biased;
                msg = ws.next() => {
                    last_rx = std::time::Instant::now();
                    match msg {
                        Some(Ok(WsMessage::Text(text))) => {
                            if text.len() > MAX_FRAME_BYTES {
                                eprintln!("[P2P-Sig] 信令帧超限，丢弃（{} 字节）", text.len());
                                continue;
                            }
                            match serde_json::from_str::<Envelope>(&text) {
                                Ok(env) => {
                                    // 有界分发队列：await 背压（满时阻塞读取而非丢弃协商信令）。
                                    if self.inbound_tx.send(env).await.is_err() {
                                        return Err("本地信令分发通道关闭".into());
                                    }
                                }
                                Err(_) => {
                                    eprintln!("[P2P-Sig] 丢弃无法解析的信令帧");
                                }
                            }
                        }
                        Some(Ok(WsMessage::Ping(data))) => {
                            let _ = ws.send(WsMessage::Pong(data)).await;
                        }
                        Some(Ok(WsMessage::Close(_))) | None => {
                            return Err("信令服务关闭连接".into());
                        }
                        Some(Ok(_)) => {}
                        Some(Err(e)) => return Err(format!("信令读取失败: {e}")),
                    }
                }
                env = self.out_rx.recv() => {
                    match env {
                        Some(env) => {
                            let text = serde_json::to_string(&env)
                                .map_err(|e| format!("信令序列化失败: {e}"))?;
                            if text.len() > MAX_FRAME_BYTES {
                                eprintln!("[P2P-Sig] 出站信令超限，丢弃");
                                continue;
                            }
                            ws.send(WsMessage::Text(text))
                                .await
                                .map_err(|e| format!("信令发送失败: {e}"))?;
                        }
                        None => return Ok(()),
                    }
                }
                _ = ping.tick() => {
                    if ws.send(WsMessage::Ping(vec![])).await.is_err() {
                        return Err("信令心跳发送失败".into());
                    }
                }
            }
        }
    }

    async fn recv_auth_stage<S>(&self, ws: &mut S, expect: &str) -> Result<(String, i64), String>
    where
        S: futures_util::StreamExt<Item = Result<WsMessage, tokio_tungstenite::tungstenite::Error>>
            + Unpin,
    {
        let msg = tokio::time::timeout(Duration::from_secs(10), ws.next())
            .await
            .map_err(|_| format!("等待 {expect} 超时"))?
            .ok_or_else(|| "信令连接在认证阶段关闭".to_string())?
            .map_err(|e| format!("信令读取失败: {e}"))?;
        let text = match msg {
            WsMessage::Text(t) => t,
            _ => return Err(format!("认证阶段收到意外帧，期望 {expect}")),
        };
        let v: serde_json::Value =
            serde_json::from_str(&text).map_err(|_| "认证响应解析失败".to_string())?;
        let typ = v.get("type").and_then(|x| x.as_str()).unwrap_or("");
        if typ == "error" {
            let code = v.get("code").and_then(|x| x.as_str()).unwrap_or("error");
            return Err(format!("信令服务拒绝: {code}"));
        }
        if typ != expect {
            return Err(format!("认证阶段期望 {expect}，收到 {typ}"));
        }
        if expect == "auth_challenge" {
            let nonce = v
                .get("nonce")
                .and_then(|x| x.as_str())
                .ok_or_else(|| "challenge 缺 nonce".to_string())?
                .to_string();
            let exp = v.get("exp").and_then(|x| x.as_i64()).unwrap_or(0);
            Ok((nonce, exp))
        } else {
            Ok((String::new(), 0))
        }
    }
}
