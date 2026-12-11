//! WebRTC 传输层：DataChannel → AsyncRead/AsyncWrite 字节流适配、
//! PeerConnection 事件处理器、直连候选对查询。
//!
//! 设计见 docs/P2P_DESIGN.md §2/§3。WebRTC 仅作不受信下层：
//! 其上继续运行现有 mTLS/HTTP/WS，身份不由 DTLS/ICE 决定。

use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::BytesMut;
use tokio::io::{split, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::sync::{mpsc, Notify};

use webrtc::data_channel::{DataChannel, DataChannelEvent};
use webrtc::peer_connection::{
    PeerConnection, PeerConnectionEventHandler, RTCPeerConnectionIceEvent, RTCPeerConnectionState,
};

fn dc_debug() -> bool {
    static DEBUG: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *DEBUG.get_or_init(|| std::env::var("LANCHAT_P2P_DEBUG_DC").is_ok())
}

/// DataChannel 底层分帧上限（字节）。保守取 16KiB，并再与协商出的
/// max_message_size 取较小者由泵任务执行侧保证（见 transport 建流处）。
pub const DC_FRAME_MAX: usize = 16384;
/// DcStream 双向缓冲（每方向经 duplex 共享，256KiB）。
pub const DC_STREAM_BUF: usize = 256 * 1024;

/// DataChannel 的字节流适配。
///
/// 结构：`tokio::io::duplex` 一对 + 两个泵任务。
/// - 读泵：DC poll → duplex 写端（OnClose/None/Error 时 shutdown 写端）。
/// - 写泵：duplex 读端 → DC send（≤16KiB 分帧；先等 DC open；读到 EOF 时 close DC）。
///
/// 应用侧持有的半边即 AsyncRead+AsyncWrite（供 rustls 与 copy_bidirectional 用）。
pub struct DcStream {
    io: DuplexStream,
    opened: Arc<AtomicBool>,
}

impl DcStream {
    pub fn new(dc: Arc<dyn DataChannel>) -> Self {
        let (app, pump) = tokio::io::duplex(DC_STREAM_BUF);
        let opened = Arc::new(AtomicBool::new(false));
        let open_notify = Arc::new(Notify::new());
        let debug = dc_debug();
        let dc_id = dc.id();

        let (pump_read, pump_write) = split(pump);
        // 读泵（DC → duplex）
        {
            let dc_r = dc.clone();
            let opened_r = opened.clone();
            let open_notify = open_notify.clone();
            let mut pump_write = pump_write;
            tokio::spawn(async move {
                loop {
                    match dc_r.poll().await {
                        Some(DataChannelEvent::OnOpen) => {
                            if debug {
                                eprintln!("[P2P-DC] id={dc_id} read OnOpen");
                            }
                            opened_r.store(true, Ordering::SeqCst);
                            open_notify.notify_waiters();
                        }
                        Some(DataChannelEvent::OnMessage(msg)) => {
                            if debug {
                                eprintln!("[P2P-DC] id={dc_id} read msg {}B", msg.data.len());
                            }
                            opened_r.store(true, Ordering::SeqCst);
                            open_notify.notify_waiters();
                            if pump_write.write_all(&msg.data).await.is_err() {
                                break;
                            }
                        }
                        Some(DataChannelEvent::OnClose)
                        | Some(DataChannelEvent::OnClosing)
                        | None => {
                            if debug {
                                eprintln!("[P2P-DC] id={dc_id} read close/end");
                            }
                            break;
                        }
                        Some(DataChannelEvent::OnError) => {
                            if debug {
                                eprintln!("[P2P-DC] id={dc_id} read OnError");
                            }
                            break;
                        }
                        _ => {}
                    }
                }
                // 读泵退出时置 opened 以唤醒写泵的等待，写泵随即在已关闭的
                // DC 上失败退出（避免任务泄漏）。
                opened_r.store(true, Ordering::SeqCst);
                open_notify.notify_waiters();
                let _ = pump_write.shutdown().await;
            });
            // 写泵（duplex → DC）
            let dc2 = dc.clone();
            let opened2 = opened.clone();
            let mut pump_read = pump_read;
            tokio::spawn(async move {
                let mut buf = vec![0u8; DC_FRAME_MAX];
                loop {
                    match pump_read.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => {
                            if debug {
                                eprintln!("[P2P-DC] id={dc_id} write pump read {n}B");
                            }
                            // 发送前等 DC open（数据可先在 duplex 中缓冲）；
                            // DC 已关闭时 opened 被读泵置位，随后 send 失败退出。
                            // 不预调用 writable()：设置了发送缓冲上限后 send 本身
                            // 即阻塞背压，writable 在限额边缘可能直接报错并误关通道。
                            while !opened2.load(Ordering::SeqCst) {
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                            if dc2.send(BytesMut::from(&buf[..n])).await.is_err() {
                                eprintln!("[P2P-DC] id={dc_id} 写泵 send 失败，关闭通道（{} 字节未送达）", n);
                                break;
                            } else if debug {
                                eprintln!("[P2P-DC] id={dc_id} write sent {n}B");
                            }
                        }
                        Err(_) => break,
                    }
                }
                // EOF 后先等发送缓冲排空（outstanding_bytes 归零）再 close：
                // dc.send 仅入队不等送达，立即 close 会丢弃在途消息
                // （小帧的 WS 认证/文本帧即如此丢失）。上限 3s 防对端已死时挂起。
                let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
                loop {
                    match dc2.outstanding_bytes().await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            if tokio::time::Instant::now() >= deadline {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        }
                    }
                }
                let _ = dc2.close().await;
            });
        }

        DcStream { io: app, opened }
    }

    /// 等待 DC 打开（轮询标志；超时返回 false）。
    pub async fn wait_open(&self, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if self.opened.load(Ordering::SeqCst) {
                return true;
            }
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    pub fn is_open(&self) -> bool {
        self.opened.load(Ordering::SeqCst)
    }

    /// 共享打开标志（桥任务的看门狗用）。
    pub fn opened_flag(&self) -> Arc<AtomicBool> {
        self.opened.clone()
    }
}

impl AsyncRead for DcStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for DcStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        // 分帧上限在写泵侧执行（每次最多读走 16KiB 再 send）；此处不截断，
        // duplex 缓冲提供背压。
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// PeerConnection 事件处理器：候选 trickle 出口、入站 DC 出口、状态出口。
/// 候选在本层过滤 relay（无 TURN 配置下本不应出现，纵深防御）。
#[derive(Clone)]
pub struct PcHandler {
    /// 本地候选回调（由会话注入：组装已签名 candidate 信封并入写队列）。
    /// 签名需要会话上下文（session/seq/bind），故不在 handler 内构造信封。
    pub send_candidate: Arc<dyn Fn(webrtc::peer_connection::RTCIceCandidateInit) + Send + Sync>,
    /// 入站 DataChannel（对端新建）送达 transport 的通道。
    pub dc_in_tx: mpsc::UnboundedSender<Arc<dyn DataChannel>>,
    /// PC 状态变化（字符串：connected/failed/closed/disconnected）。
    pub state_tx: mpsc::UnboundedSender<String>,
}

#[async_trait::async_trait]
impl PeerConnectionEventHandler for PcHandler {
    async fn on_ice_candidate(&self, ev: RTCPeerConnectionIceEvent) {
        // relay 候选永不外发（direct-only 纵深防御）。
        if ev.candidate.typ.to_string() == "relay" {
            return;
        }
        if let Ok(init) = ev.candidate.to_json() {
            (self.send_candidate)(init);
        }
    }

    async fn on_data_channel(&self, dc: Arc<dyn DataChannel>) {
        // 必须只做转发：耗时处理在 transport 的 spawn 中进行，
        // 否则阻塞驱动（上游示例明确警告）。
        let _ = self.dc_in_tx.send(dc);
    }

    async fn on_connection_state_change(&self, state: RTCPeerConnectionState) {
        let s = match state {
            RTCPeerConnectionState::Connected => "connected",
            RTCPeerConnectionState::Failed => "failed",
            RTCPeerConnectionState::Closed => "closed",
            RTCPeerConnectionState::Disconnected => "disconnected",
            RTCPeerConnectionState::Connecting => "connecting",
            RTCPeerConnectionState::New => "new",
            _ => "other",
        };
        let _ = self.state_tx.send(s.to_string());
    }
}

/// 选中候选对的直连判定信息：(本地 typ, 本地 addr:port, 远端 typ, 远端 addr:port)。
pub async fn selected_pair_info(
    pc: &Arc<dyn PeerConnection>,
) -> Option<(String, String, String, String)> {
    let sctp = pc.sctp().await?;
    let pair = sctp
        .transport()
        .ice_transport()
        .get_selected_candidate_pair()
        .await
        .ok()??;
    Some((
        pair.local().typ.to_string(),
        format!("{}:{}", pair.local().address, pair.local().port),
        pair.remote().typ.to_string(),
        format!("{}:{}", pair.remote().address, pair.remote().port),
    ))
}

/// 直连判定：两端均非 relay 且信息存在。
pub fn pair_is_direct(pair: &Option<(String, String, String, String)>) -> bool {
    match pair {
        Some((lt, _, rt, _)) => lt != "relay" && rt != "relay",
        None => false,
    }
}

/// 协商出的最大消息尺寸（无则 None）。分帧取 min(16KiB, 此值)。
pub async fn max_message_size(pc: &Arc<dyn PeerConnection>) -> Option<u32> {
    let sctp = pc.sctp().await?;
    sctp.max_message_size().await.ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay判定() {
        let direct = Some((
            "host".to_string(),
            "192.168.1.2:5000".into(),
            "srflx".to_string(),
            "203.0.113.5:6000".into(),
        ));
        assert!(pair_is_direct(&direct));
        let relay = Some((
            "host".to_string(),
            "x:1".into(),
            "relay".to_string(),
            "y:2".into(),
        ));
        assert!(!pair_is_direct(&relay));
        assert!(!pair_is_direct(&None));
    }
}
