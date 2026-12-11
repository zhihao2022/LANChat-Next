//! 未启用 p2p feature 时的 TransportManager 空实现（信令服务等构建）。
//! 公开 API 与 transport.rs 一致，行为全部回退为 LAN 原路径。

use std::sync::{Arc, OnceLock};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{Pool, Sqlite};

use crate::identity::Identity;
use crate::peers::PeerManager;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct P2pSettings {
    pub enabled: bool,
    pub signaling_url: String,
    pub stun_urls: Vec<String>,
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
    pub bridge_addr: Option<String>,
}

pub struct TransportContext {
    pub internal_did_key: [u8; 32],
    pub tls_acceptor: tokio_rustls::TlsAcceptor,
    pub upstream: String,
    pub emit: Arc<dyn Fn(Value) + Send + Sync>,
}

pub struct TransportManager {
    _identity: Arc<Identity>,
    _pool: Pool<Sqlite>,
    _peer_manager: Arc<PeerManager>,
    _ctx: TransportContext,
}

static GLOBAL_TRANSPORT: OnceLock<Arc<TransportManager>> = OnceLock::new();

pub fn set_global(mgr: Arc<TransportManager>) -> Result<(), Arc<TransportManager>> {
    GLOBAL_TRANSPORT.set(mgr)
}

pub fn global() -> Option<&'static Arc<TransportManager>> {
    GLOBAL_TRANSPORT.get()
}

pub fn resolve_addr_for(_did: &str, fallback: &str) -> String {
    fallback.to_string()
}

pub fn is_connected_global(_did: &str) -> bool {
    false
}

pub fn force_p2p_global() -> bool {
    false
}

pub fn bridge_expected_did(_addr: &str) -> Option<String> {
    None
}

pub fn status_for_global(_did: &str) -> Option<P2pStatusView> {
    None
}

pub fn close_session_for(_did: &str) {}

const NOT_ENABLED: &str = "P2P 未在本构建启用（信令服务二进制）";

impl TransportManager {
    pub fn new(
        identity: Arc<Identity>,
        pool: Pool<Sqlite>,
        peer_manager: Arc<PeerManager>,
        ctx: TransportContext,
    ) -> Self {
        TransportManager {
            _identity: identity,
            _pool: pool,
            _peer_manager: peer_manager,
            _ctx: ctx,
        }
    }

    pub async fn init(self: &Arc<Self>) {}

    pub fn settings(&self) -> P2pSettings {
        P2pSettings::default()
    }

    pub async fn update_settings(&self, _new: P2pSettings) -> Result<P2pSettings, String> {
        Err(NOT_ENABLED.to_string())
    }

    pub fn effective_addr(&self, _did: &str, fallback: &str) -> String {
        fallback.to_string()
    }

    pub fn is_connected(&self, _did: &str) -> bool {
        false
    }

    pub fn bridge_addr_for(&self, _did: &str) -> Option<String> {
        None
    }

    pub fn bridge_expected_did(&self, _addr: &str) -> Option<String> {
        None
    }

    pub fn status_for(&self, _did: &str) -> Option<P2pStatusView> {
        None
    }

    pub async fn list_statuses(&self) -> Vec<P2pStatusView> {
        Vec::new()
    }

    pub async fn create_invite(&self, _intended: Option<String>) -> Result<String, String> {
        Err(NOT_ENABLED.to_string())
    }

    pub async fn import_invite(&self, _s: &str) -> Result<Value, String> {
        Err(NOT_ENABLED.to_string())
    }

    pub async fn connect_peer(&self, _did: &str) -> Result<(), String> {
        Err(NOT_ENABLED.to_string())
    }

    pub async fn disconnect_peer(&self, _did: &str) -> Result<(), String> {
        Err(NOT_ENABLED.to_string())
    }

    pub async fn remove_peer(&self, _did: &str) -> Result<(), String> {
        Err(NOT_ENABLED.to_string())
    }

    pub async fn close_session(&self, _did: &str, _send_bye: bool) {}
}
