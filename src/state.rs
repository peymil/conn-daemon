//! Shared daemon state. The host owns all state; phones are views (PRODUCT.md P3).

use crate::config::{Config, now_ms};
use crate::pty::PtySession;
use serde::Serialize;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::{broadcast, oneshot};

#[derive(Clone, Serialize, Debug)]
pub struct SessionInfo {
    pub id: String,
    /// "shell" or an agent name ("claude").
    pub kind: String,
    pub title: String,
    pub cwd: String,
    pub command: String,
    pub created_at: u64,
    pub exited: Option<i32>,
    /// Claude session id once its hooks report in.
    pub agent_id: Option<String>,
}

#[derive(Clone, Copy, Serialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AgentStatus {
    Working,
    Waiting,
    Idle,
    Ended,
}

#[derive(Clone, Serialize, Debug)]
pub struct AgentInfo {
    /// The agent's own session id (Claude's session_id).
    pub id: String,
    pub kind: String,
    pub cwd: String,
    pub branch: Option<String>,
    pub status: AgentStatus,
    pub detail: String,
    pub transcript_path: Option<String>,
    /// The connd PTY this agent runs in, if connd started it. None = external (Tier B: approvals only).
    pub session_id: Option<String>,
    pub started_at: u64,
    pub updated_at: u64,
}

#[derive(Clone, Copy, Serialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Risk {
    ReadOnly,
    Write,
    Destructive,
    Network,
}

#[derive(Clone, Copy, Serialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Denied,
    /// Answered on the host keyboard (or another client) before the phone did.
    ResolvedElsewhere,
    Expired,
}

#[derive(Clone, Serialize, Debug)]
pub struct ApprovalInfo {
    pub id: String,
    pub agent_id: String,
    pub agent_kind: String,
    pub cwd: String,
    pub branch: Option<String>,
    pub tool_name: String,
    pub tool_input: Value,
    /// One-line human summary: the command, file path or URL.
    pub summary: String,
    pub description: Option<String>,
    pub risk: Risk,
    pub status: ApprovalStatus,
    pub created_at: u64,
    pub resolved_at: Option<u64>,
    pub resolved_by: Option<String>,
    pub can_always: bool,
}

#[derive(Debug)]
pub enum Decision {
    Allow { always: bool, updated_input: Option<Value> },
    Deny { message: Option<String> },
}

#[derive(Clone, Serialize, Debug)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    Session { session: SessionInfo },
    SessionRemoved { id: String },
    Agent { agent: AgentInfo },
    Approval { approval: ApprovalInfo },
}

pub struct Pending {
    pub tx: oneshot::Sender<Decision>,
}

pub struct Pairing {
    pub code: String,
    pub expires_at: u64,
}

#[derive(Default)]
pub struct Inner {
    pub sessions: HashMap<String, Arc<PtySession>>,
    pub agents: HashMap<String, AgentInfo>,
    pub approvals: HashMap<String, ApprovalInfo>,
    pub pending: HashMap<String, Pending>,
    pub pairing: Option<Pairing>,
}

#[derive(Clone)]
pub struct AppState {
    pub inner: Arc<Mutex<Inner>>,
    pub config: Arc<Mutex<Config>>,
    pub events: broadcast::Sender<Event>,
    pub port: u16,
    pub host: Arc<Mutex<crate::host::HostInfo>>,
    /// Per-process secret that lets the tunnel call our own routes on loopback as a device.
    pub internal_secret: String,
    /// Serve the plain HTTP API to the LAN (dev/web only). Phones use /v1/tunnel.
    pub lan_http: bool,
    /// Device ids revoked while running; open tunnels for them close immediately.
    pub revocations: broadcast::Sender<String>,
    /// HT1 replay cache: client ephemeral key → time seen (ms).
    pub seen_hellos: Arc<Mutex<HashMap<[u8; 32], u64>>>,
    /// Relay connection state for diagnostics.
    pub relay_status: Arc<Mutex<String>>,
    /// Shared HTTP client for tunneled requests: one connection pool, not one per request.
    pub http: reqwest::Client,
}

impl AppState {
    pub fn new(config: Config, port: u16, lan_http: bool) -> Self {
        let (events, _) = broadcast::channel(1024);
        let (revocations, _) = broadcast::channel(16);
        AppState {
            inner: Arc::new(Mutex::new(Inner::default())),
            config: Arc::new(Mutex::new(config)),
            events,
            port,
            host: Arc::new(Mutex::new(crate::host::HostInfo::detect())),
            internal_secret: crate::config::random_token(),
            lan_http,
            revocations,
            seen_hellos: Arc::new(Mutex::new(HashMap::new())),
            relay_status: Arc::new(Mutex::new("off".into())),
            http: reqwest::Client::new(),
        }
    }

    /// Remove a device and cut its live tunnels.
    pub fn revoke(&self, id: &str) -> anyhow::Result<bool> {
        let mut cfg = self.config.lock().unwrap();
        let before = cfg.devices.len();
        cfg.devices.retain(|d| d.id != id);
        if cfg.devices.len() == before {
            return Ok(false);
        }
        cfg.save()?;
        drop(cfg);
        let _ = self.revocations.send(id.to_string());
        tracing::info!("revoked device {id}");
        Ok(true)
    }

    pub fn emit(&self, e: Event) {
        let _ = self.events.send(e);
    }

    pub fn upsert_agent(&self, agent: AgentInfo) {
        self.inner.lock().unwrap().agents.insert(agent.id.clone(), agent.clone());
        self.emit(Event::Agent { agent });
    }

    /// Update an agent in place (if known) and broadcast it.
    pub fn update_agent(&self, id: &str, f: impl FnOnce(&mut AgentInfo)) {
        let updated = {
            let mut inner = self.inner.lock().unwrap();
            inner.agents.get_mut(id).map(|a| {
                f(a);
                a.updated_at = now_ms();
                a.clone()
            })
        };
        if let Some(agent) = updated {
            self.emit(Event::Agent { agent });
        }
    }

    pub fn set_approval_status(&self, id: &str, status: ApprovalStatus, by: Option<String>) -> Option<ApprovalInfo> {
        let updated = {
            let mut inner = self.inner.lock().unwrap();
            inner.approvals.get_mut(id).and_then(|a| {
                if a.status != ApprovalStatus::Pending {
                    return None;
                }
                a.status = status;
                a.resolved_at = Some(now_ms());
                a.resolved_by = by;
                Some(a.clone())
            })
        };
        if let Some(approval) = &updated {
            self.emit(Event::Approval { approval: approval.clone() });
        }
        updated
    }

    pub fn session(&self, id: &str) -> Option<Arc<PtySession>> {
        self.inner.lock().unwrap().sessions.get(id).cloned()
    }
}
