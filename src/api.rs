//! Gateway API (PRODUCT.md §7). Phones reach it only through the HT1 tunnel (`/v1/tunnel` on the
//! LAN or Tailscale); the tunnel replays requests here on loopback as the paired device.
//! Plain HTTP from the LAN is refused unless `--lan-http` (dev/web).

use crate::claude;
use crate::config::{self, now, Device, Scope};
use crate::pty::{PtySession, SpawnSpec};
use crate::state::{AgentStatus, AppState, ApprovalStatus, Decision, Event, Pairing};
use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Path, Query, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Extension, Json, Router};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncSeekExt, BufReader};
use tokio::sync::broadcast::error::RecvError;

pub(crate) type ApiResult<T> = Result<T, (StatusCode, Json<Value>)>;

pub(crate) fn err(code: StatusCode, msg: &str) -> (StatusCode, Json<Value>) {
    (code, Json(json!({ "error": msg })))
}

pub fn router(state: AppState) -> Router {
    let authed = Router::new()
        .route("/v1/hosts/self", get(host_self))
        .route("/v1/state", get(snapshot_route))
        .route("/v1/events", get(events_ws))
        .route("/v1/sessions", get(list_sessions).post(create_session))
        .route("/v1/sessions/{id}", delete(kill_session))
        .route("/v1/sessions/{id}/io", get(session_io_ws))
        .route("/v1/agents/{id}/prompt", post(agent_prompt))
        .route("/v1/agents/{id}/interrupt", post(agent_interrupt))
        .route("/v1/agents/{id}/transcript", get(transcript_ws))
        .route("/v1/approvals/{id}/answer", post(answer_approval))
        .route("/v1/files/list", get(list_dir))
        .route("/v1/devices", get(list_devices))
        .route("/v1/devices/{id}", delete(revoke_device))
        .layer(middleware::from_fn_with_state(state.clone(), auth));

    Router::new()
        .merge(authed)
        .merge(crate::features::router(state.clone()).layer(middleware::from_fn_with_state(state.clone(), auth)))
        .merge(crate::lsp::router().layer(middleware::from_fn_with_state(state.clone(), auth)))
        .merge(crate::push::router().layer(middleware::from_fn_with_state(state.clone(), auth)))
        .merge(crate::remote::router().layer(middleware::from_fn_with_state(state.clone(), auth)))
        .merge(crate::history::router().layer(middleware::from_fn_with_state(state.clone(), auth)))
        .route("/v1/pair", post(pair))
        .route("/v1/hello", get(hello))
        .route("/v1/tunnel", get(tunnel_ws))
        .route("/local/pair", post(local_new_pairing))
        .route("/local/revoke/{id}", post(local_revoke))
        .route("/hooks/claude", post(claude_hook))
        .layer(middleware::from_fn_with_state(state.clone(), lan_guard))
        .with_state(state)
        .layer(tower_http::cors::CorsLayer::permissive())
}

fn peer(req: &Request) -> Option<SocketAddr> {
    req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0)
}

/// Only the tunnel and the public hello are served to the LAN; everything else is loopback.
async fn lan_guard(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let local = peer(&req).is_none_or(|a| a.ip().is_loopback());
    let public = matches!(req.uri().path(), "/v1/tunnel" | "/v1/hello");
    if local || public || state.lan_http {
        next.run(req).await
    } else {
        err(StatusCode::FORBIDDEN, "use the encrypted tunnel (/v1/tunnel)").into_response()
    }
}

/// Unauthenticated: lets a phone on the LAN learn our tunnel key for manual pairing. The user
/// compares `id` with the fingerprint `connd pair` printed.
async fn hello(State(state): State<AppState>) -> Json<Value> {
    let pubkey = state.config.lock().unwrap().host_pub();
    let name = state.host.lock().unwrap().name.clone();
    // Manual entry starts here, so it must offer the same address list as the QR code.
    let ip = state.host.lock().unwrap().lan_ip.clone().unwrap_or_else(|| "127.0.0.1".into());
    let lan = lan_addrs(state.port, &ip);
    Json(json!({ "v": 2, "id": crate::ht1::host_id(&pubkey), "hk": crate::ht1::hex(&pubkey), "name": name, "lan": lan }))
}

/// Every `ws://` address this computer can be reached on: LAN interfaces first, then Tailscale.
/// Falls back to the primary LAN address when no interface is found.
pub fn lan_addrs(port: u16, primary: &str) -> Vec<String> {
    let mut addrs = crate::host::interface_ips();
    for t in crate::host::tailnet_ips() {
        if !addrs.contains(&t) {
            addrs.push(t);
        }
    }
    let mut lan: Vec<String> = addrs
        .iter()
        .map(|ip| match ip {
            std::net::IpAddr::V4(v4) => format!("ws://{v4}:{port}"),
            std::net::IpAddr::V6(v6) => format!("ws://[{v6}]:{port}"),
        })
        .collect();
    if lan.is_empty() {
        lan.push(format!("ws://{primary}:{port}"));
    }
    lan
}

async fn tunnel_ws(State(state): State<AppState>, ConnectInfo(addr): ConnectInfo<SocketAddr>, ws: WebSocketUpgrade) -> Response {
    ws.max_message_size(8 << 20).on_upgrade(move |socket| crate::tunnel::serve_axum(state, socket, Some(addr.ip())))
}

async fn local_revoke(State(state): State<AppState>, ConnectInfo(addr): ConnectInfo<SocketAddr>, Path(id): Path<String>) -> ApiResult<StatusCode> {
    if !addr.ip().is_loopback() {
        return Err(err(StatusCode::FORBIDDEN, "loopback only"));
    }
    match state.revoke(&id) {
        Ok(true) => Ok(StatusCode::NO_CONTENT),
        Ok(false) => Err(err(StatusCode::NOT_FOUND, "no such device")),
        Err(e) => Err(err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string())),
    }
}

/* ---------------- auth & pairing ---------------- */

async fn auth(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    // Requests replayed by the tunnel: loopback + per-process secret + device id.
    let internal = req.headers().get("x-conn-internal").and_then(|v| v.to_str().ok()) == Some(state.internal_secret.as_str());
    if internal && peer(&req).is_none_or(|a| a.ip().is_loopback()) {
        let id = req.headers().get("x-conn-device").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        let device = {
            let mut cfg = state.config.lock().unwrap();
            let found = cfg.devices.iter().find(|d| d.id == id).cloned();
            if let Some(d) = &found {
                if now().saturating_sub(d.last_seen) > 60 {
                    if let Some(m) = cfg.devices.iter_mut().find(|x| x.id == d.id) {
                        m.last_seen = now();
                    }
                    let _ = cfg.save();
                }
            }
            found
        };
        let Some(device) = device else { return err(StatusCode::UNAUTHORIZED, "unknown or revoked device").into_response() };
        req.extensions_mut().insert(device);
        return next.run(req).await;
    }
    let header = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::to_string);
    // WebSockets from browsers/WebViews can't set headers, so accept ?token= too.
    let query = req.uri().query().and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("token=")).map(str::to_string));
    let Some(token) = header.or(query) else { return err(StatusCode::UNAUTHORIZED, "missing token").into_response() };
    let device = {
        let mut cfg = state.config.lock().unwrap();
        let found = cfg.device_for_token(&token).cloned();
        if let Some(d) = &found {
            // Persisting last_seen at most once a minute.
            if now().saturating_sub(d.last_seen) > 60 {
                if let Some(m) = cfg.devices.iter_mut().find(|x| x.id == d.id) {
                    m.last_seen = now();
                }
                let _ = cfg.save();
            }
        }
        found
    };
    let Some(device) = device else { return err(StatusCode::UNAUTHORIZED, "unknown or revoked device").into_response() };
    req.extensions_mut().insert(device);
    next.run(req).await
}

pub(crate) fn require_full(d: &Device) -> ApiResult<()> {
    if d.scope == Scope::Full { Ok(()) } else { Err(err(StatusCode::FORBIDDEN, "this device is approvals-only")) }
}

pub fn new_pairing(state: &AppState) -> Pairing {
    let n = u32::from_le_bytes(uuid::Uuid::new_v4().as_bytes()[..4].try_into().unwrap()) % 100_000_000;
    let p = Pairing { code: format!("{n:08}"), expires_at: now() + 600 };
    state.inner.lock().unwrap().pairing = Some(Pairing { code: p.code.clone(), expires_at: p.expires_at });
    p
}

pub fn pairing_payload(state: &AppState, code: &str) -> Value {
    let host = state.host.lock().unwrap().clone();
    let ip = host.lan_ip.clone().unwrap_or_else(|| "127.0.0.1".into());
    let pubkey = state.config.lock().unwrap().host_pub();
    let lan = lan_addrs(state.port, &ip);
    json!({
        "v": 2,
        "id": crate::ht1::host_id(&pubkey),
        "hk": crate::ht1::hex(&pubkey),
        "name": host.name,
        "code": code,
        "lan": lan,
    })
}

/// `connd pair` asks the running daemon for a fresh code. Loopback only.
async fn local_new_pairing(State(state): State<AppState>, ConnectInfo(addr): ConnectInfo<SocketAddr>) -> ApiResult<Json<Value>> {
    if !addr.ip().is_loopback() {
        return Err(err(StatusCode::FORBIDDEN, "loopback only"));
    }
    let p = new_pairing(&state);
    Ok(Json(json!({ "code": p.code, "expires_at": p.expires_at, "payload": pairing_payload(&state, &p.code) })))
}

#[derive(Deserialize)]
struct PairReq {
    code: String,
    device_name: String,
    #[serde(default)]
    scope: Option<Scope>,
}

async fn pair(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<PairReq>) -> ApiResult<Json<Value>> {
    // Set by the tunnel (loopback + internal secret): bind the device to its tunnel key.
    let internal = headers.get("x-conn-internal").and_then(|v| v.to_str().ok()) == Some(state.internal_secret.as_str());
    let pubkey = if internal { headers.get("x-conn-pubkey").and_then(|v| v.to_str().ok()).map(str::to_string) } else { None };
    let code = req.code.chars().filter(char::is_ascii_digit).collect::<String>();
    {
        let mut inner = state.inner.lock().unwrap();
        match &inner.pairing {
            Some(p) if p.expires_at < now() => return Err(err(StatusCode::GONE, "code_expired")),
            Some(p) if p.code == code => inner.pairing = None, // single use
            _ => return Err(err(StatusCode::FORBIDDEN, "wrong_code")),
        }
    }
    // Tunnel pairing binds the key; a bearer token is only issued for loopback/dev clients.
    let token = if pubkey.is_some() { None } else { Some(config::random_token()) };
    let device = Device {
        id: uuid::Uuid::new_v4().simple().to_string()[..12].to_string(),
        name: req.device_name.chars().take(60).collect(),
        token_sha256: token.as_deref().map(config::sha256_hex).unwrap_or_default(),
        pubkey: pubkey.unwrap_or_default(),
        scope: req.scope.unwrap_or(Scope::Full),
        paired_at: now(),
        last_seen: now(),
    };
    {
        let mut cfg = state.config.lock().unwrap();
        cfg.devices.push(device.clone());
        cfg.save().map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    }
    tracing::info!("paired device {} ({})", device.name, device.id);
    let host = state.host.lock().unwrap().clone();
    Ok(Json(json!({ "token": token, "device_id": device.id, "scope": device.scope, "host": host })))
}

async fn list_devices(State(state): State<AppState>) -> Json<Value> {
    let cfg = state.config.lock().unwrap();
    let list: Vec<Value> = cfg
        .devices
        .iter()
        .map(|d| json!({ "id": d.id, "name": d.name, "scope": d.scope, "paired_at": d.paired_at, "last_seen": d.last_seen }))
        .collect();
    Json(json!({ "devices": list }))
}

async fn revoke_device(State(state): State<AppState>, Extension(me): Extension<Device>, Path(id): Path<String>) -> ApiResult<StatusCode> {
    // Any device may remove itself (unpair); removing others needs full scope.
    if me.id != id {
        require_full(&me)?;
    }
    match state.revoke(&id) {
        Ok(true) => Ok(StatusCode::NO_CONTENT),
        Ok(false) => Err(err(StatusCode::NOT_FOUND, "no such device")),
        Err(e) => Err(err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string())),
    }
}

/* ---------------- hooks ---------------- */

async fn claude_hook(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    let secret = state.config.lock().unwrap().hook_secret.clone();
    if headers.get("x-conn-hook").and_then(|v| v.to_str().ok()) != Some(secret.as_str()) {
        return Err(err(StatusCode::UNAUTHORIZED, "bad hook secret"));
    }
    let conn_session = headers.get("x-conn-session").and_then(|v| v.to_str().ok()).filter(|s| !s.is_empty() && !s.starts_with('$')).map(str::to_string);
    Ok(Json(claude::handle_hook(state, body, conn_session).await))
}

/* ---------------- state & events ---------------- */

fn snapshot(state: &AppState) -> Value {
    let inner = state.inner.lock().unwrap();
    let mut sessions: Vec<_> = inner.sessions.values().map(|s| s.info()).collect();
    sessions.sort_by_key(|s| std::cmp::Reverse(s.created_at));
    let mut agents: Vec<_> = inner.agents.values().cloned().collect();
    agents.sort_by_key(|a| std::cmp::Reverse(a.updated_at));
    let mut approvals: Vec<_> = inner.approvals.values().cloned().collect();
    approvals.sort_by_key(|a| std::cmp::Reverse(a.created_at));
    approvals.truncate(100);
    let host = state.host.lock().unwrap().clone();
    json!({ "type": "snapshot", "host": host, "global_hooks": claude::global_hooks_installed(state.port),
            "sessions": sessions, "agents": agents, "approvals": approvals })
}

async fn host_self(State(state): State<AppState>) -> Json<Value> {
    let host = state.host.lock().unwrap().clone();
    Json(json!({ "host": host, "global_hooks": claude::global_hooks_installed(state.port) }))
}

async fn snapshot_route(State(state): State<AppState>) -> Json<Value> {
    Json(snapshot(&state))
}

async fn events_ws(State(state): State<AppState>, ws: WebSocketUpgrade) -> Response {
    ws.on_upgrade(move |socket| events_loop(state, socket))
}

async fn events_loop(state: AppState, socket: WebSocket) {
    let (mut tx, mut rx) = socket.split();
    let mut events = state.events.subscribe();
    if tx.send(Message::Text(snapshot(&state).to_string().into())).await.is_err() {
        return;
    }
    let mut host_tick = tokio::time::interval(Duration::from_secs(5));
    loop {
        tokio::select! {
            ev = events.recv() => {
                let msg = match ev {
                    Ok(e) => serde_json::to_string(&e).unwrap_or_default(),
                    Err(RecvError::Lagged(_)) => snapshot(&state).to_string(),
                    Err(RecvError::Closed) => break,
                };
                if tx.send(Message::Text(msg.into())).await.is_err() { break; }
            }
            _ = host_tick.tick() => {
                let host = state.host.lock().unwrap().clone();
                if tx.send(Message::Text(json!({ "type": "host", "host": host }).to_string().into())).await.is_err() { break; }
            }
            incoming = rx.next() => match incoming {
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                _ => {}
            }
        }
    }
}

/* ---------------- sessions ---------------- */

#[derive(Deserialize, Default)]
pub(crate) struct CreateSession {
    /// "shell", "ssh", or an agent: "claude", "codex", "opencode", "pi" or "agy"
    pub kind: String,
    pub cwd: Option<String>,
    pub prompt: Option<String>,
    pub cols: Option<u16>,
    pub rows: Option<u16>,
    /// Run in a fresh git worktree on a new branch, so parallel agents don't collide (S9).
    #[serde(default)]
    pub worktree: bool,
    pub branch: Option<String>,
    /// kind "ssh": `user@host` or a ~/.ssh/config alias.
    pub target: Option<String>,
    /// kind "ssh": run the connd installer on the target, then stay in its shell.
    #[serde(default)]
    pub install: bool,
    /// kind "claude": a named extra account (CLAUDE_CONFIG_DIR); None = the default login.
    pub account: Option<String>,
    /// Agent kinds: reopen this past session (the harness's own id, from /v1/history) instead of a new one.
    pub resume: Option<String>,
}

pub(crate) fn expand_home(p: &str) -> String {
    match p.strip_prefix("~") {
        Some(rest) => format!("{}{}", dirs::home_dir().unwrap_or_default().display(), rest),
        None => p.to_string(),
    }
}

async fn list_sessions(State(state): State<AppState>) -> Json<Value> {
    let inner = state.inner.lock().unwrap();
    let list: Vec<_> = inner.sessions.values().map(|s| s.info()).collect();
    Json(json!({ "sessions": list }))
}

async fn create_session(State(state): State<AppState>, Extension(me): Extension<Device>, Json(req): Json<CreateSession>) -> ApiResult<Json<Value>> {
    require_full(&me)?;
    let info = spawn_session(&state, req).await?;
    Ok(Json(json!({ "session": info })))
}

/// Start a terminal session (shell or agent CLI). Also used by connd itself, e.g. for handoffs.
pub(crate) async fn spawn_session(state: &AppState, req: CreateSession) -> ApiResult<crate::state::SessionInfo> {
    let mut cwd = expand_home(req.cwd.as_deref().unwrap_or("~"));
    if !std::path::Path::new(&cwd).is_dir() {
        return Err(err(StatusCode::BAD_REQUEST, "cwd is not a directory"));
    }
    if req.worktree {
        cwd = crate::features::new_worktree(&cwd, req.branch.as_deref(), req.prompt.as_deref()).await?;
    }
    let short_cwd = cwd.replacen(&dirs::home_dir().unwrap_or_default().display().to_string(), "~", 1);
    // OpenCode's TUI serves its own API; give it a known port so connd can bridge it.
    let oc_port = if req.kind == "opencode" { crate::opencode::free_port() } else { None };
    let mut env = HashMap::new();
    let resume = req.resume.clone().filter(|r| !r.is_empty());
    if let Some(r) = &resume {
        // It becomes a CLI argument: ids are UUIDs or `ses_…`, never flags.
        if !matches!(req.kind.as_str(), "claude" | "codex" | "opencode") || r.starts_with('-') || !r.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            return Err(err(StatusCode::BAD_REQUEST, "bad resume id"));
        }
    }
    let (program, args, title) = match req.kind.as_str() {
        // With a prompt: a visible one-off command (e.g. "claude update"), then the interactive shell.
        "shell" => crate::platform::shell(req.prompt.as_deref().filter(|p| !p.trim().is_empty())),
        "claude" => {
            let secret = state.config.lock().unwrap().hook_secret.clone();
            let settings = claude::write_session_settings(state.port, &secret).map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
            let mut args = vec!["--settings".to_string(), settings.display().to_string()];
            let account = req.account.clone().unwrap_or_default();
            if let Some(dir) = crate::remote::account_dir(state, &account)? {
                env.insert("CLAUDE_CONFIG_DIR".to_string(), dir);
            }
            if let Some(r) = &resume {
                args.extend(["--resume".to_string(), r.clone()]);
            }
            if let Some(p) = req.prompt.as_ref().filter(|p| !p.trim().is_empty()) {
                args.push(p.clone());
            }
            let (p, a) = crate::platform::command_for("claude", args);
            let title = if account.is_empty() || account == "default" { "claude".to_string() } else { format!("claude · {account}") };
            (p, a, title)
        }
        "codex" => {
            let mut args = match &resume {
                Some(r) => vec!["resume".to_string(), r.clone()],
                None => vec![],
            };
            if let Some(p) = req.prompt.as_ref().filter(|p| !p.trim().is_empty()) {
                args.push(p.clone());
            }
            let (p, a) = crate::platform::command_for("codex", args);
            (p, a, "codex".to_string())
        }
        "opencode" => {
            let mut args = vec![];
            if let Some(p) = oc_port {
                args.push("--port".to_string());
                args.push(p.to_string());
            }
            if let Some(r) = &resume {
                args.extend(["--session".to_string(), r.clone()]);
            }
            if let Some(p) = req.prompt.as_ref().filter(|p| !p.trim().is_empty()) {
                args.push("--prompt".to_string());
                args.push(p.clone());
            }
            let (p, a) = crate::platform::command_for("opencode", args);
            (p, a, "opencode".to_string())
        }
        // No hooks or session API: an interactive TUI with the first message, tracked from the PTY.
        "pi" | "agy" => {
            let mut args = vec![];
            if let Some(p) = req.prompt.as_ref().filter(|p| !p.trim().is_empty()) {
                if req.kind == "agy" {
                    args.push("--prompt-interactive".to_string());
                }
                args.push(p.clone());
            }
            let (p, a) = crate::platform::command_for(&req.kind, args);
            (p, a, req.kind.clone())
        }
        "ssh" => {
            let target = req.target.clone().unwrap_or_default();
            if !crate::remote::valid_target(&target) {
                return Err(err(StatusCode::BAD_REQUEST, "bad ssh target"));
            }
            if crate::platform::which("ssh").is_none() {
                return Err(err(StatusCode::UNPROCESSABLE_ENTITY, "no ssh client on this host"));
            }
            let mut args = vec!["-t".to_string(), target.clone()];
            if req.install {
                let cmd = crate::remote::install_command().ok_or_else(|| err(StatusCode::UNPROCESSABLE_ENTITY, "this connd build doesn't know where releases are published"))?;
                args.push(format!("{cmd}; exec \"${{SHELL:-sh}}\" -l"));
            }
            let (p, a) = crate::platform::command_for("ssh", args);
            (p, a, format!("ssh {target}"))
        }
        other => return Err(err(StatusCode::BAD_REQUEST, &format!("unsupported kind {other}"))),
    };
    let id = uuid::Uuid::new_v4().simple().to_string()[..10].to_string();
    let st = state.clone();
    let sid = id.clone();
    let session = PtySession::spawn(
        id.clone(),
        SpawnSpec {
            kind: req.kind.clone(),
            title,
            program,
            args,
            cwd: cwd.clone(),
            env,
            cols: req.cols.unwrap_or(80),
            rows: req.rows.unwrap_or(32),
        },
        move |_code| {
            if let Some(s) = st.session(&sid) {
                let info = s.info();
                if let Some(aid) = &info.agent_id {
                    st.update_agent(aid, |a| {
                        a.status = AgentStatus::Ended;
                        a.detail = "exited".into();
                    });
                }
                st.emit(Event::Session { session: info });
            }
        },
    )
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    {
        let mut info = session.info.lock().unwrap();
        info.cwd = short_cwd;
    }
    state.inner.lock().unwrap().sessions.insert(id.clone(), session.clone());
    if matches!(req.kind.as_str(), "claude" | "codex" | "opencode") {
        crate::history::note_launch(&req.kind, &cwd);
        if let Some(r) = &resume {
            crate::history::note_id(&req.kind, r);
        }
    }
    if matches!(req.kind.as_str(), "codex" | "opencode" | "pi" | "agy") {
        // No hooks for these CLIs: track them from PTY activity (Tier A terminal, Tier B status).
        crate::features::track_cli_agent(state, &session, &cwd);
    }
    if let Some(port) = oc_port {
        let alive = session.clone();
        crate::opencode::bridge(state, format!("opencode-{id}"), move || alive.info().exited.is_none(), cwd.clone(), port);
    }
    let info = session.info();
    state.emit(Event::Session { session: info.clone() });
    Ok(info)
}

async fn kill_session(State(state): State<AppState>, Extension(me): Extension<Device>, Path(id): Path<String>) -> ApiResult<StatusCode> {
    require_full(&me)?;
    let s = state.inner.lock().unwrap().sessions.remove(&id).ok_or_else(|| err(StatusCode::NOT_FOUND, "no such session"))?;
    s.kill();
    // The agent in that terminal is gone with it: end it and drop the dangling terminal link.
    if let Some(aid) = s.info().agent_id {
        state.update_agent(&aid, |a| {
            a.status = AgentStatus::Ended;
            a.detail = "terminal closed".into();
            a.session_id = None;
        });
    }
    state.emit(Event::SessionRemoved { id });
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum IoIn {
    Input { data: String },
    Resize { cols: u16, rows: u16 },
}

async fn session_io_ws(
    State(state): State<AppState>,
    Extension(me): Extension<Device>,
    Path(id): Path<String>,
    ws: WebSocketUpgrade,
) -> ApiResult<Response> {
    let session = state.session(&id).ok_or_else(|| err(StatusCode::NOT_FOUND, "no such session"))?;
    let can_type = me.scope == Scope::Full;
    Ok(ws.on_upgrade(move |socket| async move {
        let (mut tx, mut rx) = socket.split();
        // Subscribe before taking the snapshot so no output falls in between.
        let mut out = session.output.subscribe();
        let snap = session.snapshot();
        if !snap.is_empty() && tx.send(Message::Binary(Bytes::from(snap))).await.is_err() {
            return;
        }
        if session.info().exited.is_some() {
            let _ = tx.send(Message::Text(json!({ "type": "exit", "code": session.info().exited }).to_string().into())).await;
        }
        // Echo state tells the phone when local echo is safe (off during password prompts).
        let mut echo = session.echo_on();
        if tx.send(Message::Text(json!({ "type": "echo", "on": echo }).to_string().into())).await.is_err() {
            return;
        }
        let mut echo_tick = tokio::time::interval(Duration::from_millis(200));
        loop {
            tokio::select! {
                _ = echo_tick.tick() => {
                    let now = session.echo_on();
                    if now != echo {
                        echo = now;
                        if tx.send(Message::Text(json!({ "type": "echo", "on": echo }).to_string().into())).await.is_err() { break; }
                    }
                }
                chunk = out.recv() => match chunk {
                    Ok(Some(data)) => {
                        if tx.send(Message::Binary(Bytes::from(data.as_ref().clone()))).await.is_err() { break; }
                    }
                    Ok(None) => {
                        let _ = tx.send(Message::Text(json!({ "type": "exit", "code": session.info().exited }).to_string().into())).await;
                    }
                    Err(RecvError::Lagged(_)) => {
                        // Too slow: resend the whole screen state.
                        if tx.send(Message::Binary(Bytes::from(session.snapshot()))).await.is_err() { break; }
                    }
                    Err(RecvError::Closed) => break,
                },
                incoming = rx.next() => match incoming {
                    Some(Ok(Message::Text(t))) => match serde_json::from_str::<IoIn>(&t) {
                        Ok(IoIn::Input { data }) if can_type => { let _ = session.write(data.as_bytes()); }
                        Ok(IoIn::Resize { cols, rows }) if cols > 0 && rows > 0 => { let _ = session.resize(cols, rows); }
                        _ => {}
                    },
                    Some(Ok(Message::Binary(b))) if can_type => { let _ = session.write(&b); }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    _ => {}
                }
            }
        }
    }))
}

/* ---------------- agents ---------------- */

#[derive(Deserialize)]
struct PromptReq {
    text: String,
    #[serde(default = "yes")]
    submit: bool,
}
fn yes() -> bool {
    true
}

fn agent_session(state: &AppState, agent_id: &str) -> ApiResult<std::sync::Arc<PtySession>> {
    let sid = state
        .inner
        .lock()
        .unwrap()
        .agents
        .get(agent_id)
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "no such agent"))?
        .session_id
        .clone()
        .ok_or_else(|| err(StatusCode::CONFLICT, "agent_not_in_conn_terminal"))?;
    state.session(&sid).ok_or_else(|| err(StatusCode::CONFLICT, "agent_not_in_conn_terminal"))
}

async fn agent_prompt(State(state): State<AppState>, Extension(me): Extension<Device>, Path(id): Path<String>, Json(req): Json<PromptReq>) -> ApiResult<StatusCode> {
    require_full(&me)?;
    let s = agent_session(&state, &id)?;
    tokio::task::spawn_blocking(move || s.paste(&req.text, req.submit))
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn agent_interrupt(State(state): State<AppState>, Extension(me): Extension<Device>, Path(id): Path<String>) -> ApiResult<StatusCode> {
    require_full(&me)?;
    let s = agent_session(&state, &id)?;
    s.write(b"\x1b").map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn transcript_ws(State(state): State<AppState>, Path(id): Path<String>, ws: WebSocketUpgrade) -> ApiResult<Response> {
    let path = state
        .inner
        .lock()
        .unwrap()
        .agents
        .get(&id)
        .and_then(|a| a.transcript_path.clone())
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "no transcript for this agent"))?;
    if let Some((base, sid)) = crate::opencode::parse_transcript_path(&path) {
        return Ok(ws.on_upgrade(move |socket| async move {
            let (mut tx, mut rx) = socket.split();
            let mut sent = std::collections::HashSet::new();
            loop {
                if let Some(msgs) = crate::opencode::fetch_messages(&base, &sid).await {
                    let batch = crate::opencode::parse_messages(&msgs, &mut sent);
                    for chunk in batch.chunks(200) {
                        let msg = json!({ "type": "events", "events": chunk }).to_string();
                        if tx.send(Message::Text(msg.into())).await.is_err() {
                            return;
                        }
                    }
                }
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(800)) => {}
                    incoming = rx.next() => match incoming {
                        Some(Ok(Message::Close(_))) | None | Some(Err(_)) => return,
                        _ => {}
                    }
                }
            }
        }));
    }
    Ok(ws.on_upgrade(move |socket| async move {
        let (mut tx, mut rx) = socket.split();
        let mut pos: u64 = 0;
        let mut partial = String::new();
        loop {
            // Poll the file for appended lines. Cheap, and robust to atomic rewrites.
            let mut batch = vec![];
            if let Ok(mut f) = tokio::fs::File::open(&path).await {
                let len = f.metadata().await.map(|m| m.len()).unwrap_or(0);
                if len < pos {
                    pos = 0; // truncated or replaced
                    partial.clear();
                }
                if len > pos && f.seek(std::io::SeekFrom::Start(pos)).await.is_ok() {
                    let mut reader = BufReader::new(f);
                    let mut line = String::new();
                    while let Ok(n) = reader.read_line(&mut line).await {
                        if n == 0 {
                            break;
                        }
                        pos += n as u64;
                        if line.ends_with('\n') {
                            let full = std::mem::take(&mut partial) + &line;
                            batch.extend(claude::parse_line(full.trim_end()));
                        } else {
                            partial.push_str(&line);
                        }
                        line.clear();
                    }
                }
            }
            if !batch.is_empty() {
                for chunk in batch.chunks(200) {
                    let msg = json!({ "type": "events", "events": chunk }).to_string();
                    if tx.send(Message::Text(msg.into())).await.is_err() {
                        return;
                    }
                }
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(400)) => {}
                incoming = rx.next() => match incoming {
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => return,
                    _ => {}
                }
            }
        }
    }))
}

/* ---------------- approvals ---------------- */

#[derive(Deserialize)]
struct AnswerReq {
    /// "allow" | "deny" | "answer"
    decision: String,
    message: Option<String>,
    /// For AskUserQuestion: question text → chosen label(s), comma-separated for multi-select.
    answers: Option<Value>,
}

async fn answer_approval(State(state): State<AppState>, Extension(me): Extension<Device>, Path(id): Path<String>, Json(req): Json<AnswerReq>) -> ApiResult<Json<Value>> {
    let (decision, status) = match req.decision.as_str() {
        "allow" => (Decision::Allow { updated_input: None }, ApprovalStatus::Approved),
        "answer" => {
            let Some(answers) = req.answers.clone().filter(|a| a.is_object()) else {
                return Err(err(StatusCode::BAD_REQUEST, "answers must be an object"));
            };
            let mut input = state.inner.lock().unwrap().approvals.get(&id).map(|a| a.tool_input.clone()).unwrap_or(json!({}));
            if !input.is_object() {
                input = json!({});
            }
            input["answers"] = answers;
            (Decision::Allow { updated_input: Some(input) }, ApprovalStatus::Approved)
        }
        "deny" => (Decision::Deny { message: req.message.clone() }, ApprovalStatus::Denied),
        _ => return Err(err(StatusCode::BAD_REQUEST, "decision must be allow, deny or answer")),
    };
    // Single use: taking the pending entry is what makes a replayed answer a no-op.
    let pending = state.inner.lock().unwrap().pending.remove(&id);
    let Some(pending) = pending else {
        let current = state.inner.lock().unwrap().approvals.get(&id).cloned();
        return match current {
            Some(a) => Err((StatusCode::CONFLICT, Json(json!({ "error": "already_resolved", "approval": a })))),
            None => Err(err(StatusCode::NOT_FOUND, "no such approval")),
        };
    };
    let approval = state.set_approval_status(&id, status, Some(me.name.clone()));
    let _ = pending.tx.send(decision);
    Ok(Json(json!({ "approval": approval })))
}

/* ---------------- files ---------------- */

#[derive(Deserialize)]
struct ListQuery {
    path: Option<String>,
}

async fn list_dir(Query(q): Query<ListQuery>) -> ApiResult<Json<Value>> {
    let path = expand_home(q.path.as_deref().unwrap_or("~"));
    let mut rd = tokio::fs::read_dir(&path).await.map_err(|e| err(StatusCode::BAD_REQUEST, &e.to_string()))?;
    let mut entries = vec![];
    while let Ok(Some(e)) = rd.next_entry().await {
        let name = e.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let ft = e.file_type().await.ok();
        let is_dir = ft.is_some_and(|t| t.is_dir());
        let is_repo = is_dir && tokio::fs::metadata(e.path().join(".git")).await.is_ok();
        entries.push(json!({ "name": name, "dir": is_dir, "repo": is_repo }));
    }
    entries.sort_by(|a, b| (!a["dir"].as_bool().unwrap_or(false), a["name"].as_str().unwrap_or("")).cmp(&(!b["dir"].as_bool().unwrap_or(false), b["name"].as_str().unwrap_or(""))));
    // Absolute, canonical path so the client can walk up from it; it shortens it for display.
    let abs = tokio::fs::canonicalize(&path).await.map(|p| p.display().to_string()).unwrap_or(path);
    Ok(Json(json!({ "path": abs, "entries": entries })))
}
