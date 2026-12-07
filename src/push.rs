//! Remote push (S15) for phones that aren't connected. Each paired phone may register an Expo push
//! token; when an approval or a finished turn comes up and that phone has no open tunnel, connd
//! sends a push through Expo's push service (which hands it to FCM/APNs). A phone that is
//! connected raises its own local notification instead, so there are no duplicates.
//!
//! Privacy: by default the push says only what kind of thing needs you and on which host
//! ("claude wants to run Bash · fedora"). The command itself goes out only if the user turns
//! on `push_detail`, because Expo, Google and Apple carry the text.

use crate::api::{ApiResult, err};
use crate::config::{Device, PushReg, now_ms};
use crate::state::{AgentStatus, ApprovalStatus, AppState, Event};
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Extension, Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

const EXPO_SEND: &str = "https://exp.host/--/api/v2/push/send";

/// Open tunnels per device id.
static LIVE: LazyLock<Mutex<HashMap<String, usize>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Held by a tunnel for as long as a paired device is connected.
pub struct LiveGuard(String);
impl LiveGuard {
    pub fn new(device_id: &str) -> Self {
        *LIVE.lock().unwrap().entry(device_id.to_string()).or_default() += 1;
        LiveGuard(device_id.to_string())
    }
}
impl Drop for LiveGuard {
    fn drop(&mut self) {
        let mut m = LIVE.lock().unwrap();
        if let Some(n) = m.get_mut(&self.0) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                m.remove(&self.0);
            }
        }
    }
}

fn connected(device_id: &str) -> bool {
    LIVE.lock().unwrap().contains_key(device_id)
}

pub fn router() -> Router<AppState> {
    Router::new().route("/v1/push", post(register).delete(unregister).get(status))
}

#[derive(Deserialize)]
struct RegisterReq {
    token: String,
    #[serde(default)]
    platform: String,
}

async fn register(State(state): State<AppState>, Extension(me): Extension<Device>, Json(req): Json<RegisterReq>) -> ApiResult<Json<Value>> {
    if !(req.token.starts_with("ExponentPushToken[") || req.token.starts_with("ExpoPushToken[")) || req.token.len() > 200 {
        return Err(err(StatusCode::BAD_REQUEST, "not an Expo push token"));
    }
    let mut cfg = state.config.lock().unwrap();
    cfg.push.retain(|p| p.device_id != me.id && p.token != req.token);
    cfg.push.push(PushReg { device_id: me.id.clone(), token: req.token, platform: req.platform, added_at: now_ms() });
    cfg.save().map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    tracing::info!("push registered for {}", me.name);
    Ok(Json(json!({ "ok": true, "detail": cfg.push_detail })))
}

async fn unregister(State(state): State<AppState>, Extension(me): Extension<Device>) -> ApiResult<StatusCode> {
    let mut cfg = state.config.lock().unwrap();
    cfg.push.retain(|p| p.device_id != me.id);
    cfg.save().map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn status(State(state): State<AppState>, Extension(me): Extension<Device>) -> Json<Value> {
    let cfg = state.config.lock().unwrap();
    Json(json!({ "registered": cfg.push.iter().any(|p| p.device_id == me.id), "detail": cfg.push_detail }))
}

fn approval_title(kind: &str, tool: &str, host: &str) -> String {
    match tool {
        "AskUserQuestion" => format!("Question · {host}"),
        "ExitPlanMode" => format!("Plan ready · {host}"),
        "TrustFolder" => format!("Trust folder? · {host}"),
        "RateLimit" => format!("{kind} hit its usage limit · {host}"),
        _ => format!("{kind} wants to run {tool} · {host}"),
    }
}

pub fn spawn(state: AppState) {
    let mut rx = state.events.subscribe();
    tokio::spawn(async move {
        let client = reqwest::Client::builder().timeout(Duration::from_secs(15)).build().unwrap_or_default();
        let mut last: HashMap<String, AgentStatus> = HashMap::new();
        loop {
            let ev = match rx.recv().await {
                Ok(ev) => ev,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => break,
            };
            let (host_name, host_id, detail, regs) = {
                let cfg = state.config.lock().unwrap();
                (state.host.lock().unwrap().name.clone(), crate::ht1::host_id(&cfg.host_pub()), cfg.push_detail, cfg.push.clone())
            };
            let msg = match &ev {
                Event::Approval { approval: a } if a.status == ApprovalStatus::Pending => Some((
                    approval_title(&a.agent_kind, &a.tool_name, &host_name),
                    if detail { a.summary.clone() } else { "Open Conn to review it.".into() },
                    json!({ "hostId": host_id, "approvalId": a.id, "kind": a.tool_name }),
                    a.tool_name != "AskUserQuestion" && a.tool_name != "ExitPlanMode" && a.tool_name != "RateLimit" && a.risk != crate::state::Risk::Destructive,
                )),
                Event::Agent { agent: a } => {
                    let prev = last.insert(a.id.clone(), a.status);
                    (prev == Some(AgentStatus::Working) && a.status == AgentStatus::Idle).then(|| {
                        (
                            format!("{} is done · {host_name}", a.kind),
                            if detail { a.cwd.clone() } else { "Waiting for you.".into() },
                            json!({ "hostId": host_id, "agentId": a.id }),
                            false,
                        )
                    })
                }
                _ => None,
            };
            let Some((title, body, data, inline)) = msg else { continue };
            let to: Vec<PushReg> = regs.into_iter().filter(|r| !connected(&r.device_id)).collect();
            if to.is_empty() {
                continue;
            }
            let messages: Vec<Value> = to
                .iter()
                .map(|r| {
                    let mut m = json!({ "to": r.token, "title": title, "body": body, "data": data, "sound": "default", "priority": "high", "channelId": "needs-you" });
                    if inline {
                        m["categoryId"] = json!("connapproval");
                    }
                    m
                })
                .collect();
            // CONN_PUSH_URL: a self-hosted Expo-compatible endpoint (or a local test sink).
            let url = std::env::var("CONN_PUSH_URL").unwrap_or_else(|_| EXPO_SEND.into());
            match client.post(url).json(&messages).send().await {
                Ok(resp) => {
                    let body: Value = resp.json().await.unwrap_or_default();
                    // Drop tokens Expo says are dead (app uninstalled, token rotated).
                    let dead: Vec<String> = body["data"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .zip(to.iter())
                        .filter(|(t, _)| t["details"]["error"] == "DeviceNotRegistered")
                        .map(|(_, r)| r.token.clone())
                        .collect();
                    if !dead.is_empty() {
                        let mut cfg = state.config.lock().unwrap();
                        cfg.push.retain(|p| !dead.contains(&p.token));
                        let _ = cfg.save();
                    }
                    tracing::info!("push sent to {} device(s): {title}", to.len() - dead.len());
                }
                Err(e) => tracing::warn!("push failed: {e}"),
            }
        }
    });
}
