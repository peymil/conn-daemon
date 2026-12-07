//! OpenCode adapter (Tier A). The OpenCode TUI runs an HTTP server; connd starts it on a port it
//! picks (`opencode --port N`), then follows `/event` (SSE) for status, permission prompts and
//! questions, answers them through `/permission/{id}/reply` and `/question/{id}/reply`, and serves
//! the chat view from `/session/{id}/message`. The user still has the real TUI in the terminal;
//! answering there resolves the phone card as "answered elsewhere".

use crate::claude::ChatEvent;
use crate::config::now_ms;
use crate::state::{AgentStatus, ApprovalInfo, ApprovalStatus, AppState, Decision, Event, Pending};
use futures_util::StreamExt;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

static BRIDGED: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(|| Mutex::new(HashSet::new()));

/// The bridge drives this agent's status; PTY-activity guessing should stay out of it.
pub fn is_bridged(agent_id: &str) -> bool {
    BRIDGED.lock().unwrap().contains(agent_id)
}

pub fn free_port() -> Option<u16> {
    std::net::TcpListener::bind("127.0.0.1:0").ok()?.local_addr().ok().map(|a| a.port())
}

fn http() -> reqwest::Client {
    reqwest::Client::builder().connect_timeout(Duration::from_secs(3)).build().unwrap_or_default()
}

/// Our approval id for each OpenCode request id still waiting.
type Waiting = Arc<Mutex<HashMap<String, String>>>;

pub fn bridge(state: &AppState, agent_id: String, session_alive: impl Fn() -> bool + Send + Sync + 'static, cwd: String, port: u16) {
    let st = state.clone();
    tokio::spawn(async move {
        let base = format!("http://127.0.0.1:{port}");
        let client = http();
        // Wait for the TUI's server.
        let mut up = false;
        for _ in 0..60 {
            // Per-request timeout: the TUI accepts connections before its server answers.
            if client.get(format!("{base}/session/status")).timeout(Duration::from_secs(2)).send().await.is_ok_and(|r| r.status().is_success()) {
                up = true;
                break;
            }
            if !session_alive() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        if !up {
            tracing::warn!("opencode server on :{port} never came up; status falls back to terminal activity");
            return;
        }
        BRIDGED.lock().unwrap().insert(agent_id.clone());
        tracing::info!("opencode bridge connected for {agent_id} on :{port}");
        let waiting: Waiting = Arc::new(Mutex::new(HashMap::new()));
        while session_alive() {
            let Ok(resp) = client.get(format!("{base}/event")).header("accept", "text/event-stream").send().await else {
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            };
            let mut stream = resp.bytes_stream();
            let mut buf = String::new();
            while let Some(Ok(chunk)) = stream.next().await {
                buf.push_str(&String::from_utf8_lossy(&chunk));
                while let Some(end) = buf.find("\n\n") {
                    let block: String = buf.drain(..end + 2).collect();
                    let data: String = block.lines().filter_map(|l| l.strip_prefix("data:")).map(str::trim_start).collect::<Vec<_>>().join("\n");
                    if let Ok(ev) = serde_json::from_str::<Value>(&data) {
                        on_event(&st, &agent_id, &cwd, &base, &waiting, ev);
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        BRIDGED.lock().unwrap().remove(&agent_id);
    });
}

fn on_event(st: &AppState, agent_id: &str, cwd: &str, base: &str, waiting: &Waiting, ev: Value) {
    let props = &ev["properties"];
    let sid = props["sessionID"].as_str().unwrap_or("");
    let ty = ev["type"].as_str().unwrap_or("");
    if !sid.is_empty() && matches!(ty, "session.status" | "message.updated" | "message.part.updated") {
        // Follow the session that is actually doing something.
        let path = format!("opencode://{}/{sid}", base.trim_start_matches("http://"));
        let current = st.inner.lock().unwrap().agents.get(agent_id).and_then(|a| a.transcript_path.clone());
        if current.as_deref() != Some(path.as_str()) && (ty != "message.part.updated" || current.is_none()) {
            st.update_agent(agent_id, |a| a.transcript_path = Some(path));
        }
    }
    match ty {
        "session.status" => {
            let s = &props["status"];
            match s["type"].as_str() {
                Some("busy") => st.update_agent(agent_id, |a| {
                    a.status = AgentStatus::Working;
                    a.detail = "working".into();
                }),
                Some("retry") => st.update_agent(agent_id, |a| {
                    a.status = AgentStatus::Working;
                    a.detail = format!("retrying: {}", s["message"].as_str().unwrap_or(""));
                }),
                Some("idle") => idle(st, agent_id),
                _ => {}
            }
        }
        "session.idle" => idle(st, agent_id),
        "message.part.updated" => {
            let part = &props["part"];
            if part["type"] == "tool" && part["state"]["status"] == "running" {
                let tool = tool_name(part["tool"].as_str().unwrap_or(""));
                let input = &part["state"]["input"];
                let summary = part["state"]["title"].as_str().map(str::to_string).unwrap_or_else(|| crate::risk::summarize(&tool, input));
                st.update_agent(agent_id, |a| {
                    // A pending approval says more than "running"; keep it until answered.
                    if a.status != AgentStatus::Waiting {
                        a.detail = format!("{tool} · {summary}");
                    }
                });
            }
        }
        "permission.asked" => permission(st, agent_id, cwd, base, waiting, props.clone()),
        "question.asked" => question(st, agent_id, cwd, base, waiting, props.clone()),
        "permission.replied" | "question.replied" | "question.rejected" => {
            if let Some(our) = props["requestID"].as_str().and_then(|r| waiting.lock().unwrap().remove(r)) {
                // Answered in the TUI (or by us, in which case pending is already gone).
                if st.inner.lock().unwrap().pending.remove(&our).is_some() {
                    st.set_approval_status(&our, ApprovalStatus::ResolvedElsewhere, None);
                }
            }
        }
        _ => {}
    }
}

fn idle(st: &AppState, agent_id: &str) {
    st.update_agent(agent_id, |a| {
        if a.status != AgentStatus::Waiting {
            a.status = AgentStatus::Idle;
            a.detail = "waiting for you".into();
        }
    });
}

/// OpenCode tool / permission names → the names the phone (and risk.rs) know.
fn tool_name(t: &str) -> String {
    match t {
        "bash" => "Bash".into(),
        "edit" | "patch" | "multiedit" => "Edit".into(),
        "write" => "Write".into(),
        "read" => "Read".into(),
        "webfetch" => "WebFetch".into(),
        "glob" => "Glob".into(),
        "grep" => "Grep".into(),
        "list" => "LS".into(),
        "task" => "Task".into(),
        "todowrite" => "TodoWrite".into(),
        other => {
            let mut c = other.chars();
            c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default()
        }
    }
}

fn raise(st: &AppState, approval: ApprovalInfo) -> tokio::sync::oneshot::Receiver<Decision> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    {
        let mut inner = st.inner.lock().unwrap();
        inner.approvals.insert(approval.id.clone(), approval.clone());
        inner.pending.insert(approval.id.clone(), Pending { tx });
    }
    st.emit(Event::Approval { approval });
    rx
}

fn permission(st: &AppState, agent_id: &str, cwd: &str, base: &str, waiting: &Waiting, p: Value) {
    let Some(req_id) = p["id"].as_str().map(str::to_string) else { return };
    let tool = tool_name(p["permission"].as_str().unwrap_or(""));
    let patterns: Vec<String> = p["patterns"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default();
    let mut input = if p["metadata"].is_object() { p["metadata"].clone() } else { json!({}) };
    let first = patterns.first().cloned().unwrap_or_default();
    match tool.as_str() {
        "Bash" if input.get("command").is_none() => input["command"] = json!(patterns.join(" ")),
        "Edit" | "Write" | "Read" if input.get("file_path").is_none() => input["file_path"] = json!(input.get("filepath").cloned().unwrap_or(json!(first))),
        "WebFetch" if input.get("url").is_none() => input["url"] = json!(first),
        _ => {}
    }
    input["patterns"] = json!(patterns);
    let summary = Some(crate::risk::summarize(&tool, &input)).filter(|s| !s.is_empty()).unwrap_or_else(|| patterns.join(" "));
    let id = uuid::Uuid::new_v4().simple().to_string();
    let approval = ApprovalInfo {
        id: id.clone(),
        agent_id: agent_id.to_string(),
        agent_kind: "opencode".into(),
        cwd: cwd.to_string(),
        branch: None,
        tool_name: tool.clone(),
        risk: crate::risk::classify(&tool, &input),
        tool_input: input,
        summary,
        description: None,
        status: ApprovalStatus::Pending,
        created_at: now_ms(),
        resolved_at: None,
        resolved_by: None,
        can_always: p["always"].as_array().is_some_and(|a| !a.is_empty()),
    };
    waiting.lock().unwrap().insert(req_id.clone(), id);
    st.update_agent(agent_id, |a| {
        a.status = AgentStatus::Waiting;
        a.detail = format!("needs approval · {tool}");
    });
    let rx = raise(st, approval);
    let (base, st, agent_id) = (base.to_string(), st.clone(), agent_id.to_string());
    tokio::spawn(async move {
        let Ok(d) = rx.await else { return };
        let body = match d {
            Decision::Allow { always: true, .. } => json!({ "reply": "always" }),
            Decision::Allow { .. } => json!({ "reply": "once" }),
            Decision::Deny { message } => match message {
                Some(m) => json!({ "reply": "reject", "message": m }),
                None => json!({ "reply": "reject" }),
            },
        };
        if let Err(e) = http().post(format!("{base}/permission/{req_id}/reply")).json(&body).timeout(Duration::from_secs(10)).send().await {
            tracing::warn!("opencode permission reply failed: {e}");
        }
        st.update_agent(&agent_id, |a| {
            a.status = AgentStatus::Working;
            a.detail = "working".into();
        });
    });
}

fn question(st: &AppState, agent_id: &str, cwd: &str, base: &str, waiting: &Waiting, p: Value) {
    let Some(req_id) = p["id"].as_str().map(str::to_string) else { return };
    let qs: Vec<Value> = p["questions"].as_array().cloned().unwrap_or_default();
    // Same shape as Claude's AskUserQuestion, so the phone's question screen works unchanged.
    let questions: Vec<Value> = qs
        .iter()
        .map(|q| json!({ "question": q["question"], "header": q["header"], "options": q["options"], "multiSelect": q["multiple"].as_bool().unwrap_or(false) }))
        .collect();
    let id = uuid::Uuid::new_v4().simple().to_string();
    let approval = ApprovalInfo {
        id: id.clone(),
        agent_id: agent_id.to_string(),
        agent_kind: "opencode".into(),
        cwd: cwd.to_string(),
        branch: None,
        tool_name: "AskUserQuestion".into(),
        tool_input: json!({ "questions": questions }),
        summary: qs.first().and_then(|q| q["question"].as_str()).unwrap_or("Question").to_string(),
        description: None,
        risk: crate::state::Risk::ReadOnly,
        status: ApprovalStatus::Pending,
        created_at: now_ms(),
        resolved_at: None,
        resolved_by: None,
        can_always: false,
    };
    waiting.lock().unwrap().insert(req_id.clone(), id);
    st.update_agent(agent_id, |a| {
        a.status = AgentStatus::Waiting;
        a.detail = "asked a question".into();
    });
    let rx = raise(st, approval);
    let base = base.to_string();
    tokio::spawn(async move {
        let Ok(d) = rx.await else { return };
        let client = http();
        let res = match d {
            Decision::Allow { updated_input: Some(u), .. } => {
                let answers: Vec<Vec<String>> = qs
                    .iter()
                    .map(|q| {
                        let a = u["answers"][q["question"].as_str().unwrap_or("")].as_str().unwrap_or("");
                        a.split(", ").filter(|s| !s.is_empty()).map(str::to_string).collect()
                    })
                    .collect();
                client.post(format!("{base}/question/{req_id}/reply")).json(&json!({ "answers": answers })).send().await
            }
            _ => client.post(format!("{base}/question/{req_id}/reject")).send().await,
        };
        if let Err(e) = res {
            tracing::warn!("opencode question reply failed: {e}");
        }
    });
}

/* ---------------- chat view ---------------- */

fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max { s.to_string() } else { format!("{}…", s.chars().take(max).collect::<String>()) }
}

/// Turn `/session/{id}/message` into chat events, each part once and only when it's final
/// (the app appends; it doesn't replace).
pub fn parse_messages(msgs: &Value, sent: &mut HashSet<String>) -> Vec<ChatEvent> {
    let mut out = vec![];
    for m in msgs.as_array().into_iter().flatten() {
        let info = &m["info"];
        let role = info["role"].as_str().unwrap_or("");
        let done = info["time"]["completed"].is_number();
        for part in m["parts"].as_array().into_iter().flatten() {
            let pid = part["id"].as_str().unwrap_or("").to_string();
            match part["type"].as_str() {
                Some("text") if part["synthetic"] != true && part["ignored"] != true => {
                    let text = part["text"].as_str().unwrap_or("").trim().to_string();
                    let finished = role == "user" || done || part["time"]["end"].is_number();
                    if text.is_empty() || !finished || !sent.insert(format!("x{pid}")) {
                        continue;
                    }
                    if role == "user" {
                        out.push(ChatEvent::User { id: pid, text, ts: None });
                    } else {
                        out.push(ChatEvent::Assistant { id: pid, text, ts: None });
                    }
                }
                Some("tool") => {
                    let state = &part["state"];
                    let status = state["status"].as_str().unwrap_or("pending");
                    if status == "pending" {
                        continue;
                    }
                    let name = tool_name(part["tool"].as_str().unwrap_or(""));
                    if sent.insert(format!("u{pid}")) {
                        let summary = state["title"].as_str().map(str::to_string).unwrap_or_else(|| crate::risk::summarize(&name, &state["input"]));
                        out.push(ChatEvent::ToolUse { id: pid.clone(), name, summary, ts: None });
                    }
                    if matches!(status, "completed" | "error") && sent.insert(format!("r{pid}")) {
                        let ok = status == "completed";
                        let text = if ok { state["output"].as_str() } else { state["error"].as_str() }.unwrap_or("");
                        out.push(ChatEvent::ToolResult { id: format!("{pid}-r"), tool_use_id: pid, ok, text: clip(text, 2000) });
                    }
                }
                _ => {}
            }
        }
    }
    out
}

/// `opencode://127.0.0.1:PORT/SESSION` → (base url, session id)
pub fn parse_transcript_path(p: &str) -> Option<(String, String)> {
    let rest = p.strip_prefix("opencode://")?;
    let (host, sid) = rest.split_once('/')?;
    Some((format!("http://{host}"), sid.to_string()))
}

pub async fn fetch_messages(base: &str, sid: &str) -> Option<Value> {
    http().get(format!("{base}/session/{sid}/message")).timeout(Duration::from_secs(5)).send().await.ok()?.json().await.ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn messages_once_and_final() {
        let msgs = json!([
            { "info": { "role": "user", "time": { "created": 1 } }, "parts": [{ "id": "p1", "type": "text", "text": "fix the tests" }] },
            { "info": { "role": "assistant", "time": { "created": 2 } }, "parts": [
                { "id": "p2", "type": "text", "text": "Looking", "time": { "start": 2 } },
                { "id": "p3", "type": "tool", "tool": "bash", "state": { "status": "running", "input": { "command": "npm test" }, "time": { "start": 3 } } }
            ] }
        ]);
        let mut sent = HashSet::new();
        let ev = parse_messages(&msgs, &mut sent);
        assert_eq!(ev.len(), 2); // user text + tool use; streaming assistant text waits
        let mut msgs2 = msgs.clone();
        msgs2[1]["info"]["time"]["completed"] = json!(9);
        msgs2[1]["parts"][1]["state"] = json!({ "status": "completed", "input": { "command": "npm test" }, "output": "ok", "title": "npm test", "time": { "start": 3, "end": 4 } });
        let ev2 = parse_messages(&msgs2, &mut sent);
        assert_eq!(ev2.len(), 2); // assistant text + tool result, nothing repeated
        assert_eq!(parse_transcript_path("opencode://127.0.0.1:5/ses_x"), Some(("http://127.0.0.1:5".into(), "ses_x".into())));
        assert_eq!(tool_name("webfetch"), "WebFetch");
    }
}
