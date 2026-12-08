//! Claude Code adapter (Tier A): HTTP hooks for state, questions and plans, transcript tail for the chat view.
//!
//! Tool permissions stay with Claude Code: its own settings decide, and its prompts are answered in
//! the terminal. Only AskUserQuestion and ExitPlanMode ride the PermissionRequest hook to the phone.
//!
//! Hooks: agents connd starts get them through `claude --settings <conn file>`; `connd install-hooks`
//! can also write them (only connd's own entries) into ~/.claude/settings.json. Every entry posts to
//! 127.0.0.1 with a local secret, and forwards `$CONN_SESSION_ID` so a hook can be tied to the
//! connd PTY that started the agent. If connd isn't running the hook fails open (Claude Code treats
//! a connection failure as a non-blocking error), so Claude keeps working normally.

use crate::config::now_ms;
use crate::summary::summarize;
use crate::state::{AgentInfo, AgentStatus, AppState, ApprovalInfo, ApprovalStatus, Decision, Event, Pending};
use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::Duration;

/// Hook timeout for PermissionRequest (questions and plans). Claude's default cap for http hooks is 600 s.
const APPROVAL_TIMEOUT_S: u64 = 600;
const HOOK_PATH: &str = "/hooks/claude";
/// The only tools whose PermissionRequest comes to the phone: they need an answer, not a permission.
const REPLY_TOOLS: &str = "AskUserQuestion|ExitPlanMode";

const EVENTS: &[(&str, Option<&str>, u64)] = &[
    ("SessionStart", None, 5),
    ("UserPromptSubmit", None, 5),
    ("PreToolUse", Some("*"), 5),
    ("PostToolUse", Some("*"), 5),
    ("PermissionRequest", Some(REPLY_TOOLS), APPROVAL_TIMEOUT_S),
    ("Notification", None, 5),
    ("Stop", None, 5),
    // A turn that ended on an API error (e.g. the usage limit): F12.
    ("StopFailure", None, 5),
    ("SessionEnd", None, 5),
];

fn settings_path() -> PathBuf {
    dirs::home_dir().unwrap_or_default().join(".claude").join("settings.json")
}

fn is_ours(hook: &Value) -> bool {
    hook.get("url").and_then(Value::as_str).is_some_and(|u| u.starts_with("http://127.0.0.1:") && u.ends_with(HOOK_PATH))
}

/// Remove connd's entries from a settings JSON value, leaving everything else untouched.
fn strip_ours(settings: &mut Value) {
    let Some(hooks) = settings.get_mut("hooks").and_then(Value::as_object_mut) else { return };
    for (_, groups) in hooks.iter_mut() {
        if let Some(arr) = groups.as_array_mut() {
            for g in arr.iter_mut() {
                if let Some(hs) = g.get_mut("hooks").and_then(Value::as_array_mut) {
                    hs.retain(|h| !is_ours(h));
                }
            }
            arr.retain(|g| g.get("hooks").and_then(Value::as_array).is_none_or(|h| !h.is_empty()));
        }
    }
    hooks.retain(|_, g| g.as_array().is_none_or(|a| !a.is_empty()));
}

fn hook_groups(port: u16, secret: &str) -> serde_json::Map<String, Value> {
    let mut hooks = serde_json::Map::new();
    for (event, matcher, timeout) in EVENTS {
        let hook = json!({
            "type": "http",
            "url": format!("http://127.0.0.1:{port}{HOOK_PATH}"),
            "timeout": timeout,
            "headers": { "X-Conn-Hook": secret, "X-Conn-Session": "$CONN_SESSION_ID" },
            "allowedEnvVars": ["CONN_SESSION_ID"],
        });
        let mut group = json!({ "hooks": [hook] });
        if let Some(m) = matcher {
            group["matcher"] = json!(m);
        }
        hooks.insert(event.to_string(), json!([group]));
    }
    hooks
}

/// Settings file passed to agents connd starts (`claude --settings <file>`). Claude merges it with
/// the user's own settings, so only connd-launched sessions get these hooks and
/// ~/.claude/settings.json is never touched.
pub fn write_session_settings(port: u16, secret: &str) -> Result<PathBuf> {
    let path = crate::config::dir().join("claude-settings.json");
    std::fs::create_dir_all(crate::config::dir())?;
    std::fs::write(&path, serde_json::to_vec_pretty(&json!({ "hooks": hook_groups(port, secret) }))?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(path)
}

/// Opt-in: also track Claude sessions started outside connd (Tier B: approvals without a connd terminal).
pub fn install_hooks(port: u16, secret: &str) -> Result<PathBuf> {
    let path = settings_path();
    let mut settings: Value = if path.exists() {
        let raw = std::fs::read_to_string(&path)?;
        let backup = path.with_extension("json.conn-backup");
        if !backup.exists() {
            std::fs::write(&backup, &raw)?;
        }
        serde_json::from_str(&raw).with_context(|| format!("{} is not valid JSON; not touching it", path.display()))?
    } else {
        std::fs::create_dir_all(path.parent().unwrap())?;
        json!({})
    };
    strip_ours(&mut settings);
    let obj = settings.as_object_mut().context("settings.json is not an object")?;
    let hooks = obj.entry("hooks").or_insert_with(|| json!({})).as_object_mut().context("hooks is not an object")?;
    for (event, groups) in hook_groups(port, secret) {
        let mine = groups.as_array().cloned().unwrap_or_default();
        hooks.entry(event).or_insert_with(|| json!([])).as_array_mut().context("hook group is not an array")?.extend(mine);
    }
    std::fs::write(&path, serde_json::to_vec_pretty(&settings)?)?;
    Ok(path)
}

pub fn uninstall_hooks() -> Result<PathBuf> {
    let path = settings_path();
    if path.exists() {
        let mut settings: Value = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
        strip_ours(&mut settings);
        std::fs::write(&path, serde_json::to_vec_pretty(&settings)?)?;
    }
    Ok(path)
}

pub fn global_hooks_installed(port: u16) -> bool {
    let Ok(raw) = std::fs::read_to_string(settings_path()) else { return false };
    raw.contains(&format!("http://127.0.0.1:{port}{HOOK_PATH}"))
}

/* ---------------- hook handling ---------------- */

fn s(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(Value::as_str).map(str::to_string)
}

async fn git_branch(cwd: &str) -> Option<String> {
    let out = tokio::process::Command::new("git").args(["-C", cwd, "rev-parse", "--abbrev-ref", "HEAD"]).output().await.ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string()).filter(|b| !b.is_empty())
}

/// Make sure we know this agent; link it to the connd PTY named in the header.
async fn ensure_agent(state: &AppState, body: &Value, conn_session: Option<String>) -> Option<String> {
    let id = s(body, "session_id")?;
    let cwd = s(body, "cwd").unwrap_or_default();
    let known = state.inner.lock().unwrap().agents.contains_key(&id);
    let conn_session = conn_session.filter(|sid| state.session(sid).is_some());
    if conn_session.is_some() {
        crate::history::note_id("claude", &id);
    }
    if !known {
        let branch = git_branch(&cwd).await;
        let now = now_ms();
        state.upsert_agent(AgentInfo {
            id: id.clone(),
            kind: "claude".into(),
            cwd,
            branch,
            status: AgentStatus::Idle,
            detail: "started".into(),
            transcript_path: s(body, "transcript_path"),
            session_id: conn_session.clone(),
            started_at: now,
            updated_at: now,
        });
    } else {
        let tp = s(body, "transcript_path");
        let hs = conn_session.clone();
        state.update_agent(&id, |a| {
            if a.transcript_path.is_none() {
                a.transcript_path = tp;
            }
            if a.session_id.is_none() {
                a.session_id = hs;
            }
        });
    }
    if let Some(sid) = conn_session {
        if let Some(sess) = state.session(&sid) {
            let changed = {
                let mut info = sess.info.lock().unwrap();
                let changed = info.agent_id.as_deref() != Some(id.as_str());
                info.agent_id = Some(id.clone());
                changed
            };
            if changed {
                state.emit(Event::Session { session: sess.info() });
            }
        }
    }
    Some(id)
}

/// Any approval still pending for this agent was answered somewhere else (the host keyboard).
fn resolve_pending_elsewhere(state: &AppState, agent_id: &str) {
    let ids: Vec<String> = {
        let inner = state.inner.lock().unwrap();
        inner.approvals.values().filter(|a| a.agent_id == agent_id && a.status == ApprovalStatus::Pending).map(|a| a.id.clone()).collect()
    };
    for id in ids {
        state.inner.lock().unwrap().pending.remove(&id);
        state.set_approval_status(&id, ApprovalStatus::ResolvedElsewhere, Some("host terminal".into()));
    }
}

/// Marks the approval resolved elsewhere if the hook request goes away before we answered
/// (Claude cancels the hook when the user answers in the terminal).
struct PendingGuard {
    state: AppState,
    id: String,
    armed: bool,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let removed = self.state.inner.lock().unwrap().pending.remove(&self.id).is_some();
        if removed {
            self.state.set_approval_status(&self.id, ApprovalStatus::ResolvedElsewhere, Some("host terminal".into()));
        }
    }
}

pub async fn handle_hook(state: AppState, body: Value, conn_session: Option<String>) -> Value {
    let event = s(&body, "hook_event_name").unwrap_or_default();
    let Some(agent_id) = ensure_agent(&state, &body, conn_session).await else { return json!({}) };
    let tool = s(&body, "tool_name").unwrap_or_default();
    let input = body.get("tool_input").cloned().unwrap_or(Value::Null);

    match event.as_str() {
        "SessionStart" => state.update_agent(&agent_id, |a| {
            a.status = AgentStatus::Idle;
            a.detail = "ready".into();
        }),
        "UserPromptSubmit" => state.update_agent(&agent_id, |a| {
            a.status = AgentStatus::Working;
            a.detail = "thinking".into();
        }),
        "PreToolUse" => {
            let summary = summarize(&tool, &input);
            state.update_agent(&agent_id, |a| {
                a.status = AgentStatus::Working;
                a.detail = format!("{tool} · {summary}");
            });
        }
        "PostToolUse" => {
            resolve_pending_elsewhere(&state, &agent_id);
            // A permission prompt answered in the terminal: the tool ran, so the agent moved on.
            state.update_agent(&agent_id, |a| {
                if a.status == AgentStatus::Waiting {
                    a.status = AgentStatus::Working;
                    a.detail = "continuing".into();
                }
            });
        }
        "Notification" => {
            let kind = s(&body, "notification_type").unwrap_or_default();
            if kind == "permission_prompt" {
                // Claude asks in its own terminal; the phone only shows that it's waiting there.
                state.update_agent(&agent_id, |a| {
                    a.status = AgentStatus::Waiting;
                    a.detail = "asking for permission in the terminal".into();
                });
            } else if kind == "idle_prompt" {
                state.update_agent(&agent_id, |a| {
                    a.status = AgentStatus::Idle;
                    a.detail = "waiting for you".into();
                });
            }
        }
        "Stop" | "StopFailure" => {
            resolve_pending_elsewhere(&state, &agent_id);
            state.update_agent(&agent_id, |a| {
                a.status = AgentStatus::Idle;
                a.detail = "waiting for you".into();
            });
            crate::ratelimit::check(&state, &agent_id);
        }
        "SessionEnd" => {
            resolve_pending_elsewhere(&state, &agent_id);
            state.update_agent(&agent_id, |a| {
                a.status = AgentStatus::Ended;
                a.detail = "ended".into();
            });
        }
        "PermissionRequest" if REPLY_TOOLS.split('|').any(|t| t == tool) => return reply_request(state, agent_id, tool, input).await,
        _ => {}
    }
    json!({})
}

async fn reply_request(state: AppState, agent_id: String, tool: String, input: Value) -> Value {
    // Questions (S18b) and plans (S18) ride the approval channel: a question is answered with
    // updatedInput.answers, a plan is approved (allow) or sent back with feedback (deny + message).
    let (cwd, branch) = {
        let inner = state.inner.lock().unwrap();
        inner.agents.get(&agent_id).map(|a| (a.cwd.clone(), a.branch.clone())).unwrap_or_default()
    };
    let approval = ApprovalInfo {
        id: uuid::Uuid::new_v4().simple().to_string(),
        agent_id: agent_id.clone(),
        agent_kind: "claude".into(),
        cwd,
        branch,
        summary: summarize(&tool, &input),
        description: s(&input, "description"),
        tool_name: tool.clone(),
        tool_input: input,
        status: ApprovalStatus::Pending,
        created_at: now_ms(),
        resolved_at: None,
        resolved_by: None,
    };
    let (tx, rx) = tokio::sync::oneshot::channel();
    {
        let mut inner = state.inner.lock().unwrap();
        inner.approvals.insert(approval.id.clone(), approval.clone());
        inner.pending.insert(approval.id.clone(), Pending { tx });
    }
    state.emit(Event::Approval { approval: approval.clone() });
    state.update_agent(&agent_id, |a| {
        a.status = AgentStatus::Waiting;
        a.detail = match tool.as_str() {
            "AskUserQuestion" => "asked a question".into(),
            _ => "plan ready for review".into(),
        };
    });

    let mut guard = PendingGuard { state: state.clone(), id: approval.id.clone(), armed: true };
    let decision = tokio::time::timeout(Duration::from_secs(APPROVAL_TIMEOUT_S - 10), rx).await;
    guard.armed = false; // we're answering ourselves from here on
    drop(guard);

    let restore_working = |state: &AppState| {
        state.update_agent(&agent_id, |a| {
            a.status = AgentStatus::Working;
            a.detail = "continuing".into();
        })
    };
    match decision {
        Ok(Ok(Decision::Allow { updated_input })) => {
            restore_working(&state);
            let mut d = json!({ "behavior": "allow" });
            if let Some(u) = updated_input {
                d["updatedInput"] = u;
            }
            json!({ "hookSpecificOutput": { "hookEventName": "PermissionRequest", "decision": d } })
        }
        Ok(Ok(Decision::Deny { message })) => {
            restore_working(&state);
            json!({ "hookSpecificOutput": { "hookEventName": "PermissionRequest", "decision": {
                "behavior": "deny",
                "message": message.unwrap_or_else(|| "Sent back from Conn".into()),
            } } })
        }
        // Sender dropped: resolved elsewhere already recorded.
        Ok(Err(_)) => json!({}),
        Err(_) => {
            state.inner.lock().unwrap().pending.remove(&approval.id);
            state.set_approval_status(&approval.id, ApprovalStatus::Expired, None);
            // No decision: Claude falls back to its own terminal prompt.
            json!({})
        }
    }
}

/* ---------------- transcript → chat events ---------------- */

#[derive(Serialize, Clone, Debug)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ChatEvent {
    User { id: String, text: String, ts: Option<String> },
    Assistant { id: String, text: String, ts: Option<String> },
    ToolUse { id: String, name: String, summary: String, ts: Option<String> },
    ToolResult { id: String, tool_use_id: String, ok: bool, text: String },
}

fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max).collect();
        out.push('…');
        out
    }
}

fn text_of(content: &Value) -> String {
    match content {
        Value::String(s) => s.clone(),
        Value::Array(parts) => parts
            .iter()
            .filter_map(|p| if p.get("type").and_then(Value::as_str) == Some("text") { s(p, "text") } else { None })
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

/// Parse one line of a Claude Code transcript (.jsonl) into zero or more chat events.
pub fn parse_line(line: &str) -> Vec<ChatEvent> {
    let Ok(v) = serde_json::from_str::<Value>(line) else { return vec![] };
    if v.get("isSidechain").and_then(Value::as_bool) == Some(true) || v.get("isMeta").and_then(Value::as_bool) == Some(true) {
        return vec![];
    }
    let kind = s(&v, "type").unwrap_or_default();
    let uuid = s(&v, "uuid").unwrap_or_default();
    let ts = s(&v, "timestamp");
    let Some(msg) = v.get("message") else { return vec![] };
    let content = msg.get("content").cloned().unwrap_or(Value::Null);
    let mut out = vec![];
    match kind.as_str() {
        "user" => {
            if let Value::Array(parts) = &content {
                for (i, p) in parts.iter().enumerate() {
                    match p.get("type").and_then(Value::as_str) {
                        Some("tool_result") => out.push(ChatEvent::ToolResult {
                            id: format!("{uuid}:{i}"),
                            tool_use_id: s(p, "tool_use_id").unwrap_or_default(),
                            ok: p.get("is_error").and_then(Value::as_bool) != Some(true),
                            text: clip(&text_of(p.get("content").unwrap_or(&Value::Null)), 600),
                        }),
                        Some("text") => {
                            let t = s(p, "text").unwrap_or_default();
                            if !t.trim_start().starts_with('<') && !t.is_empty() {
                                out.push(ChatEvent::User { id: format!("{uuid}:{i}"), text: t, ts: ts.clone() });
                            }
                        }
                        _ => {}
                    }
                }
            } else {
                let t = text_of(&content);
                // Skip slash-command plumbing (<command-name>, <local-command-stdout>, …).
                if !t.is_empty() && !t.trim_start().starts_with('<') {
                    out.push(ChatEvent::User { id: uuid, text: t, ts });
                }
            }
        }
        "assistant" => {
            if let Value::Array(parts) = &content {
                for (i, p) in parts.iter().enumerate() {
                    match p.get("type").and_then(Value::as_str) {
                        Some("text") => {
                            let t = s(p, "text").unwrap_or_default();
                            if !t.trim().is_empty() {
                                out.push(ChatEvent::Assistant { id: format!("{uuid}:{i}"), text: t, ts: ts.clone() });
                            }
                        }
                        Some("tool_use") => {
                            let name = s(p, "name").unwrap_or_default();
                            let input = p.get("input").cloned().unwrap_or(Value::Null);
                            out.push(ChatEvent::ToolUse {
                                id: s(p, "id").unwrap_or_else(|| format!("{uuid}:{i}")),
                                summary: clip(&summarize(&name, &input), 200),
                                name,
                                ts: ts.clone(),
                            });
                        }
                        _ => {}
                    }
                }
            }
        }
        _ => {}
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_keeps_user_hooks() {
        let mut v = json!({"hooks": {"Stop": [
            {"hooks": [{"type": "command", "command": "say done"}]},
            {"hooks": [{"type": "http", "url": "http://127.0.0.1:7420/hooks/claude"}]}
        ], "PermissionRequest": [{"matcher": "*", "hooks": [{"type": "http", "url": "http://127.0.0.1:7420/hooks/claude"}]}]}});
        strip_ours(&mut v);
        assert_eq!(v["hooks"]["Stop"].as_array().unwrap().len(), 1);
        assert!(v["hooks"].get("PermissionRequest").is_none());
    }

    #[test]
    fn parses_transcript_lines() {
        let user = r#"{"type":"user","uuid":"u1","message":{"role":"user","content":"explain this repo"}}"#;
        assert!(matches!(&parse_line(user)[..], [ChatEvent::User { text, .. }] if text == "explain this repo"));
        let asst = r#"{"type":"assistant","uuid":"a1","message":{"content":[{"type":"text","text":"Sure."},{"type":"tool_use","id":"t1","name":"Bash","input":{"command":"ls"}}]}}"#;
        let ev = parse_line(asst);
        assert_eq!(ev.len(), 2);
        assert!(matches!(&ev[1], ChatEvent::ToolUse { summary, .. } if summary == "ls"));
        let cmd = r#"{"type":"user","uuid":"u2","message":{"content":"<command-name>/clear</command-name>"}}"#;
        assert!(parse_line(cmd).is_empty());
    }
}
