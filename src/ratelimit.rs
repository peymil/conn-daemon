//! F12 · Rate limit hit. When a Claude Code turn ends on a usage-limit error, raise a "Needs you"
//! card with the reset time and the ways forward: hand the task to another agent CLI on this host
//! (a new session in the same folder with a handoff prompt), or wait for the reset (the phone can
//! set itself a reminder). Credentials never leave the host; there is no account switching here.

use crate::config::now_ms;
use crate::state::{AgentStatus, ApprovalInfo, ApprovalStatus, AppState, Decision, Event, Pending};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::sync::{LazyLock, Mutex};

/// Transcript entries already turned into a card, so a re-read never asks twice.
static SEEN: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(|| Mutex::new(HashSet::new()));

pub struct Limit {
    pub uuid: String,
    pub resets_at: Option<u64>,
    pub kind: String,
    pub line: String,
}

/// The last assistant entry of the transcript, if it is a usage-limit error.
pub fn last_limit(transcript: &str) -> Option<Limit> {
    for line in transcript.lines().rev() {
        let Ok(v) = serde_json::from_str::<Value>(line) else { continue };
        if v["type"] != "assistant" {
            continue;
        }
        let limited = v["apiError"] == "usage_limit_reached" || v["error"] == "rate_limit" || v["apiErrorStatus"] == 429;
        if !limited {
            return None;
        }
        let info = &v["apiErrorParams"]["rate_limit_info"];
        let text = v["message"]["content"].as_array().and_then(|a| a.iter().find_map(|c| c["text"].as_str())).unwrap_or("");
        return Some(Limit {
            uuid: v["uuid"].as_str().unwrap_or("").to_string(),
            resets_at: info["resetsAt"].as_u64().or_else(|| v["quotaLimits"]["resetsAt"].as_u64()),
            kind: info["rateLimitType"].as_str().unwrap_or("usage").replace('_', "-"),
            line: v["apiErrorParams"]["plan_limit_line"].as_str().unwrap_or(if text.is_empty() { "Usage limit reached" } else { text }).to_string(),
        });
    }
    None
}

fn text_of(content: &Value) -> String {
    match content {
        Value::String(s) => s.clone(),
        Value::Array(a) => a.iter().filter(|c| c["type"] == "text").filter_map(|c| c["text"].as_str()).collect::<Vec<_>>().join("\n"),
        _ => String::new(),
    }
}

fn clip(s: &str, max: usize) -> String {
    let s = s.trim();
    if s.chars().count() <= max {
        return s.to_string();
    }
    format!("{}…", s.chars().take(max).collect::<String>())
}

/// Task (first real user message) and latest progress note (last real assistant text).
pub fn task_and_progress(transcript: &str) -> (String, String) {
    let mut task = String::new();
    let mut progress = String::new();
    for line in transcript.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line) else { continue };
        if v["isSidechain"] == true || v["isMeta"] == true {
            continue;
        }
        match v["type"].as_str() {
            Some("user") if task.is_empty() => {
                let t = text_of(&v["message"]["content"]);
                if !t.trim().is_empty() && !t.trim_start().starts_with('<') {
                    task = t;
                }
            }
            Some("assistant") if v["message"]["model"] != "<synthetic>" && v["isApiErrorMessage"] != true => {
                let t = text_of(&v["message"]["content"]);
                if !t.trim().is_empty() {
                    progress = t;
                }
            }
            _ => {}
        }
    }
    (clip(&task, 2000), clip(&progress, 1500))
}

async fn diff_stat(cwd: &str) -> String {
    let out = tokio::process::Command::new("git").args(["diff", "--stat", "HEAD"]).current_dir(cwd).output().await;
    let untracked = tokio::process::Command::new("git").args(["ls-files", "--others", "--exclude-standard"]).current_dir(cwd).output().await;
    let mut s = out.ok().filter(|o| o.status.success()).map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
    if let Some(u) = untracked.ok().filter(|o| o.status.success()) {
        let files: Vec<String> = String::from_utf8_lossy(&u.stdout).lines().take(20).map(|l| format!(" {l} (new)")).collect();
        if !files.is_empty() {
            s = format!("{s}\n{}", files.join("\n"));
        }
    }
    clip(&s, 1500)
}

pub fn handoff_prompt(task: &str, progress: &str, diff: &str) -> String {
    let mut p = String::from(
        "You are taking over a task that another coding agent (Claude Code) started in this folder but could not finish: it hit its usage limit.\n\n",
    );
    p.push_str(&format!("The task:\n{}\n\n", if task.is_empty() { "(not recorded; infer it from the changes)" } else { task }));
    if !progress.is_empty() {
        p.push_str(&format!("Its last progress note:\n{progress}\n\n"));
    }
    if !diff.is_empty() {
        p.push_str(&format!("Changes in the working tree so far:\n{diff}\n\n"));
    }
    p.push_str("Look at the current state of the files first, then carry on from where it stopped. Don't redo finished work.");
    p
}

/// Called when a Claude turn ends. Cheap when there's no limit: reads the transcript tail only.
pub fn check(state: &AppState, agent_id: &str) {
    let (st, aid) = (state.clone(), agent_id.to_string());
    tokio::spawn(async move {
        let Some(agent) = st.inner.lock().unwrap().agents.get(&aid).cloned() else { return };
        let Some(path) = agent.transcript_path.clone() else { return };
        // Give Claude a moment to flush the error line.
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        let Ok(text) = tokio::fs::read_to_string(&path).await else { return };
        let tail = &text[text.len().saturating_sub(200_000)..];
        let tail = &tail[tail.find('\n').map_or(0, |i| i + 1)..];
        let Some(limit) = last_limit(tail) else { return };
        if !SEEN.lock().unwrap().insert(format!("{aid}:{}", limit.uuid)) {
            return;
        }
        let alternatives: Vec<String> = st
            .host
            .lock()
            .unwrap()
            .agents
            .iter()
            // Only CLIs the handover below knows how to start.
            .filter(|a| a.installed && matches!(a.name.as_str(), "codex" | "opencode"))
            .map(|a| a.name.clone())
            .collect();
        tracing::info!("agent {aid} hit its {} limit", limit.kind);
        st.update_agent(&aid, |a| {
            a.status = AgentStatus::Waiting;
            a.detail = format!("hit its {} limit", limit.kind);
        });
        let id = uuid::Uuid::new_v4().simple().to_string();
        let approval = ApprovalInfo {
            id: id.clone(),
            agent_id: aid.clone(),
            agent_kind: agent.kind.clone(),
            cwd: agent.cwd.clone(),
            branch: agent.branch.clone(),
            tool_name: "RateLimit".into(),
            tool_input: json!({ "resets_at": limit.resets_at, "limit": limit.kind, "line": limit.line, "alternatives": alternatives }),
            summary: limit.line.clone(),
            description: Some("Claude Code stopped at its usage limit. Hand the task to another agent on this host, or wait for the reset.".into()),
            status: ApprovalStatus::Pending,
            created_at: now_ms(),
            resolved_at: None,
            resolved_by: None,
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        {
            let mut inner = st.inner.lock().unwrap();
            inner.approvals.insert(id.clone(), approval.clone());
            inner.pending.insert(id.clone(), Pending { tx });
        }
        st.emit(Event::Approval { approval });
        let Ok(decision) = rx.await else { return };
        let choice = match &decision {
            Decision::Allow { updated_input: Some(u), .. } => u["answers"]["choice"].as_str().unwrap_or("wait").to_string(),
            _ => "wait".into(),
        };
        if choice == "codex" || choice == "opencode" {
            let (task, progress) = task_and_progress(&text);
            let prompt = handoff_prompt(&task, &progress, &diff_stat(&agent.cwd).await);
            let req = crate::api::CreateSession { kind: choice.clone(), cwd: Some(agent.cwd.clone()), prompt: Some(prompt), ..Default::default() };
            match crate::api::spawn_session(&st, req).await {
                Ok(s) => {
                    tracing::info!("handed {aid} over to {choice} (session {})", s.id);
                    st.update_agent(&aid, |a| {
                        a.status = AgentStatus::Idle;
                        a.detail = format!("handed over to {choice}");
                    });
                }
                Err((_, body)) => tracing::warn!("handoff to {choice} failed: {}", body.0),
            }
        } else {
            st.update_agent(&aid, |a| {
                a.status = AgentStatus::Idle;
                a.detail = "waiting for the limit to reset".into();
            });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn detects_limit_and_builds_handoff() {
        let t = [
            r#"{"type":"user","message":{"role":"user","content":"Add dark mode to the settings page"},"uuid":"u1"}"#,
            r#"{"type":"assistant","message":{"model":"claude","content":[{"type":"text","text":"I've added the toggle; wiring the theme next."}]},"uuid":"a1"}"#,
            r#"{"type":"assistant","uuid":"a2","apiError":"usage_limit_reached","error":"rate_limit","isApiErrorMessage":true,"apiErrorParams":{"rate_limit_info":{"resetsAt":1796539200,"rateLimitType":"five_hour"},"plan_limit_line":"You've hit your 5-hour limit · resets 9:40am"},"message":{"model":"<synthetic>","content":[{"type":"text","text":"You've hit your 5-hour limit · resets 9:40am"}]}}"#,
        ]
        .join("\n");
        let l = last_limit(&t).expect("limit");
        assert_eq!(l.resets_at, Some(1796539200));
        assert_eq!(l.kind, "five-hour");
        assert!(last_limit(&t.lines().take(2).collect::<Vec<_>>().join("\n")).is_none());
        let (task, progress) = task_and_progress(&t);
        assert_eq!(task, "Add dark mode to the settings page");
        assert!(progress.starts_with("I've added the toggle"));
        assert!(handoff_prompt(&task, &progress, "").contains("dark mode"));
    }
}
