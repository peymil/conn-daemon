//! SSH from a paired host (S17) and extra Claude Code accounts.
//!
//! SSH: the phone has no SSH stack of its own; it opens a terminal on a paired machine running the
//! system `ssh` to another server (keys and known_hosts stay on that machine). Targets come from
//! ~/.ssh/config. The same path installs connd on a fresh server so it can be paired directly.
//!
//! Accounts: each extra account is a separate Claude Code config dir, passed as
//! CLAUDE_CONFIG_DIR. Logging in happens in Claude's own terminal UI; credentials never leave the host.

use crate::api::{ApiResult, err, require_full};
use crate::config::{ClaudeAccount, Device};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{delete, get};
use axum::{Extension, Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/ssh/hosts", get(ssh_hosts))
        .route("/v1/accounts", get(accounts).post(add_account))
        .route("/v1/accounts/{name}", delete(remove_account))
}

/// The GitHub repo releases come from, set at build time by CI (`CONN_REPO=owner/repo`).
pub fn install_command(relay: &str) -> Option<String> {
    let repo = option_env!("CONN_REPO")?;
    let relay = if relay.is_empty() { String::new() } else { format!(" --relay {relay}") };
    Some(format!("curl -fsSL https://github.com/{repo}/releases/latest/download/install.sh | sh -s --{relay}"))
}

/// `user@host`, `host`, `host:port`-free aliases. No leading dash (would be an ssh option), no spaces or shell characters.
pub fn valid_target(t: &str) -> bool {
    !t.is_empty() && t.len() <= 200 && !t.starts_with('-') && t.chars().all(|c| c.is_ascii_alphanumeric() || "@._-:[]".contains(c))
}

/// `Host` entries of ~/.ssh/config (no wildcards), with HostName/User/Port when given.
pub fn parse_ssh_config(text: &str) -> Vec<Value> {
    let mut out: Vec<Value> = vec![];
    let mut current: Vec<usize> = vec![];
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = match line.split_once(|c: char| c.is_whitespace() || c == '=') {
            Some((k, v)) => (k.to_ascii_lowercase(), v.trim().trim_start_matches('=').trim().to_string()),
            None => continue,
        };
        match k.as_str() {
            "host" => {
                current.clear();
                for alias in v.split_whitespace().filter(|a| !a.contains('*') && !a.contains('?') && !a.starts_with('!')) {
                    current.push(out.len());
                    out.push(json!({ "alias": alias }));
                }
            }
            "match" => current.clear(),
            "hostname" | "user" | "port" => {
                for &i in &current {
                    out[i][k.as_str()] = json!(v);
                }
            }
            _ => {}
        }
    }
    out
}

async fn ssh_hosts(State(state): State<AppState>) -> Json<Value> {
    let home = dirs::home_dir().unwrap_or_default();
    let text = tokio::fs::read_to_string(home.join(".ssh/config")).await.unwrap_or_default();
    let relay = state.config.lock().unwrap().relay.clone();
    Json(json!({
        "ssh": crate::platform::which("ssh").is_some(),
        "hosts": parse_ssh_config(&text),
        "install": install_command(&relay),
    }))
}

fn accounts_dir() -> std::path::PathBuf {
    crate::config::dir().join("claude-accounts")
}

/// The signed-in email for a config dir, if Claude has written one.
fn account_email(config_file: &std::path::Path) -> Option<String> {
    let v: Value = serde_json::from_str(&std::fs::read_to_string(config_file).ok()?).ok()?;
    v["oauthAccount"]["emailAddress"].as_str().map(str::to_string)
}

async fn accounts(State(state): State<AppState>) -> Json<Value> {
    let home = dirs::home_dir().unwrap_or_default();
    let mut list = vec![json!({ "name": "default", "dir": "~/.claude", "email": account_email(&home.join(".claude.json")), "default": true })];
    for a in state.config.lock().unwrap().claude_accounts.iter() {
        let dir = std::path::PathBuf::from(&a.dir);
        list.push(json!({ "name": a.name, "dir": a.dir, "email": account_email(&dir.join(".claude.json")), "default": false }));
    }
    Json(json!({ "accounts": list }))
}

#[derive(Deserialize)]
struct AddAccount {
    name: String,
}

fn valid_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 32 && n != "default" && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

async fn add_account(State(state): State<AppState>, Extension(me): Extension<Device>, Json(req): Json<AddAccount>) -> ApiResult<Json<Value>> {
    require_full(&me)?;
    if !valid_name(&req.name) {
        return Err(err(StatusCode::BAD_REQUEST, "use letters, numbers, - or _ (not \"default\")"));
    }
    let dir = accounts_dir().join(&req.name);
    std::fs::create_dir_all(&dir).map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let mut cfg = state.config.lock().unwrap();
    if !cfg.claude_accounts.iter().any(|a| a.name == req.name) {
        cfg.claude_accounts.push(ClaudeAccount { name: req.name.clone(), dir: dir.display().to_string() });
        cfg.save().map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    }
    Ok(Json(json!({ "name": req.name, "dir": dir.display().to_string() })))
}

/// Forgets the account in Conn. Its config dir (and login) stays on disk for the user to delete.
async fn remove_account(State(state): State<AppState>, Extension(me): Extension<Device>, Path(name): Path<String>) -> ApiResult<StatusCode> {
    require_full(&me)?;
    let mut cfg = state.config.lock().unwrap();
    let before = cfg.claude_accounts.len();
    cfg.claude_accounts.retain(|a| a.name != name);
    if cfg.claude_accounts.len() == before {
        return Err(err(StatusCode::NOT_FOUND, "no such account"));
    }
    cfg.save().map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    Ok(StatusCode::NO_CONTENT)
}

/// Config dir for a named account (None = the user's default login).
pub fn account_dir(state: &AppState, name: &str) -> ApiResult<Option<String>> {
    if name.is_empty() || name == "default" {
        return Ok(None);
    }
    state.config.lock().unwrap().claude_accounts.iter().find(|a| a.name == name).map(|a| Some(a.dir.clone())).ok_or_else(|| err(StatusCode::BAD_REQUEST, "unknown account"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ssh_config_and_targets() {
        let cfg = "Host *\n  ServerAliveInterval 30\nHost box gpu\n  HostName 10.0.0.5\n  User me\nHost web\n  Port 2222\nMatch host x\n  User nope\n";
        let h = parse_ssh_config(cfg);
        assert_eq!(h.len(), 3);
        assert_eq!(h[0]["alias"], "box");
        assert_eq!(h[1]["hostname"], "10.0.0.5");
        assert_eq!(h[2]["port"], "2222");
        assert!(h[2].get("user").is_none());
        assert!(valid_target("me@10.0.0.5"));
        assert!(!valid_target("-oProxyCommand=x"));
        assert!(!valid_target("a b"));
        assert!(!valid_target("a;rm"));
    }
}
