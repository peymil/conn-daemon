//! Past agent sessions on this machine, across harnesses, for the phone's "Recent" list.
//!
//! Each harness keeps its own history and none share a format, so there is one reader per harness:
//! - Claude Code: `<config>/projects/<cwd-slug>/<uuid>.jsonl` (default login and every extra account).
//! - Codex: `$CODEX_HOME/sessions/YYYY/MM/DD/rollout-*.jsonl` (first line `session_meta`).
//! - OpenCode: `opencode session list --format json` (its own stable interface, not its SQLite file).
//!
//! "Opened by Conn" is tracked in `launched.json`: native session ids seen from connd PTYs (Claude hooks,
//! the OpenCode bridge) plus launch records for Codex, which reports no id and is matched by cwd and time.

use crate::api::{ApiResult, err};
use crate::config::now_ms;
use crate::state::AppState;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::{Json, Router, routing::get};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, UNIX_EPOCH};

pub fn router() -> Router<AppState> {
    Router::new().route("/v1/history", get(history_route))
}

#[derive(Clone, Serialize, Debug)]
pub struct HistoryItem {
    /// "claude", "codex" or "opencode"
    pub kind: String,
    /// The harness's own session id: what its resume flag takes.
    pub id: String,
    pub cwd: String,
    pub title: String,
    pub updated_at: u64,
    /// kind "claude": the extra account it belongs to; None = the default login.
    pub account: Option<String>,
    /// Started from a connd PTY.
    pub conn: bool,
    /// The connd PTY it is running in right now, if any.
    pub session_id: Option<String>,
}

#[derive(Deserialize)]
struct HistoryQuery {
    /// "all" (default) or "conn"
    scope: Option<String>,
    limit: Option<usize>,
}

async fn history_route(State(state): State<AppState>, Query(q): Query<HistoryQuery>) -> ApiResult<Json<Value>> {
    let limit = q.limit.unwrap_or(30).clamp(1, 200);
    let only_conn = q.scope.as_deref() == Some("conn");
    let accounts: Vec<(Option<String>, PathBuf)> = {
        let cfg = state.config.lock().unwrap();
        let mut v = vec![(None, claude_default_dir())];
        v.extend(cfg.claude_accounts.iter().map(|a| (Some(a.name.clone()), PathBuf::from(&a.dir))));
        v
    };
    let st = state.clone();
    let items = tokio::task::spawn_blocking(move || collect(&st, &accounts, only_conn, limit))
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    Ok(Json(json!({ "items": items })))
}

fn collect(state: &AppState, accounts: &[(Option<String>, PathBuf)], only_conn: bool, limit: usize) -> Vec<HistoryItem> {
    // Read more than asked: the "conn" filter and de-duplication drop some.
    let want = if only_conn { limit * 4 } else { limit };
    let mut items = Vec::new();
    for (account, dir) in accounts {
        items.extend(claude_sessions(&dir.join("projects"), account.clone(), want));
    }
    items.extend(codex_sessions(&codex_home().join("sessions"), want));
    items.extend(opencode_sessions(want));

    let ledger = ledger_snapshot();
    // Agents live in connd right now, keyed by their native id (Claude) or transcript (OpenCode).
    let live: HashMap<String, String> = {
        let inner = state.inner.lock().unwrap();
        let mut m = HashMap::new();
        for a in inner.agents.values() {
            let Some(sid) = a.session_id.clone() else { continue };
            if inner.sessions.get(&sid).is_none_or(|s| s.info().exited.is_some()) {
                continue;
            }
            m.insert(format!("{}:{}", a.kind, a.id), sid.clone());
            if let Some((_, oc)) = a.transcript_path.as_deref().and_then(crate::opencode::parse_transcript_path) {
                m.insert(format!("opencode:{oc}"), sid);
            }
        }
        m
    };
    for it in &mut items {
        let key = format!("{}:{}", it.kind, it.id);
        it.session_id = live.get(&key).cloned();
        it.conn = it.session_id.is_some() || ledger.is_conn(it);
    }
    if only_conn {
        items.retain(|i| i.conn);
    }
    items.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
    let mut seen = HashSet::new();
    items.retain(|i| seen.insert(format!("{}:{}", i.kind, i.id)));
    items.truncate(limit);
    let home = dirs::home_dir().unwrap_or_default().display().to_string();
    for it in &mut items {
        if !home.is_empty() {
            it.cwd = it.cwd.replacen(&home, "~", 1);
        }
    }
    items
}

/* ---------------- shared file helpers ---------------- */

fn mtime_ms(p: &Path) -> Option<(u64, u64)> {
    let m = std::fs::metadata(p).ok()?;
    let t = m.modified().ok()?.duration_since(UNIX_EPOCH).ok()?.as_millis() as u64;
    Some((t, m.len()))
}

/// The first `head` and last `tail` bytes, as whole lines. Transcripts reach several MB; titles and cwd
/// live near the start, renames near the end.
fn head_tail_lines(p: &Path, head: u64, tail: u64) -> (Vec<String>, Vec<String>) {
    let Ok(mut f) = std::fs::File::open(p) else { return (vec![], vec![]) };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let mut first = vec![0u8; head.min(len) as usize];
    let _ = f.read_exact(&mut first);
    let lines_of = |buf: &[u8], drop_first: bool, drop_last: bool| {
        let s = String::from_utf8_lossy(buf);
        let mut v: Vec<String> = s.lines().map(str::to_string).collect();
        if drop_first && !v.is_empty() {
            v.remove(0);
        }
        if drop_last && !v.is_empty() {
            v.pop();
        }
        v
    };
    let head_lines = lines_of(&first, false, len > head);
    if len <= head {
        return (head_lines, vec![]);
    }
    let start = len.saturating_sub(tail).max(head);
    let mut last = Vec::new();
    if f.seek(SeekFrom::Start(start)).is_ok() {
        let _ = f.read_to_end(&mut last);
    }
    (head_lines, lines_of(&last, start > head, false))
}

/// Per-file parse cache keyed by (mtime, size): the list is polled, files rarely change.
static CACHE: LazyLock<Mutex<HashMap<PathBuf, ((u64, u64), Option<HistoryItem>)>>> = LazyLock::new(Default::default);

fn cached(p: &Path, stamp: (u64, u64), parse: impl FnOnce() -> Option<HistoryItem>) -> Option<HistoryItem> {
    if let Some((s, item)) = CACHE.lock().unwrap().get(p) {
        if *s == stamp {
            return item.clone();
        }
    }
    let item = parse();
    CACHE.lock().unwrap().insert(p.to_path_buf(), (stamp, item.clone()));
    item
}

fn one_line(s: &str) -> String {
    let t: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if t.chars().count() > 120 { format!("{}…", t.chars().take(119).collect::<String>()) } else { t }
}

/* ---------------- Claude Code ---------------- */

fn claude_default_dir() -> PathBuf {
    std::env::var_os("CLAUDE_CONFIG_DIR").map(PathBuf::from).unwrap_or_else(|| dirs::home_dir().unwrap_or_default().join(".claude"))
}

fn claude_sessions(projects: &Path, account: Option<String>, want: usize) -> Vec<HistoryItem> {
    let mut files: Vec<(PathBuf, (u64, u64))> = Vec::new();
    for proj in std::fs::read_dir(projects).into_iter().flatten().flatten() {
        for f in std::fs::read_dir(proj.path()).into_iter().flatten().flatten() {
            let p = f.path();
            if p.extension().is_some_and(|e| e == "jsonl") {
                if let Some(stamp) = mtime_ms(&p) {
                    files.push((p, stamp));
                }
            }
        }
    }
    files.sort_by(|a, b| b.1.0.cmp(&a.1.0));
    files
        .into_iter()
        .filter_map(|(p, stamp)| cached(&p, stamp, || parse_claude(&p, stamp.0)))
        .take(want)
        .map(|mut it| {
            it.account = account.clone();
            it
        })
        .collect()
}

fn parse_claude(p: &Path, mtime: u64) -> Option<HistoryItem> {
    let id = p.file_stem()?.to_string_lossy().to_string();
    let (head, tail) = head_tail_lines(p, 256 * 1024, 256 * 1024);
    let (mut cwd, mut custom, mut ai, mut summary, mut prompt) = (None, None, None, None, None);
    for line in head.iter().chain(tail.iter()) {
        let Ok(v) = serde_json::from_str::<Value>(line) else { continue };
        if cwd.is_none() {
            cwd = v["cwd"].as_str().map(str::to_string);
        }
        match v["type"].as_str() {
            Some("custom-title") => custom = v["customTitle"].as_str().map(str::to_string).or(custom),
            Some("ai-title") => ai = v["aiTitle"].as_str().map(str::to_string).or(ai),
            Some("summary") => summary = v["summary"].as_str().map(str::to_string).or(summary),
            Some("user") if prompt.is_none() && v["isMeta"].as_bool() != Some(true) && v["isSidechain"].as_bool() != Some(true) => {
                prompt = user_text(&v["message"]["content"]).filter(|t| !t.trim_start().starts_with('<'));
            }
            _ => {}
        }
    }
    // A file with no prompt is an empty or resumed-then-quit session: nothing to come back to.
    let title = custom.or(ai).or(summary).or(prompt.clone())?;
    Some(HistoryItem { kind: "claude".into(), id, cwd: cwd?, title: one_line(&title), updated_at: mtime, account: None, conn: false, session_id: None })
}

fn user_text(c: &Value) -> Option<String> {
    match c {
        Value::String(s) => Some(s.clone()),
        Value::Array(parts) => {
            let t: Vec<&str> = parts.iter().filter(|p| p["type"] == "text").filter_map(|p| p["text"].as_str()).collect();
            (!t.is_empty()).then(|| t.join(" "))
        }
        _ => None,
    }
    .filter(|t| !t.trim().is_empty())
}

/* ---------------- Codex ---------------- */

fn codex_home() -> PathBuf {
    std::env::var_os("CODEX_HOME").map(PathBuf::from).unwrap_or_else(|| dirs::home_dir().unwrap_or_default().join(".codex"))
}

/// Newest day folders first, stopping once enough files are found.
fn codex_sessions(root: &Path, want: usize) -> Vec<HistoryItem> {
    let sorted_dirs = |p: &Path| {
        let mut v: Vec<PathBuf> = std::fs::read_dir(p).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect();
        v.sort();
        v.reverse();
        v
    };
    let mut files: Vec<(PathBuf, (u64, u64))> = Vec::new();
    'outer: for y in sorted_dirs(root) {
        for m in sorted_dirs(&y) {
            for d in sorted_dirs(&m) {
                for f in std::fs::read_dir(&d).into_iter().flatten().flatten() {
                    let p = f.path();
                    let name = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                    if name.starts_with("rollout-") && name.ends_with(".jsonl") {
                        if let Some(stamp) = mtime_ms(&p) {
                            files.push((p, stamp));
                        }
                    }
                }
                // Resumed sessions append to old files, so read a few extra days past `want`.
                if files.len() >= want * 2 {
                    break 'outer;
                }
            }
        }
    }
    files.sort_by(|a, b| b.1.0.cmp(&a.1.0));
    files.into_iter().filter_map(|(p, stamp)| cached(&p, stamp, || parse_codex(&p, stamp.0))).take(want).collect()
}

fn parse_codex(p: &Path, mtime: u64) -> Option<HistoryItem> {
    let (head, _) = head_tail_lines(p, 256 * 1024, 0);
    let (mut id, mut cwd, mut prompt) = (None, None, None);
    for line in &head {
        let Ok(v) = serde_json::from_str::<Value>(line) else { continue };
        let pl = &v["payload"];
        match (v["type"].as_str(), pl["type"].as_str()) {
            (Some("session_meta"), _) => {
                id = pl["id"].as_str().map(str::to_string);
                cwd = pl["cwd"].as_str().map(str::to_string);
            }
            (Some("event_msg"), Some("user_message")) if prompt.is_none() => {
                prompt = pl["message"].as_str().map(str::to_string).filter(|t| !t.trim().is_empty());
            }
            (Some("response_item"), Some("message")) if prompt.is_none() && pl["role"] == "user" => {
                let t: Vec<&str> = pl["content"].as_array().into_iter().flatten().filter_map(|c| c["text"].as_str()).collect();
                let t = t.join(" ");
                if !t.trim().is_empty() && !t.trim_start().starts_with('<') {
                    prompt = Some(t);
                }
            }
            _ => {}
        }
        if id.is_some() && prompt.is_some() {
            break;
        }
    }
    Some(HistoryItem { kind: "codex".into(), id: id?, cwd: cwd?, title: one_line(&prompt?), updated_at: mtime, account: None, conn: false, session_id: None })
}

/* ---------------- OpenCode ---------------- */

/// `opencode session list` starts a JS runtime (~0.5 s): reuse its answer for a few seconds.
static OC_CACHE: LazyLock<Mutex<Option<(u64, Vec<HistoryItem>)>>> = LazyLock::new(Default::default);

fn opencode_sessions(want: usize) -> Vec<HistoryItem> {
    if let Some((at, items)) = OC_CACHE.lock().unwrap().as_ref() {
        if now_ms().saturating_sub(*at) < 15_000 && items.len() >= want.min(items.len()) {
            return items.clone();
        }
    }
    if crate::platform::which("opencode").is_none() {
        return vec![];
    }
    let (program, args) = crate::platform::command_for("opencode", vec!["session".into(), "list".into(), "--format".into(), "json".into(), "-n".into(), (want * 2).to_string()]);
    let Some(out) = run_with_timeout(&program, &args, Duration::from_secs(10)) else { return vec![] };
    let list: Vec<Value> = serde_json::from_slice(&out).unwrap_or_default();
    let items: Vec<HistoryItem> = list
        .iter()
        .filter_map(|s| {
            let title = s["title"].as_str()?;
            // Sessions OpenCode never titled never got a prompt.
            if title.starts_with("New session - ") {
                return None;
            }
            Some(HistoryItem {
                kind: "opencode".into(),
                id: s["id"].as_str()?.to_string(),
                cwd: s["directory"].as_str()?.to_string(),
                title: one_line(title),
                updated_at: s["updated"].as_u64().or_else(|| s["created"].as_u64())?,
                account: None,
                conn: false,
                session_id: None,
            })
        })
        .collect();
    *OC_CACHE.lock().unwrap() = Some((now_ms(), items.clone()));
    items
}

fn run_with_timeout(program: &str, args: &[String], timeout: Duration) -> Option<Vec<u8>> {
    let mut child = std::process::Command::new(program)
        .args(args)
        .current_dir(dirs::home_dir().unwrap_or_default())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf);
        buf
    });
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success().then(|| reader.join().ok()).flatten(),
            Ok(None) if std::time::Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

/* ---------------- launched-by-Conn ledger ---------------- */

const MAX_IDS: usize = 2000;
const MAX_LAUNCHES: usize = 500;
/// A Codex rollout started this soon after a Codex launch in the same folder came from that launch.
const CODEX_MATCH_MS: u64 = 120_000;

#[derive(Default, Clone, Serialize, Deserialize)]
struct Ledger {
    /// "kind:native-id" → first seen (ms)
    #[serde(default)]
    ids: HashMap<String, u64>,
    #[serde(default)]
    launches: Vec<Launch>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Launch {
    kind: String,
    cwd: String,
    at: u64,
}

impl Ledger {
    fn is_conn(&self, it: &HistoryItem) -> bool {
        if self.ids.contains_key(&format!("{}:{}", it.kind, it.id)) {
            return true;
        }
        // Codex reports no session id to connd: match the session's start time (from its id) to a launch.
        it.kind == "codex" && codex_started(&it.id).is_some_and(|t| self.launches.iter().any(|l| l.kind == "codex" && same_dir(&l.cwd, &it.cwd) && t >= l.at && t - l.at < CODEX_MATCH_MS))
    }
}

fn same_dir(a: &str, b: &str) -> bool {
    let canon = |p: &str| std::fs::canonicalize(crate::api::expand_home(p)).unwrap_or_else(|_| PathBuf::from(p));
    a == b || canon(a) == canon(b)
}

/// Codex session ids are UUIDv7: the first 48 bits are the creation time in ms.
fn codex_started(id: &str) -> Option<u64> {
    let hex: String = id.chars().filter(|c| *c != '-').take(12).collect();
    (hex.len() == 12 && id.chars().nth(14) == Some('7')).then(|| u64::from_str_radix(&hex, 16).ok()).flatten()
}

fn ledger_path() -> PathBuf {
    crate::config::dir().join("launched.json")
}

static LEDGER: LazyLock<Mutex<Option<Ledger>>> = LazyLock::new(Default::default);

fn with_ledger<T>(f: impl FnOnce(&mut Ledger) -> (T, bool)) -> T {
    let mut guard = LEDGER.lock().unwrap();
    let ledger = guard.get_or_insert_with(|| std::fs::read(ledger_path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default());
    let (out, changed) = f(ledger);
    if changed {
        let path = ledger_path();
        let tmp = path.with_extension("json.tmp");
        let ok = std::fs::create_dir_all(crate::config::dir()).is_ok() && std::fs::write(&tmp, serde_json::to_vec(ledger).unwrap_or_default()).is_ok() && std::fs::rename(&tmp, &path).is_ok();
        if !ok {
            tracing::warn!("couldn't save {}", path.display());
        }
    }
    out
}

fn ledger_snapshot() -> Ledger {
    with_ledger(|l| (l.clone(), false))
}

/// A native session id seen running inside a connd PTY.
pub fn note_id(kind: &str, id: &str) {
    if id.is_empty() {
        return;
    }
    let key = format!("{kind}:{id}");
    with_ledger(|l| {
        if l.ids.contains_key(&key) {
            return ((), false);
        }
        l.ids.insert(key, now_ms());
        if l.ids.len() > MAX_IDS {
            let mut by_age: Vec<(String, u64)> = l.ids.drain().collect();
            by_age.sort_by(|a, b| b.1.cmp(&a.1));
            by_age.truncate(MAX_IDS);
            l.ids = by_age.into_iter().collect();
        }
        ((), true)
    });
}

/// connd started an agent CLI in `cwd`.
pub fn note_launch(kind: &str, cwd: &str) {
    with_ledger(|l| {
        l.launches.push(Launch { kind: kind.into(), cwd: cwd.into(), at: now_ms() });
        if l.launches.len() > MAX_LAUNCHES {
            let drop = l.launches.len() - MAX_LAUNCHES;
            l.launches.drain(..drop);
        }
        ((), true)
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str, body: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("connd-history-{}-{}", std::process::id(), name));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join(name);
        std::fs::write(&p, body).unwrap();
        p
    }

    #[test]
    fn claude_title_order() {
        let body = [
            r#"{"type":"user","isMeta":true,"cwd":"/w","message":{"content":"<command-name>/clear</command-name>"}}"#,
            r#"{"type":"user","cwd":"/w","message":{"content":[{"type":"text","text":"fix the\nlogin bug"}]}}"#,
            r#"{"type":"ai-title","aiTitle":"Login bug fix"}"#,
        ]
        .join("\n");
        let p = tmp("0b3c.jsonl", &body);
        let it = parse_claude(&p, 5).unwrap();
        assert_eq!((it.id.as_str(), it.cwd.as_str(), it.title.as_str()), ("0b3c", "/w", "Login bug fix"));
        let p = tmp("e1.jsonl", &body.replace(r#"{"type":"ai-title","aiTitle":"Login bug fix"}"#, ""));
        assert_eq!(parse_claude(&p, 5).unwrap().title, "fix the login bug");
        let p = tmp("e2.jsonl", r#"{"type":"user","isMeta":true,"cwd":"/w","message":{"content":"x"}}"#);
        assert!(parse_claude(&p, 5).is_none());
    }

    #[test]
    fn codex_rollout() {
        let body = [
            r#"{"timestamp":"t","type":"session_meta","payload":{"id":"0199a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b","cwd":"/r"}}"#,
            r#"{"type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"<environment_context>x</environment_context>"}]}}"#,
            r#"{"type":"event_msg","payload":{"type":"user_message","message":"add tests"}}"#,
        ]
        .join("\n");
        let p = tmp("rollout-a.jsonl", &body);
        let it = parse_codex(&p, 9).unwrap();
        assert_eq!((it.cwd.as_str(), it.title.as_str()), ("/r", "add tests"));
        assert_eq!(codex_started(&it.id), Some(0x0199a1b2c3d4));
        assert_eq!(codex_started("not-a-uuid"), None);
    }

    #[test]
    fn head_tail_split() {
        let lines: Vec<String> = (0..2000).map(|i| format!("{{\"n\":{i}}}")).collect();
        let p = tmp("big.jsonl", &lines.join("\n"));
        let (h, t) = head_tail_lines(&p, 100, 100);
        assert!(h.iter().chain(t.iter()).all(|l| serde_json::from_str::<Value>(l).is_ok()));
        assert_eq!(h[0], "{\"n\":0}");
        assert_eq!(t.last().unwrap(), "{\"n\":1999}");
    }
}

#[cfg(test)]
mod live {
    /// `cargo test history::live -- --ignored --nocapture`: the list as this machine would serve it.
    #[test]
    #[ignore]
    fn print_real_history() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let state = crate::state::AppState::new(crate::config::Config::default(), 0, false);
        let t = std::time::Instant::now();
        let items = super::collect(&state, &[(None, super::claude_default_dir())], false, 15);
        let cold = t.elapsed();
        let t = std::time::Instant::now();
        let _ = super::collect(&state, &[(None, super::claude_default_dir())], false, 15);
        println!("cold {cold:?}, warm {:?}", t.elapsed());
        for i in items {
            println!("{:<8} conn={:<5} {:<36} {:<40} {}", i.kind, i.conn, i.id, i.cwd, i.title);
        }
    }
}
