//! M2/M3 gateway routes (PRODUCT.md §7 API sketch): dev servers & previews, git, worktrees,
//! files read/write, wake & keep-awake, usage, agent activity, and hook-less CLI agents.
//! Mounted behind the same device auth as the core routes (api.rs).

use crate::api::{ApiResult, err, expand_home, require_full};
use crate::config::{Device, WakeTarget, now_ms};
use crate::pty::PtySession;
use crate::state::{AgentInfo, AgentStatus, AppState, Event};
use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

pub fn router(_state: AppState) -> Router<AppState> {
    Router::new()
        .route("/v1/servers", get(list_servers))
        .route("/v1/forwards", post(create_forward))
        .route("/v1/git/status", get(git_status))
        .route("/v1/git/log", get(git_log))
        .route("/v1/git/commit", post(git_commit))
        .route("/v1/git/push", post(git_push))
        .route("/v1/git/pr", post(git_pr))
        .route("/v1/workspaces", get(workspaces))
        .route("/v1/files/read", get(read_file))
        .route("/v1/files/write", post(write_file))
        .route("/v1/files/search", get(search_files))
        .route("/v1/wake", post(wake))
        .route("/v1/wake/targets", get(wake_targets).post(add_wake_target))
        .route("/v1/wake/targets/{mac}", axum::routing::delete(remove_wake_target))
        .route("/v1/settings", get(get_settings).post(set_settings))
        .route("/v1/usage", get(usage))
        .route("/v1/agents/{id}/activity", get(activity))
        .route("/v1/agents/{id}/subagents/{file}", get(subagent_transcript))
}

/// Background jobs: keep-awake inhibitor, forward expiry.
pub fn spawn(state: AppState) {
    tokio::spawn(keep_awake_loop(state));
    tokio::spawn(async {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            FORWARDS.lock().unwrap().retain(|port, f| {
                let keep = f.last_used.lock().unwrap().elapsed() < Duration::from_secs(3600);
                if !keep {
                    f.task.abort();
                    tracing::info!("preview forward for :{port} expired");
                }
                keep
            });
        }
    });
}

async fn sh(cwd: &str, program: &str, args: &[&str]) -> ApiResult<(bool, String, String)> {
    let out = tokio::process::Command::new(program)
        .args(args)
        .current_dir(cwd)
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(std::process::Stdio::null())
        .output()
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("{program}: {e}")))?;
    Ok((out.status.success(), String::from_utf8_lossy(&out.stdout).to_string(), String::from_utf8_lossy(&out.stderr).to_string()))
}

async fn sh_ok(cwd: &str, program: &str, args: &[&str]) -> ApiResult<String> {
    let (ok, out, e) = sh(cwd, program, args).await?;
    if ok {
        Ok(out)
    } else {
        let msg = if e.trim().is_empty() { out } else { e };
        Err(err(StatusCode::UNPROCESSABLE_ENTITY, msg.trim()))
    }
}

/* ---------------- dev servers & preview forwards (S8, S34) ---------------- */

/// Listening TCP ports on loopback/any, with the owning process when we can see it.
fn listening_ports() -> Vec<(u16, Option<String>)> {
    #[cfg(target_os = "linux")]
    {
        let mut inodes: HashMap<String, u16> = HashMap::new();
        for f in ["/proc/net/tcp", "/proc/net/tcp6"] {
            let Ok(text) = std::fs::read_to_string(f) else { continue };
            for line in text.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() < 10 || cols[3] != "0A" {
                    continue;
                }
                let Some((ip, port)) = cols[1].split_once(':') else { continue };
                let local = ip.chars().all(|c| c == '0') || ip == "0100007F" || ip == "00000000000000000000000001000000";
                if !local {
                    continue;
                }
                if let Ok(p) = u16::from_str_radix(port, 16) {
                    inodes.insert(cols[9].to_string(), p);
                }
            }
        }
        let mut owner: HashMap<u16, String> = HashMap::new();
        if let Ok(procs) = std::fs::read_dir("/proc") {
            for p in procs.flatten() {
                let Ok(fds) = std::fs::read_dir(p.path().join("fd")) else { continue };
                for fd in fds.flatten() {
                    let Ok(link) = std::fs::read_link(fd.path()) else { continue };
                    let l = link.to_string_lossy();
                    if let Some(ino) = l.strip_prefix("socket:[").and_then(|x| x.strip_suffix(']')) {
                        if let Some(port) = inodes.get(ino) {
                            let comm = std::fs::read_to_string(p.path().join("comm")).unwrap_or_default().trim().to_string();
                            owner.entry(*port).or_insert(comm);
                        }
                    }
                }
            }
        }
        let mut ports: Vec<u16> = inodes.values().copied().collect::<HashSet<_>>().into_iter().collect();
        ports.sort();
        ports.into_iter().map(|p| (p, owner.get(&p).cloned())).collect()
    }
    #[cfg(windows)]
    {
        // `netstat -ano` rows: Proto Local Foreign State PID
        let out = std::process::Command::new("netstat").args(["-ano", "-p", "TCP"]).output();
        let mut seen: HashMap<u16, Option<String>> = HashMap::new();
        if let Ok(o) = out {
            for line in String::from_utf8_lossy(&o.stdout).lines() {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() < 5 || cols[3] != "LISTENING" {
                    continue;
                }
                let addr = cols[1];
                let local = addr.starts_with("127.0.0.1:") || addr.starts_with("0.0.0.0:") || addr.starts_with("[::]:") || addr.starts_with("[::1]:");
                if let (true, Some(p)) = (local, addr.rsplit(':').next().and_then(|p| p.parse::<u16>().ok())) {
                    seen.entry(p).or_insert(Some(format!("pid {}", cols[4])));
                }
            }
        }
        let mut v: Vec<(u16, Option<String>)> = seen.into_iter().collect();
        v.sort();
        v
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let out = std::process::Command::new("lsof").args(["-nP", "-iTCP", "-sTCP:LISTEN"]).output();
        let mut seen = HashMap::new();
        if let Ok(o) = out {
            for line in String::from_utf8_lossy(&o.stdout).lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if let Some(addr) = cols.get(8) {
                    let local = addr.starts_with("127.0.0.1:") || addr.starts_with("*:") || addr.starts_with("[::1]:") || addr.starts_with("localhost:");
                    if let (true, Some(p)) = (local, addr.rsplit(':').next().and_then(|p| p.parse::<u16>().ok())) {
                        seen.entry(p).or_insert(cols[0].to_string());
                    }
                }
            }
        }
        let mut v: Vec<(u16, Option<String>)> = seen.into_iter().map(|(p, c)| (p, Some(c))).collect();
        v.sort();
        v
    }
}

fn html_title(body: &str) -> Option<String> {
    let lower = body.to_lowercase();
    let start = lower.find("<title")?;
    let open_end = lower[start..].find('>')? + start + 1;
    let end = lower[open_end..].find("</title>")? + open_end;
    let t = body[open_end..end].trim();
    (!t.is_empty()).then(|| t.chars().take(80).collect())
}

async fn list_servers(State(state): State<AppState>) -> Json<Value> {
    let skip: HashSet<u16> = {
        let f = FORWARDS.lock().unwrap();
        let mut s: HashSet<u16> = f.values().map(|x| x.listen_port).collect();
        s.insert(state.port);
        s
    };
    let ports: Vec<(u16, Option<String>)> = tokio::task::spawn_blocking(listening_ports).await.unwrap_or_default().into_iter().filter(|(p, _)| !skip.contains(p)).collect();
    let client = reqwest::Client::builder().timeout(Duration::from_millis(800)).redirect(reqwest::redirect::Policy::limited(3)).build().unwrap();
    let probes = ports.into_iter().map(|(port, process)| {
        let client = client.clone();
        async move {
            let r = client.get(format!("http://127.0.0.1:{port}/")).send().await.ok()?;
            let status = r.status().as_u16();
            let ctype = r.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
            let body = r.text().await.unwrap_or_default();
            let title = if ctype.contains("html") { html_title(&body) } else { None };
            let forwarded = FORWARDS.lock().unwrap().get(&port).map(|f| f.listen_port);
            Some(json!({ "port": port, "process": process, "status": status, "title": title, "content_type": ctype, "forward_port": forwarded }))
        }
    });
    let servers: Vec<Value> = futures_util::future::join_all(probes).await.into_iter().flatten().collect();
    Json(json!({ "servers": servers }))
}

struct Forward {
    listen_port: u16,
    allowed: Arc<Mutex<HashSet<IpAddr>>>,
    last_used: Arc<Mutex<Instant>>,
    task: tokio::task::JoinHandle<()>,
}

static FORWARDS: LazyLock<Mutex<HashMap<u16, Forward>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
/// The LAN address each device's current tunnel comes from (forwards accept only that address).
static PEERS: LazyLock<Mutex<HashMap<String, IpAddr>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn note_peer(device_id: &str, ip: Option<IpAddr>) {
    let mut peers = PEERS.lock().unwrap();
    match ip {
        Some(ip) => peers.insert(device_id.to_string(), ip),
        None => peers.remove(device_id),
    };
}

#[derive(Deserialize)]
struct ForwardReq {
    port: u16,
    /// "relay": a preview link through the relay (not end-to-end encrypted; the phone asks first).
    #[serde(default)]
    via: Option<String>,
}

struct RelayPreview {
    port: u16,
    last_used: Instant,
}

/// Preview tokens handed out for the relay path. The relay only learns a token when the phone
/// opens the link; tokens die after an hour unused.
static RELAY_PREVIEWS: LazyLock<Mutex<HashMap<String, RelayPreview>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// The local port behind a relay preview token, if it's still valid. Refreshes it.
pub fn relay_preview_port(token: &str) -> Option<u16> {
    let mut m = RELAY_PREVIEWS.lock().unwrap();
    m.retain(|_, p| p.last_used.elapsed() < Duration::from_secs(3600));
    let p = m.get_mut(token)?;
    p.last_used = Instant::now();
    Some(p.port)
}

fn relay_preview(state: &AppState, me: &Device, port: u16) -> ApiResult<Json<Value>> {
    let (relay, host_pub) = {
        let c = state.config.lock().unwrap();
        (c.relay.clone(), c.host_pub())
    };
    if relay.is_empty() || state.relay_status.lock().unwrap().as_str() != "online" {
        return Err(err(StatusCode::CONFLICT, "relay_offline"));
    }
    let token = crate::config::random_token().chars().filter(|c| c.is_ascii_alphanumeric()).take(40).collect::<String>();
    RELAY_PREVIEWS.lock().unwrap().insert(token.clone(), RelayPreview { port, last_used: Instant::now() });
    let http = crate::relay_client::ws_base(&relay).replacen("wss://", "https://", 1).replacen("ws://", "http://", 1);
    let url = format!("{http}/p/{}-{token}/", crate::ht1::host_id(&host_pub));
    tracing::info!("relay preview for :{port} issued to {} (not end-to-end encrypted)", me.name);
    Ok(Json(json!({ "port": port, "url": url, "via": "relay" })))
}

/// Expose a localhost dev server to the phone that asked, on its LAN path only. A raw TCP splice
/// (so websockets/HMR work) on an ephemeral port that accepts connections only from the address
/// of that device's tunnel, and closes after an hour unused. Over the relay this is refused:
/// the relay must never see plaintext.
async fn create_forward(State(state): State<AppState>, Extension(me): Extension<Device>, Json(req): Json<ForwardReq>) -> ApiResult<Json<Value>> {
    require_full(&me)?;
    if req.via.as_deref() == Some("relay") {
        return relay_preview(&state, &me, req.port);
    }
    let Some(peer) = PEERS.lock().unwrap().get(&me.id).copied() else {
        return Err(err(StatusCode::CONFLICT, "needs_lan"));
    };
    if let Some(f) = FORWARDS.lock().unwrap().get(&req.port) {
        f.allowed.lock().unwrap().insert(peer);
        *f.last_used.lock().unwrap() = Instant::now();
        return Ok(Json(json!({ "port": req.port, "listen_port": f.listen_port })));
    }
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let listen_port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    let allowed = Arc::new(Mutex::new(HashSet::from([peer])));
    let last_used = Arc::new(Mutex::new(Instant::now()));
    let (a, l, target) = (allowed.clone(), last_used.clone(), req.port);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut inbound, from)) = listener.accept().await else { break };
            if !a.lock().unwrap().contains(&from.ip()) {
                tracing::warn!("preview forward :{target} refused {from}");
                continue;
            }
            *l.lock().unwrap() = Instant::now();
            tokio::spawn(async move {
                if let Ok(mut out) = tokio::net::TcpStream::connect(("127.0.0.1", target)).await {
                    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut out).await;
                }
            });
        }
    });
    FORWARDS.lock().unwrap().insert(req.port, Forward { listen_port, allowed, last_used, task });
    tracing::info!("preview forward :{} → :{listen_port} for {}", req.port, me.name);
    Ok(Json(json!({ "port": req.port, "listen_port": listen_port })))
}

/* ---------------- git (S19) & worktrees (S9) ---------------- */

#[derive(Deserialize)]
struct PathQuery {
    path: String,
}

async fn git_status(Query(q): Query<PathQuery>) -> ApiResult<Json<Value>> {
    let dir = expand_home(&q.path);
    let root = sh_ok(&dir, "git", &["rev-parse", "--show-toplevel"]).await?.trim().to_string();
    let status = sh_ok(&root, "git", &["status", "--porcelain=v1", "-b"]).await?;
    let mut branch = String::new();
    let (mut ahead, mut behind, mut upstream) = (0u32, 0u32, None::<String>);
    let mut files = vec![];
    for line in status.lines() {
        if let Some(b) = line.strip_prefix("## ") {
            let (head, rest) = b.split_once(' ').unwrap_or((b, ""));
            let (name, up) = head.split_once("...").map(|(a, b)| (a, Some(b))).unwrap_or((head, None));
            branch = name.trim_start_matches("No commits yet on ").to_string();
            upstream = up.map(str::to_string);
            for part in rest.trim_matches(|c| c == '[' || c == ']').split(", ") {
                if let Some(n) = part.strip_prefix("ahead ") {
                    ahead = n.parse().unwrap_or(0);
                }
                if let Some(n) = part.strip_prefix("behind ") {
                    behind = n.parse().unwrap_or(0);
                }
            }
        } else if line.len() > 3 {
            let (xy, path) = line.split_at(3);
            files.push(json!({ "x": &xy[0..1], "y": &xy[1..2], "path": path.split(" -> ").last().unwrap_or(path) }));
        }
    }
    // +/− per file (staged and unstaged against HEAD), for the commit sheet.
    let numstat = sh(&root, "git", &["diff", "HEAD", "--numstat"]).await.map(|r| r.1).unwrap_or_default();
    let mut counts: HashMap<String, (String, String)> = HashMap::new();
    for l in numstat.lines() {
        let c: Vec<&str> = l.split('\t').collect();
        if c.len() == 3 {
            counts.insert(c[2].to_string(), (c[0].to_string(), c[1].to_string()));
        }
    }
    for f in files.iter_mut() {
        if let Some((a, d)) = counts.get(f["path"].as_str().unwrap_or("")) {
            f["added"] = json!(a);
            f["deleted"] = json!(d);
        }
    }
    let remote = sh(&root, "git", &["remote", "get-url", "origin"]).await.ok().filter(|r| r.0).map(|r| r.1.trim().to_string());
    let gh = sh(&root, "gh", &["--version"]).await.map(|r| r.0).unwrap_or(false);
    Ok(Json(json!({ "root": root, "branch": branch, "upstream": upstream, "ahead": ahead, "behind": behind, "files": files, "remote": remote, "gh": gh })))
}

async fn git_log(Query(q): Query<PathQuery>) -> ApiResult<Json<Value>> {
    let out = sh_ok(&expand_home(&q.path), "git", &["log", "-n", "15", "--pretty=format:%h%x09%an%x09%at%x09%s"]).await.unwrap_or_default();
    let commits: Vec<Value> = out
        .lines()
        .filter_map(|l| {
            let c: Vec<&str> = l.splitn(4, '\t').collect();
            (c.len() == 4).then(|| json!({ "sha": c[0], "author": c[1], "time": c[2].parse::<u64>().unwrap_or(0) * 1000, "subject": c[3] }))
        })
        .collect();
    Ok(Json(json!({ "commits": commits })))
}

#[derive(Deserialize)]
struct CommitReq {
    path: String,
    message: String,
    files: Option<Vec<String>>,
}

async fn git_commit(Extension(me): Extension<Device>, Json(req): Json<CommitReq>) -> ApiResult<Json<Value>> {
    require_full(&me)?;
    if req.message.trim().is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "empty commit message"));
    }
    let root = sh_ok(&expand_home(&req.path), "git", &["rev-parse", "--show-toplevel"]).await?.trim().to_string();
    match &req.files {
        Some(files) if !files.is_empty() => {
            let mut args = vec!["add", "--"];
            args.extend(files.iter().map(String::as_str));
            sh_ok(&root, "git", &args).await?;
        }
        _ => {
            sh_ok(&root, "git", &["add", "-A"]).await?;
        }
    }
    sh_ok(&root, "git", &["commit", "-m", req.message.trim()]).await?;
    let sha = sh_ok(&root, "git", &["rev-parse", "--short", "HEAD"]).await?.trim().to_string();
    tracing::info!("commit {sha} in {root} from {}", me.name);
    Ok(Json(json!({ "sha": sha })))
}

#[derive(Deserialize)]
struct PushReq {
    path: String,
}

async fn git_push(Extension(me): Extension<Device>, Json(req): Json<PushReq>) -> ApiResult<Json<Value>> {
    require_full(&me)?;
    let dir = expand_home(&req.path);
    let (ok, out, e) = sh(&dir, "git", &["push", "-u", "origin", "HEAD"]).await?;
    if !ok {
        return Err(err(StatusCode::UNPROCESSABLE_ENTITY, e.trim()));
    }
    Ok(Json(json!({ "output": format!("{out}{e}").trim() })))
}

#[derive(Deserialize)]
struct PrReq {
    path: String,
    title: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    draft: bool,
}

async fn git_pr(Extension(me): Extension<Device>, Json(req): Json<PrReq>) -> ApiResult<Json<Value>> {
    require_full(&me)?;
    let dir = expand_home(&req.path);
    let mut args = vec!["pr", "create", "--title", req.title.as_str(), "--body", req.body.as_str()];
    if req.draft {
        args.push("--draft");
    }
    let out = sh_ok(&dir, "gh", &args).await?;
    let url = out.lines().rev().find(|l| l.starts_with("http")).unwrap_or("").to_string();
    Ok(Json(json!({ "url": url, "output": out.trim() })))
}

fn slug(s: &str) -> String {
    let words: Vec<String> = s
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .take(5)
        .map(|w| w.to_lowercase())
        .collect();
    let base = words.join("-");
    if base.is_empty() { format!("task-{}", now_ms() / 1000 % 100000) } else { base.chars().take(40).collect() }
}

/// `git worktree add` a new branch next to the repo, keeping the same subdirectory.
pub async fn new_worktree(cwd: &str, branch: Option<&str>, prompt: Option<&str>) -> ApiResult<String> {
    let root = sh_ok(cwd, "git", &["rev-parse", "--show-toplevel"]).await.map_err(|_| err(StatusCode::BAD_REQUEST, "worktree needs a git repository"))?;
    let root = PathBuf::from(root.trim());
    let rel = std::path::Path::new(cwd).canonicalize().ok().and_then(|c| c.strip_prefix(&root).ok().map(|p| p.to_path_buf())).unwrap_or_default();
    let name = branch.map(str::to_string).filter(|b| !b.trim().is_empty()).unwrap_or_else(|| format!("conn/{}", slug(prompt.unwrap_or(""))));
    let repo = root.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or("repo".into());
    let parent = root.parent().unwrap_or(&root).join(".conn-worktrees");
    let mut dir = parent.join(format!("{repo}-{}", slug(&name)));
    let mut n = 2;
    while dir.exists() {
        dir = parent.join(format!("{repo}-{}-{n}", slug(&name)));
        n += 1;
    }
    let _ = std::fs::create_dir_all(&parent);
    let d = dir.display().to_string();
    let root_s = root.display().to_string();
    if sh_ok(&root_s, "git", &["worktree", "add", "-b", &name, &d]).await.is_err() {
        // Branch exists already: check it out instead of creating it.
        sh_ok(&root_s, "git", &["worktree", "add", &d, &name]).await?;
    }
    tracing::info!("worktree {d} on {name}");
    let out = if rel.as_os_str().is_empty() { dir } else { dir.join(rel) };
    Ok(out.display().to_string())
}

/// Repos the agents are working in, with their worktrees (S2 "Workspaces").
async fn workspaces(State(state): State<AppState>) -> Json<Value> {
    let home = dirs::home_dir().unwrap_or_default().display().to_string();
    let cwds: HashSet<String> = {
        let inner = state.inner.lock().unwrap();
        inner.sessions.values().map(|s| s.info().cwd).chain(inner.agents.values().map(|a| a.cwd.clone())).map(|c| c.replacen('~', &home, 1)).collect()
    };
    let mut roots = HashSet::new();
    for c in cwds {
        if let Ok((true, root, _)) = sh(&c, "git", &["rev-parse", "--path-format=absolute", "--git-common-dir"]).await {
            if let Some(r) = std::path::Path::new(root.trim()).parent() {
                roots.insert(r.display().to_string());
            }
        }
    }
    let mut out = vec![];
    for root in roots {
        let list = sh(&root, "git", &["worktree", "list", "--porcelain"]).await.map(|r| r.1).unwrap_or_default();
        let mut trees = vec![];
        let mut cur = json!({});
        for line in list.lines().chain(std::iter::once("")) {
            if let Some(p) = line.strip_prefix("worktree ") {
                cur = json!({ "path": p.replacen(&home, "~", 1) });
            } else if let Some(b) = line.strip_prefix("branch ") {
                cur["branch"] = json!(b.trim_start_matches("refs/heads/"));
            } else if line.is_empty() && cur.get("path").is_some() {
                trees.push(std::mem::replace(&mut cur, json!({})));
            }
        }
        for t in trees.iter_mut() {
            let p = t["path"].as_str().unwrap_or("").replacen('~', &home, 1);
            let n = sh(&p, "git", &["status", "--porcelain"]).await.map(|r| r.1.lines().count()).unwrap_or(0);
            t["changed"] = json!(n);
        }
        out.push(json!({ "repo": root.replacen(&home, "~", 1), "worktrees": trees }));
    }
    Json(json!({ "workspaces": out }))
}

/* ---------------- files (S10) ---------------- */

const MAX_EDIT: u64 = 2 << 20;

#[derive(Deserialize)]
struct ReadQuery {
    path: String,
    /// The sha the phone already has: answer `{unchanged:true}` instead of the content if it still matches.
    since: Option<String>,
}

async fn read_file(Query(q): Query<ReadQuery>) -> ApiResult<Json<Value>> {
    let path = expand_home(&q.path);
    let meta = tokio::fs::metadata(&path).await.map_err(|e| err(StatusCode::NOT_FOUND, &e.to_string()))?;
    if meta.is_dir() {
        return Err(err(StatusCode::BAD_REQUEST, "is a directory"));
    }
    if meta.len() > MAX_EDIT {
        return Err(err(StatusCode::PAYLOAD_TOO_LARGE, "file is over 2 MB"));
    }
    let bytes = tokio::fs::read(&path).await.map_err(|e| err(StatusCode::FORBIDDEN, &e.to_string()))?;
    let Ok(text) = String::from_utf8(bytes) else {
        return Err(err(StatusCode::UNSUPPORTED_MEDIA_TYPE, "binary file"));
    };
    let mtime = meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_millis() as u64);
    let sha = crate::config::sha256_hex(&text);
    if q.since.as_deref() == Some(sha.as_str()) {
        return Ok(Json(json!({ "path": path, "unchanged": true, "sha": sha })));
    }
    Ok(Json(json!({ "path": path, "content": text, "sha": sha, "size": meta.len(), "mtime": mtime })))
}

#[derive(Deserialize)]
struct WriteReq {
    path: String,
    content: String,
    /// sha of the version the edit started from; a mismatch means the agent or someone else changed it.
    base_sha: Option<String>,
}

async fn write_file(Extension(me): Extension<Device>, Json(req): Json<WriteReq>) -> ApiResult<Json<Value>> {
    require_full(&me)?;
    let path = expand_home(&req.path);
    if let Some(base) = &req.base_sha {
        let current = tokio::fs::read_to_string(&path).await.map(|t| crate::config::sha256_hex(&t)).unwrap_or_default();
        if &current != base {
            return Err((StatusCode::CONFLICT, Json(json!({ "error": "changed_on_host", "sha": current }))));
        }
    }
    let tmp = format!("{path}.conn-tmp");
    tokio::fs::write(&tmp, req.content.as_bytes()).await.map_err(|e| err(StatusCode::FORBIDDEN, &e.to_string()))?;
    if let Ok(meta) = tokio::fs::metadata(&path).await {
        let _ = tokio::fs::set_permissions(&tmp, meta.permissions()).await;
    }
    tokio::fs::rename(&tmp, &path).await.map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    tracing::info!("{} saved {path}", me.name);
    Ok(Json(json!({ "sha": crate::config::sha256_hex(&req.content) })))
}

/* ---------------- wake & keep-awake (S12) ---------------- */

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<u8> = s.split([':', '-']).filter_map(|p| u8::from_str_radix(p, 16).ok()).collect();
    (parts.len() == 6).then(|| [parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]])
}

/// This machine's MAC addresses, so phones can ask another host on the LAN to wake it.
pub fn own_macs() -> Vec<String> {
    let mut out = vec![];
    if let Ok(rd) = std::fs::read_dir("/sys/class/net") {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name == "lo" || name.starts_with("docker") || name.starts_with("veth") || name.starts_with("br-") || name.starts_with("virbr") {
                continue;
            }
            let mac = std::fs::read_to_string(e.path().join("address")).unwrap_or_default().trim().to_string();
            let up = std::fs::read_to_string(e.path().join("operstate")).unwrap_or_default().trim() == "up";
            if parse_mac(&mac).is_some() && mac != "00:00:00:00:00:00" {
                if up { out.insert(0, mac) } else { out.push(mac) }
            }
        }
    }
    out
}

#[derive(Deserialize)]
struct WakeReq {
    mac: String,
}

async fn wake(Extension(me): Extension<Device>, Json(req): Json<WakeReq>) -> ApiResult<Json<Value>> {
    require_full(&me)?;
    let mac = parse_mac(&req.mac).ok_or_else(|| err(StatusCode::BAD_REQUEST, "bad MAC address"))?;
    let mut packet = vec![0xffu8; 6];
    for _ in 0..16 {
        packet.extend_from_slice(&mac);
    }
    let sock = tokio::net::UdpSocket::bind("0.0.0.0:0").await.map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    sock.set_broadcast(true).map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let mut targets = vec!["255.255.255.255".to_string()];
    if let Some(IpAddr::V4(ip)) = crate::host::lan_ip() {
        let o = ip.octets();
        targets.push(format!("{}.{}.{}.255", o[0], o[1], o[2]));
    }
    let mut sent = 0;
    for t in &targets {
        for port in [9u16, 7] {
            if sock.send_to(&packet, (t.as_str(), port)).await.is_ok() {
                sent += 1;
            }
        }
    }
    tracing::info!("magic packet for {} sent by {} ({sent} datagrams)", req.mac, me.name);
    Ok(Json(json!({ "sent": sent })))
}

async fn wake_targets(State(state): State<AppState>) -> Json<Value> {
    let t = state.config.lock().unwrap().wake_targets.clone();
    Json(json!({ "targets": t.iter().map(|w| json!({ "name": w.name, "mac": w.mac })).collect::<Vec<_>>() }))
}

async fn add_wake_target(State(state): State<AppState>, Extension(me): Extension<Device>, Json(t): Json<WakeTarget>) -> ApiResult<StatusCode> {
    require_full(&me)?;
    if parse_mac(&t.mac).is_none() {
        return Err(err(StatusCode::BAD_REQUEST, "bad MAC address"));
    }
    let mut cfg = state.config.lock().unwrap();
    cfg.wake_targets.retain(|w| !w.mac.eq_ignore_ascii_case(&t.mac));
    cfg.wake_targets.push(WakeTarget { name: t.name, mac: t.mac.to_lowercase() });
    cfg.save().map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove_wake_target(State(state): State<AppState>, Extension(me): Extension<Device>, Path(mac): Path<String>) -> ApiResult<StatusCode> {
    require_full(&me)?;
    let mut cfg = state.config.lock().unwrap();
    cfg.wake_targets.retain(|w| !w.mac.eq_ignore_ascii_case(&mac));
    cfg.save().map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    Ok(StatusCode::NO_CONTENT)
}

static INHIBITING: LazyLock<Mutex<bool>> = LazyLock::new(|| Mutex::new(false));

async fn keep_awake_loop(state: AppState) {
    let mut child: Option<tokio::process::Child> = None;
    loop {
        let want = state.config.lock().unwrap().keep_awake && state.inner.lock().unwrap().agents.values().any(|a| matches!(a.status, AgentStatus::Working | AgentStatus::Waiting));
        if want && child.is_none() {
            let spawned = crate::platform::keep_awake_command().kill_on_drop(true).spawn();
            match spawned {
                Ok(c) => {
                    tracing::info!("keeping the machine awake while agents run");
                    child = Some(c);
                }
                Err(e) => tracing::warn!("keep-awake unavailable: {e}"),
            }
        } else if !want && child.is_some() {
            if let Some(mut c) = child.take() {
                let _ = c.kill().await;
            }
            tracing::info!("agents idle: machine may sleep again");
        }
        if let Some(c) = child.as_mut() {
            if let Ok(Some(_)) = c.try_wait() {
                child = None;
            }
        }
        *INHIBITING.lock().unwrap() = child.is_some();
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

async fn get_settings(State(state): State<AppState>) -> Json<Value> {
    let cfg = state.config.lock().unwrap().clone();
    let pubkey = cfg.host_pub();
    Json(json!({
        "host_id": crate::ht1::host_id(&pubkey),
        "host_key": crate::ht1::hex(&pubkey),
        "relay": cfg.relay,
        "relay_status": state.relay_status.lock().unwrap().clone(),
        "keep_awake": cfg.keep_awake,
        "push_detail": cfg.push_detail,
        "inhibiting": *INHIBITING.lock().unwrap(),
        "macs": own_macs(),
        "lan_http": state.lan_http,
        "global_hooks": crate::claude::global_hooks_installed(state.port),
        "port": state.port,
    }))
}

#[derive(Deserialize)]
struct SettingsReq {
    keep_awake: Option<bool>,
    push_detail: Option<bool>,
}

async fn set_settings(State(state): State<AppState>, Extension(me): Extension<Device>, Json(req): Json<SettingsReq>) -> ApiResult<Json<Value>> {
    require_full(&me)?;
    {
        let mut cfg = state.config.lock().unwrap();
        if let Some(k) = req.keep_awake {
            cfg.keep_awake = k;
        }
        if let Some(d) = req.push_detail {
            cfg.push_detail = d;
        }
        cfg.save().map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    }
    Ok(get_settings(State(state)).await)
}

/* ---------------- usage (S13) ---------------- */

/// "2026-12-06T03:34:15.535Z" → epoch ms (UTC only; Claude writes Z timestamps).
fn parse_ts(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() < 19 {
        return None;
    }
    let n = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y, m, d, hh, mm, ss) = (n(0..4)?, n(5..7)?, n(8..10)?, n(11..13)?, n(14..16)?, n(17..19)?);
    let ms = if b.get(19) == Some(&b'.') { s[20..].trim_end_matches('Z').get(0..3).and_then(|x| x.parse::<i64>().ok()).unwrap_or(0) } else { 0 };
    // days_from_civil (Howard Hinnant)
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = if y2 >= 0 { y2 } else { y2 - 399 } / 400;
    let yoe = y2 - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(((days * 86400 + hh * 3600 + mm * 60 + ss) * 1000 + ms) as u64)
}

#[derive(Default, Clone, Copy)]
struct Tok {
    input: u64,
    output: u64,
    cache_write: u64,
    cache_read: u64,
    messages: u64,
}

impl Tok {
    fn add(&mut self, o: &Tok) {
        self.input += o.input;
        self.output += o.output;
        self.cache_write += o.cache_write;
        self.cache_read += o.cache_read;
        self.messages += o.messages;
    }
    fn json(&self) -> Value {
        json!({ "input": self.input, "output": self.output, "cache_write": self.cache_write, "cache_read": self.cache_read, "messages": self.messages })
    }
}

fn claude_usage() -> Value {
    let now = now_ms();
    let week_ago = now.saturating_sub(7 * 86_400_000);
    let mut entries: Vec<(u64, String, Tok)> = vec![];
    let mut seen = HashSet::new();
    let root = dirs::home_dir().unwrap_or_default().join(".claude/projects");
    let mut files = vec![];
    if let Ok(projects) = std::fs::read_dir(&root) {
        for p in projects.flatten() {
            if let Ok(rd) = std::fs::read_dir(p.path()) {
                for f in rd.flatten() {
                    let path = f.path();
                    let recent = f.metadata().ok().and_then(|m| m.modified().ok()).and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).is_some_and(|d| d.as_millis() as u64 >= week_ago);
                    if recent && path.extension().is_some_and(|e| e == "jsonl") {
                        files.push(path);
                    }
                }
            }
        }
    }
    for f in files {
        let Ok(text) = std::fs::read_to_string(&f) else { continue };
        for line in text.lines() {
            if !line.contains("\"usage\"") {
                continue;
            }
            let Ok(v) = serde_json::from_str::<Value>(line) else { continue };
            let Some(u) = v.pointer("/message/usage") else { continue };
            let Some(ts) = v.get("timestamp").and_then(Value::as_str).and_then(parse_ts) else { continue };
            if ts < week_ago {
                continue;
            }
            // One API message is logged once per content block: count it once.
            let key = format!("{}:{}", v.pointer("/message/id").and_then(Value::as_str).unwrap_or(""), v.get("requestId").and_then(Value::as_str).unwrap_or(""));
            if key != ":" && !seen.insert(key) {
                continue;
            }
            let g = |k: &str| u.get(k).and_then(Value::as_u64).unwrap_or(0);
            let model = v.pointer("/message/model").and_then(Value::as_str).unwrap_or("unknown").to_string();
            if model == "<synthetic>" {
                continue;
            }
            entries.push((ts, model, Tok { input: g("input_tokens"), output: g("output_tokens"), cache_write: g("cache_creation_input_tokens"), cache_read: g("cache_read_input_tokens"), messages: 1 }));
        }
    }
    entries.sort_by_key(|e| e.0);
    // Claude's limits run in 5-hour blocks that start at the first message after a gap,
    // rounded down to the hour. This is an estimate from local logs, not Anthropic's counter.
    let mut block_start: Option<u64> = None;
    for (ts, _, _) in &entries {
        match block_start {
            Some(s) if *ts < s + 5 * 3_600_000 => {}
            _ => block_start = Some(ts - ts % 3_600_000),
        }
    }
    let active_block = block_start.filter(|s| now < s + 5 * 3_600_000);
    let day_start = now - now % 86_400_000;
    let (mut block, mut today, mut week) = (Tok::default(), Tok::default(), Tok::default());
    let mut by_model: HashMap<String, Tok> = HashMap::new();
    let mut daily: HashMap<u64, Tok> = HashMap::new();
    for (ts, model, t) in &entries {
        week.add(t);
        by_model.entry(model.clone()).or_default().add(t);
        daily.entry(ts / 86_400_000).or_default().add(t);
        if *ts >= day_start {
            today.add(t);
        }
        if active_block.is_some_and(|s| *ts >= s) {
            block.add(t);
        }
    }
    let mut models: Vec<(String, Tok)> = by_model.into_iter().collect();
    models.sort_by_key(|(_, t)| std::cmp::Reverse(t.output + t.input));
    let mut days: Vec<(u64, Tok)> = daily.into_iter().collect();
    days.sort_by_key(|d| d.0);
    json!({
        "provider": "claude",
        "block": block.json(),
        "block_resets_at": active_block.map(|s| s + 5 * 3_600_000),
        "today": today.json(),
        "week": week.json(),
        "models": models.iter().map(|(m, t)| json!({ "model": m, "tokens": t.json() })).collect::<Vec<_>>(),
        "daily": days.iter().map(|(d, t)| json!({ "day": d * 86_400_000, "tokens": t.json() })).collect::<Vec<_>>(),
    })
}

async fn usage() -> Json<Value> {
    let claude = tokio::task::spawn_blocking(claude_usage).await.unwrap_or(Value::Null);
    Json(json!({ "providers": [claude], "note": "Read from local agent logs on this host. Credentials never leave it." }))
}

/* ---------------- activity: subagents & background shells (S11, S33) ---------------- */

fn transcript_of(state: &AppState, id: &str) -> ApiResult<String> {
    state
        .inner
        .lock()
        .unwrap()
        .agents
        .get(id)
        .and_then(|a| a.transcript_path.clone())
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "no transcript for this agent"))
}

async fn activity(State(state): State<AppState>, Path(id): Path<String>) -> ApiResult<Json<Value>> {
    let path = transcript_of(&state, &id)?;
    let text = tokio::fs::read_to_string(&path).await.unwrap_or_default();
    let mut items: Vec<Value> = vec![];
    let mut index: HashMap<String, usize> = HashMap::new();
    for line in text.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line) else { continue };
        let ts = v.get("timestamp").and_then(Value::as_str).and_then(parse_ts);
        let Some(content) = v.pointer("/message/content").and_then(Value::as_array) else { continue };
        for c in content {
            match c.get("type").and_then(Value::as_str) {
                Some("tool_use") => {
                    let name = c.get("name").and_then(Value::as_str).unwrap_or("");
                    let input = c.get("input").cloned().unwrap_or(Value::Null);
                    let tid = c.get("id").and_then(Value::as_str).unwrap_or("").to_string();
                    let item = match name {
                        "Task" | "Agent" => json!({
                            "kind": "subagent", "id": tid, "status": "running", "started_at": ts,
                            "title": input.get("description").and_then(Value::as_str).unwrap_or("Subagent"),
                            "agent_type": input.get("subagent_type"), "prompt": input.get("prompt"),
                        }),
                        "Bash" if input.get("run_in_background").and_then(Value::as_bool) == Some(true) => json!({
                            "kind": "shell", "id": tid, "status": "running", "started_at": ts,
                            "title": input.get("description").and_then(Value::as_str).unwrap_or("Background shell"),
                            "command": input.get("command"),
                        }),
                        _ => continue,
                    };
                    index.insert(tid, items.len());
                    items.push(item);
                }
                Some("tool_result") => {
                    let tid = c.get("tool_use_id").and_then(Value::as_str).unwrap_or("");
                    if let Some(&i) = index.get(tid) {
                        let result = match c.get("content") {
                            Some(Value::String(s)) => s.clone(),
                            Some(Value::Array(a)) => a.iter().filter_map(|x| x.get("text").and_then(Value::as_str)).collect::<Vec<_>>().join("\n"),
                            _ => String::new(),
                        };
                        let it = &mut items[i];
                        let is_shell = it["kind"] == "shell";
                        // A background Bash returns at once with a shell id; it's still running.
                        if !is_shell {
                            it["status"] = json!(if c.get("is_error").and_then(Value::as_bool) == Some(true) { "failed" } else { "done" });
                            it["ended_at"] = json!(ts);
                        }
                        it["result"] = json!(result.chars().take(1200).collect::<String>());
                    }
                }
                _ => {}
            }
        }
    }
    // Subagent transcripts (newer Claude Code writes them next to the session transcript).
    let sub_dir = PathBuf::from(path.trim_end_matches(".jsonl")).join("subagents");
    let mut files = vec![];
    if let Ok(mut rd) = tokio::fs::read_dir(&sub_dir).await {
        while let Ok(Some(e)) = rd.next_entry().await {
            let name = e.file_name().to_string_lossy().to_string();
            if name.ends_with(".jsonl") {
                let m = e.metadata().await.ok().and_then(|m| m.modified().ok()).and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_millis() as u64);
                files.push(json!({ "file": name, "mtime": m }));
            }
        }
    }
    items.reverse();
    Ok(Json(json!({ "items": items, "subagent_files": files })))
}

async fn subagent_transcript(State(state): State<AppState>, Path((id, file)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    if file.contains('/') || file.contains("..") || !file.ends_with(".jsonl") {
        return Err(err(StatusCode::BAD_REQUEST, "bad file"));
    }
    let path = transcript_of(&state, &id)?;
    let p = PathBuf::from(path.trim_end_matches(".jsonl")).join("subagents").join(&file);
    let text = tokio::fs::read_to_string(&p).await.map_err(|e| err(StatusCode::NOT_FOUND, &e.to_string()))?;
    let events: Vec<_> = text.lines().flat_map(crate::claude::parse_line).collect();
    Ok(Json(json!({ "events": events })))
}

/* ---------------- hook-less CLI agents (Codex, OpenCode) ---------------- */

/// Codex and OpenCode run in a connd PTY like Claude, but without hooks: status comes from
/// terminal activity (output in the last few seconds = working), prompts are typed into the PTY.
pub fn track_cli_agent(state: &AppState, session: &Arc<PtySession>, cwd: &str) {
    let info = session.info();
    let id = format!("{}-{}", info.kind, info.id);
    let branch = std::process::Command::new("git").args(["-C", cwd, "branch", "--show-current"]).output().ok().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).filter(|b| !b.is_empty());
    let home = dirs::home_dir().unwrap_or_default().display().to_string();
    state.upsert_agent(AgentInfo {
        id: id.clone(),
        kind: info.kind.clone(),
        cwd: cwd.replacen(&home, "~", 1),
        branch,
        status: AgentStatus::Working,
        detail: "starting".into(),
        transcript_path: None,
        session_id: Some(info.id.clone()),
        started_at: now_ms(),
        updated_at: now_ms(),
    });
    session.info.lock().unwrap().agent_id = Some(id.clone());
    state.emit(Event::Session { session: session.info() });
    let mut rx = session.output.subscribe();
    let st = state.clone();
    tokio::spawn(async move {
        let mut working = true;
        loop {
            match tokio::time::timeout(Duration::from_secs(4), rx.recv()).await {
                Ok(Ok(Some(_))) | Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {
                    if !working && !crate::opencode::is_bridged(&id) {
                        working = true;
                        st.update_agent(&id, |a| {
                            a.status = AgentStatus::Working;
                            a.detail = "working".into();
                        });
                    }
                }
                Ok(Ok(None)) | Ok(Err(_)) => {
                    st.update_agent(&id, |a| {
                        a.status = AgentStatus::Ended;
                        a.detail = "exited".into();
                    });
                    break;
                }
                Err(_) => {
                    if working && !crate::opencode::is_bridged(&id) {
                        working = false;
                        st.update_agent(&id, |a| {
                            a.status = AgentStatus::Idle;
                            a.detail = "quiet · check the terminal".into();
                        });
                    }
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps() {
        assert_eq!(parse_ts("1970-01-01T00:00:00.000Z"), Some(0));
        assert_eq!(parse_ts("2026-12-06T03:34:15.535Z"), Some(1796528055535));
    }

    #[test]
    fn titles_and_macs() {
        assert_eq!(html_title("<html><head><TITLE> Storefront </TITLE>").as_deref(), Some("Storefront"));
        assert_eq!(parse_mac("aa:BB:cc:01:02:03"), Some([0xaa, 0xbb, 0xcc, 1, 2, 3]));
        assert_eq!(parse_mac("nope"), None);
        assert_eq!(slug("Add proration when users upgrade mid-cycle"), "add-proration-when-users-upgrade");
    }
}

/* ---------------- Claude's folder-trust prompt → phone card ---------------- */

fn strip_ansi(b: &[u8]) -> String {
    let s = String::from_utf8_lossy(b);
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\x1b' {
            if it.peek() == Some(&'[') {
                it.next();
                for d in it.by_ref() {
                    if d.is_ascii_alphabetic() || d == '~' {
                        break;
                    }
                }
            } else {
                it.next();
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// A new folder makes Claude Code ask "do you trust this folder?" before any hook runs. A phone
/// can't see that without opening the terminal, and typing "2" answers "No". Watch the first
/// minute of output and raise it as an approval; answering types the right keys.
pub fn watch_trust_prompt(state: &AppState, session: &Arc<PtySession>, cwd: &str) {
    use crate::state::{ApprovalInfo, ApprovalStatus, Pending, Risk};
    let mut rx = session.output.subscribe();
    let (st, sess, cwd) = (state.clone(), session.clone(), cwd.to_string());
    tokio::spawn(async move {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        let mut seen = String::new();
        loop {
            let chunk = match tokio::time::timeout_at(deadline, rx.recv()).await {
                Ok(Ok(Some(c))) => c,
                Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => continue,
                _ => return,
            };
            seen.push_str(&strip_ansi(&chunk));
            // Ink positions words with cursor moves, not spaces: match with all whitespace removed.
            let compact: String = seen.chars().filter(|c| !c.is_whitespace()).collect();
            let Some(yes) = compact.find("Yes,Itrustthisfolder").or_else(|| compact.find("Yes,proceed")) else {
                if seen.len() > 64_000 {
                    return;
                }
                continue;
            };
            if !compact.contains("trust") {
                continue;
            }
            // Which option is highlighted first decides the keys for "yes".
            let no_first = compact.find("No,exit").is_some_and(|n| n < yes);
            let id = uuid::Uuid::new_v4().simple().to_string();
            let sid = sess.info().id.clone();
            let approval = ApprovalInfo {
                id: id.clone(),
                agent_id: format!("session-{sid}"),
                agent_kind: "claude".into(),
                cwd: cwd.clone(),
                branch: None,
                tool_name: "TrustFolder".into(),
                tool_input: json!({ "path": cwd }),
                summary: cwd.clone(),
                description: Some("Claude Code asks whether you trust this folder before it starts. It can read, edit and run files here.".into()),
                risk: Risk::Write,
                status: ApprovalStatus::Pending,
                created_at: now_ms(),
                resolved_at: None,
                resolved_by: None,
                can_always: false,
            };
            let (tx, drx) = tokio::sync::oneshot::channel();
            {
                let mut inner = st.inner.lock().unwrap();
                inner.approvals.insert(id.clone(), approval.clone());
                inner.pending.insert(id.clone(), Pending { tx });
            }
            st.emit(Event::Approval { approval });
            // Answered on the host keyboard instead? Then output moves on; resolve it as such.
            let st2 = st.clone();
            let id2 = id.clone();
            let mut rx2 = sess.output.subscribe();
            let watcher = tokio::spawn(async move {
                let mut buf = String::new();
                while let Ok(Some(c)) = rx2.recv().await {
                    buf.push_str(&strip_ansi(&c));
                    let b: String = buf.chars().filter(|c| !c.is_whitespace()).collect();
                    if b.contains("didn'tstart") || b.contains("?forshortcuts") || b.contains("Welcome") {
                        if st2.inner.lock().unwrap().pending.remove(&id2).is_some() {
                            st2.set_approval_status(&id2, ApprovalStatus::ResolvedElsewhere, None);
                        }
                        return;
                    }
                }
            });
            if let Ok(d) = drx.await {
                watcher.abort();
                let keys: &[u8] = match d {
                    crate::state::Decision::Allow { .. } => {
                        if no_first { b"\x1b[B" } else { b"" }
                    }
                    crate::state::Decision::Deny { .. } => {
                        if no_first { b"" } else { b"\x1b[B" }
                    }
                };
                if !keys.is_empty() {
                    let _ = sess.write(keys);
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                let _ = sess.write(b"\r");
            }
            return;
        }
    });
}

/* ---------------- fuzzy file search (F9 step 1) ---------------- */

const SKIP_DIRS: &[&str] = &[".git", "node_modules", "target", "dist", "build", ".next", ".expo", "__pycache__", ".venv", "venv", ".cache", ".gradle", "Pods"];

/// Subsequence match; higher is better. Rewards consecutive runs, word starts and hits in the
/// file name over the directory part.
pub(crate) fn fuzzy_score(path: &str, q: &str) -> Option<i64> {
    if q.is_empty() {
        return Some(0);
    }
    // Greedy matching would spend letters on the directories; a hit inside the name alone wins.
    let name = path.rsplit('/').next().unwrap_or(path);
    if name.len() != path.len() {
        if let Some(s) = fuzzy_path(name, q) {
            return Some(s + 10_000 - path.len() as i64);
        }
    }
    fuzzy_path(path, q)
}

fn fuzzy_path(path: &str, q: &str) -> Option<i64> {
    let p: Vec<char> = path.to_lowercase().chars().collect();
    let name_start = path.rfind('/').map_or(0, |i| path[..=i].chars().count());
    let mut score = 0i64;
    let mut pi = 0usize;
    let mut prev: Option<usize> = None;
    for qc in q.to_lowercase().chars().filter(|c| !c.is_whitespace()) {
        let found = (pi..p.len()).find(|&i| p[i] == qc)?;
        score += 1;
        if prev.is_some_and(|x| x + 1 == found) {
            score += 5;
        }
        if found == 0 || matches!(p[found - 1], '/' | '_' | '-' | '.') {
            score += 3;
        }
        if found >= name_start {
            score += 2;
        }
        prev = Some(found);
        pi = found + 1;
    }
    Some(score * 10 - p.len() as i64)
}

#[derive(Deserialize)]
struct SearchQ {
    root: String,
    #[serde(default)]
    q: String,
}

async fn search_files(Query(q): Query<SearchQ>) -> ApiResult<Json<Value>> {
    let root = expand_home(&q.root);
    let root_t = root.trim_end_matches('/').to_string();
    let files: Vec<String> = match sh(&root_t, "git", &["ls-files", "-co", "--exclude-standard"]).await {
        Ok((true, out, _)) if !out.is_empty() => out.lines().take(200_000).map(str::to_string).collect(),
        _ => {
            let r = root_t.clone();
            tokio::task::spawn_blocking(move || {
                let mut out = Vec::new();
                let mut stack = vec![(PathBuf::from(&r), 0usize)];
                while let Some((d, depth)) = stack.pop() {
                    let Ok(rd) = std::fs::read_dir(&d) else { continue };
                    for e in rd.flatten() {
                        let name = e.file_name().to_string_lossy().to_string();
                        let Ok(ft) = e.file_type() else { continue };
                        if ft.is_dir() {
                            if depth < 8 && !SKIP_DIRS.contains(&name.as_str()) && !name.starts_with('.') {
                                stack.push((e.path(), depth + 1));
                            }
                        } else if ft.is_file() {
                            if let Ok(rel) = e.path().strip_prefix(&r) {
                                out.push(rel.to_string_lossy().to_string());
                            }
                        }
                        if out.len() >= 50_000 {
                            return out;
                        }
                    }
                }
                out
            })
            .await
            .unwrap_or_default()
        }
    };
    let total = files.len();
    let mut hits: Vec<(i64, String)> = files.into_iter().filter_map(|f| fuzzy_score(&f, &q.q).map(|s| (s, f))).collect();
    hits.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    hits.truncate(50);
    Ok(Json(json!({ "root": root_t, "total": total, "files": hits.into_iter().map(|(_, f)| f).collect::<Vec<_>>() })))
}

#[cfg(test)]
mod search_tests {
    #[test]
    fn fuzzy_prefers_names() {
        let s = |p| super::fuzzy_score(p, "fscr").unwrap_or(i64::MIN);
        assert!(s("app/src/screens/FilesScreens.tsx") > s("docs/f/s/c/r.md"));
        assert!(super::fuzzy_score("abc", "x").is_none());
        let t = |p| super::fuzzy_score(p, "lsprs").unwrap_or(i64::MIN);
        assert!(t("connd/src/lsp.rs") > t("connd/src/pty.rs"));
    }
}
