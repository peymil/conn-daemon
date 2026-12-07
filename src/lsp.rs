//! F9 · Host LSP proxy. The phone's editor never runs a language server; connd starts the one the
//! host already has (rust-analyzer, typescript-language-server, pyright, gopls, clangd…) per
//! project root, keeps it warm while the file is being edited, and answers two small calls:
//! diagnostics for the current buffer and completions at the cursor. Servers idle for 10 minutes
//! are stopped.

use crate::api::{ApiResult, err, expand_home};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::extract::Query;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::{broadcast, oneshot};

pub fn router() -> Router<crate::state::AppState> {
    Router::new()
        .route("/v1/lsp/status", get(status))
        .route("/v1/lsp/diagnostics", post(diagnostics))
        .route("/v1/lsp/complete", post(complete))
}

/* ---------------- languages ---------------- */

struct Lang {
    name: &'static str,
    exts: &'static [&'static str],
    markers: &'static [&'static str],
    /// Candidate commands, first one found wins.
    servers: &'static [&'static [&'static str]],
    install: &'static str,
}

const LANGS: &[Lang] = &[
    Lang { name: "rust", exts: &["rs"], markers: &["Cargo.toml"], servers: &[&["rust-analyzer"]], install: "rustup component add rust-analyzer" },
    Lang {
        name: "typescript",
        exts: &["ts", "tsx", "js", "jsx", "mjs", "cjs", "mts", "cts"],
        markers: &["tsconfig.json", "jsconfig.json", "package.json"],
        servers: &[&["typescript-language-server", "--stdio"], &["vtsls", "--stdio"]],
        install: "npm i -g typescript typescript-language-server",
    },
    Lang {
        name: "python",
        exts: &["py", "pyi"],
        markers: &["pyproject.toml", "setup.py", "setup.cfg", "requirements.txt"],
        servers: &[&["pyright-langserver", "--stdio"], &["basedpyright-langserver", "--stdio"], &["pylsp"]],
        install: "npm i -g pyright   (or: pip install python-lsp-server)",
    },
    Lang { name: "go", exts: &["go"], markers: &["go.mod"], servers: &[&["gopls"]], install: "go install golang.org/x/tools/gopls@latest" },
    Lang {
        name: "c",
        exts: &["c", "h", "cc", "cpp", "cxx", "hpp", "hh"],
        markers: &["compile_commands.json", "CMakeLists.txt", "Makefile"],
        servers: &[&["clangd"]],
        install: "install clangd from your package manager",
    },
];

fn lang_for(path: &str) -> Option<&'static Lang> {
    let ext = Path::new(path).extension()?.to_str()?.to_ascii_lowercase();
    LANGS.iter().find(|l| l.exts.contains(&ext.as_str()))
}

fn language_id(path: &str) -> &'static str {
    match Path::new(path).extension().and_then(|e| e.to_str()).unwrap_or("") {
        "rs" => "rust",
        "ts" | "mts" | "cts" => "typescript",
        "tsx" => "typescriptreact",
        "jsx" => "javascriptreact",
        "js" | "mjs" | "cjs" => "javascript",
        "py" | "pyi" => "python",
        "go" => "go",
        "c" | "h" => "c",
        _ => "cpp",
    }
}

/// Nearest ancestor with one of the language's markers (else a .git dir, else the file's folder).
fn project_root(path: &str, lang: &Lang) -> PathBuf {
    let start = Path::new(path).parent().unwrap_or(Path::new("/")).to_path_buf();
    for markers in [lang.markers, &[".git"][..]] {
        let mut dir = Some(start.as_path());
        while let Some(d) = dir {
            if markers.iter().any(|m| d.join(m).exists()) {
                return d.to_path_buf();
            }
            dir = d.parent();
        }
    }
    start
}

fn find_bin(name: &str, root: &Path) -> Option<PathBuf> {
    crate::platform::which_in(name, &[root.join("node_modules/.bin")])
}

fn resolve_server(lang: &Lang, root: &Path) -> Option<(PathBuf, Vec<String>)> {
    // TypeScript 7 (native) has its own server and no tsserver.js for typescript-language-server.
    if lang.name == "typescript" {
        let pkg = std::fs::read_to_string(root.join("node_modules/typescript/package.json")).unwrap_or_default();
        let major = serde_json::from_str::<Value>(&pkg).ok().and_then(|v| v["version"].as_str()?.split('.').next()?.parse::<u32>().ok());
        let bin_dir = root.join("node_modules/.bin");
        let tsc = crate::platform::which_in("tsc", std::slice::from_ref(&bin_dir)).filter(|p| p.starts_with(&bin_dir));
        if let (true, Some(tsc)) = (major.is_some_and(|m| m >= 7), tsc) {
            return Some((tsc, vec!["--lsp".into(), "--stdio".into()]));
        }
    }
    lang.servers.iter().find_map(|cmd| find_bin(cmd[0], root).map(|bin| (bin, cmd[1..].iter().map(|s| s.to_string()).collect())))
}

fn uri(path: &Path) -> String {
    let mut s = String::from("file://");
    for b in path.to_string_lossy().bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'/' | b'-' | b'_' | b'.' | b'~' => s.push(b as char),
            _ => s.push_str(&format!("%{b:02X}")),
        }
    }
    s
}

/* ---------------- one running server ---------------- */

struct Server {
    name: String,
    stdin: tokio::sync::Mutex<ChildStdin>,
    next_id: AtomicI64,
    pending: Mutex<HashMap<i64, oneshot::Sender<Value>>>,
    /// uri → (bumped on every publish, diagnostics)
    diags: Mutex<HashMap<String, (u64, Value)>>,
    published: broadcast::Sender<String>,
    open: Mutex<HashMap<String, i32>>,
    last_used: Mutex<Instant>,
    started: Instant,
    /// Server answers textDocument/diagnostic (pull), instead of only pushing publishDiagnostics.
    pull: std::sync::atomic::AtomicBool,
    _child: Mutex<Child>,
}

impl Server {
    async fn send(&self, msg: Value) -> anyhow::Result<()> {
        let body = serde_json::to_vec(&msg)?;
        let mut w = self.stdin.lock().await;
        w.write_all(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes()).await?;
        w.write_all(&body).await?;
        w.flush().await?;
        Ok(())
    }

    async fn notify(&self, method: &str, params: Value) -> anyhow::Result<()> {
        self.send(json!({ "jsonrpc": "2.0", "method": method, "params": params })).await
    }

    async fn request(&self, method: &str, params: Value, timeout: Duration) -> anyhow::Result<Value> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().unwrap().insert(id, tx);
        self.send(json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })).await?;
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(v)) => {
                if let Some(e) = v.get("error") {
                    anyhow::bail!("{}", e.get("message").and_then(Value::as_str).unwrap_or("lsp error"));
                }
                Ok(v.get("result").cloned().unwrap_or(Value::Null))
            }
            Ok(Err(_)) => anyhow::bail!("language server exited"),
            Err(_) => {
                self.pending.lock().unwrap().remove(&id);
                anyhow::bail!("language server timed out")
            }
        }
    }

    /// Open the document or replace its whole text.
    async fn sync(&self, path: &str, text: &str) -> anyhow::Result<String> {
        let u = uri(Path::new(path));
        let version = {
            let mut open = self.open.lock().unwrap();
            let v = open.entry(u.clone()).or_insert(0);
            *v += 1;
            *v
        };
        if version == 1 {
            self.notify("textDocument/didOpen", json!({ "textDocument": { "uri": u, "languageId": language_id(path), "version": 1, "text": text } })).await?;
        } else {
            self.notify("textDocument/didChange", json!({ "textDocument": { "uri": u, "version": version }, "contentChanges": [{ "text": text }] })).await?;
        }
        *self.last_used.lock().unwrap() = Instant::now();
        Ok(u)
    }
}

async fn read_loop(server: Arc<Server>, stdout: tokio::process::ChildStdout) {
    let mut r = BufReader::new(stdout);
    let mut publish_n: u64 = 0;
    loop {
        let mut len = 0usize;
        loop {
            let mut line = String::new();
            match r.read_line(&mut line).await {
                Ok(0) | Err(_) => {
                    // Server gone: fail whatever is waiting instead of letting it time out.
                    server.pending.lock().unwrap().clear();
                    return;
                }
                Ok(_) => {}
            }
            let line = line.trim_end();
            if line.is_empty() {
                break;
            }
            if let Some(v) = line.strip_prefix("Content-Length:") {
                len = v.trim().parse().unwrap_or(0);
            }
        }
        let mut body = vec![0u8; len];
        if r.read_exact(&mut body).await.is_err() {
            server.pending.lock().unwrap().clear();
            return;
        }
        let Ok(msg) = serde_json::from_slice::<Value>(&body) else { continue };
        let method = msg.get("method").and_then(Value::as_str);
        match (msg.get("id"), method) {
            // Response to one of ours.
            (Some(id), None) => {
                if let Some(tx) = id.as_i64().and_then(|id| server.pending.lock().unwrap().remove(&id)) {
                    let _ = tx.send(msg);
                }
            }
            // A request from the server: answer with something harmless.
            (Some(id), Some(m)) => {
                let result = match m {
                    "workspace/configuration" => {
                        let n = msg.pointer("/params/items").and_then(Value::as_array).map_or(1, |a| a.len());
                        Value::Array(vec![Value::Null; n])
                    }
                    "workspace/workspaceFolders" => Value::Array(vec![]),
                    _ => Value::Null,
                };
                let _ = server.send(json!({ "jsonrpc": "2.0", "id": id, "result": result })).await;
            }
            (None, Some("textDocument/publishDiagnostics")) => {
                let u = msg.pointer("/params/uri").and_then(Value::as_str).unwrap_or("").to_string();
                let d = msg.pointer("/params/diagnostics").cloned().unwrap_or(json!([]));
                publish_n += 1;
                server.diags.lock().unwrap().insert(u.clone(), (publish_n, d));
                let _ = server.published.send(u);
            }
            _ => {}
        }
    }
}

type Key = (String, &'static str);
static SERVERS: LazyLock<tokio::sync::Mutex<HashMap<Key, Arc<Server>>>> = LazyLock::new(|| {
    // Reaper: stop servers nobody has used for 10 minutes.
    tokio::spawn(async {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            let mut map = SERVERS.lock().await;
            map.retain(|(root, _), s| {
                let keep = s.last_used.lock().unwrap().elapsed() < Duration::from_secs(600);
                if !keep {
                    tracing::info!("lsp: stopping idle {} for {root}", s.name);
                }
                keep
            });
        }
    });
    tokio::sync::Mutex::new(HashMap::new())
});

enum Got {
    Ready(Arc<Server>),
    Missing(&'static Lang),
    /// Found but would not start (e.g. a rustup shim without the component); stderr tail.
    Broken(&'static Lang, String),
    Unsupported,
}

async fn server_for(path: &str) -> anyhow::Result<Got> {
    let Some(lang) = lang_for(path) else { return Ok(Got::Unsupported) };
    let root = project_root(path, lang);
    let key = (root.to_string_lossy().to_string(), lang.name);
    let mut map = SERVERS.lock().await;
    if let Some(s) = map.get(&key) {
        return Ok(Got::Ready(s.clone()));
    }
    let Some((bin, args)) = resolve_server(lang, &root) else { return Ok(Got::Missing(lang)) };
    let name = bin.file_name().unwrap_or_default().to_string_lossy().to_string();
    tracing::info!("lsp: starting {name} for {}", root.display());
    let mut child = Command::new(&bin)
        .args(&args)
        .current_dir(&root)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let stderr_tail = Arc::new(Mutex::new(String::new()));
    if let Some(mut e) = child.stderr.take() {
        let tail = stderr_tail.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok(n) = e.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                let mut t = tail.lock().unwrap();
                t.push_str(&String::from_utf8_lossy(&buf[..n]));
                if t.len() > 2000 {
                    let cut = t.len() - 2000;
                    *t = t[t.char_indices().find(|(i, _)| *i >= cut).map_or(0, |(i, _)| i)..].to_string();
                }
            }
        });
    }
    let server = Arc::new(Server {
        name,
        stdin: tokio::sync::Mutex::new(stdin),
        next_id: AtomicI64::new(1),
        pending: Mutex::new(HashMap::new()),
        diags: Mutex::new(HashMap::new()),
        published: broadcast::channel(64).0,
        open: Mutex::new(HashMap::new()),
        last_used: Mutex::new(Instant::now()),
        started: Instant::now(),
        pull: std::sync::atomic::AtomicBool::new(false),
        _child: Mutex::new(child),
    });
    tokio::spawn(read_loop(server.clone(), stdout));
    let root_uri = uri(&root);
    let init = server
        .request(
            "initialize",
            json!({
                "processId": std::process::id(),
                "rootUri": root_uri,
                "rootPath": root,
                "workspaceFolders": [{ "uri": root_uri, "name": root.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default() }],
                "capabilities": {
                    "textDocument": {
                        "synchronization": { "didSave": true },
                        "publishDiagnostics": { "relatedInformation": false },
                        "diagnostic": { "dynamicRegistration": false },
                        "completion": { "completionItem": { "snippetSupport": false, "documentationFormat": ["plaintext"] } },
                    },
                    "workspace": { "configuration": true, "workspaceFolders": true },
                },
            }),
            Duration::from_secs(30),
        )
        .await;
    if let Ok(caps) = &init {
        server.pull.store(caps.pointer("/capabilities/diagnosticProvider").is_some_and(|v| !v.is_null()), Ordering::Relaxed);
    }
    if let Err(e) = init {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let tail = stderr_tail.lock().unwrap().trim().to_string();
        let last = tail.lines().last().unwrap_or("").to_string();
        return Ok(Got::Broken(lang, if last.is_empty() { e.to_string() } else { last }));
    }
    server.notify("initialized", json!({})).await?;
    map.insert(key, server.clone());
    Ok(Got::Ready(server))
}

/* ---------------- routes ---------------- */

#[derive(Deserialize)]
struct PathQ {
    path: String,
}

async fn status(Query(q): Query<PathQ>) -> Json<Value> {
    let path = expand_home(&q.path);
    let Some(lang) = lang_for(&path) else { return Json(json!({ "supported": false })) };
    let root = project_root(&path, lang);
    let server = resolve_server(lang, &root).map(|(b, _)| b.file_name().unwrap_or_default().to_string_lossy().to_string());
    let running = SERVERS.lock().await.contains_key(&(root.to_string_lossy().to_string(), lang.name));
    Json(json!({ "supported": true, "language": lang.name, "root": root, "server": server, "installed": server.is_some(), "running": running, "install": lang.install }))
}

fn missing(lang: &Lang, why: Option<String>) -> (StatusCode, Json<Value>) {
    (StatusCode::NOT_FOUND, Json(json!({ "error": "lsp_missing", "language": lang.name, "install": lang.install, "detail": why })))
}

#[derive(Deserialize)]
struct DiagReq {
    path: String,
    content: String,
    /// How long to wait for the server's answer, ms (default 6000, max 20000).
    wait_ms: Option<u64>,
}

async fn diagnostics(Json(req): Json<DiagReq>) -> ApiResult<Json<Value>> {
    let path = expand_home(&req.path);
    let server = match server_for(&path).await.map_err(|e| err(StatusCode::BAD_GATEWAY, &e.to_string()))? {
        Got::Ready(s) => s,
        Got::Missing(l) => return Err(missing(l, None)),
        Got::Broken(l, why) => return Err(missing(l, Some(why))),
        Got::Unsupported => return Ok(Json(json!({ "supported": false, "diagnostics": [] }))),
    };
    if server.pull.load(Ordering::Relaxed) {
        let u = server.sync(&path, &req.content).await.map_err(|e| err(StatusCode::BAD_GATEWAY, &e.to_string()))?;
        let wait = Duration::from_millis(req.wait_ms.unwrap_or(6000).clamp(2000, 20_000));
        let res = server.request("textDocument/diagnostic", json!({ "textDocument": { "uri": u } }), wait).await;
        if let Ok(r) = res {
            let items = r.get("items").cloned().unwrap_or(json!([]));
            return Ok(Json(json!({ "supported": true, "server": server.name, "fresh": true, "uptime_s": server.started.elapsed().as_secs(), "diagnostics": shape(&items) })));
        }
    }
    let mut rx = server.published.subscribe();
    let before = server.diags.lock().unwrap().get(&uri(Path::new(&path))).map(|d| d.0).unwrap_or(0);
    let u = server.sync(&path, &req.content).await.map_err(|e| err(StatusCode::BAD_GATEWAY, &e.to_string()))?;
    let wait = Duration::from_millis(req.wait_ms.unwrap_or(6000).min(20_000));
    let deadline = tokio::time::Instant::now() + wait;
    let mut fresh = false;
    while let Ok(Ok(got)) = tokio::time::timeout_at(deadline, rx.recv()).await {
        if got == u {
            fresh = true;
            // Servers often publish twice (syntax, then semantic); take a short extra beat.
            let _ = tokio::time::timeout(Duration::from_millis(400), async { while rx.recv().await.ok().as_deref() != Some(u.as_str()) {} }).await;
            break;
        }
    }
    let (n, raw) = server.diags.lock().unwrap().get(&u).cloned().unwrap_or((0, json!([])));
    let list = shape(&raw);
    Ok(Json(json!({
        "supported": true,
        "server": server.name,
        // Not fresh = the server is still indexing (first open in a big project); ask again later.
        "fresh": fresh || n > before,
        "uptime_s": server.started.elapsed().as_secs(),
        "diagnostics": list,
    })))
}

fn shape(raw: &Value) -> Vec<Value> {
    raw
        .as_array()
        .map(|a| {
            a.iter()
                .map(|d| {
                    json!({
                        "line": d.pointer("/range/start/line"),
                        "character": d.pointer("/range/start/character"),
                        "end_line": d.pointer("/range/end/line"),
                        "end_character": d.pointer("/range/end/character"),
                        "severity": match d.get("severity").and_then(Value::as_i64).unwrap_or(1) { 1 => "error", 2 => "warning", 3 => "info", _ => "hint" },
                        "message": d.get("message"),
                        "source": d.get("source"),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

#[derive(Deserialize)]
struct CompleteReq {
    path: String,
    content: String,
    line: u32,
    character: u32,
}

async fn complete(Json(req): Json<CompleteReq>) -> ApiResult<Json<Value>> {
    let path = expand_home(&req.path);
    let server = match server_for(&path).await.map_err(|e| err(StatusCode::BAD_GATEWAY, &e.to_string()))? {
        Got::Ready(s) => s,
        Got::Missing(l) => return Err(missing(l, None)),
        Got::Broken(l, why) => return Err(missing(l, Some(why))),
        Got::Unsupported => return Ok(Json(json!({ "items": [] }))),
    };
    let u = server.sync(&path, &req.content).await.map_err(|e| err(StatusCode::BAD_GATEWAY, &e.to_string()))?;
    let res = server
        .request("textDocument/completion", json!({ "textDocument": { "uri": u }, "position": { "line": req.line, "character": req.character } }), Duration::from_secs(8))
        .await
        .map_err(|e| err(StatusCode::GATEWAY_TIMEOUT, &e.to_string()))?;
    let items = res.get("items").cloned().unwrap_or(res);
    let mut out: Vec<Value> = items
        .as_array()
        .map(|a| {
            a.iter()
                .map(|i| {
                    let label = i.get("label").and_then(Value::as_str).unwrap_or("").trim().to_string();
                    let insert = i
                        .pointer("/textEdit/newText")
                        .or_else(|| i.get("insertText"))
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .unwrap_or_else(|| label.clone());
                    let sort = i.get("sortText").and_then(Value::as_str).unwrap_or(&label).to_string();
                    json!({ "label": label, "detail": i.get("detail"), "insert": insert, "sort": sort })
                })
                .collect()
        })
        .unwrap_or_default();
    out.sort_by(|a, b| a["sort"].as_str().cmp(&b["sort"].as_str()));
    out.truncate(60);
    Ok(Json(json!({ "server": server.name, "items": out })))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn langs_and_uris() {
        assert_eq!(lang_for("/a/b.tsx").unwrap().name, "typescript");
        assert_eq!(lang_for("/a/b.RS").unwrap().name, "rust");
        assert!(lang_for("/a/b.md").is_none());
        assert_eq!(uri(Path::new("/a b/c.rs")), "file:///a%20b/c.rs");
        assert_eq!(language_id("x.tsx"), "typescriptreact");
    }
}
