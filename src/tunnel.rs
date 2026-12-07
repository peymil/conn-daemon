//! HT1 tunnel server (PROTOCOL.md). Transport-agnostic: it reads and writes raw binary frames on
//! channels, so the same code serves direct LAN WebSockets and relay data connections.
//! Requests and streams inside the tunnel are replayed against our own routes on loopback, as the
//! device that owns the tunnel key, so every gateway route works through the tunnel unchanged.

use crate::config::{now_ms, Device};
use crate::ht1;
use crate::state::AppState;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message as TMsg;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

#[derive(Deserialize)]
struct Frame {
    t: String,
    #[serde(default)]
    id: u64,
    #[serde(default)]
    m: Option<String>,
    #[serde(default)]
    p: Option<String>,
    #[serde(default)]
    b: Option<String>,
    #[serde(default)]
    d: Option<String>,
    #[serde(default)]
    x: Option<String>,
}

type Streams = Arc<Mutex<HashMap<u64, mpsc::UnboundedSender<TMsg>>>>;

/// Run one tunnel until either side closes. `rx` yields raw frames from the phone, `tx` sends them.
/// Returns a WebSocket close code for the adapter to send (4403 = hello rejected).
pub async fn run(state: AppState, mut rx: mpsc::Receiver<Vec<u8>>, tx: mpsc::Sender<Vec<u8>>, via: &'static str, peer: Option<std::net::IpAddr>) -> u16 {
    let Some(msg1) = rx.recv().await else { return 1000 };
    let host_secret = state.config.lock().unwrap().host_secret();
    let acc = match ht1::host_accept(&host_secret, &msg1) {
        Ok(a) => a,
        Err(e) => {
            tracing::debug!("tunnel hello rejected ({via}): {e}");
            return 4403;
        }
    };
    // Replay protection: fresh timestamp and an ephemeral key we haven't seen.
    let now = now_ms();
    if acc.ts_ms.abs_diff(now) > 120_000 {
        tracing::warn!("tunnel hello with a stale clock ({via}); check the phone's time");
        return 4408;
    }
    {
        let mut seen = state.seen_hellos.lock().unwrap();
        seen.retain(|_, t| now.saturating_sub(*t) < 600_000);
        if seen.insert(acc.client_eph, now).is_some() {
            tracing::warn!("replayed tunnel hello rejected ({via})");
            return 4403;
        }
    }
    let client_key = acc.client_static;
    let device = current_device(&state, &client_key);
    let welcome = json!({
        "v": 1,
        "paired": device.is_some(),
        "device": device.as_ref().map(|d| d.id.clone()),
        "scope": device.as_ref().map(|d| d.scope),
        "host": state.host.lock().unwrap().name.clone(),
    });
    if tx.send(acc.msg2(welcome.to_string().as_bytes())).await.is_err() {
        return 1000;
    }
    // Push goes only to phones that aren't connected.
    let _live = device.as_ref().map(|d| crate::push::LiveGuard::new(&d.id));
    if let Some(d) = &device {
        // LAN tunnels record the phone's address for preview forwards; a relay tunnel clears it.
        crate::features::note_peer(&d.id, peer);
    }
    tracing::info!(
        "tunnel open via {via} ({})",
        device.as_ref().map(|d| d.name.clone()).unwrap_or_else(|| "unpaired device".into())
    );
    let ht1::Accepted { tx: mut sealer, rx: mut opener, .. } = acc;

    // Single writer owns the sealing half; everything else sends plaintext JSON to it.
    let (out_tx, mut out_rx) = mpsc::channel::<String>(256);
    let writer = {
        let tx = tx.clone();
        tokio::spawn(async move {
            while let Some(pt) = out_rx.recv().await {
                if tx.send(sealer.seal(pt.as_bytes())).await.is_err() {
                    break;
                }
            }
        })
    };

    let streams: Streams = Arc::new(Mutex::new(HashMap::new()));
    let mut revoked = state.revocations.subscribe();
    let mut close_code = 1000u16;
    loop {
        tokio::select! {
            frame = rx.recv() => {
                let Some(ct) = frame else { break };
                let pt = match opener.open(&ct) {
                    Ok(pt) => pt,
                    Err(_) => { tracing::warn!("tunnel frame failed to open ({via}); closing"); break; }
                };
                let Ok(f) = serde_json::from_slice::<Frame>(&pt) else { continue };
                handle(&state, &client_key, f, &out_tx, &streams).await;
            }
            r = revoked.recv() => {
                if let Ok(id) = r {
                    if current_device(&state, &client_key).is_none() {
                        tracing::info!("closing tunnel of revoked device {id}");
                        // Let an in-flight response (e.g. the revoke itself) reach the phone first.
                        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                        close_code = 4401;
                        break;
                    }
                }
            }
        }
    }
    streams.lock().unwrap().clear();
    drop(out_tx);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(1), writer).await;
    close_code
}

/// Looked up on every request so pairing upgrades a tunnel in place and revocation cuts it.
fn current_device(state: &AppState, key: &[u8; 32]) -> Option<Device> {
    state.config.lock().unwrap().device_for_pubkey(key).cloned()
}

async fn handle(state: &AppState, key: &[u8; 32], f: Frame, out: &mpsc::Sender<String>, streams: &Streams) {
    match f.t.as_str() {
        "ping" => {
            let _ = out.send(json!({ "t": "pong" }).to_string()).await;
        }
        "req" => {
            let (state, key, out) = (state.clone(), *key, out.clone());
            tokio::spawn(async move {
                let device = current_device(&state, &key);
                let (s, b) = loopback_req(&state, device.as_ref(), &key, &f).await;
                let _ = out.send(json!({ "t": "res", "id": f.id, "s": s, "b": b }).to_string()).await;
            });
        }
        "open" => {
            let Some(device) = current_device(state, key) else {
                let _ = out.send(json!({ "t": "close", "id": f.id, "code": 4401 }).to_string()).await;
                return;
            };
            let (to_local, from_tunnel) = mpsc::unbounded_channel::<TMsg>();
            streams.lock().unwrap().insert(f.id, to_local);
            let (state, out, streams, id, path) = (state.clone(), out.clone(), streams.clone(), f.id, f.p.unwrap_or_default());
            tokio::spawn(async move {
                let code = pump_stream(&state, &device, &path, id, from_tunnel, &out).await;
                streams.lock().unwrap().remove(&id);
                let _ = out.send(json!({ "t": "close", "id": id, "code": code }).to_string()).await;
            });
        }
        "data" => {
            let msg = if let Some(d) = f.d {
                TMsg::Text(d.into())
            } else if let Some(x) = f.x.and_then(|x| B64.decode(x).ok()) {
                TMsg::Binary(x.into())
            } else {
                return;
            };
            if let Some(s) = streams.lock().unwrap().get(&f.id) {
                let _ = s.send(msg);
            }
        }
        "close" => {
            streams.lock().unwrap().remove(&f.id);
        }
        _ => {}
    }
}

/// Bridge one tunnel stream to a loopback WebSocket route. Returns the close code.
async fn pump_stream(state: &AppState, device: &Device, path: &str, id: u64, mut from_tunnel: mpsc::UnboundedReceiver<TMsg>, out: &mpsc::Sender<String>) -> u16 {
    if !path.starts_with('/') {
        return 4400;
    }
    let Ok(mut req) = format!("ws://127.0.0.1:{}{}", state.port, path).into_client_request() else { return 4400 };
    let h = req.headers_mut();
    h.insert("x-conn-internal", state.internal_secret.parse().unwrap());
    h.insert("x-conn-device", device.id.parse().unwrap());
    let (ws, _) = match tokio_tungstenite::connect_async(req).await {
        Ok(c) => c,
        Err(e) => {
            tracing::debug!("tunnel stream {path} failed: {e}");
            return 4404;
        }
    };
    let (mut sink, mut source) = ws.split();
    loop {
        tokio::select! {
            m = source.next() => {
                let frame: Value = match m {
                    Some(Ok(TMsg::Text(t))) => json!({ "t": "data", "id": id, "d": t.as_str() }),
                    Some(Ok(TMsg::Binary(b))) => json!({ "t": "data", "id": id, "x": B64.encode(&b) }),
                    Some(Ok(TMsg::Close(_))) | None | Some(Err(_)) => return 1000,
                    Some(Ok(_)) => continue,
                };
                if out.send(frame.to_string()).await.is_err() { return 1001; }
            }
            m = from_tunnel.recv() => {
                match m {
                    Some(msg) => { if sink.send(msg).await.is_err() { return 1000; } }
                    None => { let _ = sink.close().await; return 1000; }
                }
            }
        }
    }
}

/// Replay a tunnel request against our own HTTP routes on loopback, as `device`.
async fn loopback_req(state: &AppState, device: Option<&Device>, client_key: &[u8; 32], f: &Frame) -> (u16, String) {
    let method = f.m.clone().unwrap_or_else(|| "GET".into()).to_uppercase();
    let path = f.p.clone().unwrap_or_default();
    if !path.starts_with('/') {
        return (400, json!({ "error": "bad path" }).to_string());
    }
    // An unpaired key may only pair; the code travels inside the tunnel, never past the relay.
    let pairing = method == "POST" && path == "/v1/pair";
    if device.is_none() && !pairing {
        return (401, json!({ "error": "unknown or revoked device" }).to_string());
    }
    let mut rb = reqwest::Client::new()
        .request(method.parse().unwrap_or(reqwest::Method::GET), format!("http://127.0.0.1:{}{}", state.port, path))
        .header("x-conn-internal", &state.internal_secret)
        .header("content-type", "application/json");
    if let Some(d) = device {
        rb = rb.header("x-conn-device", &d.id);
    }
    if pairing {
        rb = rb.header("x-conn-pubkey", ht1::hex(client_key));
    }
    if let Some(b) = &f.b {
        rb = rb.body(b.clone());
    }
    match rb.send().await {
        Ok(r) => {
            let s = r.status().as_u16();
            (s, r.text().await.unwrap_or_default())
        }
        Err(e) => (502, json!({ "error": e.to_string() }).to_string()),
    }
}

/// Adapter: serve a tunnel over an axum WebSocket (direct LAN path).
pub async fn serve_axum(state: AppState, ws: axum::extract::ws::WebSocket, peer: Option<std::net::IpAddr>) {
    use axum::extract::ws::Message;
    let (mut sink, mut source) = ws.split();
    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(256);
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256);
    let reader = tokio::spawn(async move {
        while let Some(Ok(m)) = source.next().await {
            match m {
                Message::Binary(b) => {
                    if in_tx.send(b.to_vec()).await.is_err() {
                        break;
                    }
                }
                Message::Close(_) => break,
                _ => {}
            }
        }
    });
    let (code_tx, code_rx) = tokio::sync::oneshot::channel::<u16>();
    let writer = tokio::spawn(async move {
        while let Some(b) = out_rx.recv().await {
            if sink.send(Message::Binary(b.into())).await.is_err() {
                return;
            }
        }
        let code = code_rx.await.unwrap_or(1000);
        let _ = sink.send(Message::Close(Some(axum::extract::ws::CloseFrame { code, reason: "".into() }))).await;
    });
    let code = run(state, in_rx, out_tx, "lan", peer).await;
    let _ = code_tx.send(code);
    reader.abort();
    let _ = writer.await;
}

/// Adapter: serve a tunnel over a tungstenite client socket (relay data connection).
pub async fn serve_tungstenite<S>(state: AppState, ws: tokio_tungstenite::WebSocketStream<S>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sink, mut source) = ws.split();
    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(256);
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256);
    let reader = tokio::spawn(async move {
        while let Some(Ok(m)) = source.next().await {
            match m {
                TMsg::Binary(b) => {
                    if in_tx.send(b.to_vec()).await.is_err() {
                        break;
                    }
                }
                TMsg::Close(_) => break,
                _ => {}
            }
        }
    });
    let (code_tx, code_rx) = tokio::sync::oneshot::channel::<u16>();
    let writer = tokio::spawn(async move {
        while let Some(b) = out_rx.recv().await {
            if sink.send(TMsg::Binary(b.into())).await.is_err() {
                return;
            }
        }
        let code = code_rx.await.unwrap_or(1000);
        let frame = tokio_tungstenite::tungstenite::protocol::CloseFrame { code: code.into(), reason: "".into() };
        let _ = sink.send(TMsg::Close(Some(frame))).await;
    });
    let code = run(state, in_rx, out_tx, "relay", None).await;
    let _ = code_tx.send(code);
    reader.abort();
    let _ = writer.await;
}
