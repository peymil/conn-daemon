//! Outbound relay link (PROTOCOL.md "Relay"). connd keeps one control WebSocket to the relay; for
//! each phone that connects, the relay asks us to open a data WebSocket, which we serve as an HT1
//! tunnel. Outbound only: works behind any NAT, nothing to open on the router (P6).

use crate::ht1;
use crate::state::AppState;
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use std::time::Duration;
use tokio_tungstenite::tungstenite::Message;

#[derive(Deserialize)]
struct Ctl {
    t: String,
    #[serde(default)]
    ch: String,
    #[serde(default)]
    tok: String,
}

/// A preview connection: the relay speaks HTTP over this channel; we pipe it to the dev server.
async fn serve_preview(data: String, tok: String) {
    let Ok((ws, _)) = tokio_tungstenite::connect_async(&data).await else { return };
    let (mut sink, mut source) = ws.split();
    let target = crate::features::relay_preview_port(&tok);
    let tcp = match target {
        Some(port) => tokio::net::TcpStream::connect(("127.0.0.1", port)).await.ok(),
        None => None,
    };
    let Some(tcp) = tcp else {
        use tokio_tungstenite::tungstenite::protocol::{CloseFrame, frame::coding::CloseCode};
        let _ = sink.send(Message::Close(Some(CloseFrame { code: CloseCode::from(4404), reason: "preview expired".into() }))).await;
        return;
    };
    let (mut rd, mut wr) = tcp.into_split();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let up = async {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if sink.send(Message::Binary(buf[..n].to_vec().into())).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = sink.close().await;
    };
    let down = async {
        while let Some(Ok(m)) = source.next().await {
            match m {
                Message::Binary(b) => {
                    if wr.write_all(&b).await.is_err() {
                        break;
                    }
                }
                Message::Close(_) => break,
                _ => {}
            }
        }
        let _ = wr.shutdown().await;
    };
    tokio::select! { _ = up => {}, _ = down => {} }
}

pub fn ws_base(relay: &str) -> String {
    let r = relay.trim_end_matches('/');
    if let Some(rest) = r.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = r.strip_prefix("http://") {
        format!("ws://{rest}")
    } else if r.starts_with("ws://") || r.starts_with("wss://") {
        r.to_string()
    } else {
        format!("wss://{r}")
    }
}

fn set_status(state: &AppState, s: &str) {
    *state.relay_status.lock().unwrap() = s.to_string();
}

pub fn spawn(state: AppState) {
    tokio::spawn(async move {
        let mut attempt = 0u32;
        loop {
            let (relay, secret, host_pub) = {
                let c = state.config.lock().unwrap();
                (c.relay.clone(), c.relay_secret.clone(), c.host_pub())
            };
            if relay.is_empty() {
                set_status(&state, "off");
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
            let id = ht1::host_id(&host_pub);
            let base = ws_base(&relay);
            let url = format!("{base}/v1/host/{id}?secret={secret}&pub={}", ht1::hex(&host_pub));
            set_status(&state, "connecting");
            match tokio_tungstenite::connect_async(&url).await {
                Ok((ws, _)) => {
                    attempt = 0;
                    set_status(&state, "online");
                    tracing::info!("relay connected: {base} (host id {id})");
                    let (mut sink, mut source) = ws.split();
                    let mut ping = tokio::time::interval(Duration::from_secs(25));
                    loop {
                        tokio::select! {
                            m = source.next() => match m {
                                Some(Ok(Message::Text(t))) => {
                                    if let Ok(c) = serde_json::from_str::<Ctl>(&t) {
                                        if c.t == "preview" && !c.ch.is_empty() {
                                            let data = format!("{base}/v1/host/{id}/ch/{}?secret={secret}", c.ch);
                                            tokio::spawn(serve_preview(data, c.tok));
                                        } else if c.t == "open" && !c.ch.is_empty() {
                                            let data = format!("{base}/v1/host/{id}/ch/{}?secret={secret}", c.ch);
                                            let st = state.clone();
                                            tokio::spawn(async move {
                                                match tokio_tungstenite::connect_async(&data).await {
                                                    Ok((ws, _)) => crate::tunnel::serve_tungstenite(st, ws).await,
                                                    Err(e) => tracing::warn!("relay data channel failed: {e}"),
                                                }
                                            });
                                        }
                                    }
                                }
                                Some(Ok(Message::Close(f))) => {
                                    if let Some(f) = f {
                                        if u16::from(f.code) == 4409 {
                                            tracing::error!("relay refused our host id: it is registered with another secret");
                                            set_status(&state, "conflict");
                                        }
                                    }
                                    break;
                                }
                                None | Some(Err(_)) => break,
                                _ => {}
                            },
                            _ = ping.tick() => {
                                if sink.send(Message::Ping(Vec::new().into())).await.is_err() { break; }
                            }
                        }
                    }
                    if state.relay_status.lock().unwrap().as_str() != "conflict" {
                        set_status(&state, "reconnecting");
                    }
                    tracing::warn!("relay link dropped; reconnecting");
                }
                Err(e) => {
                    set_status(&state, "unreachable");
                    tracing::debug!("relay unreachable: {e}");
                }
            }
            attempt += 1;
            tokio::time::sleep(Duration::from_millis((1000u64 << attempt.min(4)).min(15_000))).await;
        }
    });
}
