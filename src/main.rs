//! connd: the Conn host daemon. Owns terminal sessions and agent state on this machine and
//! serves them to paired phones (PRODUCT.md §3).

mod api;
mod claude;
mod config;
mod quic;
mod features;
mod history;
mod host;
mod lsp;
mod opencode;
mod platform;
mod push;
mod remote;
mod ht1;
mod pty;
mod ratelimit;
mod summary;
mod state;
mod tunnel;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use axum::serve::ListenerExt;
use config::{Config, DEFAULT_PORT};
use std::net::SocketAddr;

#[derive(Parser)]
#[command(name = "connd", version, about = "Conn host daemon: steer this machine's agents and terminals from your phone")]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the daemon (default).
    Serve {
        #[arg(long, default_value_t = DEFAULT_PORT)]
        port: u16,
        /// Address to listen on. 0.0.0.0 makes it reachable from phones on the LAN.
        #[arg(long, default_value = "0.0.0.0")]
        bind: String,
        /// Also write hooks into ~/.claude/settings.json so Claude sessions started outside connd
        /// show up too (approvals only). Off by default: connd-started agents get hooks via --settings.
        #[arg(long)]
        global_hooks: bool,
        /// Also serve the plain HTTP API to the LAN (dev/web only; phones use the encrypted tunnel).
        #[arg(long)]
        lan_http: bool,
    },
    /// Show a new pairing QR code and 8-digit code (asks the running daemon).
    Pair {
        #[arg(long, default_value_t = DEFAULT_PORT)]
        port: u16,
    },
    /// Write connd's Claude Code hooks into ~/.claude/settings.json (only its own entries).
    InstallHooks {
        #[arg(long, default_value_t = DEFAULT_PORT)]
        port: u16,
    },
    /// Remove connd's Claude Code hooks, leaving your other hooks alone.
    UninstallHooks,
    /// List paired devices.
    Devices,
    /// Revoke a paired device by id.
    Revoke { id: String },
    /// Start connd at login (systemd user unit, macOS LaunchAgent or Windows logon task).
    Service {
        #[command(subcommand)]
        action: ServiceCmd,
    },
}

#[derive(Subcommand)]
enum ServiceCmd {
    /// Install and start it now.
    Install,
    /// Stop it and remove the login item.
    Uninstall,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().with_target(false).init();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cli = Cli::parse();
    match cli.cmd.unwrap_or(Cmd::Serve { port: DEFAULT_PORT, bind: "0.0.0.0".into(), global_hooks: false, lan_http: false }) {
        Cmd::Serve { port, bind, global_hooks, lan_http } => serve(port, &bind, global_hooks, lan_http).await,
        Cmd::Pair { port } => pair(port).await,
        Cmd::InstallHooks { port } => {
            let cfg = Config::load()?;
            let p = claude::install_hooks(port, &cfg.hook_secret)?;
            println!("Installed Claude Code hooks in {}", p.display());
            Ok(())
        }
        Cmd::UninstallHooks => {
            let p = claude::uninstall_hooks()?;
            println!("Removed connd hooks from {}", p.display());
            Ok(())
        }
        Cmd::Devices => {
            let cfg = Config::load()?;
            if cfg.devices.is_empty() {
                println!("No paired devices. Run `connd pair` while the daemon is running.");
            }
            for d in cfg.devices {
                println!("{}  {:<24} {:?}", d.id, d.name, d.scope);
            }
            Ok(())
        }
        Cmd::Revoke { id } => {
            // Prefer the running daemon: it also cuts the device's open tunnels right away.
            match local_post(DEFAULT_PORT, &format!("/local/revoke/{id}")).await {
                Ok((204, _)) => println!("Revoked {id}. Its open connections were closed."),
                Ok((404, _)) => anyhow::bail!("no device with id {id}"),
                _ => {
                    let mut cfg = Config::load()?;
                    let before = cfg.devices.len();
                    cfg.devices.retain(|d| d.id != id);
                    anyhow::ensure!(cfg.devices.len() < before, "no device with id {id}");
                    cfg.save()?;
                    println!("Revoked {id} (daemon not running).");
                }
            }
            Ok(())
        }
        Cmd::Service { action: ServiceCmd::Install } => {
            let what = platform::service_install()?;
            println!("connd will start at login: {what}\nPair a phone with `connd pair`.");
            Ok(())
        }
        Cmd::Service { action: ServiceCmd::Uninstall } => {
            println!("{}", platform::service_uninstall()?);
            Ok(())
        }
    }
}

async fn serve(port: u16, bind: &str, global_hooks: bool, lan_http: bool) -> Result<()> {
    let cfg = Config::load()?;
    println!("Host fingerprint: {}", ht1::host_id(&cfg.host_pub()));
    claude::write_session_settings(port, &cfg.hook_secret)?;
    if global_hooks {
        match claude::install_hooks(port, &cfg.hook_secret) {
            Ok(p) => tracing::info!("Claude Code hooks installed in {}", p.display()),
            Err(e) => tracing::warn!("could not install Claude Code hooks: {e:#}"),
        }
    }
    let state = state::AppState::new(cfg, port, lan_http);
    host::spawn_monitor(state.clone());
    features::spawn(state.clone());
    push::spawn(state.clone());

    let addr: SocketAddr = format!("{bind}:{port}").parse().context("bad --bind/--port")?;
    let listener = tokio::net::TcpListener::bind(addr).await.with_context(|| format!("binding {addr}"))?.tap_io(|s| {
        let _ = s.set_nodelay(true);
    });
    tracing::info!("connd {} listening on {addr}", env!("CARGO_PKG_VERSION"));

    let first = state.config.lock().unwrap().devices.is_empty();
    if first {
        let p = api::new_pairing(&state);
        print_pairing(&api::pairing_payload(&state, &p.code));
    } else {
        println!("Run `connd pair` to pair another phone.");
    }

    // QUIC on the same port number over UDP: roams across networks without a new handshake.
    {
        let qstate = state.clone();
        tokio::spawn(async move {
            if let Err(e) = quic::serve(qstate, addr).await {
                tracing::warn!("QUIC tunnel disabled: {e:#}");
            }
        });
    }

    let app = api::router(state);
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await?;
    Ok(())
}

async fn local_post(port: u16, path: &str) -> Result<(u16, String)> {
    let r = reqwest::Client::new()
        .post(format!("http://127.0.0.1:{port}{path}"))
        .send()
        .await
        .with_context(|| format!("connd isn't running on port {port}. Start it with `connd serve`."))?;
    let s = r.status().as_u16();
    Ok((s, r.text().await.unwrap_or_default()))
}

async fn pair(port: u16) -> Result<()> {
    let (_, body) = local_post(port, "/local/pair").await?;
    let v: serde_json::Value = serde_json::from_str(&body).context("bad JSON from daemon")?;
    print_pairing(&v["payload"]);
    Ok(())
}

fn print_pairing(payload: &serde_json::Value) {
    let code = payload["code"].as_str().unwrap_or("");
    let text = encode_compact_qr(payload).unwrap_or_else(|| payload.to_string());
    if let Some(img) = render_compact_qr(&text) {
        println!("\n{img}");
    }
    println!("  Scan with Conn, or enter:");
    let lan: Vec<&str> = payload["lan"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).map(|s| s.trim_start_matches("ws://")).collect()).unwrap_or_default();
    let lan = lan.join(", ");
    println!("    host  {lan}");
    println!("    id    {}   (check the app shows the same)", payload["id"].as_str().unwrap_or(""));
    println!("    code  {} {}", &code[..4.min(code.len())], &code[4.min(code.len())..]);
    println!("  The code works once and expires in 10 minutes.\n");
}

const BASE45_ALPHABET: &[u8; 45] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

fn decode_hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// RFC 9285 Base45: uses only QR Alphanumeric characters (5.5 bits/char vs 8 bits/char in byte mode).
fn base45_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity((bytes.len() / 2) * 3 + (bytes.len() % 2) * 2);
    let mut chunks = bytes.chunks_exact(2);
    for pair in &mut chunks {
        let mut x = u32::from(pair[0]) * 256 + u32::from(pair[1]);
        out.push(BASE45_ALPHABET[(x % 45) as usize] as char);
        x /= 45;
        out.push(BASE45_ALPHABET[(x % 45) as usize] as char);
        out.push(BASE45_ALPHABET[(x / 45) as usize] as char);
    }
    if let [b] = chunks.remainder() {
        let x = usize::from(*b);
        out.push(BASE45_ALPHABET[x % 45] as char);
        out.push(BASE45_ALPHABET[x / 45] as char);
    }
    out
}

/// Packs the pairing payload into `C2<base45>` so it fits in QR Alphanumeric mode (usually Version 3, 29×29).
/// Binary layout: hk[32] || code_u32_be[4] || flags[1] || port_u16_be[0|2] || ipv4[4*n4] || ipv6[16*n6].
/// `flags`: low nibble = n4 (0..15), bits 4..6 = n6 (0..7), bit 7 = non-default port present.
fn encode_compact_qr(payload: &serde_json::Value) -> Option<String> {
    let hk = decode_hex32(payload["hk"].as_str()?)?;
    let code: u32 = payload["code"].as_str()?.parse().ok()?;
    if code >= 100_000_000 {
        return None;
    }
    let lan = payload["lan"].as_array()?;
    let mut port: Option<u16> = None;
    let mut v4: Vec<std::net::Ipv4Addr> = Vec::new();
    let mut v6: Vec<std::net::Ipv6Addr> = Vec::new();
    for entry in lan {
        let s = entry.as_str()?.strip_prefix("ws://")?;
        let addr: SocketAddr = s.parse().ok()?;
        match port {
            None => port = Some(addr.port()),
            Some(p) if p != addr.port() => return None,
            _ => {}
        }
        match addr.ip() {
            std::net::IpAddr::V4(ip) if v4.len() < 15 => v4.push(ip),
            std::net::IpAddr::V6(ip) if v6.len() < 7 => v6.push(ip),
            _ => {}
        }
    }
    let port = port?;
    if v4.is_empty() && v6.is_empty() {
        return None;
    }
    let has_port = port != DEFAULT_PORT;
    let flags = ((has_port as u8) << 7) | ((v6.len() as u8) << 4) | (v4.len() as u8);
    let mut buf = Vec::with_capacity(37 + if has_port { 2 } else { 0 } + v4.len() * 4 + v6.len() * 16);
    buf.extend_from_slice(&hk);
    buf.extend_from_slice(&code.to_be_bytes());
    buf.push(flags);
    if has_port {
        buf.extend_from_slice(&port.to_be_bytes());
    }
    for ip in &v4 {
        buf.extend_from_slice(&ip.octets());
    }
    for ip in &v6 {
        buf.extend_from_slice(&ip.octets());
    }
    Some(format!("C2{}", base45_encode(&buf)))
}

/// Renders a QR code at ECLevel::L using Unicode half-blocks (2 rows per terminal line) with a compact 2-module quiet zone.
fn render_compact_qr(text: &str) -> Option<String> {
    use qrcode::{Color, EcLevel, QrCode};
    let qr = QrCode::with_error_correction_level(text.as_bytes(), EcLevel::L).ok()?;
    let w = qr.width();
    let q = 2usize;
    let total = w + q * 2;
    let is_light = |x: usize, y: usize| -> bool {
        if x < q || y < q || x >= w + q || y >= w + q {
            true
        } else {
            qr[(x - q, y - q)] == Color::Light
        }
    };
    let mut out = String::with_capacity((total + 1) * total.div_ceil(2));
    for y in (0..total).step_by(2) {
        if y > 0 {
            out.push('\n');
        }
        for x in 0..total {
            let top = is_light(x, y);
            let bot = if y + 1 < total { is_light(x, y + 1) } else { false };
            out.push(match (top, bot) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            });
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use qrcode::{EcLevel, QrCode, Version};

    #[test]
    fn compact_qr_fits_version_3_for_up_to_three_ipv4() {
        let hk = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let payload = serde_json::json!({
            "v": 2,
            "id": "0123456789abcdef0123",
            "hk": hk,
            "name": "dev-workstation",
            "code": "04829173",
            "lan": ["ws://192.168.1.42:7420", "ws://100.64.1.2:7420", "ws://172.17.0.1:7420"],
        });
        let encoded = encode_compact_qr(&payload).expect("compact qr");
        assert!(encoded.starts_with("C2"));
        assert!(encoded.bytes().all(|b| BASE45_ALPHABET.contains(&b)));
        let qr = QrCode::with_error_correction_level(encoded.as_bytes(), EcLevel::L).unwrap();
        assert_eq!(qr.version(), Version::Normal(3));
        let rendered = render_compact_qr(&encoded).unwrap();
        let lines: Vec<&str> = rendered.lines().collect();
        assert_eq!(lines.len(), 17); // (29 + 4) / 2 rounded up
        assert_eq!(lines[0].chars().count(), 33); // 29 + 4
    }

    #[test]
    fn base45_matches_rfc9285_vectors() {
        assert_eq!(base45_encode(b"AB"), "BB8");
        assert_eq!(base45_encode(b"Hello!!"), "%69 VD92EX0");
        assert_eq!(base45_encode(b"base-45"), "UJCLQE7W581");
    }

    #[test]
    fn compact_qr_handles_non_default_port_and_ipv6() {
        let hk = "ff".repeat(32);
        let payload = serde_json::json!({
            "v": 2,
            "id": "0123456789abcdef0123",
            "hk": hk,
            "name": "box",
            "code": "99999999",
            "lan": ["ws://10.0.0.5:8443", "ws://[fd7a:115c:a1e0::1]:8443"],
        });
        let encoded = encode_compact_qr(&payload).expect("compact qr");
        assert!(encoded.starts_with("C2"));
        let qr = QrCode::with_error_correction_level(encoded.as_bytes(), EcLevel::L).unwrap();
        assert_eq!(qr.version(), Version::Normal(4));
    }
}
