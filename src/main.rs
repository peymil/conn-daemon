//! connd: the Conn host daemon. Owns terminal sessions and agent state on this machine and
//! serves them to paired phones (PRODUCT.md §3).

mod api;
mod claude;
mod config;
mod quic;
mod features;
mod host;
mod lsp;
mod opencode;
mod platform;
mod push;
mod remote;
mod ht1;
mod pty;
mod ratelimit;
mod relay_client;
mod risk;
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
        /// Relay to register with (e.g. wss://relay.example.com). Saved for next time; "off" clears it.
        #[arg(long)]
        relay: Option<String>,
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
    Install {
        /// Relay to register with, passed to `connd serve --relay`.
        #[arg(long)]
        relay: Option<String>,
    },
    /// Stop it and remove the login item.
    Uninstall,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().with_target(false).init();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cli = Cli::parse();
    match cli.cmd.unwrap_or(Cmd::Serve { port: DEFAULT_PORT, bind: "0.0.0.0".into(), global_hooks: false, relay: None, lan_http: false }) {
        Cmd::Serve { port, bind, global_hooks, relay, lan_http } => serve(port, &bind, global_hooks, relay, lan_http).await,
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
        Cmd::Service { action: ServiceCmd::Install { relay } } => {
            let what = platform::service_install(relay.as_deref())?;
            println!("connd will start at login: {what}\nPair a phone with `connd pair`.");
            Ok(())
        }
        Cmd::Service { action: ServiceCmd::Uninstall } => {
            println!("{}", platform::service_uninstall()?);
            Ok(())
        }
    }
}

async fn serve(port: u16, bind: &str, global_hooks: bool, relay: Option<String>, lan_http: bool) -> Result<()> {
    let mut cfg = Config::load()?;
    if let Some(r) = relay {
        cfg.relay = if r == "off" { String::new() } else { r };
        cfg.save()?;
    }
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
    relay_client::spawn(state.clone());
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
    let text = payload.to_string();
    if let Ok(qr) = qrcode::QrCode::new(text.as_bytes()) {
        let img = qr.render::<qrcode::render::unicode::Dense1x2>().quiet_zone(true).build();
        println!("\n{img}");
    }
    println!("  Scan with Conn, or enter:");
    let lan: Vec<&str> = payload["lan"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).map(|s| s.trim_start_matches("ws://")).collect()).unwrap_or_default();
    let lan = lan.join(", ");
    match payload["relay"].as_str() {
        Some(_) => println!("    host  {lan}   (or host id {} over the relay)", payload["id"].as_str().unwrap_or("")),
        None => println!("    host  {lan}"),
    }
    println!("    id    {}   (check the app shows the same)", payload["id"].as_str().unwrap_or(""));
    println!("    code  {} {}", &code[..4.min(code.len())], &code[4.min(code.len())..]);
    println!("  The code works once and expires in 10 minutes.\n");
}
