//! Host facts for `GET /v1/hosts/self` and the Home machine cards.

use serde::Serialize;
use std::net::{IpAddr, UdpSocket};

#[derive(Clone, Serialize, Debug, Default)]
pub struct AgentCli {
    pub name: String,
    pub installed: bool,
    pub version: Option<String>,
}

#[derive(Clone, Serialize, Debug, Default)]
pub struct HostInfo {
    pub name: String,
    pub os: String,
    pub cpu_brand: String,
    pub cpu_percent: f32,
    pub mem_used_gb: f32,
    pub mem_total_gb: f32,
    pub lan_ip: Option<String>,
    pub connd_version: String,
    pub agents: Vec<AgentCli>,
    pub protocol: u32,
    /// Features this daemon serves; the phone turns screens on per host (F14).
    pub capabilities: Vec<String>,
}

pub const PROTOCOL: u32 = 2;

/// Agent CLIs whose install state and version the phone shows under Installations.
pub const AGENT_CLIS: [&str; 5] = ["claude", "codex", "opencode", "pi", "agy"];

/// Memory goes out in GiB, like `free -h`, htop and system monitors; 1e9 made a 47 GiB machine read "50 GB".
const GIB: f32 = (1u64 << 30) as f32;

/// Bump an entry's version when its API changes shape; add new ones as they ship.
pub const CAPABILITIES: &[&str] = &[
    "sessions@1", "approvals@1", "questions@1", "forwards@1", "git@1", "worktrees@1",
    "files@1", "files.watch@1", "files.search@1", "lsp@1", "wake@1", "keep_awake@1", "usage@1", "activity@1", "cli_agents@1", "push@1", "ssh@1", "accounts@1", "history@1",
];

impl HostInfo {
    pub fn detect() -> HostInfo {
        let sys = sysinfo::System::new().ok().map(|mut s| {
            s.refresh_memory();
            s.refresh_cpu_all();
            s
        });
        HostInfo {
            name: sysinfo::System::host_name().unwrap_or_else(|_| "host".into()),
            os: format!(
                "{} {}",
                sysinfo::System::name().unwrap_or_default(),
                sysinfo::System::os_version().unwrap_or_default()
            )
            .trim()
            .to_string(),
            cpu_brand: sys.as_ref().and_then(|s| s.cpus().first().map(|c| c.brand().trim().to_string())).unwrap_or_default(),
            cpu_percent: 0.0,
            mem_used_gb: sys.as_ref().map(|s| s.used_memory() as f32 / GIB).unwrap_or(0.0),
            mem_total_gb: installed_memory().or(sys.as_ref().map(|s| s.total_memory())).map(|b| b as f32 / GIB).unwrap_or(0.0),
            lan_ip: lan_ip().map(|ip| ip.to_string()),
            connd_version: env!("CARGO_PKG_VERSION").into(),
            agents: AGENT_CLIS.iter().map(|n| AgentCli { name: n.to_string(), ..Default::default() }).collect(),
            protocol: PROTOCOL,
            capabilities: CAPABILITIES.iter().map(|s| s.to_string()).collect(),
        }
    }
}

/// RAM as installed, not the kernel's MemTotal, which leaves out what firmware and the kernel reserve
/// (a 48 GiB machine reports ~46.9). Linux lists physical memory as fixed-size blocks; count the online ones.
fn installed_memory() -> Option<u64> {
    let dir = std::path::Path::new("/sys/devices/system/memory");
    let block = u64::from_str_radix(std::fs::read_to_string(dir.join("block_size_bytes")).ok()?.trim(), 16).ok()?;
    let online = std::fs::read_dir(dir).ok()?.flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("memory"))
        .filter(|e| std::fs::read_to_string(e.path().join("online")).map(|v| v.trim() == "1").unwrap_or(false))
        .count() as u64;
    (online > 0).then(|| block * online)
}

/// The address other LAN devices would reach us on. No packet is sent.
pub fn lan_ip() -> Option<IpAddr> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("10.255.255.255:1").ok()?;
    s.local_addr().ok().map(|a| a.ip()).filter(|ip| !ip.is_loopback())
}

/// Every address this machine has on a network interface that another device could reach: IPv4 and
/// IPv6, without loopback or link-local. Tailscale addresses are included too (see `tailnet_ips`).
/// Interfaces that are down, and container bridges (Docker, Podman, libvirt), are left out: no phone
/// reaches them, and the app dials every address it is given.
#[cfg(not(unix))]
pub fn interface_ips() -> Vec<IpAddr> {
    lan_ip().into_iter().collect()
}

#[cfg(unix)]
pub fn interface_ips() -> Vec<IpAddr> {
    use nix::net::if_::InterfaceFlags;
    let mut out: Vec<IpAddr> = Vec::new();
    let Ok(addrs) = nix::ifaddrs::getifaddrs() else { return out };
    for a in addrs {
        if !a.flags.contains(InterfaceFlags::IFF_UP) || !a.flags.contains(InterfaceFlags::IFF_RUNNING) || is_container_bridge(&a.interface_name) {
            continue;
        }
        let Some(storage) = a.address else { continue };
        let ip = if let Some(sin) = storage.as_sockaddr_in() {
            IpAddr::V4(sin.ip())
        } else if let Some(sin6) = storage.as_sockaddr_in6() {
            IpAddr::V6(sin6.ip())
        } else {
            continue;
        };
        let usable = match ip {
            IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_link_local() && !v4.is_unspecified(),
            IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unspecified() && (v6.segments()[0] & 0xffc0) != 0xfe80,
        };
        if usable && !out.contains(&ip) {
            out.push(ip);
        }
    }
    out
}

/// Bridges that container and VM runtimes create for their guests.
#[cfg(unix)]
fn is_container_bridge(name: &str) -> bool {
    ["docker", "br-", "veth", "virbr", "podman", "cni", "lxcbr", "lxdbr"].iter().any(|p| name.starts_with(p))
}

/// This machine's Tailscale addresses (IPv4 in 100.64.0.0/10, IPv6 in fd7a:115c:a1e0::/48), from the
/// `tailscale` CLI. Empty when Tailscale isn't installed or isn't running. Blocking: call it off the async runtime.
pub fn tailnet_ips() -> Vec<IpAddr> {
    let mut out = Vec::new();
    for flag in ["-4", "-6"] {
        let Ok(o) = std::process::Command::new("tailscale").args(["ip", flag]).output() else { continue };
        if !o.status.success() {
            continue;
        }
        for line in String::from_utf8_lossy(&o.stdout).lines() {
            let Ok(ip) = line.trim().parse::<IpAddr>() else { continue };
            if is_tailnet(ip) && !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

/// True for Tailscale's IPv4 range (100.64.0.0/10) and its IPv6 prefix (fd7a:115c:a1e0::/48).
pub fn is_tailnet(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1]),
        IpAddr::V6(v6) => v6.segments()[0..3] == [0xfd7a, 0x115c, 0xa1e0],
    }
}

#[cfg(test)]
mod tests {
    use super::is_tailnet;
    use std::net::IpAddr;

    #[test]
    fn interface_ips_are_usable() {
        let ips = super::interface_ips();
        assert!(!ips.is_empty(), "expected at least one interface address");
        assert!(ips.iter().all(|ip| !ip.is_loopback()));
    }

    #[test]
    fn tailnet_ranges() {
        let yes = ["100.64.0.1", "100.123.85.79", "100.127.255.254", "fd7a:115c:a1e0::cb39:554f"];
        let no = ["100.63.0.1", "100.128.0.1", "192.168.1.10", "10.0.0.5", "fd00::1", "2001:db8::1"];
        for s in yes {
            assert!(is_tailnet(s.parse::<IpAddr>().unwrap()), "{s} should be tailnet");
        }
        for s in no {
            assert!(!is_tailnet(s.parse::<IpAddr>().unwrap()), "{s} should not be tailnet");
        }
    }
}

/// Background refresh of CPU/memory and agent CLI versions.
pub fn spawn_monitor(state: crate::state::AppState) {
    tokio::spawn(async move {
        let mut agents = Vec::new();
        for name in AGENT_CLIS {
            let (prog, args) = crate::platform::command_for(name, vec!["--version".into()]);
            let out = tokio::process::Command::new(prog).args(args).output().await;
            let (installed, version) = match out {
                Ok(o) if o.status.success() => {
                    let v = String::from_utf8_lossy(&o.stdout).lines().next().unwrap_or("").trim().to_string();
                    (true, Some(v))
                }
                Ok(_) => (true, None),
                Err(_) => (false, None),
            };
            agents.push(AgentCli { name: name.into(), installed, version });
        }
        state.host.lock().unwrap().agents = agents;

        let Ok(mut sys) = sysinfo::System::new() else { return };
        loop {
            sys.refresh_cpu_usage();
            sys.refresh_memory();
            tokio::time::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL.max(std::time::Duration::from_secs(2))).await;
            sys.refresh_cpu_usage();
            let mut h = state.host.lock().unwrap();
            h.cpu_percent = sys.global_cpu_usage();
            h.mem_used_gb = sys.used_memory() as f32 / GIB;
            h.lan_ip = lan_ip().map(|ip| ip.to_string());
        }
    });
}
