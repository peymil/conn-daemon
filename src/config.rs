//! Persistent daemon config (0600): host tunnel key, paired devices, relay registration, hook secret.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

pub const DEFAULT_PORT: u16 = 7420;

#[derive(Clone, Serialize, Deserialize)]
pub struct Device {
    pub id: String,
    pub name: String,
    /// sha256 of a loopback/CLI bearer token (optional; phones authenticate with `pubkey`).
    #[serde(default)]
    pub token_sha256: String,
    /// The device's X25519 tunnel key (hex). Phones prove possession in the HT1 handshake.
    #[serde(default)]
    pub pubkey: String,
    pub scope: Scope,
    pub paired_at: u64,
    #[serde(default)]
    pub last_seen: u64,
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Full,
    /// May watch and answer approvals, but not type into terminals or start sessions.
    ReadApprovals,
}

#[derive(Clone, Serialize, Deserialize, Default)]
pub struct Config {
    pub hook_secret: String,
    #[serde(default)]
    pub devices: Vec<Device>,
    /// X25519 host static secret (hex). Its public half is the host's identity.
    #[serde(default)]
    pub host_key: String,
    /// Relay URL (wss://…); empty = LAN only.
    #[serde(default)]
    pub relay: String,
    /// Secret pinned at the relay on first registration of our host id.
    #[serde(default)]
    pub relay_secret: String,
    /// MAC addresses of other machines this host may wake (PRODUCT.md S12).
    #[serde(default)]
    pub wake_targets: Vec<WakeTarget>,
    /// Hold off sleep while an agent is working or waiting (S12).
    #[serde(default)]
    pub keep_awake: bool,
    /// Expo push tokens of paired phones (S15).
    #[serde(default)]
    pub push: Vec<PushReg>,
    /// Put the command/summary in push text (it passes through Expo and Google/Apple). Off by default.
    #[serde(default)]
    pub push_detail: bool,
    /// Extra Claude Code accounts: separate config dirs used via CLAUDE_CONFIG_DIR.
    #[serde(default)]
    pub claude_accounts: Vec<ClaudeAccount>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PushReg {
    pub device_id: String,
    pub token: String,
    #[serde(default)]
    pub platform: String,
    #[serde(default)]
    pub added_at: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ClaudeAccount {
    pub name: String,
    pub dir: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct WakeTarget {
    pub name: String,
    pub mac: String,
}

pub fn dir() -> PathBuf {
    dirs::config_dir().unwrap_or_else(|| PathBuf::from(".")).join("conn")
}

fn path() -> PathBuf {
    dir().join("connd.json")
}

pub fn random_token() -> String {
    format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple())
}

pub fn sha256_hex(s: &str) -> String {
    Sha256::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

impl Config {
    pub fn load() -> Result<Config> {
        let p = path();
        if p.exists() {
            let raw = std::fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?;
            let mut cfg: Config = serde_json::from_str(&raw).context("parsing connd.json")?;
            if cfg.fill_missing() {
                cfg.save()?;
            }
            Ok(cfg)
        } else {
            let mut cfg = Config::default();
            cfg.fill_missing();
            cfg.save()?;
            Ok(cfg)
        }
    }

    fn fill_missing(&mut self) -> bool {
        let mut changed = false;
        if self.hook_secret.is_empty() {
            self.hook_secret = random_token();
            changed = true;
        }
        if self.host_key.is_empty() {
            self.host_key = crate::ht1::hex(x25519_dalek::StaticSecret::random().as_bytes());
            changed = true;
        }
        if self.relay_secret.is_empty() {
            self.relay_secret = random_token();
            changed = true;
        }
        changed
    }

    pub fn host_secret(&self) -> x25519_dalek::StaticSecret {
        x25519_dalek::StaticSecret::from(crate::ht1::unhex32(&self.host_key).expect("valid host_key"))
    }

    pub fn host_pub(&self) -> [u8; 32] {
        x25519_dalek::PublicKey::from(&self.host_secret()).to_bytes()
    }

    pub fn device_for_pubkey(&self, pubkey: &[u8; 32]) -> Option<&Device> {
        let h = crate::ht1::hex(pubkey);
        self.devices.iter().find(|d| !d.pubkey.is_empty() && d.pubkey == h)
    }

    pub fn save(&self) -> Result<()> {
        std::fs::create_dir_all(dir())?;
        let p = path();
        let tmp = p.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self)?)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
        }
        std::fs::rename(tmp, p)?;
        Ok(())
    }

    pub fn device_for_token(&self, token: &str) -> Option<&Device> {
        let h = sha256_hex(token);
        self.devices.iter().find(|d| !d.token_sha256.is_empty() && d.token_sha256 == h)
    }
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}
