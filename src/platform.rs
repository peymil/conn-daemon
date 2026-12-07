//! The few things that differ between Linux, macOS and Windows: finding a CLI on PATH (Windows
//! npm installs `claude.cmd`), the user's shell, keeping the machine awake, and starting connd at
//! login (`connd service install`).

use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

/// Extra places CLIs land that a service's PATH often misses.
fn extra_dirs() -> Vec<PathBuf> {
    let home = dirs::home_dir().unwrap_or_default();
    let mut v = vec![home.join(".local/bin"), home.join(".cargo/bin"), home.join(".npm-global/bin"), home.join("go/bin"), home.join(".opencode/bin"), home.join(".bun/bin")];
    if cfg!(windows) {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            v.push(PathBuf::from(appdata).join("npm"));
        }
        v.push(home.join("AppData/Local/Programs"));
        v.push(home.join(".claude/local"));
    } else {
        v.extend(["/usr/local/bin".into(), "/opt/homebrew/bin".into(), home.join(".claude/local")]);
    }
    v
}

fn exts() -> Vec<String> {
    if cfg!(windows) {
        let pathext = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into());
        let mut v: Vec<String> = pathext.split(';').filter(|s| !s.is_empty()).map(|s| s.to_ascii_lowercase()).collect();
        v.insert(0, String::new());
        v
    } else {
        vec![String::new()]
    }
}

/// Find `name` in `first` dirs, then PATH, then the usual install dirs.
pub fn which_in(name: &str, first: &[PathBuf]) -> Option<PathBuf> {
    if name.contains('/') || name.contains('\\') {
        let p = PathBuf::from(name);
        return p.is_file().then_some(p);
    }
    let mut dirs: Vec<PathBuf> = first.to_vec();
    if let Some(p) = std::env::var_os("PATH") {
        dirs.extend(std::env::split_paths(&p));
    }
    dirs.extend(extra_dirs());
    let exts = exts();
    for d in dirs {
        for e in &exts {
            let p = d.join(format!("{name}{e}"));
            if p.is_file() && (cfg!(windows) || is_executable(&p)) {
                return Some(p);
            }
        }
    }
    None
}

pub fn which(name: &str) -> Option<PathBuf> {
    which_in(name, &[])
}

#[cfg(unix)]
fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).is_ok_and(|m| m.permissions().mode() & 0o111 != 0)
}
#[cfg(not(unix))]
fn is_executable(_: &Path) -> bool {
    true
}

/// (program, args) to run a CLI found on PATH. Batch shims need cmd.exe on Windows.
pub fn command_for(name: &str, args: Vec<String>) -> (String, Vec<String>) {
    let Some(path) = which(name) else { return (name.to_string(), args) };
    let ext = path.extension().map(|e| e.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    if cfg!(windows) && (ext == "cmd" || ext == "bat") {
        let mut a = vec!["/d".to_string(), "/s".to_string(), "/c".to_string(), path.display().to_string()];
        a.extend(args);
        return ("cmd.exe".into(), a);
    }
    (path.display().to_string(), args)
}

/// The user's interactive shell; with `cmd`, run it visibly first and stay in the shell.
pub fn shell(cmd: Option<&str>) -> (String, Vec<String>, String) {
    if cfg!(windows) {
        let ps = which("pwsh").or_else(|| which("powershell")).map(|p| p.display().to_string()).unwrap_or_else(|| "powershell.exe".into());
        let name = if ps.to_ascii_lowercase().contains("pwsh") { "pwsh" } else { "powershell" }.to_string();
        let mut args = vec!["-NoLogo".to_string()];
        if let Some(c) = cmd {
            args.extend(["-NoExit".to_string(), "-Command".to_string(), c.to_string()]);
        }
        return (ps, args, name);
    }
    let sh = std::env::var("SHELL").ok().filter(|s| Path::new(s).is_file()).unwrap_or_else(|| if Path::new("/bin/bash").is_file() { "/bin/bash".into() } else { "/bin/sh".into() });
    let name = Path::new(&sh).file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or("sh".into());
    match cmd {
        Some(c) => (sh.clone(), vec!["-l".into(), "-c".into(), format!("{c}; exec {sh} -l")], name),
        None => (sh, vec!["-l".into()], name),
    }
}

/// A child process that holds off sleep for as long as it runs.
pub fn keep_awake_command() -> tokio::process::Command {
    if cfg!(target_os = "macos") {
        let mut c = tokio::process::Command::new("caffeinate");
        c.arg("-i");
        c
    } else if cfg!(windows) {
        // ES_CONTINUOUS | ES_SYSTEM_REQUIRED, held until the process exits.
        let mut c = tokio::process::Command::new("powershell.exe");
        c.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$t=Add-Type -MemberDefinition '[DllImport(\"kernel32.dll\")] public static extern uint SetThreadExecutionState(uint f);' -Name P -Namespace ConnAwake -PassThru; $null=$t::SetThreadExecutionState(0x80000001); while($true){Start-Sleep 3600}",
        ]);
        c
    } else {
        let mut c = tokio::process::Command::new("systemd-inhibit");
        c.args(["--what=idle:sleep", "--who=connd", "--why=Coding agents are running", "--mode=block", "sleep", "infinity"]);
        c
    }
}

/* ---------------- start at login ---------------- */

fn exe() -> Result<PathBuf> {
    std::env::current_exe().context("can't find connd's own path")
}

fn serve_args(relay: Option<&str>) -> Vec<String> {
    let mut a = vec!["serve".to_string()];
    if let Some(r) = relay {
        a.extend(["--relay".to_string(), r.to_string()]);
    }
    a
}

fn run(cmd: &str, args: &[&str]) -> Result<()> {
    let st = std::process::Command::new(cmd).args(args).status().with_context(|| format!("running {cmd}"))?;
    anyhow::ensure!(st.success(), "{cmd} {} failed", args.join(" "));
    Ok(())
}

fn xml(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// Start connd at login for this user only. Returns what was written, for the message.
pub fn service_install(relay: Option<&str>) -> Result<String> {
    let exe = exe()?;
    let args = serve_args(relay);
    if cfg!(target_os = "macos") {
        let home = dirs::home_dir().context("no home dir")?;
        let path = home.join("Library/LaunchAgents/dev.conn.connd.plist");
        let log = crate::config::dir().join("connd.log");
        let prog: String = std::iter::once(exe.display().to_string()).chain(args).map(|a| format!("    <string>{}</string>\n", xml(&a))).collect();
        let plist = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>dev.conn.connd</string>
  <key>ProgramArguments</key><array>
{prog}  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>EnvironmentVariables</key><dict><key>PATH</key><string>{}</string></dict>
  <key>StandardOutPath</key><string>{}</string>
  <key>StandardErrorPath</key><string>{}</string>
</dict></plist>
"#,
            xml(&std::env::var("PATH").unwrap_or_default()),
            xml(&log.display().to_string()),
            xml(&log.display().to_string())
        );
        std::fs::create_dir_all(path.parent().unwrap())?;
        std::fs::create_dir_all(crate::config::dir())?;
        let _ = std::process::Command::new("launchctl").args(["unload", &path.display().to_string()]).status();
        std::fs::write(&path, plist)?;
        run("launchctl", &["load", "-w", &path.display().to_string()])?;
        Ok(format!("LaunchAgent {} (logs in {})", path.display(), log.display()))
    } else if cfg!(windows) {
        // A per-user logon task; no admin rights needed. Hidden window via a tiny VBS-free trick:
        // run connd directly, it has no console of its own when started by the scheduler.
        let tr = format!("\"{}\" {}", exe.display(), args.join(" "));
        run("schtasks", &["/Create", "/F", "/SC", "ONLOGON", "/RL", "LIMITED", "/TN", "Conn\\connd", "/TR", &tr])?;
        let _ = run("schtasks", &["/Run", "/TN", "Conn\\connd"]);
        Ok("scheduled task Conn\\connd (runs at logon)".into())
    } else {
        let cfg = dirs::config_dir().context("no config dir")?;
        let path = cfg.join("systemd/user/connd.service");
        let quoted: Vec<String> = std::iter::once(exe.display().to_string()).chain(args).map(|a| if a.contains(' ') { format!("\"{a}\"") } else { a }).collect();
        let unit = format!(
            "[Unit]\nDescription=Conn host daemon\nAfter=network-online.target\n\n[Service]\nExecStart={}\nEnvironment=PATH={}\nRestart=on-failure\nRestartSec=3\n\n[Install]\nWantedBy=default.target\n",
            quoted.join(" "),
            std::env::var("PATH").unwrap_or_default()
        );
        std::fs::create_dir_all(path.parent().unwrap())?;
        std::fs::write(&path, unit)?;
        run("systemctl", &["--user", "daemon-reload"])?;
        run("systemctl", &["--user", "enable", "--now", "connd.service"])?;
        // Keep running after logout / before login on servers. May need polkit; not fatal.
        if let Ok(user) = std::env::var("USER") {
            let _ = std::process::Command::new("loginctl").args(["enable-linger", &user]).status();
        }
        Ok(format!("systemd user unit {} (logs: journalctl --user -u connd)", path.display()))
    }
}

pub fn service_uninstall() -> Result<String> {
    if cfg!(target_os = "macos") {
        let path = dirs::home_dir().context("no home dir")?.join("Library/LaunchAgents/dev.conn.connd.plist");
        let _ = std::process::Command::new("launchctl").args(["unload", "-w", &path.display().to_string()]).status();
        let _ = std::fs::remove_file(&path);
        Ok(format!("removed {}", path.display()))
    } else if cfg!(windows) {
        let _ = std::process::Command::new("schtasks").args(["/End", "/TN", "Conn\\connd"]).status();
        run("schtasks", &["/Delete", "/F", "/TN", "Conn\\connd"])?;
        Ok("removed scheduled task Conn\\connd".into())
    } else {
        let _ = std::process::Command::new("systemctl").args(["--user", "disable", "--now", "connd.service"]).status();
        let path = dirs::config_dir().context("no config dir")?.join("systemd/user/connd.service");
        let _ = std::fs::remove_file(&path);
        let _ = std::process::Command::new("systemctl").args(["--user", "daemon-reload"]).status();
        Ok(format!("removed {}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn finds_sh_and_builds_shell() {
        #[cfg(unix)]
        assert!(which("sh").is_some());
        assert!(which("definitely-not-a-real-binary-conn").is_none());
        let (_, args, _) = shell(Some("echo hi"));
        assert!(args.iter().any(|a| a.contains("echo hi")));
    }
}
