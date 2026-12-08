//! PTY sessions owned by the daemon. Output is kept in a scrollback ring so a client
//! that reconnects (network switch, app killed) gets the screen back (PRODUCT.md P4).

use anyhow::{Context, Result};
use portable_pty::{native_pty_system, Child, CommandBuilder, MasterPty, PtySize};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::num::NonZeroU16;
use std::sync::{Arc, Mutex};
use tokio::sync::broadcast;

/// Scrollback rows kept by the emulator (history a reattaching phone does not replay).
const SCROLLBACK_ROWS: usize = 2_000;

pub struct PtySession {
    pub info: Mutex<crate::state::SessionInfo>,
    writer: Mutex<Box<dyn Write + Send>>,
    master: Mutex<Box<dyn MasterPty + Send>>,
    child: Mutex<Box<dyn Child + Send + Sync>>,
    /// Headless terminal state. Clients that attach get this screen, not a byte replay
    /// (the byte stream can start mid-escape-sequence, and it grows without bound).
    screen: Mutex<vt100::Parser>,
    /// Live output; `None` marks the end of the stream (process exited).
    pub output: broadcast::Sender<Option<Arc<Vec<u8>>>>,
}

pub struct SpawnSpec {
    pub kind: String,
    pub title: String,
    pub program: String,
    pub args: Vec<String>,
    pub cwd: String,
    pub env: HashMap<String, String>,
    pub cols: u16,
    pub rows: u16,
}

impl PtySession {
    pub fn spawn(id: String, spec: SpawnSpec, on_exit: impl FnOnce(i32) + Send + 'static) -> Result<Arc<PtySession>> {
        let pty = native_pty_system();
        let pair = pty
            .openpty(PtySize { rows: spec.rows, cols: spec.cols, pixel_width: 0, pixel_height: 0 })
            .context("openpty")?;
        let mut cmd = CommandBuilder::new(&spec.program);
        cmd.args(&spec.args);
        cmd.cwd(&spec.cwd);
        cmd.env("TERM", "xterm-256color");
        cmd.env("COLORTERM", "truecolor");
        cmd.env("CONN_SESSION_ID", &id);
        for (k, v) in &spec.env {
            cmd.env(k, v);
        }
        let child = pair.slave.spawn_command(cmd).with_context(|| format!("spawning {}", spec.program))?;
        drop(pair.slave);
        let reader = pair.master.try_clone_reader()?;
        let writer = pair.master.take_writer()?;
        let (output, _) = broadcast::channel(512);

        let command = std::iter::once(spec.program.clone()).chain(spec.args.iter().cloned()).collect::<Vec<_>>().join(" ");
        let session = Arc::new(PtySession {
            info: Mutex::new(crate::state::SessionInfo {
                id: id.clone(),
                kind: spec.kind,
                title: spec.title,
                cwd: spec.cwd,
                command,
                created_at: crate::config::now_ms(),
                exited: None,
                agent_id: None,
            }),
            writer: Mutex::new(writer),
            master: Mutex::new(pair.master),
            child: Mutex::new(child),
            screen: Mutex::new(vt100::Parser::new(
                NonZeroU16::new(spec.rows.max(1)).unwrap(),
                NonZeroU16::new(spec.cols.max(1)).unwrap(),
                SCROLLBACK_ROWS,
            )),
            output,
        });

        let s = session.clone();
        std::thread::Builder::new().name(format!("pty-{id}")).spawn(move || {
            let mut reader = reader;
            let mut buf = [0u8; 16 * 1024];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let chunk = buf[..n].to_vec();
                        s.screen.lock().unwrap().process(&chunk);
                        let _ = s.output.send(Some(Arc::new(chunk)));
                    }
                }
            }
            let code = s.child.lock().unwrap().wait().map(|st| st.exit_code() as i32).unwrap_or(-1);
            s.info.lock().unwrap().exited = Some(code);
            let _ = s.output.send(None);
            on_exit(code);
        })?;
        Ok(session)
    }

    /// Escape sequences that paint the current screen, modes and cursor on a fresh terminal.
    pub fn snapshot(&self) -> Vec<u8> {
        self.screen.lock().unwrap().screen().state_formatted().into_bytes()
    }

    pub fn write(&self, data: &[u8]) -> Result<()> {
        let mut w = self.writer.lock().unwrap();
        w.write_all(data)?;
        w.flush()?;
        Ok(())
    }

    /// Type text into the program as one bracketed paste, then optionally press Enter.
    /// This is how prompts from the phone reach the live agent (PRODUCT.md P1: one session, many views).
    pub fn paste(&self, text: &str, submit: bool) -> Result<()> {
        let mut data = Vec::with_capacity(text.len() + 16);
        data.extend_from_slice(b"\x1b[200~");
        data.extend_from_slice(text.as_bytes());
        data.extend_from_slice(b"\x1b[201~");
        self.write(&data)?;
        if submit {
            // Give the TUI a beat to finish handling the paste before Enter.
            std::thread::sleep(std::time::Duration::from_millis(60));
            self.write(b"\r")?;
        }
        Ok(())
    }

    pub fn resize(&self, cols: u16, rows: u16) -> Result<()> {
        self.master.lock().unwrap().resize(PtySize { rows, cols, pixel_width: 0, pixel_height: 0 })?;
        if let (Some(r), Some(c)) = (NonZeroU16::new(rows), NonZeroU16::new(cols)) {
            self.screen.lock().unwrap().set_size(r, c);
        }
        Ok(())
    }

    pub fn kill(&self) {
        let _ = self.child.lock().unwrap().kill();
    }

    /// Whether the phone may predict typed characters. A password prompt is the one case where it must
    /// not: the program turns ECHO off but keeps canonical line mode (ICANON) on. Line editors such as
    /// readline also turn ECHO off, but they run with ICANON off and echo the input themselves, so the
    /// prediction is confirmed by their output. Reported as `echo` in the io stream.
    #[cfg(not(unix))]
    pub fn echo_on(&self) -> bool {
        true
    }

    #[cfg(unix)]
    pub fn echo_on(&self) -> bool {
        use nix::sys::termios::LocalFlags;
        self.master
            .lock()
            .unwrap()
            .get_termios()
            .map(|t| t.local_flags.contains(LocalFlags::ECHO) || !t.local_flags.contains(LocalFlags::ICANON))
            .unwrap_or(true)
    }

    pub fn info(&self) -> crate::state::SessionInfo {
        self.info.lock().unwrap().clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// A reattaching client replays `snapshot()` into a fresh terminal; it must end up with the same screen.
    #[test]
    #[cfg(unix)] // spawns `sh`
    fn snapshot_rebuilds_the_live_screen() {
        let spec = SpawnSpec {
            kind: "test".into(),
            title: "t".into(),
            program: "sh".into(),
            args: vec!["-c".into(), "printf 'line one\\r\\n\\033[1;31mred\\033[0m end\\r\\n\\033[2J\\033[Hfinal screen'; sleep 0.3".into()],
            cwd: "/".into(),
            env: HashMap::new(),
            cols: 40,
            rows: 6,
        };
        let s = PtySession::spawn("snap-test".into(), spec, |_| {}).unwrap();
        let mut rx = s.output.subscribe();
        let deadline = Instant::now() + Duration::from_secs(10);
        // Wait until the output has been processed (the reader is async), then take the snapshot.
        while Instant::now() < deadline && s.snapshot().is_empty() {
            std::thread::sleep(Duration::from_millis(20));
        }
        std::thread::sleep(Duration::from_millis(400));
        let live = s.screen.lock().unwrap().screen().contents();
        let mut fresh = vt100::Parser::new(NonZeroU16::new(6).unwrap(), NonZeroU16::new(40).unwrap(), 0);
        fresh.process(&s.snapshot());
        assert_eq!(fresh.screen().contents(), live);
        assert!(live.contains("final screen"), "screen was: {live:?}");
        let _ = rx.try_recv();
    }
}
