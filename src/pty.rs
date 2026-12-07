//! PTY sessions owned by the daemon. Output is kept in a scrollback ring so a client
//! that reconnects (network switch, app killed) gets the screen back (PRODUCT.md P4).

use anyhow::{Context, Result};
use portable_pty::{native_pty_system, Child, CommandBuilder, MasterPty, PtySize};
use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use tokio::sync::broadcast;

const SCROLLBACK_BYTES: usize = 512 * 1024;

pub struct PtySession {
    pub info: Mutex<crate::state::SessionInfo>,
    writer: Mutex<Box<dyn Write + Send>>,
    master: Mutex<Box<dyn MasterPty + Send>>,
    child: Mutex<Box<dyn Child + Send + Sync>>,
    scrollback: Mutex<VecDeque<u8>>,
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
            scrollback: Mutex::new(VecDeque::with_capacity(64 * 1024)),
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
                        {
                            let mut sb = s.scrollback.lock().unwrap();
                            sb.extend(&chunk);
                            let excess = sb.len().saturating_sub(SCROLLBACK_BYTES);
                            if excess > 0 {
                                sb.drain(..excess);
                            }
                        }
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

    pub fn snapshot(&self) -> Vec<u8> {
        self.scrollback.lock().unwrap().iter().copied().collect()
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
        Ok(())
    }

    pub fn kill(&self) {
        let _ = self.child.lock().unwrap().kill();
    }

    pub fn info(&self) -> crate::state::SessionInfo {
        self.info.lock().unwrap().clone()
    }
}
