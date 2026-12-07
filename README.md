# conn-daemon (`connd`)

Host daemon for **Conn**: steer the coding agents and terminals on your own machines from your
phone. `connd` runs on each machine you code on (Linux, macOS, Windows) and serves terminals, agent
hooks (Claude Code, OpenCode, Codex), files, git and previews.

| Repo | What |
|---|---|
| **conn-daemon** (this) | `connd`, the host daemon |
| [conn-relay](https://github.com/peymil/conn-relay) | Optional relay so phones reach hosts from any network. Sees only sealed frames |
| [conn-mobile](https://github.com/peymil/conn-mobile) | The phone app (Expo / React Native), Android and iOS |

Phone ↔ host traffic is end-to-end encrypted (HT1: X25519 + XChaCha20-Poly1305, see
[`PROTOCOL.md`](PROTOCOL.md)). Two features leave that envelope, and the app asks or says so:
previews through the relay, and push notification text (generic unless you opt in).

## Install a host

Linux / macOS:

```sh
curl -fsSL https://github.com/peymil/conn-daemon/releases/latest/download/install.sh | sh -s -- --relay wss://relay.example.com
```

Windows (PowerShell):

```powershell
$env:CONN_RELAY = "wss://relay.example.com"; irm https://github.com/peymil/conn-daemon/releases/latest/download/install.ps1 | iex
```

The installer checks the archive against the release's `SHA256SUMS`, puts `connd` in
`~/.local/bin` (Windows: `%LOCALAPPDATA%\Programs\Conn`), starts it at login
(`connd service install`) and prints a pairing code. Leave out the relay for LAN-only use.
Already paired with one machine? The app's **SSH** screen can install connd on another server
through it.

While the repo is private, release downloads need authentication, so the one-liners above only
work once it's public (or with `CONN_DOWNLOAD_BASE` pointing at a mirror).

## Push notifications

connd sends pushes through Expo's push service only to phones that aren't connected. Setup lives
in the app repo: see [conn-mobile](https://github.com/peymil/conn-mobile#push-notifications).

## Builds

`.github/workflows/release.yml`: tests, then `connd` for linux-x86_64, linux-aarch64 (static musl),
macos-aarch64, macos-x86_64 and windows-x86_64. On a `v*` tag: a GitHub release with the archives,
`install.sh`, `install.ps1` and `SHA256SUMS`.

## Develop

```sh
cargo run -- serve    # prints a pairing QR + code
```
