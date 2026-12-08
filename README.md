# conn-daemon (`connd`)

Host daemon for **Conn**: steer the coding agents and terminals on your own machines from your
phone. `connd` runs on each machine you code on (Linux, macOS, Windows) and serves terminals, agent
hooks (Claude Code, OpenCode, Codex), files, git and previews.

| Repo | What |
|---|---|
| **conn-daemon** (this) | `connd`, the host daemon |
| [conn-mobile](https://github.com/peymil/conn-mobile) | The phone app (Expo / React Native), Android and iOS |

Phone ↔ host traffic is end-to-end encrypted (HT1: X25519 + XChaCha20-Poly1305, see
[`PROTOCOL.md`](PROTOCOL.md)) over whatever network the computer is on: your LAN, or Tailscale /
WireGuard from anywhere. Push notification text is generic unless you opt in.

## Install a host

Linux / macOS:

```sh
curl -fsSL https://github.com/peymil/conn-daemon/releases/latest/download/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://github.com/peymil/conn-daemon/releases/latest/download/install.ps1 | iex
```

The installer checks the archive against the release's `SHA256SUMS`, puts `connd` in
`~/.local/bin` (Windows: `%LOCALAPPDATA%\Programs\Conn`), starts it at login
(`connd service install`) and prints a pairing code. The code lists every address the computer
has (LAN and Tailscale), and the phone tries all of them.
Already paired with one machine? The app's **SSH** screen can install connd on another server
through it.

Options: `… | sh -s -- --no-service` installs only the binary, `--version v0.1.0` pins a release.
On Windows, `& ([scriptblock]::Create((irm <url>))) -NoService` does the same.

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
