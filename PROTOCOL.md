# Conn tunnel protocol (HT1)

Everything the phone does with a host goes through one end-to-end encrypted tunnel (PRODUCT.md P5).
The tunnel runs over a WebSocket (binary frames), either **direct** to `connd` on the LAN
(`ws://<lan-ip>:7420/v1/tunnel`) or through **`conn-relay`** (`wss://<relay>/v1/connect/<host-id>`),
which only splices sealed bytes. Same handshake and framing on both paths; the app tries direct
first and falls back to the relay (P6).

## Keys

- **Host static key**: X25519, created on first run, `~/.config/conn/connd.json` (0600).
  `host_id = hex(sha256(host_static_pub))[0..20]`. Shown to the user as the fingerprint.
- **Device static key**: X25519, created per app install, kept in Keychain/Keystore.
  Registered on the host at pairing; revoking the device deletes it.
- **Ephemeral keys**: fresh X25519 pair per connection on both sides, and a fresh ML-KEM-768 key pair per
  connection on the phone → forward secrecy.

## Handshake (protocol 2)

Noise_IK with a hybrid key exchange: X25519 plus ephemeral ML-KEM-768 (FIPS 203). Protocol name
`Noise_IK_25519+MLKEM768_ChaChaPoly_SHA256`, prologue `conn-ht/2`. Hash is SHA-256; the cipher is
ChaCha20-Poly1305 with the 12-byte nonce `0x00000000 ‖ u64 LE counter`. The chaining-key update is
`HKDF(salt = ck, ikm, 64)`, split into `ck = okm[0..32]` and `k = okm[32..64]`, with the counter reset to 0.
Every shared secret goes into the same chaining key, so the session stays secret if either X25519 or
ML-KEM-768 holds. `h` is the handshake hash that `encrypt`/`decrypt` use as AAD and that every
ciphertext is mixed into.

The initial state is `h = SHA-256(name)`, `ck = h`, then `MixHash(prologue)` and `MixHash(host_static_pub)`
(the IK pre-message: the phone already has the host key from the QR code or relay lookup).

```
client → host  msg1 = 0x01 ‖ e_pub[32] ‖ kem_ek[1184] ‖ enc_s[48] ‖ enc_ts[24]   (1289 bytes)
               MixHash(e_pub); MixHash(kem_ek)
               MixKey(X(e, h_static))                  es
               enc_s = EncryptAndHash(client_static_pub)
               MixKey(X(client_static, h_static))      ss
               enc_ts = EncryptAndHash(ts_ms[u64 LE])

host           checks the length and type; decrypts s and ts (any failure → reject); checks ts within ±120 s;
               checks e_pub was not seen in the last 10 min (replay).

host → client  msg2 = 0x02 ‖ e_r_pub[32] ‖ kem_ct[1088] ‖ enc_welcome   (variable length)
               MixHash(e_r_pub)
               MixKey(X(e_r, e_pub))                   ee
               MixKey(X(e_r, client_static_pub))       se
               (kem_ct, ss) = ML-KEM-768.Encaps(kem_ek)
               MixHash(kem_ct); MixKey(ss)             kem
               enc_welcome = EncryptAndHash(json)
               json = {"v":2,"paired":bool,"device":id|null,"scope":"full"|"read_approvals"|null,"host":name}

both           (k_c2h, k_h2c) = HKDF(salt = ck, ikm = "", 64) split into two 32-byte keys; counters start at 0.
```

`X(a, B)` is X25519. The phone checks msg2 by decrypting `enc_welcome`; a failure means the host key is
wrong (`host_key_mismatch`). The session is authenticated by the static DH terms (`es`, `ss`, `se`), so a
host that doesn't know the device's key fails at the first frame. Only the real host can compute `es`,
and only the real device can compute `ss`. A device key the host doesn't know gets `paired:false` and
may only call `POST /v1/pair`.

**Limit:** authentication is classical (X25519 only). ML-KEM protects confidentiality against a future
quantum attacker who records traffic, but it doesn't stop an active quantum attacker from impersonating
the host. Post-quantum authentication would need a signature scheme and a pinned ML-DSA key. That's a
separate change.

**Interop:** the phone (`conn-mobile/src/lib/ht1.ts`, `@noble/post-quantum`) and the daemon
(`src/ht1.rs`, `ml-kem` 0.3.4) were checked against a live `connd`: pairing and `GET /v1/state` over
the tunnel both succeed.

## Frames

After the handshake every WebSocket binary frame is `seal(k_dir, nonce(counter), plaintext, aad = "")`
with ChaCha20-Poly1305. `nonce(n)` is 12 bytes: 4 zero bytes, then `n` as u64 little-endian. Counters start at 0 for
client→host and at 1 for host→client (0 was msg2), increment per frame, and must arrive in order.
A frame that fails to open closes the tunnel.

Plaintext is a **MessagePack** map (protocol 2; [msgpack spec](https://github.com/msgpack/msgpack/blob/master/spec.md)).
Text is a msgpack `str`, binary is a msgpack `bin`, so no base64 is needed. Field names are the same
as in protocol 1, shown here as JSON for readability:

```
client → host
  {"t":"req","id":7,"m":"GET","p":"/v1/state","b":"<json text>"?}
  {"t":"open","id":8,"p":"/v1/events"}                 // a WebSocket route inside the tunnel
  {"t":"data","id":8,"d":"<text>"} | {"t":"data","id":8,"x":<bin>}
  {"t":"close","id":8}
  {"t":"ping"}
host → client
  {"t":"res","id":7,"s":200,"b":"<json text>"}
  {"t":"data","id":8,"d":"…"} | {"t":"data","id":8,"x":<bin>}
  {"t":"close","id":8,"code":1000?}
  {"t":"pong"}
```

`b` in `req`/`res` is a string holding a JSON document (the route's body), not a nested msgpack value.
The handshake's msg2 welcome is still JSON; it is replaced when the handshake moves to Noise.

Protocol 1 peers can't read these frames. A protocol 2 phone and a protocol 1 host fail at the first
frame, so the phone must be updated together with `connd`.

`connd` serves `req`/`open` by calling its own HTTP/WS routes on loopback as that device, so every
route in the gateway API works through the tunnel unchanged.

## Relay

`conn-relay` is open source and self-hostable. It never sees keys or plaintext.

```
host control   WS /v1/host/<host-id>?secret=<s>&pub=<hex>   first registration wins; secret is pinned
               relay → host  {"t":"open","ch":"<id>"}       a phone wants a tunnel
host data      WS /v1/host/<host-id>/ch/<id>?secret=<s>      relay splices it to the waiting phone
phone          WS /v1/connect/<host-id>                      close 4404 = host offline
lookup         GET /v1/hosts/<host-id>                       {"pub":hex,"online":bool} for manual pairing
```

## Pairing

`connd pair` prints a QR code with `{"v":2,"id":host_id,"hk":host_static_pub,"name":…,"code":"12345678",
"lan":["ws://ip:7420"],"relay":"wss://…"}`. The phone opens a tunnel with a new device key, gets
`paired:false`, and sends `POST /v1/pair {"code","device_name"}` inside it. The code never leaves the
tunnel, so the relay can't see or replay it. Manual pairing fetches the host key from
`GET /v1/hello` (LAN) or the relay lookup and shows `host_id` so the user can compare it with the
one `connd` printed.

## Close codes

The host closes a tunnel with a code the app turns into a specific error:
`4401` revoked device · `4403` hello rejected / host key mismatch · `4404` host offline (relay) ·
`4408` clock skew · `4429` busy · `4504` host didn't answer.

## Versions and capabilities

`GET /v1/hosts/self` → `host.protocol` (HT1 API major, currently 1) and `host.capabilities`, a list of
`name@version` (`lsp@1`, `files.search@1`, `forwards@1`, …). The app turns screens on per host
(`conn-mobile/src/lib/caps.ts`); a daemon without the list gets only sessions and approvals. If the protocol
majors differ, the app shows "Update Conn" or "Update connd" instead of guessing. A route an old
daemon doesn't know answers an empty 404, which the app shows as "update connd".

## Feature API (inside the tunnel, device-authenticated)

| Route | What |
|---|---|
| `GET /v1/servers` · `POST /v1/forwards {port}` | dev servers on the host; a per-device LAN forward (409 `needs_lan` over the relay) |
| `GET /v1/git/{status,log}?path=` · `POST /v1/git/{commit,push,pr}` | review & ship |
| `GET /v1/workspaces` | repos and worktrees |
| `GET /v1/files/read?path=` · `POST /v1/files/write {path,content,base_sha}` | 2 MB text files; `base_sha` mismatch → 409 `changed_on_host` |
| `GET /v1/files/read?path=&since=<sha>` | `{unchanged:true}` while the host still has that version: the editor's cheap watch |
| `GET /v1/files/search?root=&q=` | fuzzy file search (`git ls-files`, else a bounded walk) |
| `POST /v1/forwards {port, via:"relay"}` | a preview link through the relay (see below) |
| `GET/POST/DELETE /v1/push` | this device's Expo push token |
| `GET /v1/ssh/hosts` | `~/.ssh/config` aliases, whether `ssh` exists, the connd install command |
| `GET/POST /v1/accounts` · `DELETE /v1/accounts/{name}` | extra Claude Code accounts (separate `CLAUDE_CONFIG_DIR`s) |
| `GET /v1/lsp/status?path=` | which language server the host would use for this file |
| `POST /v1/lsp/diagnostics {path,content,wait_ms?}` | diagnostics for the unsaved buffer; 404 `lsp_missing` with an install hint |
| `POST /v1/lsp/complete {path,content,line,character}` | completions at the cursor (UTF-16 columns) |
| `POST /v1/wake {mac}` · `GET/POST/DELETE /v1/wake/targets` | Wake-on-LAN sent by an awake host |
| `GET/POST /v1/settings` | host ids, relay status, keep-awake |
| `GET /v1/usage` | token usage estimate from local transcripts |
| `GET /v1/agents/{id}/activity` · `/subagents/{file}` | subagents and background shells |

Language servers run on the host, one per project root and language, and stop after 10 idle minutes:
rust-analyzer, typescript-language-server (or the project's own `tsc --lsp` on TypeScript 7+),
pyright/pylsp, gopls, clangd. Servers that pull diagnostics (`textDocument/diagnostic`) are asked
directly; others are waited on for `publishDiagnostics`.

## Approvals beyond tool calls

All of these arrive as `approval` events and are answered with `POST /v1/approvals/{id}/answer`:

| `tool_name` | Source | Answer |
|---|---|---|
| any tool | Claude Code `PermissionRequest` hook, OpenCode `permission.asked` | `allow` / `always` / `deny` |
| `AskUserQuestion` | Claude Code, OpenCode `question.asked` | `answer` with `{answers:{question: "label, label"}}` |
| `ExitPlanMode` | Claude Code | `allow`, or `deny` with a message |
| `TrustFolder` | Claude Code's folder-trust screen, read from the PTY | `allow` types the keys for "Yes", `deny` for "No" |
| `RateLimit` | `Stop`/`StopFailure` hook + transcript `apiError: usage_limit_reached` | `answer` with `{choice: "opencode"|"codex"|"remind"|"wait"}`; an agent choice starts a session there with a handoff prompt |

## Agents

- **Claude Code**: per-session `--settings` hooks (never `~/.claude/settings.json` unless the user runs
  `connd install-hooks`), transcript tail for chat.
- **OpenCode**: started as `opencode --port N`; connd follows the TUI's `/event` stream for status,
  permissions and questions, and reads `/session/{id}/message` for chat
  (`transcript_path = opencode://127.0.0.1:N/<session>`).
- **Codex**: terminal only, status from PTY activity. Not verified here (Codex wasn't installed).

## Dev tool

`conn-mobile/scripts/conn-cli.mts` speaks HT1 like the app: `npx tsx scripts/conn-cli.mts pair <ip> <code>`,
then `GET /v1/state`, `POST /v1/sessions '{…}'`, `keys <session> '\D\r'`. Its key lives in
`~/.config/conn-cli/`.

## Sessions

`POST /v1/sessions {kind, cwd?, prompt?, …}`. Kinds: `shell` (with `prompt`: run it visibly, then
stay in the shell; PowerShell on Windows), `claude` (`permission_mode`, `account`), `codex`,
`opencode`, and `ssh` (`target` = `user@host` or an alias, `install:true` runs the connd installer
there). SSH uses the host's own `ssh`, keys and known_hosts; the phone has no SSH stack.

## Push

A phone registers an Expo push token (`POST /v1/push {token, platform}`). On a new approval or a
finished turn, connd sends a push through Expo's service (→ FCM/APNs) to each registered device
that has **no tunnel open**; a connected phone raises a local notification itself. Push text is
generic ("claude wants to run Bash · fedora") unless `push_detail` is on in `/v1/settings`, since
Expo, Google and Apple carry it. `CONN_PUSH_URL` points connd at another Expo-compatible endpoint.

## Preview through the relay

Not end-to-end encrypted; the app asks before using it. `POST /v1/forwards {port, via:"relay"}`
returns `https://<relay>/p/<host-id>-<token>/`. The relay sets a cookie and redirects to `/`
(or uses `<host-id>-<token>.<preview-domain>` with `conn-relay --preview-domain`). For each HTTP
connection the relay sends the host `{"t":"preview","ch","tok"}` on the control link; the host
opens `/v1/host/<id>/ch/<ch>`, checks the token (unknown → close 4404 → "link expired") and pipes
the channel to `127.0.0.1:<port>`. HTTP/1.1 runs over it, upgrades (HMR websockets) included; the
relay rewrites `Host`/`Origin` to `localhost`. Tokens expire after an hour unused.

## Running connd

`connd service install [--relay wss://…]` starts it at login: a systemd user unit (with linger) on
Linux, a LaunchAgent on macOS, a logon scheduled task on Windows. `connd service uninstall` undoes
it. Release archives and `install.sh` / `install.ps1` come from `.github/workflows/servers.yml`.
