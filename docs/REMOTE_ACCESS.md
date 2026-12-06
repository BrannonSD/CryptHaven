# Remote access (Cloudflare Tunnel + Access)

By default CryptHaven is **LAN-only**. It listens on loopback and private home-network addresses, and it rejects any other `Host`. To reach a vault from another network (a phone on mobile data, say), run a Cloudflare Tunnel connector beside it and put Cloudflare Access in front. Nothing is opened on your router.

On Windows, `tools/remote_vault.ps1` does all of this with one command. It needs PowerShell 7 (`pwsh`) and cloudflared (`winget install Cloudflare.cloudflared`).

## Everyday use

Once it is [set up](#setting-it-up-once), start everything with one command:

- **Double-click** `Start CryptHaven remote access` in `%LOCALAPPDATA%\CryptHaven\remote`, or run:
  ```powershell
  pwsh "$env:LOCALAPPDATA\CryptHaven\remote\remote_vault.ps1" start
  ```
- **On the phone,** open the address it prints and enter the code Cloudflare emails you. Then unlock with the vault password.
- **Check or stop it** with the `Status` and `Stop` launchers beside it, or with `remote_vault.ps1 status` / `stop`.

`start` serves the default vault chosen at setup. `-Vault <folder>` serves another one. When the command returns, both processes keep running in the background. Closing the window that started them does not stop them. They stop when you run `stop`, sign out of Windows or restart the PC. Logs are in `%LOCALAPPDATA%\CryptHaven\remote\logs`.

The server listens on loopback only. Add `-LanToo` to also serve your home network, as CryptHaven normally does.

**The first start on a vault.** A vault that was last opened with CryptHaven 0.3.2 or earlier has no sign-in record (`vault_auth.json`) yet. Creating it is deliberately possible only on the PC. `start` opens `https://127.0.0.1:8443` and waits 15 minutes (`-FirstUnlockMinutes`) for you to unlock there once. Then it connects the tunnel. If nobody unlocks in time, it stops again.

On that first start, the server also moves an old TLS key (`vault_key.pem` / `vault_cert.pem`) out of the vault folder into its protected store.

### What `start` checks

Nothing becomes reachable until every check passes. If a later check fails, `start` stops both processes again.

| Check | If it fails |
|---|---|
| The folder is a CryptHaven vault, and not missing or empty | Refuses. Remote access never creates a vault. |
| No other CryptHaven is running (only one copy can run per user) | Refuses. Quit CryptHaven from the tray, or run `stop`. |
| A tunnel from an earlier start is not still running | Refuses. Run `stop`. |
| Port `127.0.0.1:39444` is free, and cloudflared and the token are present | Refuses. |
| The server EXE still matches the SHA-256 recorded at setup | Refuses. |
| The vault has its sign-in record | Waits for the first unlock on this PC (above). |
| The tunnel connects to Cloudflare over post-quantum QUIC | Retries over HTTP/2, with a warning that this leg's key exchange is then classical. Stops if that fails too. |
| The public address answers with Cloudflare Access's login | Stops both. If the address served anything else, it reports a **SECURITY** error: fix the Access application before starting again. |

The script finds the processes it started by their executable path and command line, never by process ID alone. `stop` can therefore never end another program's cloudflared or a CryptHaven you opened yourself.

### Backups

```powershell
pwsh "$env:LOCALAPPDATA\CryptHaven\remote\remote_vault.ps1" backup -To 'G:\My Drive' [-Vault <folder>] [-ReplaceOld]
```

- **What it does.** It copies the vault to `<To>\<vault name>_backup_<ddMMyy>`, then compares every file with the original by SHA-256.
- **`-ReplaceOld`.** Only after every file verifies, this removes older `<vault name>_backup_*` folders. It removes only folders that contain a `vault_index.json`.
- **When it refuses.** It refuses while any CryptHaven is running, so the copy is consistent.

### Troubleshooting

| What you see | Meaning |
|---|---|
| A Cloudflare error page after signing in (1033 or 502) | The tunnel or the server is not running. Run `status`, then `start`. |
| `Tunnel connected over HTTP/2` | The network blocks QUIC (UDP 7844). Remote access works, but the PC-to-Cloudflare leg uses classical key exchange. |
| `CryptHaven is already running` | CryptHaven is open in the tray, or an earlier start is still up. |
| `The server EXE changed since init` | Run `init -Server <exe>` again to accept the new build. |

## How the pieces fit

```
phone ──TLS 1.3──▶ Cloudflare edge ──Access login──▶ tunnel (QUIC) ──▶ cloudflared on the PC ──TLS──▶ CryptHaven tunnel listener (127.0.0.1)
```

| Leg | Protection | Post-quantum? |
|---|---|---|
| Phone → Cloudflare edge | TLS 1.3 with Cloudflare's certificate | Key exchange yes, when the browser offers `X25519MLKEM768` (current Chrome, Edge, Safari on iOS 26). The certificate is classical. |
| Edge → cloudflared | QUIC tunnel; `--post-quantum` allows only `X25519MLKEM768` | Key exchange yes |
| cloudflared → CryptHaven | TLS to `127.0.0.1`. cloudflared verifies the server certificate (`caPool`) and requires a valid Access token (`access.required`) before forwarding anything. | Key exchange yes (`X25519MLKEM768`) |

**What Cloudflare can see.** The browser's TLS ends at Cloudflare's edge, so Cloudflare sees the HTTP layer: ciphertext blobs, the encrypted index and the sign-in token. It never sees the password, the keys or a decrypted photo, because those exist only in your browser.

**What Cloudflare could do.** Cloudflare serves the page's JavaScript to you, so it is part of the code-delivery trust. This is the same limit described in [ZERO_KNOWLEDGE.md](ZERO_KNOWLEDGE.md) for the PC itself. Every response carries `Cache-Control: no-transform`, so Cloudflare features that rewrite pages (Rocket Loader, minification, email obfuscation) leave the gallery alone.

## What CryptHaven does differently on the tunnel listener

`--tunnel-port <port>` (or `CRYPTHAVEN_TUNNEL_PORT`) adds an HTTPS listener on `127.0.0.1:<port>` for the connector. It is off by default.

- **Never "this computer".** cloudflared connects from localhost, but every request on this listener is treated as remote. Creating a vault, and setting up sign-in after an upgrade, stay possible only on the PC itself.
- **Per-visitor rate limiting.** Failed sign-ins are counted per visitor (`CF-Connecting-IP`), so a stranger's failures can't lock you out.
- **An honest connection report.** Settings and the lock screen report the browser's own TLS to Cloudflare, read from Cloudflare's `/cdn-cgi/trace`, and say that it ends at Cloudflare.

## Setting it up (once)

1. **In Cloudflare Zero Trust:**
   - Add **One-time PIN** as a login method.
   - Create a **self-hosted Access application** for the hostname, with a policy that allows only your email.
   - Note the application's audience (AUD) tag.
2. **Create a remotely managed tunnel.** Give it one ingress rule for the hostname:
   - `service: https://127.0.0.1:39444`
   - `originRequest.caPool`: `%LOCALAPPDATA%\CryptHaven\remote\origin.pem`. Each `start` refreshes this file from CryptHaven's TLS store.
   - `originRequest.httpHostHeader`: the hostname
   - `originRequest.access`: `required: true`, plus your team name and the AUD tag

   End the ingress with a catch-all `http_status:404` rule. Then add a proxied CNAME from the hostname to `<tunnel-id>.cfargotunnel.com`.
3. **Save the tunnel token** in a file. Then run `init` from a CryptHaven checkout:
   ```powershell
   pwsh tools\remote_vault.ps1 init -Server <CryptHaven-v0.3.5-alpha.exe> -Hostname <hostname> -TokenFile <token file> -Vault <default vault>
   ```
   `init` sets up `%LOCALAPPDATA%\CryptHaven\remote` with:
   - a copy of the EXE and its SHA-256;
   - the token, readable only by your Windows account;
   - this script, and the Start, Status and Stop launchers.

   Delete the token file afterwards.

**Running `init` again.** Running `init` with no arguments refreshes the script and the launchers. Running it with `-Server <exe>` moves to a new CryptHaven build.

### Without the script (Linux, or by hand)

Start CryptHaven with the tunnel listener, then the connector with the tunnel token in `TUNNEL_TOKEN`:

```sh
CRYPTHAVEN_ALLOWED_HOSTS=<hostname> python crypthaven_server.py --vault-dir <vault> --headless --loopback-only --tunnel-port 39444
cloudflared tunnel --no-autoupdate --protocol quic --post-quantum run
```

Opening the hostname should show Cloudflare's sign-in page, never the vault, until you have entered the emailed code.

## Limits

- **Upload size.** Cloudflare's free plan limits a request to 100 MB. A vault with large files allowed (v0.3.5+) sends anything over 64 MB as 16 MB parts, so any size works through the tunnel. Without it, uploads are limited to 128 MB, and those over 100 MB work only on the LAN.
- **Index uploads.** Every library change (favorite, move, upload) uploads the whole encrypted index. That is about 0.5 MB for 1,500 items. The gallery updates on screen at once and finishes the upload in the background.
- **Availability.** The PC must stay on, awake and connected.

## Verified (2026-12-03, synthetic vault)

- **Access gate.** Without an Access session, `/`, the API, the encrypted index and the scripts all answer with a redirect to Cloudflare's login.
- **Edge, through the internet path.** The full gallery E2E (sign-in, browsing, viewer, player, Live Photos, settings, lock) passes. The browser negotiated `X25519MLKEM768` to the edge, and cloudflared used post-quantum QUIC.
- **`remote_vault.ps1`:**
  - start, status and stop work, and `start` returns as soon as the checks pass.
  - The processes are not attached to the launcher's window, and they kept running after it was ended.
  - A second start is refused, and `stop` ended only the script's own processes. Another cloudflared on the PC was left running.
  - It refuses a missing, empty or non-vault folder, and a busy port.
  - The first-unlock wait works, both completed and timed out.
  - `backup -ReplaceOld` verified every file and removed only the real older backup, keeping decoy folders.
- **Tunnel listener tests.** `test_tunnel.py` (7 tests) runs in CI on Windows and Linux.
