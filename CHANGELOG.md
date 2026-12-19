# Changelog

## v0.3.6-alpha - 2026-12-19

### Gallery and viewer

- Tap anywhere on a thumbnail to open it on a phone. Long-press or use Select to choose items. Desktop hover selection still works.
- Zoomed photos retain fine detail at fractional display scales. Double-click or double-tap a large photo for a pixel-for-pixel view. Repeat to fit.
- Pinch zoom follows both fingers. Lift one finger and keep dragging to pan.
- Tap to restore hidden viewer controls. Closing a photo cancels pending slide changes.
- Selection actions fit on narrow phones, and screen readers can identify icon-only actions.

The vault format is unchanged from v0.3.5-alpha.

## v0.3.5-alpha - 2026-12-06

### Large files

- **No 128 MB limit.** Once you allow large files (Settings › Security, or when you first upload one), photos and videos over 64 MB are encrypted and stored as 16 MB parts.
  - The browser reads, encrypts and uploads one part at a time, so memory use stays small at any size.
  - Every request stays well under Cloudflare's 100 MB limit, so large files also upload through remote access.
  - Each part's encryption names its item, position and count, so parts cannot be swapped, reordered or dropped without failing authentication.
  - The item joins the library only after every part is stored.
  - A failed upload removes its parts. If the page closes mid-upload, the leftover parts appear in the integrity scan as unindexed files.
- **Playback, download and maintenance** handle parts:
  - A large video is decrypted part by part into a Blob and plays and seeks normally.
  - Download original works for large items.
  - The integrity scan checks every part, and duplicates compare large items part by part.
  - Key rotation re-encrypts every part.
  - Deleting an item removes all its parts.
- **One-way, and gated against older releases.** Allowing large files re-wraps the same data key in a version 2 key envelope; nothing is re-encrypted.
  - Every earlier release refuses that envelope and changes nothing. This was verified by running the real 0.3.0, 0.3.1, 0.3.2, 0.3.3 and 0.3.4 code against an upgraded vault.
  - The server refuses any later envelope with version 1, and the previous envelope is kept in a recovery bundle.
  - `remote_vault.ps1 start` refuses an upgraded vault if its configured EXE is older than 0.3.5.

### Removed

- **v1 (Fernet) vaults.** CryptHaven no longer opens the original v0.1.x format (PBKDF2 + Fernet, AES-128-CBC), and the Fernet and PBKDF2 code is gone from the server and the browser.
  - A v1 folder is still recognised as a vault, so it is never mistaken for an empty folder and set up as a new one.
  - The launcher, the browser and `remote_vault.ps1 start` refuse it with a clear message and change nothing in it.
  - v2 vaults still open and migrate to v3.

### Robustness

- **Stored copies are confirmed.** The PC reads back every file it stores, including key-rotation staging, and returns its SHA-256. The upload or rotation counts only if that matches what the browser sent.
- **Free-space reserve.** Writes that would leave less than 1 GB free on the vault's drive are refused (`CRYPTHAVEN_MIN_FREE_MB`), so the index can always be saved. Key rotation checks for room for its full staged copy before it starts.

### Fixes

- **Uploads no longer stall at 97%.** Uploads run two at a time. When two finished within a quarter of a second, one row waited forever, though its file had been saved. Every row now finishes.
- **Tall photos and portrait videos fit the viewer.** On a landscape screen, a portrait photo or video ran past the bottom of the screen, so only the top part showed.
- **Deleting an item cancels its loading first.** Deleting a large video while the viewer was still loading it could request a part that had just been removed. Loads of an item are now cancelled before its files are deleted.
- **A vault that can't be opened says why.** The message for a damaged vault folder was hidden along with the password form. It now shows.
- **No blurry flash when moving between photos.** The next photo is decoded ahead of time. Moving to it now keeps that image instead of rebuilding it from the blurred preview. A video keeps its still frame until the player is ready.
- **Tests.** The browser test uploads five photos at once, checks that a tall photo and a portrait video fit, and checks that the next photo is shown from its decoded image. New tests check that a v1 vault is refused and left byte-identical, at the server, in the browser engine and in the browser.

## v0.3.4-alpha - 2026-12-03

### Remote access through Cloudflare Tunnel + Access

- **Tunnel listener.** `--tunnel-port <port>` (or `CRYPTHAVEN_TUNNEL_PORT`) adds an opt-in HTTPS listener on `127.0.0.1` for a cloudflared connector. It is off by default, and CryptHaven stays LAN-only without it.
  - Requests on it are never treated as "this computer", so vault creation and the first sign-in setup stay PC-only.
  - Failed sign-ins are rate-limited per visitor (`CF-Connecting-IP`).
  - Settings and the lock badge report the browser's real TLS to Cloudflare (from `/cdn-cgi/trace`) and say that it ends at Cloudflare.
- **`tools/remote_vault.ps1` (Windows).** `init` once, then `start`, `status`, `stop` and `backup`, with double-click launchers.
  - `start` refuses unless the folder is a vault, nothing else is running, the port is free and the EXE matches its recorded SHA-256.
  - On a vault's first run, `start` waits for the one-time unlock on the PC.
  - It connects the tunnel over post-quantum QUIC, falling back to HTTP/2 with a warning.
  - It confirms that the public address answers with Cloudflare Access's login. If it answers with anything else, both processes are stopped.
  - The server and tunnel run detached and survive the window that started them.
  - `stop` finds them by path and command line, never by process ID alone.
  - `backup` verifies every file by SHA-256 before `-ReplaceOld` removes older backups.
- **`docs/REMOTE_ACCESS.md`.** Everyday use, setup, the trust model per leg, limits and troubleshooting.

### Other changes

- **Favorites.** The star responds at once and saves in the background. It reverts if the save fails, which matters on slow remote links.
- **Responses.** Every response carries `Cache-Control: no-transform`, so proxies never rewrite the gallery's code.
- **Server output.** Output is line-buffered, so redirected logs are complete even after a forced stop.
- **E2E.** `tools/e2e_smoke.py` accepts extra request headers (`CRYPTHAVEN_E2E_HEADERS`) for testing through Access. Its settings check reads the exact badges.

## v0.3.3-alpha - 2026-12-03 (release candidate)

### Zero-knowledge gallery

- All vault cryptography now runs in the browser. The server never receives the password, never holds the KEK or DEK, and never decrypts media or the index. It stores and serves ciphertext only. See `docs/ZERO_KNOWLEDGE.md`.
- **Sign-in.** The browser derives Argon2id (hash-wasm 4.12.0 in a Web Worker) and sends only a one-way token. The server compares its hash with the new `vault_auth.json`.
- **Uploads.** Uploads, thumbnails, the integrity scan, duplicate finding, ZIP downloads, password change, v1/v2 → v3 migration and data-key rotation all run in the browser. Migration and rotation commit through a journaled server-side swap with rollback.
- **Index changes.** These use optimistic concurrency (ETag / `If-Match`), so several devices can edit at once without losing changes.
- **Locking.** Lock now signs out every device. Closing the tab or 15 minutes of inactivity drops the browser's keys.
- **Static guard.** A test fails if the request handler can reach any decryption or key function.

### Gallery redesign

- **Overall.** A new single-page gallery with a new brand mark, light and dark themes, a timeline grid with month headers, adjustable tile size, filters and search, a folder tree with subfolder chips, bulk selection, drag-and-drop uploads with per-file progress, and a redesigned settings dialog.
- **Viewer.** Swipe, pinch and wheel zoom, double-tap zoom, swipe down to close, a details panel and keyboard shortcuts.
- **Phone.** Phone-first layout: drawer sidebar, safe areas, long-press selection, and an installable home-screen app.

### Live Photos and video

- **Pairing.** Uploading an iPhone Live Photo as its still and `.MOV` (same name) pairs them into one Live Photo.
  - The clip is stored as a companion item linked by `live_video_id` / `live_parent`.
  - Older CryptHaven versions show the pair as a normal photo plus a normal video, so a downgrade never orphans the clip.
- **Playback.** Live Photos play once on open, play with sound while pressed, and replay from the `LIVE` badge. Downloading one gives both files.
- **HEIC.** HEIC Live Photos show their preview frame outside Safari.
- **Video player.** A new player with a seek bar (drag, keyboard, buffered range), volume, speed, loop, picture-in-picture, full screen, double-tap ±10 s seeking, a remembered position and clear errors for codecs a browser can't play.

### Desktop app

- **Vault picker.** Redesigned:
  - High-DPI aware, matching the Windows light or dark theme.
  - Vault cards with status (ready, older format, not found, not a vault yet), keyboard navigation and an empty state.
  - Proper switches; the options are remembered.
- **"New vault…".** It warns that files already in a folder are never encrypted or imported. The old "Create / Transform" wording implied they were.
- **"CryptHaven is running" window.** It shows the gallery link, the phone link with a Copy button and the connection's security. Closing it keeps CryptHaven running in the tray.
- **Tray menu.** Plain labels. Double-click opens the gallery, and there are "Copy phone link" and "Show CryptHaven" entries. A Google Drive backup now reports its result as a notification instead of only printing to a console the windowed EXE does not have.

### Security hardening

- **TLS.** Handshakes run per connection, in a worker thread with a timeout, so a slow or idle client can no longer stall `accept()` for everyone.
- **Connections.** Concurrent connections are capped, and listeners use `SO_EXCLUSIVEADDRUSE` on Windows.
- **HTTP.** Correct HTTP/1.1 keep-alive with idle timeouts, and request bodies are read before any lock is taken.
- **Web protections.**
  - A Host-header allowlist, against DNS rebinding.
  - An Origin / `Sec-Fetch-Site` check on every change.
  - A strict CSP with no inline script.
  - COOP and CORP headers, and a generic `Server` header.
- **TLS key storage.** The certificate's private key moved from the vault folder to `%APPDATA%\CryptHaven\tls`. It is encrypted at rest, with a DPAPI-protected passphrase. An existing `vault_cert.pem` and `vault_key.pem` are imported on first run and then removed from the vault folder.
- **Input validation.** Stricter folder and file-name validation, including names that normalise to empty. Session count is capped.
- **Writes.** Ciphertext writes are create-only and must carry the v3 header. A refused or abandoned rewrite is rolled back and expires after 10 minutes, so it can't leave the vault blocked.
- **Image decoding.** Pillow decoding limits and decompression-bomb errors apply in the reference engine and tools.

### Upgrade notes

- The first unlock after upgrading must be done in a browser on the PC itself. It enrols the sign-in verifier; after that, any device works.
- Downloads are a convenience switch: anyone who can unlock can save what they see.
- Server-side export is replaced by in-browser ZIP downloads.
- Chrome and Edge cannot display HEIC photos or play HEVC video. Safari can.
- Videos are decrypted whole in browser memory before playing.

### Transport Security

- The HTTPS listener now prefers TLS 1.3 hybrid post-quantum key exchange, `X25519MLKEM768` (X25519 + ML-KEM-768), through Python 3.15's `ssl` module and OpenSSL 3.5. A client that supports the hybrid group but leads with an X25519 key share is moved to the hybrid group with a HelloRetryRequest.
- Added three TLS modes, chosen with `--tls-mode` or `CRYPTHAVEN_TLS_MODE`:
  - `hybrid` (default): TLS 1.3 only, with classical X25519/P-256/P-384 fallback.
  - `strict`: OpenSSL rejects any handshake that cannot use `X25519MLKEM768`.
  - `compat`: an explicit legacy path that also admits TLS 1.2 ECDHE AEAD clients.
- Conflicting or unknown TLS mode settings now stop startup with an error instead of falling back.
- **Behavior change:** the default minimum protocol is now TLS 1.3 (previously TLS 1.2). Devices that only support TLS 1.2 need `compat`.
- Before binding any listener, CryptHaven runs in-process handshakes against the live TLS context to verify the chosen mode. HTTPS does not start if any result is unexpected, and strict mode refuses runtimes that lack hybrid support.
- Added `GET /api/tls_status`, which reports the negotiated protocol, cipher and key-exchange group for the requesting connection. It is available before login.
- **Post-quantum certificate.** An ML-DSA-65 (FIPS 204) certificate is added beside the RSA-2048 one. OpenSSL serves it to clients that offer ML-DSA signatures (Edge 158 verified, giving fully post-quantum TLS) and RSA to everyone else.
  - The startup self-check proves both paths.
  - `/api/tls_status` and Settings report the server signature for each connection.
  - Verifying clients should trust `trust_bundle.pem`.
  - `CRYPTHAVEN_PQ_CERT=off` serves RSA only.

### Distribution

- The Windows EXE is now built with python.org Python 3.15.2, which bundles OpenSSL 3.5.9 and Tcl/Tk 9.0.4, using `tools/build_windows.ps1`. The script checks the Python package's SHA-256 and the Python Software Foundation signatures, then pins all build dependencies.
- `pillow-heif` is now 1.9.0. Version 1.5.0 has no Python 3.15 wheel.
- The packaged `--self-test` now runs TLS handshake probes for every mode inside the frozen EXE and can write a JSON report with `--self-test-report`. It accepts Tk 8.6 or 9.x.
- Added `--no-browser` and `--loopback-only` for local testing.

### Unchanged

- Vault encryption at rest (AES-256-GCM, Argon2id + AES-GCM key envelope), the on-disk formats and v1/v2 read compatibility are unchanged. Opening a v3 vault does not re-encrypt or migrate it.

## v0.3.1-alpha - 2026-08-05

### Fixed

- Excluded intentional folder-placeholder metadata from v1/v2 migration ciphertext preflight, preventing false "Indexed ciphertext is missing" failures.
- Fixed phone connectivity when Cloudflare WARP or another CGNAT tunnel was selected instead of the real Wi-Fi/Ethernet interface.
- Added multi-interface RFC1918 listener binding and automatic TLS certificate rotation when LAN address coverage changes.

### Integrity & Recovery

- Added an authenticated Vault Integrity & Repair dashboard for missing media, missing thumbnails, unindexed ciphertext, unexpected data entries, and context conflicts.
- Added safe thumbnail-reference clearing so available media can regenerate thumbnails.
- Added explicitly confirmed removal of unrecoverable missing-media index records.
- Added reversible quarantine for unindexed ciphertext instead of deletion.
- Added timestamped recovery bundles containing the encrypted pre-repair index, a repair manifest, and preserved companion ciphertext where applicable.

### Distribution

- Added regression and repair tests using synthetic vaults only, including WARP-like adapter selection and TLS SAN rotation.
- Updated the Windows executable and version-resource metadata for v0.3.1-alpha.

## v0.3.0-alpha - 2026-08-05

### Security

- Added context-bound v3 AES-256-GCM ciphertext for indexes, media, and thumbnails.
- Added Argon2id key derivation and an authenticated, atomically replaceable DEK/KEK envelope.
- Added strict path, request-size, session-expiry, CSRF, authentication, and migration validation.
- Added journaled v1 and v2 migration with staged authentication, rollback, and restart recovery.
- Added fail-closed migration preflight for missing, unindexed, or context-conflicting ciphertext.

### Fixed

- Removed stale PyInstaller `_MEI...` extraction directories from recent-vault history.
- Stopped packaged GUI builds from creating a vault beside their temporary extracted source.
- Preserved compatibility with v1 Fernet and v2 AES-GCM vaults while exposing migration for both.

### Distribution

- Added a reproducible PyInstaller specification and Windows version-resource metadata.
- Added a packaged self-test covering Tk initialization, AES-GCM round-trip, and tamper rejection.
