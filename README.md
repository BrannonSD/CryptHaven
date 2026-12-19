<p align="center">
  <img src="docs/brand/banner.png" alt="CryptHaven — your private photo and video gallery, decrypted only on your device" width="100%">
</p>

<p align="center">
  <a href="https://github.com/BrannonSD/CryptHaven/releases"><img alt="Version" src="https://img.shields.io/badge/version-v0.3.6--alpha-2f81f7?style=flat-square"></a>
  <img alt="Windows" src="https://img.shields.io/badge/host-Windows%2010%2F11-0078d4?style=flat-square">
  <img alt="Zero-knowledge" src="https://img.shields.io/badge/server-zero--knowledge-16a34a?style=flat-square">
  <img alt="AES-256-GCM" src="https://img.shields.io/badge/at%20rest-AES--256--GCM-16a34a?style=flat-square">
  <img alt="Post-quantum TLS" src="https://img.shields.io/badge/TLS-X25519MLKEM768-7c3aed?style=flat-square">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-eab308?style=flat-square"></a>
</p>

<p align="center">
  <b>A self-hosted photo and video library for your home network.</b><br>
  Your PC stores only ciphertext. Your browser holds the key and decrypts on the device you are holding.
</p>

<p align="center">
  <img src="docs/screenshots/gallery-desktop.jpg" alt="The CryptHaven gallery on a desktop browser" width="100%">
</p>

---

## Why CryptHaven

Most "private" galleries encrypt your files on disk, then decrypt them on the server whenever you look at them. CryptHaven works the other way round.

- **The server never sees your password.** You type it into the browser. The browser derives the key with Argon2id and sends the server only a one-way sign-in token.
- **The server never holds a key.** The key that unlocks your library is unwrapped inside the browser, as a non-extractable WebCrypto key. A static test in the suite fails if the request handler can even reference decryption code.
- **Decrypted photos never cross the network.** The PC serves encrypted blobs. Thumbnails, photos, videos and the file index are decrypted in your browser's memory, and dropped when you lock or close the tab.
- **Uploads are encrypted before they leave your phone.** New photos are encrypted in the browser and stored as written.
- **Post-quantum transport on top.** HTTPS prefers the hybrid `X25519MLKEM768` key exchange, and browsers that support ML-DSA (Edge 158 does) are also shown an ML-DSA-65 certificate. That makes the whole connection post-quantum.

Read the full design and its limits in **[docs/ZERO_KNOWLEDGE.md](docs/ZERO_KNOWLEDGE.md)**.

## A gallery you will actually enjoy using

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/live-viewer-desktop.jpg" alt="Viewing a Live Photo"></td>
    <td width="50%"><img src="docs/screenshots/player-desktop.jpg" alt="The built-in video player"></td>
  </tr>
  <tr>
    <td><b>Live Photos.</b> They play as you open them, play with sound while you press and hold, and play again from the <code>LIVE</code> badge.</td>
    <td><b>A real video player.</b> Seek bar with buffering, volume, speed, loop, picture-in-picture and full screen. Keyboard and touch gestures, and it remembers where you stopped.</td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/selection-desktop.jpg" alt="Selecting several items"></td>
    <td><img src="docs/screenshots/settings-desktop.png" alt="Settings and connection security"></td>
  </tr>
  <tr>
    <td><b>Organise in bulk.</b> Select with click, Shift-click, Ctrl+A or long-press. Move, favourite, download as ZIP or delete in one go.</td>
    <td><b>Know your connection.</b> Settings shows the negotiated TLS version and key exchange, library statistics, integrity checks and key rotation.</td>
  </tr>
</table>

<p align="center">
  <img src="docs/screenshots/gallery-phone.jpg" alt="Gallery on a phone" width="24%">
  <img src="docs/screenshots/drawer-phone.png" alt="Folders drawer on a phone" width="24%">
  <img src="docs/screenshots/viewer-phone.jpg" alt="Viewer on a phone" width="24%">
</p>

### The desktop app

<table>
  <tr>
    <td width="58%"><img src="docs/screenshots/launcher-desktop.png" alt="The vault picker"></td>
    <td width="42%"><img src="docs/screenshots/running-desktop.png" alt="The CryptHaven is running window"></td>
  </tr>
  <tr>
    <td><b>Vault picker.</b> Recent vaults with their status: ready, older format, not found, or not a vault yet. Keyboard friendly, follows the Windows light or dark theme, and sharp on high-DPI screens.</td>
    <td><b>Running window.</b> The gallery link for this PC, the phone link with a Copy button, and the connection's security. Close it and CryptHaven keeps running in the tray.</td>
  </tr>
</table>

### Highlights

| | |
|---|---|
| **Timeline grid** | Month headers, adjustable tile size, instant search, and filters for Photos, Videos and Live Photos. Thumbnails decrypt in view order, so the screen you are looking at fills first. |
| **Viewer** | Swipe or use the arrow keys to browse. Pinch or scroll to zoom. Double-click or double-tap for pixel-level detail on large photos, then repeat to fit. Swipe down to close. Includes a details panel and honours EXIF orientation. |
| **Live Photos** | Upload the still and its `.MOV` together (as an iPhone exports them, e.g. `IMG_0042.HEIC` + `IMG_0042.MOV`) and they are paired into one Live Photo. Downloading one gives you both files. |
| **Video** | A custom player with seek-by-drag, buffered range, volume, 0.5×–2× speed, loop, picture-in-picture and full screen. Double-tap either side seeks 10 s on touch screens. |
| **Folders** | Nested folders with rename, move and delete (keep or remove the contents). The current folder expands in the sidebar, and subfolder chips sit above the grid. |
| **Uploads** | Drag and drop or pick files. They are encrypted on your device, with per-file progress and batched index updates. |
| **Large files** | Once you allow large files (Settings › Security), photos and videos over 64 MB are encrypted and stored as 16 MB parts, with no 128 MB limit. Each part is read back and confirmed on the PC before an upload counts. This is one-way: the vault then opens only in v0.3.5 or newer. |
| **Maintenance** | Integrity scan, duplicate finder, migration of older v2 vaults, data-key rotation and password change. All of it runs in the browser. |
| **Phone friendly** | Installable as a home-screen app, safe-area aware, with a drawer sidebar, long-press selection and touch gestures throughout. |
| **Light and dark** | Follows the system theme, or pick one in Settings. |

## How it works

```mermaid
sequenceDiagram
    autonumber
    participant B as Your browser
    participant S as CryptHaven on your PC
    participant D as Vault folder (ciphertext only)
    B->>S: GET /api/vault/public (salt and Argon2id parameters)
    Note over B: material = Argon2id(password, salt)<br/>token = SHA-256("CryptHaven-auth-v1:" ‖ material)
    B->>S: POST /login { token }
    S->>D: compare SHA-256(token) with vault_auth.json
    S-->>B: session cookie (HttpOnly, Secure, SameSite=Strict)
    B->>S: GET key envelope, encrypted index, encrypted blobs
    S->>D: read files, unchanged
    S-->>B: ciphertext
    Note over B: unwrap the data key, decrypt the index,<br/>thumbnails and media in memory
```

The sign-in token proves you know the password, but it cannot decrypt anything. The key is derived from `material`, and the server never sees `material`. The vault format on disk is the same AES-256-GCM, context-bound v3 format that earlier versions wrote.

## Security at a glance

| Protects against | How |
|---|---|
| Someone copying the vault folder or a backup | AES-256-GCM. The key is wrapped under an Argon2id-derived key (t=3, m=64 MiB, p=4). Each ciphertext is bound to its role and ID. |
| A curious or compromised server **process** reading your library | It holds no password, key or plaintext. It stores and serves ciphertext only. |
| Someone on your Wi-Fi recording traffic | TLS 1.3 with a hybrid post-quantum key exchange by default, and HSTS. |
| Password guessing over the network | Argon2id runs in the browser for every attempt, and the server locks an IP out for 15 minutes after 5 failures. |
| Web attacks | Strict CSP with no inline script, an origin check and CSRF token on every change, a Host allowlist against DNS rebinding, and SameSite=Strict cookies. |
| Interrupted migrations and rewrites | Staged, journaled swaps with automatic rollback. Recovery bundles are kept for password changes and repairs. |

**Limits, stated plainly.**

- The page and its JavaScript come from your PC. Someone who controls the PC could serve modified code that captures your password the next time you unlock. Keep the host PC trustworthy.
- The server can see how many files you have, their encrypted sizes, and when they are accessed.
- Server authentication is post-quantum (ML-DSA-65) only for browsers that support it; Edge 158 does. Others, such as Safari's engine, get the classical RSA-2048 certificate.
- Anyone who can unlock the vault can save what they see. "Allow downloads" only shows or hides the download controls.

See [SECURITY.md](SECURITY.md) and [docs/TRANSPORT_SECURITY.md](docs/TRANSPORT_SECURITY.md).

## Quick start

### Windows app

1. Download `CryptHaven-v0.3.6-alpha.exe` from [Releases](https://github.com/BrannonSD/CryptHaven/releases). You can also build it yourself, as described below.
2. Run it. In the launcher, pick **New vault…** and choose an empty folder, or **Open folder…** for an existing vault. Recent vaults are listed with their status. Files already in a folder are never encrypted or imported; add photos by uploading them in the gallery.
3. Your browser opens `https://127.0.0.1:8443`. Accept the self-signed certificate warning, or install and trust the certificate first.
4. Choose a strong password. **It cannot be recovered.** CryptHaven has no reset mechanism by design.
5. The **CryptHaven is running** window shows your phone link, for example `https://192.168.1.20:8443`, with a Copy button. The same link is under **Copy phone link** in the tray menu. Open it on your phone on the same Wi-Fi, then add it to your home screen.

Closing the window keeps CryptHaven running in the notification area. Use the tray icon to open the gallery, show the window again, back up to Google Drive, switch vaults or quit.

> **Upgrading from v0.3.2 or earlier?** The first unlock after the upgrade must happen in a browser on the PC itself, at `https://127.0.0.1:8443`. That first unlock records the sign-in verifier, and the server only accepts this setup step from the PC. After that, any device on your network works as before. See [Upgrading](#upgrading) below.

### From source

```powershell
git clone https://github.com/BrannonSD/CryptHaven.git
cd CryptHaven
pip install -r requirements.txt
python crypthaven_server.py                 # GUI launcher
python crypthaven_server.py --vault-dir D:\Photos\Vault --headless
```

Use Python 3.15+ with OpenSSL 3.5+ for post-quantum key exchange. On older interpreters the default mode falls back to classical key exchange and says so.

## Using the gallery

| Where | Keys and gestures |
|---|---|
| Gallery | `/` search · `S` select mode · `Ctrl+A` select all · `U` upload · long-press to select on touch |
| Viewer | `←` `→` previous/next · `Esc` close · `+` `−` `0` zoom · `F` favourite · `I` details · `D` download · `Delete` delete · swipe down to close |
| Video | `Space`/`K` play/pause · `J` `L` ±10 s · `Shift+←` `Shift+→` ±5 s · `M` mute · `↑` `↓` volume · double-click for full screen · double-tap either side to seek on touch |
| Live Photo | Plays on open · press and hold to play with sound · hover or tap the `LIVE` badge |

**Format support.** JPEG, PNG, GIF, WebP, AVIF and BMP display in any current browser that supports them. HEIC photos and HEVC videos from iPhones display in Safari. Other browsers show the stored preview frame if there is one. Otherwise they explain the problem and offer the original file for download when downloads are allowed.

## Upgrading

v0.3.3 keeps the on-disk vault format and reads v2 (AES-GCM) vaults. What changes:

- **First unlock on the PC.** As described above, this creates `vault_auth.json`. It holds only a SHA-256 hash of the sign-in token, nothing that can decrypt the vault.
- **Certificate moved.** The TLS certificate and key move out of the vault folder into `%APPDATA%\CryptHaven\tls`. The private key is encrypted, and its passphrase is protected with Windows DPAPI. On first run, an existing `vault_cert.pem` and `vault_key.pem` are imported and then removed from the vault folder.
- **Older vaults.** v2 vaults open normally. **Settings → Maintenance → Migrate to v3** re-encrypts everything in the browser and commits the result through a journaled swap on the server.
- **v1 vaults are no longer supported (v0.3.5).** CryptHaven still recognises the original v0.1.x format (Fernet), but it refuses to open it and changes nothing in it.
- **Locking.** Lock now signs out every device.
- **Exports.** Downloading a selection builds the ZIP in the browser. The server cannot export plaintext.

Keep an independent backup before any migration.

## Configuration

| Flag / variable | Meaning |
|---|---|
| `--vault-dir <path>` / `CRYPTHAVEN_VAULT_DIR` | Open this vault directly. |
| `--headless` | No launcher window. |
| `--no-browser` | Don't open a browser on start. |
| `--loopback-only` | Listen on `127.0.0.1` only, with no LAN listeners. |
| `--tunnel-port <port>` / `CRYPTHAVEN_TUNNEL_PORT` | Add a listener on `127.0.0.1:<port>` for a Cloudflare Tunnel connector. Off by default. See [docs/REMOTE_ACCESS.md](docs/REMOTE_ACCESS.md). |
| `--tls-mode hybrid\|strict\|compat` / `CRYPTHAVEN_TLS_MODE` | Key-exchange policy (default `hybrid`). See [docs/TRANSPORT_SECURITY.md](docs/TRANSPORT_SECURITY.md). |
| `CRYPTHAVEN_PORT`, `CRYPTHAVEN_HTTPS_PORT` | Ports (defaults `8080` for the redirect, `8443` for HTTPS). |
| `CRYPTHAVEN_ALLOW_DOWNLOADS=true` | Show download controls by default. This is a convenience switch, not a protection. |
| `CRYPTHAVEN_MAX_UPLOAD_MB` | Largest single upload request, in MB (default `128`). Without large files, this is the largest file; with large files, files over 64 MB go up as 16 MB parts instead. |
| `CRYPTHAVEN_MIN_FREE_MB` | Free space to keep on the vault's drive, in MB (default `1024`). Writes that would go below it are refused, so the index can always be saved. |
| `CRYPTHAVEN_ALLOWED_HOSTS` | Extra host names to accept, comma separated. The default is localhost and the PC's LAN addresses. |
| `CRYPTHAVEN_ENABLE_SHUTDOWN=true` | Allow the authenticated "shut down this PC" action. |
| `CRYPTHAVEN_TLS_DIR` | Use a different folder for the TLS certificate store. |

CryptHaven is built for a trusted home network. Do not expose it directly to the internet.

### Away from home

To open a vault from another network, put Cloudflare Tunnel and Cloudflare Access in front of it. Nothing is opened on your router, and only people Access lets in ever reach the PC. On Windows, `tools/remote_vault.ps1` sets this up once. After that, one double-click starts it; the script checks that the Access login is in front, and stops everything if it isn't. See [docs/REMOTE_ACCESS.md](docs/REMOTE_ACCESS.md).

## Building and testing

```powershell
pwsh tools/build_windows.ps1          # pinned Python 3.15.2 + OpenSSL 3.5 toolchain → dist\*.exe + .sha256
python -m unittest test_security test_tls_policy test_hardening test_zero_knowledge test_browser_crypto
python tools/make_test_vault.py --out D:\scratch\test-vault --profile vault01   # synthetic vault, 1,550 items
python tools/e2e_smoke.py --base-url https://127.0.0.1:8443 --password ... --out shots --browser both
```

- The unit suites cover TLS policy, hardening, the zero-knowledge API, and byte-for-byte compatibility between the browser engine and the Python reference implementation in both directions.
- The end-to-end script drives Edge and WebKit through sign-in, browsing, the viewer, the player, Live Photos, uploads, folders, settings and lock. It fails if the password or any plaintext media ever appears on the wire.
- Test only against synthetic vaults.

## Credits

- Argon2id in the browser: [hash-wasm](https://github.com/Daninet/hash-wasm) 4.12.0, MIT. It is bundled unmodified; see `third_party/hash-wasm`.
- Sample photos in `sample_media` are used for demos and screenshots.

## License

MIT. See [LICENSE](LICENSE).

<p align="center"><sub>Made by <a href="https://github.com/BrannonSD">BrannonSD</a></sub></p>
