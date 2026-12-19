# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| v0.3.6  | ✅ Active |
| v0.3.5  | Previous release |
| < v0.3.5 | ❌ Withdrawn. Earlier releases are no longer published; v0.1.x and v0.2.x can erase a current vault's index |

## Security model (v0.3.3+)

CryptHaven v0.3.3 moves all vault cryptography into the browser. The local server stores and serves ciphertext. It never receives the vault password, and never holds the key-encryption key, the data-encryption key, or decrypted media. The full design, and what it does and does not protect, is in [docs/ZERO_KNOWLEDGE.md](docs/ZERO_KNOWLEDGE.md).

### At rest (format unchanged since v0.3.0)

- **Encryption.** AES-256-GCM for the index, media and thumbnails. Associated data binds each ciphertext to its role and identifier (`CryptHaven:v3:<context>`).
- **Key wrapping.** A versioned key envelope wraps a random 256-bit DEK under an Argon2id-derived KEK (time_cost=3, memory_cost=64 MiB, parallelism=4, 256-bit salt). A password change re-wraps the DEK without re-encrypting media. Envelope version 2 (v0.3.5+) is the same wrap; it marks a vault that may store large media as parts, and every earlier release refuses to unlock it. The version is part of the wrap's associated data, so it cannot be edited back to 1.
- **Older formats.** v0.2.x vaults (AES-GCM without context binding) remain readable and can be migrated to v3 from the browser. The original v0.1.x format (Fernet: AES-128-CBC + HMAC-SHA256, PBKDF2) is no longer supported from v0.3.5: such a vault is recognised and refused, and nothing in it is changed.

### In the browser

- **Implementation.** Key derivation uses hash-wasm 4.12.0, bundled unmodified, running Argon2id in a Web Worker. Encryption and decryption use the browser's WebCrypto API. Both are byte-compatible with the Python reference implementation, which is tested in both directions.
- **Keys.** The DEK is held as a non-extractable `CryptoKey`. Locking, closing the tab or 15 minutes of inactivity drops the keys and all decrypted object URLs.
- **Sign-in.** The browser sends the server only `token = SHA-256("CryptHaven-auth-v1:" ‖ Argon2id output)`. The server compares `SHA-256(token)` with `vault_auth.json`. The token cannot decrypt anything.

### Server hardening

- **Request handling.**
  - Strict request-size limits and a cap on concurrent connections.
  - Per-connection TLS handshakes with timeouts, and HTTP keep-alive with idle timeouts.
- **Web protections.**
  - CSRF tokens on every authenticated change, plus an Origin / `Sec-Fetch-Site` check.
  - A Host-header allowlist against DNS rebinding.
  - A strict Content-Security-Policy (`script-src 'self' 'wasm-unsafe-eval'`, no inline script), plus COOP, CORP, `X-Frame-Options` and `nosniff`.
- **Sessions.**
  - HttpOnly, Secure, SameSite=Strict cookies, ending after 15 minutes of inactivity or 8 hours.
  - **Lock** ends every session.
  - The server locks an IP out for 15 minutes after 5 failed sign-ins.
- **Writes.** Blobs are create-only and must carry the v3 header. Index updates use optimistic concurrency (`If-Match`). Migration and key rotation go through a journaled swap with recovery bundles and automatic rollback.
- **Setup.** First-time setup (creating a vault, or enrolling the sign-in verifier after an upgrade) is accepted only from the PC itself.
- **Paths.** All file access is confined to the vault's `data` directory, with validated identifiers.
- **TLS key storage.** The certificates' private keys are no longer stored in the vault folder. They are kept PKCS#8-encrypted in a per-user store.
  - **Windows:** the store is `%APPDATA%\CryptHaven\tls`, and the passphrase is protected by DPAPI, bound to your Windows account.
  - **Linux:** the store is `$XDG_CONFIG_HOME/CryptHaven/tls`, or `~/.config/...` when that is unset. There is no DPAPI, so the passphrase file and the keys are owner-only (`0600`), the same model as SSH host keys. Anyone with your user account or root can read them.

### Transport

TLS 1.3 by default, with HSTS. Key exchange prefers hybrid post-quantum `X25519MLKEM768`. Strict mode requires it; compat mode explicitly re-enables TLS 1.2. The chosen mode is verified with in-process handshakes before any listener binds.

Server authentication uses two self-signed certificates chosen per connection: **ML-DSA-65 (post-quantum)** for clients that offer it (Edge 158 verified), and **RSA-2048 (classical)** for the rest. See [docs/TRANSPORT_SECURITY.md](docs/TRANSPORT_SECURITY.md).

### Integrity and recovery

- **Integrity scan.** Runs in the browser. It reports missing media or thumbnails, unindexed ciphertext, unexpected entries and context conflicts.
- **Repairs.** They never invent content. Unindexed ciphertext is quarantined rather than deleted.
- **Recovery bundles.** Password changes, quarantines and integrity repairs keep the encrypted pre-change index and envelope in `vault_recovery`. Migrations and key rotations keep journaled backups until the swap completes. Deleting photos is final.

Keep an independent, separately protected backup before any migration. Transactional recovery protects against interruption. It does not replace disaster recovery for disk failure, malware or deletion.

## Reporting a Vulnerability

Please do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.

Instead, report them via GitHub Security Advisories by clicking on the "Security" tab in this repository and selecting "Report a vulnerability".

### Response Timeline
- We will acknowledge receipt of your vulnerability report within 72 hours.
- We will send you regular updates about our progress.
- We will notify you when the vulnerability is fixed and when the fix is released.

### What Constitutes a Vulnerability
- Authentication or authorization bypass
- Any path by which the server process could obtain the password, a key, or plaintext
- Cross-site scripting (XSS) or Cross-Site Request Forgery (CSRF) in the web UI
- Weaknesses in the encryption or key derivation implementation
- Path traversal or arbitrary file access
- Session token leakage or fixation

### Scope Note
CryptHaven is designed as a **trusted local-network server** and is **not** intended for direct public-internet exposure.

- **The host serves the gallery's code.** A compromised host could serve modified JavaScript that captures the password at the next unlock. Keeping the host PC trustworthy is therefore part of the model.
- **The unlocked device.** A device with an unlocked gallery holds the DEK and the decrypted media you are viewing. Malware on that device is out of scope.
- **The certificate.** The default self-signed certificate encrypts traffic, but it must be explicitly verified or trusted to resist an active impersonation attack on the LAN.
