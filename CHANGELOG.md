# Changelog

## v0.3.3-alpha - 2026-12-03 (release candidate)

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
- The server certificate is unchanged: RSA-2048 with SHA-256. Authentication remains classical; see `docs/TRANSPORT_SECURITY.md`.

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
