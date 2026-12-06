# Rust server port (preview)

**Status:** working preview on the `feat/rust-server` branch. The Python server is still what ships. This branch exists to prove the port, measure it, and track what is left.

## Why a port is realistic now

Since v0.3.3 the browser does all vault cryptography: Argon2id, unwrapping the data key, and AES-GCM. The server only checks a one-way sign-in token, stores and serves ciphertext, and swaps re-encrypted vaults in through a journal. That made the server small enough to port with confidence. The same browser client and the same end-to-end tests run against both servers.

What Rust buys:

- **One self-contained binary**, with the web gallery compiled in. No Python runtime and nothing unpacked to a temp folder at every start.
- **Windows and Linux from one codebase.** Platform-specific code is confined to `src/platform.rs`:
  - TLS key passphrase: DPAPI on Windows, a 0600 file on Linux.
  - Config directory: `%APPDATA%`, or the XDG directory on Linux.
  - Free-disk queries and listener options.
- **Memory-safe parsing at the network edge** (hyper and rustls), with TLS from rustls on aws-lc-rs.

## Parity with the Python server

| Area | Rust preview |
|---|---|
| Zero-knowledge API (every route, status code and JSON shape) | ✅ same client, same E2E |
| Vault files, journal and crash recovery | ✅ same formats, so each server recovers the other's interrupted rewrite |
| TLS modes `hybrid` / `strict` / `compat` | ✅ `X25519MLKEM768` preferred, strict and compat as before |
| ML-DSA-65 certificate beside RSA-2048, chosen per connection | ✅ |
| Startup self-check that refuses to serve if the policy isn't proven | ✅ 5 in-memory probes per mode |
| TLS store shared with Python (same files, DPAPI passphrase, encrypted PKCS#8) | ✅ switching servers keeps the certificates |
| Hardening (connection cap, handshake and idle timeouts, Host allowlist, Origin check, CSP and isolation headers, size limits, rate limit, sessions, CSRF) | ✅ |
| Header scan, inventory, recovery bundles, quarantine | ✅ |
| Desktop launcher, running window, tray icon | ❌ headless only for now |
| Google Drive backup | ❌ returns a clear error |
| Import of a legacy PKCS#1 certificate key | ❌ PKCS#8 only; a fresh certificate is generated otherwise |
| Certificate rotation before expiry | ⚠️ regenerates when listener addresses change, not yet on expiry (certificates last 10 years) |

## Known differences

- **Key-exchange preference.**
  - rustls picks the group in the *client's* preference order. OpenSSL, as configured in the Python server, moves a hybrid-capable client off an X25519-first key share with a HelloRetryRequest.
  - Browsers list `X25519MLKEM768` first, so they negotiate it either way. Only a client that deliberately prefers X25519 gets X25519 from the Rust server.
- **TLS 1.2 (compat mode only).**
  - rustls filters the offered signature schemes by the offered *suites*, not by the version, before choosing the certificate.
  - A synthetic client that offers TLS 1.3 suites and ML-DSA while allowing only TLS 1.2 would be refused. Real TLS-1.2-only devices offer neither TLS 1.3 suites nor ML-DSA, and the self-check proves they are served.

## Verified (2026-12-03, this PC)

- **`cargo test`:** 11 unit tests pass. They cover ID validation, envelope canonicalization, ciphertext markers, origin and host rules, percent-decoding, dates, JSON layout and asset assembly.
- **`--self-test`:** all three TLS modes are proven in the binary.
  - `hybrid`: browser-like clients get `X25519MLKEM768` with an `mldsa65` signature. Classical-signature clients get RSA, and classical-only clients get `x25519`.
  - `strict`: refuses classical key exchange.
  - `compat`: admits TLS 1.2 clients with RSA.
- **Full browser E2E (`tools/e2e_smoke.py`), unchanged from the Python server.**
  - Edge passes, over `X25519MLKEM768` with ML-DSA-65 server authentication.
  - WebKit (phone layout) passes on 3 of 4 runs. One run timed out once clicking *Create* in the New Folder dialog and has not reproduced since. The E2E now keeps Playwright's full call log so any recurrence names the blocking element.
- **Legacy migration E2E (`tools/e2e_migration.py`).** v1 and v2 vaults are migrated to v3, rotated and reopened through the Rust journaled rewrite. Only v3 files remain afterwards.
- **Interoperability.** The Rust server served vaults written by the Python tooling, including the 1,550-item vault01-like profile.

| On this PC (Windows 11, same synthetic vault) | Python EXE (v0.3.3-alpha) | Rust preview |
|---|---|---|
| Download size | 33 MB | **3.8 MB** |
| Start to first HTTPS response | 3.2–7.6 s | **1.0–1.7 s** |
| Memory after sign-in + browsing 120 thumbnails (working set / private) | ~72 MB / ~38 MB | **~23 MB / ~7 MB** |

Both startup figures include the full TLS self-check. Every vault operation is disk- and network-bound, and the browser does the cryptography, so day-to-day gallery speed is about the same on either server.

## Plan to replace the Python server

1. **Desktop parts.**
   - Tray icon and menu via `tray-icon`/`muda`.
   - The picker and the running window, either native or as a small WebView2 page reusing the gallery's design system.
2. **Drive backup.** Port it, and import legacy PKCS#1 keys.
3. **CI.** Run the browser E2E suite against both servers on every PR: Edge on Windows, Chromium on Linux.
4. **Soak.** Run the Rust server on a copy of a long-lived vault for a release cycle, comparing logs and recovery behaviour.
5. **Ship.** Switch the release artifact to the Rust binary for Windows and add a Linux build. Keep the Python server as the reference implementation and test oracle.

## Build

```bash
cd rust
cargo test
cargo build --release          # target/release/crypthaven(.exe)
./target/release/crypthaven --self-test
./target/release/crypthaven --vault-dir <vault> --loopback-only --no-browser
```

On Windows, `aws-lc-sys` compiles with the MSVC toolchain (Visual Studio Build Tools); NASM is not needed, because prebuilt objects are used. On Linux, a C compiler is enough.
