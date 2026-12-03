CryptHaven 0.3.3-alpha (release candidate) is a major update. The gallery is rebuilt, and all decryption moves into your browser.

**Zero-knowledge.** Your password, your keys and your decrypted photos never reach the server. The browser derives the key with Argon2id and sends only a one-way sign-in token. Photos, videos, thumbnails and the file list are decrypted on the device you are holding. The PC stores and serves ciphertext only. See `docs/ZERO_KNOWLEDGE.md`.

**A new gallery.**
- A redesigned timeline grid, viewer, folders, selection, uploads and settings, in light and dark, built for phones first.
- A new built-in video player.
- Proper Apple Live Photo support: upload the still and its `.MOV` together, and they play on open or while you press and hold.

**A new desktop app.**
- A polished vault picker that is sharp on high-DPI screens and shows each vault's status.
- A "CryptHaven is running" window with your phone link and a Copy button.
- A clean tray menu.

**Post-quantum transport.** HTTPS prefers TLS 1.3 hybrid `X25519MLKEM768`. `--tls-mode strict` requires it, and `--tls-mode compat` admits TLS 1.2 devices. Browsers that support ML-DSA (Edge 158 does) are also shown an ML-DSA-65 certificate, which makes the connection post-quantum end to end. Others, such as Safari's engine, get the classical RSA-2048 certificate.

**Hardening.**
- Handshakes run per connection with timeouts, and connections are capped.
- A Host allowlist and Origin checks, plus a strict CSP with no inline script.
- Create-only ciphertext writes, and journaled rewrites with rollback.
- The TLS private key moves out of the vault folder into a DPAPI-protected store.

**Before you upgrade.**
- Keep an independent backup.
- The first unlock after upgrading must be done in a browser on the PC itself, at `https://127.0.0.1:8443`. It enrols the sign-in verifier.
- Lock now signs out every device.
- The vault format on disk is unchanged, and v1/v2 vaults still open. Migrate them from Settings → Maintenance.

**Known limits.**
- Chrome and Edge can't display HEIC or play HEVC; Safari can.
- Videos are decrypted whole in memory.
- "Allow downloads" only shows or hides the download controls.
- Not yet verified on a physical iPhone or from a second device on a real LAN.

**Build.** Built with python.org Python 3.15.2 and OpenSSL 3.5.9 by `tools/build_windows.ps1`. Its packaged self-test verifies every TLS mode inside the EXE.
