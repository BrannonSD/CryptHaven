CryptHaven 0.3.3-alpha (release candidate) upgrades the LAN HTTPS listener to prefer TLS 1.3 hybrid post-quantum key exchange, `X25519MLKEM768` (X25519 + ML-KEM-768).

**Strict mode.** `--tls-mode strict` (or `CRYPTHAVEN_TLS_MODE=strict`) requires the hybrid group. OpenSSL rejects any classical-only handshake.

**Compat mode.** `--tls-mode compat` is the explicit path for devices limited to TLS 1.2. It cannot be combined with strict: conflicting settings stop startup.

**Default minimum is now TLS 1.3.** Previously it was TLS 1.2.

**Checking a device.** `/api/tls_status` shows which key exchange a device negotiated. It is available before login.

**Authentication is still classical.** The self-signed certificate is RSA-2048 with SHA-256, so server authentication is not post-quantum.

**Vault data is unchanged.** Vault encryption, on-disk formats and legacy read compatibility are unchanged. Nothing is re-encrypted.

**Build.** The Windows binary is now built with python.org Python 3.15.2 and OpenSSL 3.5.9 using `tools/build_windows.ps1`. Its packaged self-test verifies every TLS mode inside the EXE.

See `docs/TRANSPORT_SECURITY.md` for modes, verification steps and what still uses classical cryptography.
