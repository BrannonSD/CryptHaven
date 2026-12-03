CryptHaven 0.3.4-alpha adds optional access from outside your home network through Cloudflare Tunnel and Cloudflare Access. Without it, CryptHaven stays LAN-only, exactly as before.

**Remote access, off by default.**
- `--tunnel-port` adds a loopback-only listener for a cloudflared connector. Nothing is opened on your router.
- Visitors must pass Cloudflare Access (for example, a one-time code sent to your email) before anything reaches the PC.
- Requests through the tunnel are never treated as "this computer", and failed sign-ins are rate-limited per visitor.
- The vault stays zero-knowledge. Cloudflare relays ciphertext and the sign-in token, but never sees your password, your keys or a decrypted photo.
- The connection report tells you honestly that your browser's TLS ends at Cloudflare.

**One-command start on Windows.**
- `tools/remote_vault.ps1` is set up once. After that, a double-click starts the server and the tunnel and checks everything first.
- It refuses folders that aren't vaults. On a vault's first run, it waits for the one-time unlock on the PC.
- It prefers post-quantum QUIC for the tunnel.
- Before announcing the address, it confirms that Cloudflare Access is in front. If the address ever serves anything else, it shuts everything down.
- `status` and `stop` are one click too, and `backup` makes SHA-256-verified copies.
- See `docs/REMOTE_ACCESS.md`.

**Smaller changes.**
- Favorites respond instantly.
- Responses carry `Cache-Control: no-transform`.
- Server logs are complete when output is redirected.

**Known limits.**
- Through the tunnel, Cloudflare's free plan limits a single upload to 100 MB.
- The PC must stay on and awake.
- Not yet verified on a physical iPhone.

**Build.** Built with python.org Python 3.15.2 and OpenSSL 3.5.9 by `tools/build_windows.ps1`. Its packaged self-test verifies every TLS mode inside the EXE.
