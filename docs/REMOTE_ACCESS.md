# Remote access (Cloudflare Tunnel + Access)

By default CryptHaven is **LAN-only**. It listens on loopback and private home-network addresses, and it rejects any other `Host`. To reach a vault from another network (a phone on mobile data, say), run a Cloudflare Tunnel connector beside it and put Cloudflare Access in front. Nothing is opened on your router.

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

## Setting it up

1. **Unlock once on the PC first.** Upgraded vaults need their sign-in verifier, and that step is PC-only.
2. **In Cloudflare Zero Trust:**
   - Add **One-time PIN** as a login method.
   - Create a **self-hosted Access application** for the hostname, with a policy that allows only your email.
   - Note the application's audience (AUD) tag.
3. **Create a remotely managed tunnel.** Give it one ingress rule for the hostname:
   - `service: https://127.0.0.1:<tunnel-port>`
   - `originRequest.caPool`: the `server_cert.pem` in CryptHaven's TLS store
   - `originRequest.httpHostHeader`: the hostname
   - `originRequest.access`: `required: true`, plus your team name and the AUD tag

   End the ingress with a catch-all `http_status:404` rule. Then add a proxied CNAME from the hostname to `<tunnel-id>.cfargotunnel.com`.
4. **Start CryptHaven:**
   ```powershell
   $env:CRYPTHAVEN_ALLOWED_HOSTS = "<hostname>"
   python crypthaven_server.py --vault-dir <vault> --headless --tunnel-port 39444
   ```
5. **Start the connector** with the tunnel token in `TUNNEL_TOKEN`:
   ```powershell
   cloudflared tunnel --no-autoupdate --protocol quic --post-quantum run
   ```

Opening the hostname should show Cloudflare's sign-in page, never the vault, until you have entered the emailed code.

## Limits

- **Upload size.** Cloudflare's free plan limits a request to 100 MB, so larger single uploads fail through the tunnel. They still work on the LAN.
- **Index uploads.** Every library change (favorite, move, upload) uploads the whole encrypted index. That is about 0.5 MB for 1,500 items. The gallery updates on screen at once and finishes the upload in the background.
- **Availability.** The PC must stay on and connected.

## Verified (2026-12-03, synthetic vault)

- **Access gate.** Without an Access session, `/`, the API, the encrypted index and the scripts all answer with a redirect to Cloudflare's login.
- **Edge, through the internet path.** The full gallery E2E (sign-in, browsing, viewer, player, Live Photos, settings, lock) passes. The browser negotiated `X25519MLKEM768` to the edge, and cloudflared used post-quantum QUIC.
- **Tunnel listener tests.** `test_tunnel.py` (7 tests) runs in CI on Windows and Linux.
