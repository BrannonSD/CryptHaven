# Transport security (HTTPS)

This page covers the HTTPS listener from v0.3.3-alpha onward. Vault encryption at rest is unchanged: AES-256-GCM for indexes, media and thumbnails; Argon2id plus AES-GCM for the v3 key envelope. The on-disk formats and v1/v2 read compatibility are also unchanged. Nothing in this release re-encrypts or migrates a vault.

## Summary

- **Key exchange:** TLS 1.3 with the hybrid group `X25519MLKEM768` (X25519 combined with ML-KEM-768) is preferred by default. A recorded session stays confidential as long as either X25519 or ML-KEM-768 holds, which is the protection against "harvest now, decrypt later".
- **Authentication is post-quantum where the client supports it.** CryptHaven holds two self-signed certificates and OpenSSL picks one per connection from the signature algorithms the client offers. Clients that offer ML-DSA get an **ML-DSA-65** (FIPS 204) certificate; Edge 158 does, so its connections are post-quantum end to end. Clients that don't get the **RSA-2048** certificate, among them Playwright's WebKit build (the engine Safari uses) and Windows Schannel. Trusting or verifying the certificate is still what stops an active impersonator on your LAN. See [Post-quantum certificate](#post-quantum-certificate-ml-dsa-65).
- **Implementation:** CryptHaven calls Python's `ssl` module, which is backed by OpenSSL. It implements no cryptography itself. Hybrid groups need Python 3.15+ (for `SSLContext.set_groups()` and `SSLSocket.group()`) and OpenSSL 3.5+. The Windows release EXE bundles python.org Python 3.15.2 with OpenSSL 3.5.9.

## Modes

| Mode | Select with | TLS versions | Server group order | Classical-only clients |
|------|-------------|--------------|--------------------|------------------------|
| `hybrid` (default) | nothing, `--tls-mode hybrid`, or `CRYPTHAVEN_TLS_MODE=hybrid` | 1.3 only | `X25519MLKEM768` / `X25519:secp256r1:secp384r1` | Accepted on X25519, P-256 or P-384 |
| `strict` | `--tls-mode strict` or `CRYPTHAVEN_TLS_MODE=strict` | 1.3 only | `X25519MLKEM768` only | **Rejected** with a TLS `handshake_failure` alert |
| `compat` | `--tls-mode compat` or `CRYPTHAVEN_TLS_MODE=compat` | 1.2 and 1.3 | same as `hybrid` | Accepted; TLS 1.2 limited to ECDHE with AES-GCM or ChaCha20-Poly1305 |

- The `/` in the group list is OpenSSL 3.5 tuple syntax. Because `X25519MLKEM768` sits alone in the first tuple, a client that supports it is moved to it with a HelloRetryRequest, even when the client led with an X25519 key share.
- **Strict is enforced by OpenSSL.** It is not a version check or a log message. The server's only key-exchange group is `X25519MLKEM768`, so a client that cannot offer it cannot complete a handshake.
- **The modes can't be mixed.** `compat` is a mode, not a separate switch, so it can never be combined with `strict`. If `--tls-mode` and `CRYPTHAVEN_TLS_MODE` are both set and disagree, CryptHaven shows an error and exits with code 2 without opening any listener. Unknown values are refused the same way.
- **Change from v0.3.2:** the default minimum version moved from TLS 1.2 to TLS 1.3. Current Safari, Chrome, Edge and Firefox all support TLS 1.3. Use `compat` only for a device that predates TLS 1.3, such as iOS before 12.2.

### Startup self-check

Before any HTTPS socket is bound, CryptHaven runs four in-memory handshakes against the exact `SSLContext` that will serve the listeners. Each probe client validates the certificate. The probes are:

- a hybrid-only client
- a hybrid-capable client that leads with an X25519 key share
- a classical-only TLS 1.3 client
- a TLS 1.2-only client
- with the ML-DSA certificate loaded: a client that offers only classical signatures (it must get the RSA certificate) and one that offers `mldsa65` (it must get the ML-DSA certificate)

Each probe must be accepted or rejected as the mode requires, and hybrid probes must negotiate `X25519MLKEM768`. If any result differs, HTTPS does not start.

On a runtime without hybrid support (for example, running from source on Python 3.14 or older):

- `strict` refuses to start.
- `hybrid` and `compat` run with OpenSSL's classical defaults and say so plainly. The console banner and `/api/tls_status` both report `CLASSICAL key exchange only` along with the reason.

The packaged EXE also accepts `--self-test --self-test-report <file.json>`. This runs the probes for all three modes inside the frozen executable and writes the results, including the bundled OpenSSL version.

## Checking what a client negotiated

`GET /api/tls_status` works before login, so you can check a device before typing a password. It returns only the requesting connection's TLS parameters and the server policy, never vault data:

```json
{
  "tls_version": "TLSv1.3",
  "cipher": "TLS_AES_256_GCM_SHA384",
  "key_exchange_group": "X25519MLKEM768",
  "hybrid_post_quantum_key_exchange": true,
  "server_tls_mode": "hybrid",
  "server_signature": "mldsa65",
  "server_policy": "mode=hybrid, TLSv1.3+, prefers X25519MLKEM768, classical TLS 1.3 fallback allowed; ML-DSA-65 certificate for clients that support it, RSA-2048 otherwise; self-check passed (OpenSSL 3.5.9 29 Sep 2026)",
  "certificate": "ML-DSA-65 self-signed (post-quantum authentication)",
  "post_quantum_authentication": true,
  "server_offers_post_quantum_certificate": true
}
```

That is what Edge 158 receives. A client without ML-DSA support sees `"server_signature": "rsa_pss_rsae_sha256"`, `"post_quantum_authentication": false` and the RSA-2048 certificate description. The gallery shows the same under **Settings → Overview → This connection**.

## Post-quantum certificate (ML-DSA-65)

- **Two certificates, chosen per connection.** The TLS store holds an RSA-2048 certificate and an ML-DSA-65 certificate. Both cover `localhost`, `127.0.0.1` and every LAN address. Both private keys are PKCS#8-encrypted under the same DPAPI-protected passphrase. OpenSSL serves ML-DSA-65 to clients whose `signature_algorithms` include `mldsa65`, and RSA to everyone else, so no client loses access.
- **Verified on 2026-12-03** against this build: Edge 158 → `mldsa65`; Python 3.15 / OpenSSL 3.5.9 default client → `mldsa65`; Playwright WebKit and a classical-signature client → `rsa_pss_rsae_sha256`. A physical iPhone was not tested.
- **Trusting it.** A client that verifies certificates and supports ML-DSA is served the ML-DSA certificate, so trusting only `server_cert.pem` is no longer enough for it. Trust `trust_bundle.pem`, which holds both certificates. Browsers that warn about the self-signed certificate keep working as before.
- **Turning it off.** Set `CRYPTHAVEN_PQ_CERT=off` to serve only the RSA certificate. The ML-DSA files are then removed from the store.
- **Requirements.** Python 3.15's `SSLContext.set_server_sigalgs()`, OpenSSL 3.5+ (ML-DSA in TLS 1.3), and `cryptography` with ML-DSA support. When any is missing, CryptHaven serves RSA only and reports why in `server_policy`.

### iPhone Safari quick check

> Not verified for this release. No iPhone was available during testing.

1. Start CryptHaven normally on the PC and note the LAN URL it prints, usually `https://<pc-lan-ip>:8443`. Windows Firewall must allow the EXE on the current network profile.
2. On an iPhone on the same Wi-Fi, running iOS 26 or later, open `https://<pc-lan-ip>:8443/api/tls_status` in Safari. Accept the self-signed certificate warning, or install and trust that certificate first. According to Apple, iOS 26 is the first release where its TLS stack offers `X25519MLKEM768`.
3. Expected result: `"tls_version": "TLSv1.3"` and `"key_exchange_group": "X25519MLKEM768"`. If you see `"x25519"` instead, the phone did not offer the hybrid group, for example because it runs an older iOS.
4. Strict check: quit CryptHaven, restart it with `--tls-mode strict`, and reload the page. iOS 26 should still load it. A device without hybrid support should fail with "Safari can't establish a secure connection".

### Desktop clients

- **Current Chrome, Edge and Firefox** offer `X25519MLKEM768` by default. Edge 158 was verified against this release, including strict mode. Open `/api/tls_status`, or look in Chrome/Edge DevTools → Security for the key exchange.
- **Python 3.15+:**

  ```python
  import os, ssl, socket
  # Since v0.3.3 the certificates live in %APPDATA%\CryptHaven\tls, not in the vault folder.
  # Trust the bundle: an OpenSSL 3.5 client is served the ML-DSA-65 certificate.
  bundle = os.path.join(os.environ["APPDATA"], "CryptHaven", "tls", "trust_bundle.pem")
  ctx = ssl.create_default_context(cafile=bundle)
  with ctx.wrap_socket(socket.create_connection(("127.0.0.1", 8443)), server_hostname="127.0.0.1") as s:
      print(s.version(), s.group(), s.server_sigalg())   # TLSv1.3 X25519MLKEM768 mldsa65
  ```

- **OpenSSL 3.5+ CLI:**
  - `openssl s_client -connect 127.0.0.1:8443 -groups X25519MLKEM768` should succeed.
  - `-groups X25519` should fail with a handshake failure in strict mode.
  - This was not run for this release because no OpenSSL 3.5 CLI was installed on the build machine.
- **Windows Schannel** (`curl.exe` 8.22 on Windows 11 build 26300, 2026-12-03) offered only classical groups: it negotiated `x25519` in `hybrid` mode and was rejected in `strict` mode.

## What still uses classical cryptography

- **Server authentication for clients without ML-DSA:** the RSA-2048 certificate (SHA-256 signature) and the RSA handshake signature. Clients that offer ML-DSA (Edge 158 verified) are authenticated with ML-DSA-65 instead.
- **The X25519 half of the hybrid.** This is by design.
- **Fallback key exchange:** X25519, P-256 and P-384 in `hybrid` and `compat` modes, plus TLS 1.2 ECDHE in `compat`.
- **The port 8080 listener:** plain HTTP that only redirects to HTTPS and serves no vault data. HSTS then keeps browsers on HTTPS.
- **Symmetric TLS record protection:** AES-256-GCM, ChaCha20-Poly1305 or AES-128-GCM, as negotiated by the client. Observed clients negotiated `TLS_AES_256_GCM_SHA384`.
- **Vault at rest:** AES-256-GCM with an Argon2id-derived key. This is symmetric and password-based. The format is unchanged by this release, and encryption and decryption now happen in the browser (see [ZERO_KNOWLEDGE.md](ZERO_KNOWLEDGE.md)).
- **Google Drive backup:** copies ciphertext into the local Google Drive for desktop folder. The upload to Google uses Google's client, not CryptHaven's TLS.
- **The separate OpenSSL inside `cryptography`:** the `cryptography` package (50.0.2) bundles OpenSSL 4.0.3. The server uses it to generate the certificate and to encrypt the certificate's private key at rest. It is not used for the TLS listener, and the request handler never uses it for vault data. The Python reference implementation of the vault format, used by tests and tools, also relies on it.

## Build provenance

Run `tools/build_windows.ps1` to build. It does the following:

1. Downloads python.org `python-3.15.2-amd64.zip` and checks its SHA-256 against `d6da9c33a32cf111e1d52b91392c83ea6a808545b646e0557f66cb6d9ee76785`.
2. Checks the Python Software Foundation Authenticode signatures on `python.exe`, `_ssl.pyd`, `libssl-3.dll` and `libcrypto-3.dll`.
3. Builds in a git-ignored `.toolchain` venv from pinned wheels, with no system-wide install.
4. Runs PyInstaller.
5. Runs the packaged self-test, including the TLS probes.
6. Writes `dist/<name>.exe.sha256`.

It never signs, tags or publishes anything.

## Remote browser prototype (Cloudflare Tunnel): not part of this release

The read-only remote-browser prototype lives only on the separate branch `codex/crypthaven-remote-browser` and is not merged here. v0.3.3-alpha ships no tunnel code and never starts `cloudflared`. The normal gallery still binds only to loopback and RFC1918 LAN addresses.

If the prototype is used, keep its design intact: the server sends only ciphertext, and the password, KEK, DEK and plaintext stay in the browser. Its connection has three separate legs, and each must be verified on its own. A good result on one leg says nothing about the others.

1. **Safari ↔ Cloudflare edge.**
   - Cloudflare terminates this TLS connection at its edge.
   - Check it by opening `https://<tunnel-host>/cdn-cgi/trace` in the same Safari and reading the `kex=` line. `kex=X25519MLKEM768` means hybrid; `kex=X25519` means classical.
   - On 2026-12-03 a Python 3.15 / OpenSSL 3.5.9 client got `kex=X25519MLKEM768` from Cloudflare's edge when offering the hybrid group, and `kex=X25519` when it did not. Safari through a tunnel was not tested.
   - Cloudflare's edge can see the decrypted HTTP layer: ciphertext blobs and the capability bearer token, but not the vault password or plaintext media.
2. **`cloudflared` ↔ Cloudflare edge.**
   - Run `cloudflared` with `--protocol quic --post-quantum`. Cloudflare documents that `--post-quantum` allows only post-quantum key agreement on QUIC, with no fallback, and that HTTP/2 tunnels cannot use it. A tunnel that connects with the flag set therefore used post-quantum key agreement on this leg.
   - The prototype's `launch.ps1` does not pass these flags today.
   - Not tested here.
3. **`cloudflared` → prototype server.** Plain HTTP on `127.0.0.1` that never leaves the PC.

No tunnel was deployed and no vault was exposed while preparing this release.
