# Zero-knowledge design (v0.3.3)

From v0.3.3, CryptHaven decrypts in the browser. The server process never receives the vault password. It never holds the key-encryption key (KEK), the data-encryption key (DEK), or any decrypted media or index. It stores and serves ciphertext.

This document explains how that works, what it protects, and where its limits are. It describes the code in `web/assets/vault.js` (the browser crypto engine), `web/assets/app.js` (the gallery) and the `/api/vault/*` handlers in `crypthaven_server.py`.

## The vault on disk is unchanged

The vault format is the same context-bound v3 format that v0.3.0 introduced:

| File | Contents |
|---|---|
| `vault_key_envelope.json` | Argon2id parameters and salt, plus the 256-bit DEK wrapped with AES-256-GCM under the KEK. The envelope header is the associated data (AAD). |
| `vault_index.json` | The file list (names, folders, dates, favourites, Live Photo links), AES-256-GCM under the DEK, with AAD `CryptHaven:v3:index`. |
| `data/enc_*.enc` | Each photo, video and thumbnail, AES-256-GCM under the DEK, with AAD `CryptHaven:v3:media:<id>` or `…:thumb:<id>`. |
| `vault_auth.json` | **New.** `SHA-256(token)` and a fingerprint of the KDF salt (see below). It contains no key material. |
| `data/enc_<id>.pNNNNN.enc` | **v0.3.5, large files only.** Part `NNNNN` of a photo or video over 64 MB, in 16 MB parts, AES-256-GCM under the DEK, with AAD `CryptHaven:v3:media:enc_<id>.enc#<part>/<parts>`. |

### Large files (v0.3.5)

A large item has no file under its own `enc_id`. Its index entry records `parts` and `part_size`, and each part is an ordinary v3 payload. The AAD names the item, the part's position and the part count, so parts cannot be swapped between items, reordered or dropped without failing authentication. The browser reads, encrypts and uploads one part at a time, and plays a large video by decrypting its parts one at a time into a Blob. The item enters the index only after every part is stored. The server reads each stored file back and returns its SHA-256, and the upload counts only if that matches what the browser sent.

Allowing large files re-wraps the same DEK in a key envelope with `"version": 2`; nothing is re-encrypted. Every release before 0.3.5 refuses that envelope ("Unsupported key envelope" in 0.3.3 and 0.3.4, "Invalid Passcode" in 0.3.0 to 0.3.2), so no release that does not understand parts can open the vault and clean up or re-key them. The version is in the wrap's associated data, so editing it back to 1 only breaks the envelope. The step is one-way: the server refuses a version 1 envelope from then on, and the previous envelope is kept in `vault_recovery/large-files-*`.

The browser engine and the Python reference implementation produce byte-identical results in both directions. `test_browser_crypto.py` runs the browser engine under Node against Python-generated vectors, and the reverse.

The older v2 format (AES-GCM without context binding, with a separate wrapped DEK) remains readable in the browser and can be migrated to v3.

The original v1 format (Fernet with a PBKDF2-SHA256 key) is no longer supported from v0.3.5. A v1 vault is still recognised, so it is never mistaken for an empty folder, but the browser, the launcher and `remote_vault.ps1` refuse it and change nothing in it.

## Signing in

```
browser                                              server
  │  GET /api/vault/public  ───────────────────────▶  state, KDF parameters and salt (public)
  │  material = Argon2id(password, salt, t=3, m=64 MiB, p=4)     (in a Web Worker, hash-wasm)
  │  token    = SHA-256("CryptHaven-auth-v1:" ‖ material)
  │  POST /login {token}  ─────────────────────────▶  SHA-256(token) == vault_auth.json.verifier ?
  │  ◀─────────────────────  session cookie (HttpOnly, Secure, SameSite=Strict) + CSRF cookie
  │  GET /api/vault/keys  ─────────────────────────▶  the key envelope (ciphertext)
  │  DEK = AES-GCM-unwrap(envelope, KEK = material)   → a non-extractable WebCrypto key
  │  GET /api/vault/index, /api/vault/blob/<id>  ──▶  ciphertext only
  │  decrypt in memory → object URLs → <img>/<video>
```

- **The password never leaves the page.** Its bytes are wiped after the key derivation. A JavaScript string can't be wiped, so the form field is cleared as soon as the vault opens.
- **`material` never leaves the browser.** The token is a one-way hash of it, so the token can't be turned back into `material` or the KEK.
- **What a captured token gives.** It works like a password for this one server: whoever holds it can download ciphertext and replace the encrypted index, but can't decrypt anything. Sessions also require the CSRF token. They expire after 15 minutes of inactivity or 8 hours, and **Lock** ends every session.
- **Offline guessing.** Testing a password guess against `vault_auth.json` costs one Argon2id derivation, the same as testing it against the key envelope. The verifier adds no shortcut.
- **Network guessing.** Each attempt runs Argon2id in the attacker's own browser. The server also locks an IP out for 15 minutes after 5 failures.

### First unlock after upgrading

Vaults created before v0.3.3 have no `vault_auth.json`. The first unlock creates it:

1. The browser derives `material` and unwraps the envelope locally, which proves the password is right.
2. It sends `SHA-256(token)` to `POST /api/vault/bootstrap`.

The server can't check that hash, so it accepts this step **only from loopback (the PC itself) and only while no verifier exists**. That stops another device on the network from enrolling a verifier first. Such a verifier still couldn't decrypt anything, but it would lock the owner out until `vault_auth.json` was deleted.

New vaults are created the same way through `POST /api/vault/initialize`, also loopback-only, and only for an empty folder.

## Writing

- **Uploads.** The browser encrypts each file with a fresh random ID (`media:<id>`) and `PUT`s it to `/api/vault/blob/<id>`. Blobs are create-only, and the server accepts only data with the v3 header. A thumbnail is made from the decrypted image or video frame in a `<canvas>`, then encrypted the same way.
- **Index changes** (moves, renames, favourites, deletes, uploads). These are a `PUT /api/vault/index` with `If-Match: <etag>`. A concurrent change from another device gets `409`. The browser reloads the index, re-applies its change and retries.
- **Password change.** The browser re-wraps the same DEK under a new Argon2id key. It then sends `old_token` and the new envelope and verifier. The server checks `old_token`, keeps a recovery copy of the previous envelope, and ends every other session. No media is re-encrypted.
- **Migration (v2 → v3) and data-key rotation.**
  1. The browser opens a rewrite with `/api/vault/rewrite/begin`.
  2. It re-encrypts every payload under the new DEK and stages each one.
  3. It commits the new index, envelope and verifier together.
  4. The server swaps everything in through a journal with a recovery bundle. An interrupted or refused commit rolls back.
  5. A rewrite left idle for 10 minutes expires.

  All other changes are refused with `409` while a rewrite is open.

## What the server can still see

- The number of encrypted files, their sizes, and when they are read or written.
- Which encrypted IDs a device fetches. That reveals viewing patterns, but not content or names.
- Client IP addresses and browser user agents.

It cannot see file names, folder names, dates or favourites, because all of them live in the encrypted index.

## Limits

- **Code delivery.** The gallery's JavaScript is served by the same PC that stores the vault. If that PC is compromised, an attacker could serve modified code that captures the password at the next unlock. Browser-based encryption always trusts the code it is given.
  - The page uses a strict Content-Security-Policy: `script-src 'self' 'wasm-unsafe-eval'`, with no inline script and no third-party origins.
  - All code ships inside the EXE. Verify the SHA-256 published with each release. The EXE is not code-signed.
- **The unlocked device.** While the gallery is open, the browser holds the DEK as a non-extractable key, plus the decrypted thumbnails and media you have viewed. Locking, closing the tab or 15 minutes of inactivity releases them. Malware on that device is outside this model.
- **Saving.** Anyone who can unlock can save what they see. The "Allow downloads" option only shows or hides the download controls.
- **Large videos.** A video is decrypted whole in browser memory before it plays. Very large files need a device with enough RAM.
- **Transport.** TLS 1.3 prefers the post-quantum hybrid `X25519MLKEM768` key exchange. Server authentication is ML-DSA-65 for clients that support it and RSA-2048 otherwise. See [TRANSPORT_SECURITY.md](TRANSPORT_SECURITY.md).

## How this is tested

- **`test_zero_knowledge.py`:**
  - A static check, which fails if the HTTP handler can reach any decryption or key function.
  - Setup and bootstrap rules.
  - The ciphertext-only store, ETag conflicts and password change.
  - Rewrites, with faults injected during the commit to prove the rollback.
- **`test_browser_crypto.py`:** byte compatibility between the browser engine and Python for v3 and v2, plus envelopes and tokens. It also checks that the browser refuses v1 key derivation and v1 (Fernet) payloads.
- **`tools/e2e_smoke.py`** (Edge and WebKit, from source and from the EXE). It fails if the password appears in any request body, or if the server ever returns `image/*` or `video/*` content.
- **`tools/e2e_migration.py`:** migrates a v2 vault to v3 and rotates the key in the browser, then confirms that only v3 data remains on disk. With `--unsupported`, it checks that a v1 vault gets a clear refusal and no password form.
