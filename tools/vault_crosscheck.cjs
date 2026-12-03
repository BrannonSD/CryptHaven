// Cross-checks the in-browser vault engine (web/assets/vault.js) against
// vectors produced by the Python reference implementation. Run by
// test_browser_crypto.py:  node tools/vault_crosscheck.cjs <vectors.json> <out.json>
'use strict';
const fs = require('fs');
const path = require('path');
const root = path.join(__dirname, '..', 'web', 'assets');
const hashwasm = require(path.join(root, 'argon2.js'));
const V = require(path.join(root, 'vault.js'));

V.setArgonImpl(async (password, salt, p) => hashwasm.argon2id({
  password, salt, iterations: p.time_cost, memorySize: p.memory_cost, parallelism: p.parallelism,
  hashLength: 32, outputType: 'binary',
}));

async function rejects(fn) { try { await fn(); return false; } catch (e) { return true; } }

(async () => {
  const vec = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
  const out = { checks: {} };
  const ok = (name, value) => { out.checks[name] = Boolean(value); };

  // v3: Argon2id material, sign-in token, envelope unwrap.
  const material = await V.deriveMaterial(vec.password, vec.v3.kdf);
  ok('argon2id_matches_python', V.toHex(material) === vec.v3.kek_hex);
  ok('auth_token_matches_python', (await V.authToken(material)) === vec.v3.token_hex);
  const dek = await V.unwrapEnvelope(vec.v3.envelope, material);
  ok('envelope_unwraps_to_python_dek', V.toHex(dek) === vec.v3.dek_hex);
  const aes = await V.importDek(dek);
  const keys = { aes, fernet: null, allowV2: false };
  for (const p of vec.v3.payloads) {
    const plain = await V.decrypt(V.fromB64(p.ciphertext), p.context, keys);
    ok(`v3_decrypt_${p.context}`, V.toB64(plain) === p.plaintext);
  }
  const first = vec.v3.payloads[0];
  const tampered = V.fromB64(first.ciphertext); tampered[tampered.length - 1] ^= 1;
  ok('v3_tamper_rejected', await rejects(() => V.decrypt(tampered, first.context, keys)));
  ok('v3_wrong_context_rejected', await rejects(() => V.decrypt(V.fromB64(first.ciphertext), 'media:enc_other.enc', keys)));
  const index = await V.decryptIndex(V.fromB64(vec.v3.index), keys);
  ok('v3_index_parsed', index.length === vec.v3.index_count && index[0].name === vec.v3.first_name);
  const wrongMaterial = await V.deriveMaterial('not the password at all', vec.v3.kdf);
  ok('wrong_password_rejected', await rejects(() => V.unwrapEnvelope(vec.v3.envelope, wrongMaterial)));

  // Browser-produced ciphertext and envelope, verified by Python afterwards.
  out.js_payload = V.toB64(await V.encrypt(new TextEncoder().encode('made in the browser'), 'media:enc_js.enc', aes));
  out.js_index = V.toB64(await V.encryptIndex(index, aes));
  const fresh = await V.createEnvelope(vec.password, dek);
  out.js_envelope = fresh.envelope;
  out.js_token = fresh.token;
  out.js_verifier = fresh.verifier;

  // v2: Argon2id with legacy salt file, AAD-less payloads, sealed-vault refusal.
  const m2 = await V.deriveMaterial(vec.password, vec.v2.kdf);
  const dek2 = await V.unwrapLegacyDek(vec.v2.wrapped_dek, m2);
  ok('v2_dek_matches_python', V.toHex(dek2) === vec.v2.dek_hex);
  const aes2 = await V.importDek(dek2);
  const v2plain = await V.decrypt(V.fromB64(vec.v2.payload), 'media:x', { aes: aes2, fernet: null, allowV2: true });
  ok('v2_decrypt', V.toB64(v2plain) === vec.v2.plaintext);
  ok('v2_refused_when_sealed', await rejects(() => V.decrypt(V.fromB64(vec.v2.payload), 'media:x', { aes: aes2, fernet: null, allowV2: false })));

  // v1: PBKDF2 + Fernet.
  const m1 = await V.deriveMaterial(vec.password, vec.v1.kdf);
  ok('v1_pbkdf2_matches_python', V.toHex(m1) === vec.v1.key_hex);
  const fernet = await V.fernetKeys(m1);
  const v1plain = await V.decrypt(new TextEncoder().encode(vec.v1.token), 'media:x', { aes: null, fernet, allowV2: false });
  ok('v1_fernet_decrypt', new TextDecoder().decode(v1plain) === vec.v1.plaintext);
  const badToken = vec.v1.token.slice(0, -6) + (vec.v1.token.slice(-6, -5) === 'A' ? 'B' : 'A') + vec.v1.token.slice(-5);
  ok('v1_tamper_rejected', await rejects(() => V.decrypt(new TextEncoder().encode(badToken), 'media:x', { aes: null, fernet, allowV2: false })));

  fs.writeFileSync(process.argv[3], JSON.stringify(out));
})().catch((e) => { console.error(e); process.exit(1); });
