'use strict';
/* CryptHaven in-browser vault engine.

   All key material lives here, in the browser tab that unlocked the vault. The
   server only ever receives ciphertext plus a one-way sign-in token:
       material = Argon2id(password, salt)   (PBKDF2-SHA256 for v1 vaults)
       token    = SHA-256("CryptHaven-auth-v1:" || material)
   The data key (DEK) is unwrapped here and kept as a non-extractable WebCrypto
   key. Formats are byte-compatible with the Python reference implementation:
     v3 payload: 0x03 | nonce(12) | AES-256-GCM(ct+tag), AAD "CryptHaven:v3:<context>"
     v2 payload: 0x02 | nonce(12) | AES-256-GCM(ct+tag), no AAD
     v1 payload: Fernet token (AES-128-CBC + HMAC-SHA256), base64url text
     key envelope: AES-256-GCM(KEK, DEK), AAD = canonical sorted compact JSON header */
(function (root) {
  const subtle = root.crypto && root.crypto.subtle;
  const encoder = new TextEncoder();
  const AAD_PREFIX = 'CryptHaven:v3:';
  const AUTH_DOMAIN = encoder.encode('CryptHaven-auth-v1:');
  const ENVELOPE_MAGIC = 'CryptHaven-KeyEnvelope';
  const DEFAULT_KDF = { time_cost: 3, memory_cost: 65536, parallelism: 4 };

  // ── encoding helpers ────────────────────────────────────────────────────
  function toB64(bytes) {
    let binary = '';
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    return btoa(binary);
  }
  function fromB64(text) {
    const binary = atob(text);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
    return out;
  }
  function fromB64Url(text) {
    let s = text.replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    return fromB64(s);
  }
  const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  function concat(...parts) {
    const total = parts.reduce((n, p) => n + p.length, 0);
    const out = new Uint8Array(total);
    let offset = 0;
    for (const p of parts) { out.set(p, offset); offset += p.length; }
    return out;
  }
  const randomBytes = (n) => root.crypto.getRandomValues(new Uint8Array(n));
  const sha256 = async (bytes) => new Uint8Array(await subtle.digest('SHA-256', bytes));
  function wipe(...arrays) { for (const a of arrays) if (a && a.fill) a.fill(0); }

  // ── key derivation ──────────────────────────────────────────────────────
  let argonImpl = null; // overridable for non-browser tests
  function argon2id(passwordBytes, salt, params) {
    if (argonImpl) return argonImpl(passwordBytes, salt, params);
    return new Promise((resolve, reject) => {
      const worker = new Worker('/assets/kdf-worker.js');
      const copy = passwordBytes.slice();
      worker.onmessage = (event) => {
        worker.terminate();
        if (event.data && event.data.result) resolve(new Uint8Array(event.data.result));
        else reject(new Error('Key derivation failed'));
      };
      worker.onerror = () => { worker.terminate(); reject(new Error('Key derivation failed')); };
      worker.postMessage({ password: copy.buffer, salt: salt.slice().buffer, params }, [copy.buffer]);
    });
  }

  async function pbkdf2(passwordBytes, salt, iterations) {
    const base = await subtle.importKey('raw', passwordBytes, 'PBKDF2', false, ['deriveBits']);
    return new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, base, 256));
  }

  function checkArgonParams(p) {
    const ok = Number.isInteger(p.time_cost) && p.time_cost >= 1 && p.time_cost <= 10 &&
      Number.isInteger(p.memory_cost) && p.memory_cost >= 8192 && p.memory_cost <= 1048576 &&
      Number.isInteger(p.parallelism) && p.parallelism >= 1 && p.parallelism <= 16;
    if (!ok) throw new Error('Unsafe key-derivation parameters');
  }

  /** Derive the password material for a vault's public KDF description. */
  async function deriveMaterial(password, kdf) {
    const pw = encoder.encode(password);
    try {
      const salt = fromB64(kdf.salt);
      if (kdf.kind === 'argon2id') {
        checkArgonParams(kdf);
        if (salt.length !== 32) throw new Error('Invalid salt');
        return await argon2id(pw, salt, { time_cost: kdf.time_cost, memory_cost: kdf.memory_cost, parallelism: kdf.parallelism });
      }
      if (kdf.kind === 'pbkdf2-sha256') return await pbkdf2(pw, salt, kdf.iterations || 100000);
      throw new Error('Unsupported key derivation');
    } finally { wipe(pw); }
  }

  async function authToken(material) { return toHex(await sha256(concat(AUTH_DOMAIN, material))); }
  async function verifierFor(tokenHex) {
    const bytes = new Uint8Array(tokenHex.match(/../g).map((h) => parseInt(h, 16)));
    return toHex(await sha256(bytes));
  }

  // ── key envelope (v3) ───────────────────────────────────────────────────
  function canonicalHeader(e) {
    // Keys in sorted order, compact separators: identical to Python's
    // json.dumps(header, sort_keys=True, separators=(',', ':')).
    return JSON.stringify({ kdf: e.kdf, magic: e.magic, memory_cost: e.memory_cost, parallelism: e.parallelism,
      salt: e.salt, time_cost: e.time_cost, version: e.version });
  }

  // Version 2 is the same envelope; it marks a vault that may store large media
  // as parts, which releases before 0.3.5 refuse to unlock.
  const ENVELOPE_VERSIONS = [1, 2];
  function checkEnvelope(e) {
    if (!e || e.magic !== ENVELOPE_MAGIC || !ENVELOPE_VERSIONS.includes(e.version) || e.kdf !== 'argon2id') throw new Error('Unsupported key envelope');
    checkArgonParams(e);
    if (fromB64(e.salt).length !== 32) throw new Error('Invalid key envelope');
  }

  async function unwrapEnvelope(envelope, kek) {
    checkEnvelope(envelope);
    const wrapped = fromB64(envelope.wrapped_dek);
    if (wrapped.length !== 60) throw new Error('Invalid key envelope');
    const key = await subtle.importKey('raw', kek, 'AES-GCM', false, ['decrypt']);
    const raw = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: wrapped.subarray(0, 12),
      additionalData: encoder.encode(canonicalHeader(envelope)), tagLength: 128 }, key, wrapped.subarray(12)));
    if (raw.length !== 32) { wipe(raw); throw new Error('Invalid data key'); }
    return raw;
  }

  async function unwrapLegacyDek(wrappedB64, kek) {
    const wrapped = fromB64(wrappedB64);
    if (wrapped.length !== 60) throw new Error('Invalid wrapped key');
    const key = await subtle.importKey('raw', kek, 'AES-GCM', false, ['decrypt']);
    return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: wrapped.subarray(0, 12), tagLength: 128 }, key, wrapped.subarray(12)));
  }

  /** Build a fresh envelope for dekRaw under password. Returns { envelope, token, verifier }. */
  async function createEnvelope(password, dekRaw, params = DEFAULT_KDF, version = 1) {
    if (!ENVELOPE_VERSIONS.includes(version)) throw new Error('Unsupported key envelope version');
    const salt = randomBytes(32);
    const header = { magic: ENVELOPE_MAGIC, version, kdf: 'argon2id', time_cost: params.time_cost,
      memory_cost: params.memory_cost, parallelism: params.parallelism, salt: toB64(salt) };
    const kek = await deriveMaterial(password, { kind: 'argon2id', ...header });
    try {
      const key = await subtle.importKey('raw', kek, 'AES-GCM', false, ['encrypt']);
      const nonce = randomBytes(12);
      const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: nonce,
        additionalData: encoder.encode(canonicalHeader(header)), tagLength: 128 }, key, dekRaw));
      const envelope = { ...header, wrapped_dek: toB64(concat(nonce, ct)) };
      // Self-check: the new envelope must unwrap to the same data key.
      const back = await unwrapEnvelope(envelope, kek);
      const same = back.length === dekRaw.length && back.every((b, i) => b === dekRaw[i]);
      wipe(back);
      if (!same) throw new Error('Envelope self-check failed');
      const token = await authToken(kek);
      return { envelope, token, verifier: await verifierFor(token) };
    } finally { wipe(kek); }
  }

  // ── payload crypto ──────────────────────────────────────────────────────
  const importDek = (raw) => subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);

  async function fernetKeys(raw32) {
    return {
      mac: await subtle.importKey('raw', raw32.subarray(0, 16), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']),
      aes: await subtle.importKey('raw', raw32.subarray(16, 32), 'AES-CBC', false, ['decrypt']),
    };
  }

  async function fernetDecrypt(tokenBytes, keys) {
    const text = new TextDecoder().decode(tokenBytes).trim();
    const token = fromB64Url(text);
    if (token.length < 1 + 8 + 16 + 16 + 32 || token[0] !== 0x80) throw new Error('Invalid legacy token');
    const signed = token.subarray(0, token.length - 32);
    const mac = token.subarray(token.length - 32);
    if (!(await subtle.verify('HMAC', keys.mac, mac, signed))) throw new Error('Legacy token failed authentication');
    return new Uint8Array(await subtle.decrypt({ name: 'AES-CBC', iv: token.subarray(9, 25) }, keys.aes, token.subarray(25, token.length - 32)));
  }

  /** keys: { aes: CryptoKey|null, fernet: {mac, aes}|null, allowV2: bool } */
  async function decrypt(bytes, context, keys) {
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    if (b.length >= 29 && (b[0] === 3 || b[0] === 2) && keys.aes) {
      if (b[0] === 2 && !keys.allowV2) throw new Error('Legacy v2 payload refused: this vault is sealed to v3');
      const params = { name: 'AES-GCM', iv: b.subarray(1, 13), tagLength: 128 };
      if (b[0] === 3) params.additionalData = encoder.encode(AAD_PREFIX + context);
      return new Uint8Array(await subtle.decrypt(params, keys.aes, b.subarray(13)));
    }
    if (keys.fernet) return fernetDecrypt(b, keys.fernet);
    throw new Error('Unsupported or corrupt ciphertext');
  }

  async function encrypt(plaintext, context, aesKey) {
    const nonce = randomBytes(12);
    const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: nonce,
      additionalData: encoder.encode(AAD_PREFIX + context), tagLength: 128 }, aesKey, plaintext));
    return concat(new Uint8Array([3]), nonce, ct);
  }

  // ── index ───────────────────────────────────────────────────────────────
  const ID_RE = /^[A-Za-z0-9._-]{1,128}$/;
  function sanitizeIndex(list) {
    if (!Array.isArray(list)) throw new Error('Vault index must be a list');
    const seen = new Set();
    const out = [];
    for (const item of list) {
      if (!item || typeof item !== 'object' || !ID_RE.test(item.enc_id || '') || item.enc_id === '.' || item.enc_id === '..') continue;
      if (seen.has(item.enc_id)) throw new Error('Duplicate identifier in vault index');
      seen.add(item.enc_id);
      out.push({
        ...item,
        name: typeof item.name === 'string' && item.name ? item.name : 'unnamed',
        subfolder: typeof item.subfolder === 'string' ? item.subfolder : '',
        starred: Boolean(item.starred),
        enc_thumb_id: item.enc_thumb_id && ID_RE.test(item.enc_thumb_id) ? item.enc_thumb_id : null,
        is_live_photo: Boolean(item.is_live_photo),
        is_video: Boolean(item.is_video),
        size: Number(item.size) || 0,
        mtime: Number(item.mtime) || 0,
        live_video_id: typeof item.live_video_id === 'string' && ID_RE.test(item.live_video_id) && item.live_video_id !== item.enc_id ? item.live_video_id : undefined,
        live_parent: typeof item.live_parent === 'string' && ID_RE.test(item.live_parent) && item.live_parent !== item.enc_id ? item.live_parent : undefined,
      });
    }
    // A Live Photo link must point at an item that exists.
    for (const item of out) {
      if (item.live_video_id && !seen.has(item.live_video_id)) item.live_video_id = undefined;
      if (item.live_parent && !seen.has(item.live_parent)) item.live_parent = undefined;
      if (item.live_video_id === undefined) delete item.live_video_id;
      if (item.live_parent === undefined) delete item.live_parent;
    }
    return out;
  }

  async function decryptIndex(bytes, keys) {
    const plain = await decrypt(bytes, 'index', keys);
    try { return sanitizeIndex(JSON.parse(new TextDecoder().decode(plain))); } finally { wipe(plain); }
  }

  async function encryptIndex(list, aesKey) {
    // Same shape as the Python writer (indent=2) so either side can read it.
    return encrypt(encoder.encode(JSON.stringify(list, null, 2)), 'index', aesKey);
  }

  function newId(prefix, bytes) { return `${prefix}${toHex(randomBytes(bytes))}.enc`; }

  // ── large media stored as parts (envelope version 2 vaults) ──────────────
  // A parted item has no file under its own enc_id. Its index entry records
  // { parts: n, part_size }, and part i is a v3 payload stored as
  // enc_<32 hex>.p<i, 5 digits>.enc. Each part's associated data names the item,
  // the part's position and the part count, so parts cannot be swapped between
  // items, reordered or dropped without failing authentication.
  const PART_SIZE = 16 * 1024 * 1024;
  const MAX_PARTS = 99999;
  const PARTED_ID_RE = /^enc_[0-9a-f]{32}\.enc$/;
  const isParted = (item) => Boolean(item) && item.parts !== undefined;
  function checkParted(item) {
    if (!PARTED_ID_RE.test(item.enc_id) || !Number.isInteger(item.parts) || item.parts < 1 || item.parts > MAX_PARTS ||
        !Number.isInteger(item.part_size) || item.part_size < 1024 * 1024 || item.part_size > 64 * 1024 * 1024 ||
        !Number.isInteger(item.size) || item.size > item.parts * item.part_size || item.size <= (item.parts - 1) * item.part_size) {
      throw new Error('This item’s part list is damaged');
    }
  }
  const partId = (encId, i) => `${encId.slice(0, -4)}.p${String(i).padStart(5, '0')}.enc`;
  const partContext = (encId, i, n) => `media:${encId}#${i}/${n}`;
  function partIds(item) {
    checkParted(item);
    return Array.from({ length: item.parts }, (_, i) => partId(item.enc_id, i));
  }

  const api = {
    toB64, fromB64, toHex, sha256, randomBytes, wipe, concat,
    deriveMaterial, authToken, verifierFor, createEnvelope, unwrapEnvelope, unwrapLegacyDek,
    importDek, fernetKeys, fernetDecrypt, decrypt, encrypt, decryptIndex, encryptIndex, sanitizeIndex,
    canonicalHeader, newId, DEFAULT_KDF,
    PART_SIZE, MAX_PARTS, isParted, checkParted, partId, partContext, partIds,
    setArgonImpl(fn) { argonImpl = fn; },
  };
  root.CHVault = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof self !== 'undefined' ? self : globalThis);
