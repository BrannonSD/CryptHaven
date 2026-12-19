'use strict';
/* CryptHaven gallery — zero-knowledge client.

   The server stores and returns ciphertext only. This page derives keys from
   the password, unwraps the vault key, and decrypts the index, thumbnails and
   media in memory. Plain DOM APIs only: user-controlled strings are always
   assigned with textContent / attributes, never parsed as HTML. */
(() => {
  const V = window.CHVault;

  // ── Small DOM helpers ──────────────────────────────────────────────────
  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));
  const SVG_NS = 'http://www.w3.org/2000/svg';

  function icon(name, cls = 'icon') {
    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('class', cls);
    svg.setAttribute('aria-hidden', 'true');
    const use = document.createElementNS(SVG_NS, 'use');
    use.setAttribute('href', `#i-${name}`);
    svg.append(use);
    return svg;
  }

  function h(tag, props, ...children) {
    const node = document.createElement(tag);
    if (props) {
      for (const [key, value] of Object.entries(props)) {
        if (value === undefined || value === null || value === false) continue;
        if (key === 'class') node.className = value;
        else if (key === 'text') node.textContent = value;
        else if (key === 'dataset') Object.assign(node.dataset, value);
        else if (key.startsWith('on') && typeof value === 'function') node.addEventListener(key.slice(2), value);
        else if (key === 'hidden') node.hidden = Boolean(value);
        else if (value === true) node.setAttribute(key, '');
        else node.setAttribute(key, String(value));
      }
    }
    for (const child of children.flat()) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return node;
  }

  const store = {
    get(key, fallback) {
      try { const v = localStorage.getItem(`ch.${key}`); return v === null ? fallback : JSON.parse(v); } catch (e) { return fallback; }
    },
    set(key, value) { try { localStorage.setItem(`ch.${key}`, JSON.stringify(value)); } catch (e) { /* ignore */ } },
  };

  const numberFormat = new Intl.NumberFormat();
  const monthFormat = new Intl.DateTimeFormat(undefined, { month: 'long', year: 'numeric' });
  const dateFormat = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });
  const plural = (n, one, many = `${one}s`) => `${numberFormat.format(n)} ${n === 1 ? one : many}`;
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  function formatBytes(bytes) {
    if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
    const value = bytes / 1024 ** i;
    return `${value >= 100 || i === 0 ? Math.round(value) : value.toFixed(1)} ${units[i]}`;
  }
  const extOf = (name) => { const m = /\.([^.]+)$/.exec(name || ''); return m ? m[1].toUpperCase() : ''; };
  const kindOf = (f) => (f.is_live_photo ? 'Live Photo' : f.is_video ? 'Video' : 'Photo');
  const isMedia = (item) => !(item.name || '').startsWith('.') && !item.live_parent;
  const isPlaceholder = (item) => item.name === '.folder_placeholder';
  // A Live Photo is its still image (live_video_id) plus a companion item that
  // holds the motion clip under its own name (live_parent). This client hides
  // the companion; older CryptHaven versions show it as an ordinary video, so a
  // downgrade never mistakes the clip for an orphaned file.
  const LIVE_STILL_RE = /\.(heic|heif|jpe?g|png)$/i;
  const LIVE_MOTION_RE = /\.(mov|mp4|m4v)$/i;
  const LIVE_MOTION_MAX_BYTES = 50 * 1024 * 1024;
  function companionsOf(ix, encIds) {
    const want = encIds instanceof Set ? encIds : new Set(encIds);
    const out = new Set();
    for (const item of ix) {
      if (want.has(item.enc_id) && item.live_video_id) out.add(item.live_video_id);
      if (item.live_parent && want.has(item.live_parent)) out.add(item.enc_id);
    }
    return out;
  }
  const displayName = (item) => (item.live_parent ? `Live Photo motion (${(S.index.find((i) => i.enc_id === item.live_parent) || {}).name || 'unknown'})` : item.name);
  // Every encrypted media file an item owns: its parts for large media, else
  // the file named by enc_id. A damaged part list still names what it can, so
  // deleting the item never leaves known parts behind.
  function mediaFileIds(item) {
    if (!V.isParted(item)) return [item.enc_id];
    try { return V.partIds(item); } catch (e) {
      return Number.isInteger(item.parts) && item.parts >= 1 && item.parts <= V.MAX_PARTS && /^enc_[0-9a-f]{32}\.enc$/.test(item.enc_id)
        ? Array.from({ length: item.parts }, (_, i) => V.partId(item.enc_id, i)) : [];
    }
  }
  // Uploads above this size are stored as parts once the vault allows large files.
  const PARTED_ABOVE_BYTES = 64 * 1024 * 1024;
  const MAX_FILE_BYTES = 64 * 1024 ** 3;
  const envelopeVersion = () => S.session.envelope_version || 1;

  function sniff(b) {
    const s = (o, str) => b.length >= o + str.length && str.split('').every((c, i) => b[o + i] === c.charCodeAt(0));
    if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return ['image', 'image/jpeg'];
    if (b[0] === 0x89 && s(1, 'PNG')) return ['image', 'image/png'];
    if (s(0, 'GIF8')) return ['image', 'image/gif'];
    if (s(0, 'RIFF') && s(8, 'WEBP')) return ['image', 'image/webp'];
    if (s(0, 'BM')) return ['image', 'image/bmp'];
    if ((s(0, 'II') && b[2] === 42) || (s(0, 'MM') && b[3] === 42)) return ['image', 'image/tiff'];
    if (s(4, 'ftyp')) {
      const brand = String.fromCharCode(b[8], b[9], b[10], b[11]);
      if (['heic', 'heix', 'hevc', 'hevx', 'heim', 'heis', 'mif1', 'msf1'].includes(brand)) return ['image', 'image/heic'];
      if (brand === 'avif' || brand === 'avis') return ['image', 'image/avif'];
      return ['video', 'video/mp4'];
    }
    if (b[0] === 0x1a && b[1] === 0x45 && b[2] === 0xdf && b[3] === 0xa3) return ['video', 'video/webm'];
    if (s(0, 'RIFF') && s(8, 'AVI ')) return ['video', 'video/x-msvideo'];
    return [null, 'application/octet-stream'];
  }

  // ── State ──────────────────────────────────────────────────────────────
  const SPECIAL = {
    __ALL__: { title: 'All media', icon: 'images' },
    __FAVORITES__: { title: 'Favorites', icon: 'star' },
    __UNCATEGORIZED__: { title: 'Uncategorized', icon: 'inbox' },
  };
  const S = {
    pub: null,
    session: { allow_downloads: false, enable_remote_shutdown: false, max_upload_bytes: 128 * 1024 * 1024 },
    keys: null,            // { aes, allowV2 } — only ever in this tab's memory
    index: [],             // decrypted vault index
    etag: '',
    folders: [],
    direct: new Map(),
    specialCounts: {},
    view: '__ALL__',
    files: [],
    visible: [],
    type: 'all',
    query: '',
    sort: store.get('sort', 'newest'),
    selecting: false,
    selected: new Set(),
    anchor: null,
    expanded: new Set(store.get('expanded', [])),
  };
  const byId = new Map();

  // ── Network ────────────────────────────────────────────────────────────
  function csrfToken() {
    const match = document.cookie.split('; ').find((c) => c.startsWith('csrf_token='));
    return match ? decodeURIComponent(match.slice(11)) : '';
  }

  class ApiError extends Error {
    constructor(message, status, data) { super(message); this.status = status; this.data = data; }
  }

  let sessionLost = false;
  function sessionEnded(reason = 'expired') {
    if (sessionLost) return;
    sessionLost = true;
    wipeKeys();
    document.body.classList.add('shielded');
    location.replace(`/?reason=${reason}`);
  }

  // Behind a Cloudflare Tunnel the browser's TLS ends at Cloudflare's edge, so
  // what matters for this browser is that leg: Cloudflare's /cdn-cgi/trace
  // (same origin) reports what it negotiated.
  async function connectionInfo() {
    const t = await req('/api/tls_status');
    if (t.via !== 'cloudflare-tunnel') return t;
    try {
      const r = await fetch('/cdn-cgi/trace', { cache: 'no-store', credentials: 'same-origin' });
      const kv = Object.fromEntries((await r.text()).split(/\r?\n/).filter((l) => l.includes('=')).map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));
      return { ...t, tls_version: kv.tls || null, key_exchange_group: kv.kex || null,
        hybrid_post_quantum_key_exchange: /MLKEM/i.test(kv.kex || ''), server_signature: 'Cloudflare edge', edge: kv.colo || true };
    } catch (e) { return t; }
  }

  async function req(path, { method = 'GET', json, body, headers = {}, raw = false, signal, allow401 = false } = {}) {
    const h2 = { Accept: raw ? 'application/octet-stream' : 'application/json', ...headers };
    let payload = body;
    if (method !== 'GET') h2['X-CSRF-Token'] = csrfToken();
    if (json !== undefined) { h2['Content-Type'] = 'application/json'; payload = JSON.stringify(json); }
    let res;
    try {
      res = await fetch(path, { method, headers: h2, body: payload, credentials: 'same-origin', cache: 'no-store', signal });
    } catch (error) {
      if (error.name === 'AbortError') throw error;
      throw new ApiError('Cannot reach CryptHaven. Is the server still running?', 0);
    }
    if (res.status === 401 && !allow401 && S.keys) { sessionEnded(idle.expired() ? 'idle' : 'expired'); throw new ApiError('Session ended', 401); }
    if (raw && res.ok) { idle.touch(); return { bytes: new Uint8Array(await res.arrayBuffer()), etag: res.headers.get('ETag') || '' }; }
    let data = null;
    try { data = await res.json(); } catch (e) { data = null; }
    if (!res.ok || (data && data.success === false)) {
      throw new ApiError((data && data.error) || `Request failed (${res.status})`, res.status, data);
    }
    idle.touch();
    return data || {};
  }

  const idle = {
    last: Date.now(),
    limit: 15 * 60 * 1000,
    touch() { this.last = Date.now(); },
    expired() { return Date.now() - this.last >= this.limit - 5000; },
    start() { setInterval(() => { if (S.keys && this.expired()) sessionEnded('idle'); }, 15000); },
  };

  // ── Toasts, menus, dialogs ─────────────────────────────────────────────
  function toast(message, { kind = 'info', title, timeout } = {}) {
    const names = { success: 'check-circle', error: 'x-circle', info: 'info' };
    const msg = h('div', { class: 'msg' }, title ? h('b', { text: title }) : null, h('span', { text: message }));
    const close = h('button', { class: 'icon-btn act', 'aria-label': 'Dismiss' }, icon('x', 'icon sm'));
    const node = h('div', { class: `toast ${kind}`, role: kind === 'error' ? 'alert' : 'status' }, icon(names[kind] || 'info'), msg, close);
    const remove = () => { node.classList.add('out'); setTimeout(() => node.remove(), 200); };
    close.addEventListener('click', remove);
    $('#toasts').append(node);
    setTimeout(remove, timeout || (kind === 'error' ? 7000 : 3800));
  }
  const fail = (error) => { if (error && error.status !== 401 && error.name !== 'AbortError') toast(error.message || String(error), { kind: 'error' }); };

  let openMenu = null;
  function closeMenu() {
    if (!openMenu) return;
    openMenu.anchor?.setAttribute('aria-expanded', 'false');
    openMenu.node.remove();
    openMenu = null;
  }
  function showMenu(anchor, items) {
    closeMenu();
    const node = h('div', { class: 'menu', role: 'menu' });
    for (const item of items) {
      if (item === '-') { node.append(h('hr')); continue; }
      if (item.label && !item.action) { node.append(h('div', { class: 'menu-label', text: item.label })); continue; }
      const btn = h('button', {
        role: item.checked !== undefined ? 'menuitemradio' : 'menuitem',
        class: item.danger ? 'danger' : null,
        'aria-checked': item.checked !== undefined ? String(Boolean(item.checked)) : null,
      }, item.icon ? icon(item.icon, 'icon sm') : null, h('span', { text: item.text }));
      btn.addEventListener('click', () => { closeMenu(); item.action(); });
      node.append(btn);
    }
    document.body.append(node);
    const r = anchor.getBoundingClientRect();
    const w = node.offsetWidth, ht = node.offsetHeight;
    let left = r.left + w <= window.innerWidth - 8 ? r.left : r.right - w;
    left = Math.max(8, Math.min(left, window.innerWidth - w - 8));
    let top = r.bottom + 6;
    if (top + ht > window.innerHeight - 8) top = Math.max(8, r.top - ht - 6);
    node.style.left = `${left}px`;
    node.style.top = `${top}px`;
    anchor.setAttribute('aria-expanded', 'true');
    openMenu = { node, anchor };
    node.querySelector('button')?.focus({ preventScroll: true });
    node.addEventListener('keydown', (e) => {
      const buttons = $$('button', node);
      const i = buttons.indexOf(document.activeElement);
      if (e.key === 'ArrowDown') { e.preventDefault(); buttons[(i + 1) % buttons.length].focus(); }
      if (e.key === 'ArrowUp') { e.preventDefault(); buttons[(i - 1 + buttons.length) % buttons.length].focus(); }
      if (e.key === 'Escape') { e.preventDefault(); closeMenu(); anchor.focus(); }
    });
  }
  document.addEventListener('pointerdown', (e) => { if (openMenu && !openMenu.node.contains(e.target) && !openMenu.anchor.contains(e.target)) closeMenu(); }, true);
  window.addEventListener('resize', closeMenu);

  const overlays = {
    stack: [],
    skipPop: false,
    after: null,
    push(key, close) {
      this.stack.push({ key, close });
      history.pushState({ overlay: this.stack.length }, '');
    },
    remove(key) {
      const i = this.stack.findIndex((o) => o.key === key);
      if (i === -1) return;
      this.stack.splice(i, 1);
      if (history.state && history.state.overlay) { this.skipPop = true; history.back(); }
    },
  };
  window.addEventListener('popstate', () => {
    if (overlays.skipPop) {
      overlays.skipPop = false;
      const next = overlays.after; overlays.after = null;
      if (next) next();
      return;
    }
    // Close only the overlays above the depth recorded in the entry we landed
    // on, so a late or duplicate history event never closes the wrong layer.
    const depth = (history.state && history.state.overlay) || 0;
    while (overlays.stack.length > depth) {
      const top = overlays.stack.pop();
      top.close();
    }
  });

  function dialog({ title, iconName, danger, wide, body, actions, onOpen, dismissible = true }) {
    return new Promise((resolve) => {
      const dlg = h('dialog', { class: `dlg${wide ? ' wide' : ''}`, 'aria-label': title || 'Dialog' });
      let result = null;
      const finish = (value) => { result = value; if (dlg.open) dlg.close(); };
      const head = title ? h('div', { class: 'dlg-head' },
        iconName ? h('span', { class: `dlg-icon${danger ? ' danger' : ''}` }, icon(iconName)) : null,
        h('h2', { text: title }),
        dismissible ? h('button', { class: 'icon-btn', 'aria-label': 'Close', onclick: () => finish(null) }, icon('x')) : null) : null;
      const content = typeof body === 'function' ? body(finish) : body;
      const foot = actions && actions.length ? h('div', { class: 'dlg-foot' }) : null;
      for (const action of actions || []) {
        const btn = h('button', { class: `btn ${action.kind || ''} ${action.left ? 'left' : ''}`, type: 'button', text: action.text });
        btn.addEventListener('click', async () => {
          if (!action.run) { finish(action.value ?? null); return; }
          btn.disabled = true;
          const prev = btn.textContent;
          btn.replaceChildren(h('span', { class: 'spinner' }), h('span', { text: action.busy || prev }));
          try {
            const value = await action.run(finish);
            if (value !== undefined) finish(value);
          } catch (error) { fail(error); } finally {
            if (dlg.open) { btn.disabled = false; btn.replaceChildren(document.createTextNode(prev)); }
          }
        });
        foot.append(btn);
      }
      dlg.append(...[head, content, foot].filter(Boolean));
      dlg.addEventListener('cancel', (e) => { if (!dismissible) e.preventDefault(); });
      dlg.addEventListener('close', () => { overlays.remove(dlg); dlg.remove(); resolve(result); });
      dlg.addEventListener('click', (e) => { if (e.target === dlg && dismissible) finish(null); });
      document.body.append(dlg);
      dlg.showModal();
      overlays.push(dlg, () => finish(null));
      if (onOpen) onOpen(dlg, finish);
    });
  }

  function confirmDialog({ title, message, confirmText = 'Confirm', danger = false, iconName, typeToConfirm }) {
    let input = null;
    const body = h('div', { class: 'dlg-body' }, message instanceof Node ? message : h('p', { text: message }));
    if (typeToConfirm) {
      input = h('input', { class: 'input', autocomplete: 'off', spellcheck: 'false', 'aria-label': `Type ${typeToConfirm} to confirm` });
      body.append(h('div', { class: 'field' }, h('label', { text: `Type “${typeToConfirm}” to confirm` }), input));
    }
    return dialog({
      title, iconName: iconName || (danger ? 'alert' : 'info'), danger, body,
      actions: [
        { text: 'Cancel', kind: 'ghost', value: false },
        { text: confirmText, kind: danger ? 'danger' : 'primary', run: () => {
          if (input && input.value.trim() !== typeToConfirm) { input.setAttribute('aria-invalid', 'true'); input.focus(); return undefined; }
          return true;
        } },
      ],
      onOpen: (dlg) => (input || $('.dlg-foot .btn:last-child', dlg)).focus(),
    }).then(Boolean);
  }

  function promptDialog({ title, label, value = '', confirmText = 'Save', iconName = 'pencil', validate, extra, type = 'text' }) {
    const input = h('input', { class: 'input', value, type, autocomplete: type === 'password' ? 'current-password' : 'off', spellcheck: 'false' });
    const error = h('span', { class: 'hint', hidden: true });
    const body = h('form', { class: 'dlg-body' }, h('div', { class: 'field' }, h('label', { text: label }), input, error), extra || null);
    const submit = () => {
      const v = type === 'password' ? input.value : input.value.trim();
      const problem = validate ? validate(v) : (!v ? 'Required' : null);
      if (problem) { input.setAttribute('aria-invalid', 'true'); error.textContent = problem; error.hidden = false; input.focus(); return undefined; }
      return v;
    };
    return dialog({
      title, iconName, body,
      actions: [{ text: 'Cancel', kind: 'ghost', value: null }, { text: confirmText, kind: 'primary', run: submit }],
      onOpen: (dlg, finish) => {
        body.addEventListener('submit', (e) => { e.preventDefault(); const v = submit(); if (v !== undefined) finish(v); });
        input.addEventListener('input', () => { input.removeAttribute('aria-invalid'); error.hidden = true; });
        input.focus(); if (type !== 'password') input.select();
      },
    });
  }

  function progressDialog(title, iconName = 'refresh') {
    const bar = h('i');
    const line = h('div', { class: 'progress-line indeterminate' }, bar);
    const text = h('p', { text: 'Starting…' });
    let cancelled = false;
    let finish = null;
    const done = dialog({
      title, iconName, dismissible: false,
      body: h('div', { class: 'dlg-body' }, text, line),
      actions: [{ text: 'Cancel', kind: 'ghost', run: () => { cancelled = true; text.textContent = 'Cancelling…'; return undefined; } }],
      onOpen: (dlg, f) => { finish = f; },
    });
    return {
      get cancelled() { return cancelled; },
      update(done_, total, label) {
        line.classList.toggle('indeterminate', !total);
        if (total) bar.style.width = `${Math.min(100, (done_ / total) * 100)}%`;
        if (label) text.textContent = label;
      },
      close() { finish && finish(true); return done; },
    };
  }

  // ── Key handling ───────────────────────────────────────────────────────
  function wipeKeys() {
    S.keys = null;
    S.index = [];
    thumbCache.clear();
    mediaCache.clear();
  }

  async function keysFromMaterial(material, keyInfo) {
    const state = keyInfo.state;
    if (state === 'v3') {
      const raw = await V.unwrapEnvelope(keyInfo.envelope, material);
      try { return { aes: await V.importDek(raw), allowV2: true }; } finally { V.wipe(raw); }
    }
    if (state === 'v2') {
      const raw = await V.unwrapLegacyDek(keyInfo.wrapped_dek, material);
      try { return { aes: await V.importDek(raw), allowV2: true }; } finally { V.wipe(raw); }
    }
    throw new Error('Unsupported vault format');
  }

  async function loadIndex() {
    const { bytes, etag } = await req('/api/vault/index', { raw: true });
    S.index = await V.decryptIndex(bytes, S.keys);
    S.etag = etag;
    rebuild();
  }

  // Serialized, optimistic index commits: re-encrypt, upload with If-Match,
  // and on a conflict (another device saved first) reload and re-apply.
  let commitChain = Promise.resolve();
  function commitIndex(mutate) {
    const run = async () => {
      for (let attempt = 0; attempt < 3; attempt++) {
        const draft = structuredClone(S.index);
        const result = mutate(draft);
        const bytes = await V.encryptIndex(draft, S.keys.aes);
        try {
          const res = await req('/api/vault/index', { method: 'PUT', body: bytes, headers: { 'If-Match': S.etag, 'Content-Type': 'application/octet-stream' } });
          S.index = draft;
          S.etag = res.etag;
          rebuild();
          return result;
        } catch (error) {
          if (error.status !== 409 || !(error.data && error.data.conflict)) throw error;
          await loadIndex();
        }
      }
      throw new Error('The library kept changing on another device. Please try again.');
    };
    const p = commitChain.then(run, run);
    commitChain = p.catch(() => {});
    return p;
  }

  // The server reads each file back from disk after writing it and returns its
  // SHA-256; an upload only counts once that matches what this device sent.
  async function putBlob(id, bytes, onProgress) {
    const sent = V.toHex(await V.sha256(bytes));
    const data = await putBlobUnchecked(id, bytes, onProgress);
    if (data.sha256 !== sent) throw new ApiError('The PC did not store an exact copy of this file. Nothing was added.', 0);
    return data;
  }

  async function putBlobUnchecked(id, bytes, onProgress) {
    if (!onProgress) return req(`/api/vault/blob/${encodeURIComponent(id)}`, { method: 'PUT', body: bytes, headers: { 'Content-Type': 'application/octet-stream' } });
    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open('PUT', `/api/vault/blob/${encodeURIComponent(id)}`);
      xhr.setRequestHeader('X-CSRF-Token', csrfToken());
      xhr.setRequestHeader('Content-Type', 'application/octet-stream');
      xhr.setRequestHeader('Accept', 'application/json');
      xhr.upload.addEventListener('progress', (e) => { if (e.lengthComputable) onProgress(e.loaded / e.total); });
      xhr.addEventListener('load', () => {
        if (xhr.status === 401) { sessionEnded('expired'); reject(new ApiError('Session ended', 401)); return; }
        let data = {};
        try { data = JSON.parse(xhr.responseText); } catch (e) { /* ignore */ }
        if (xhr.status === 200 && data.success) { idle.touch(); resolve(data); } else reject(new ApiError(data.error || `Upload failed (${xhr.status})`, xhr.status));
      });
      xhr.addEventListener('error', () => reject(new ApiError('Network error', 0)));
      xhr.send(bytes);
    });
  }

  async function fetchBytes(path, onProgress, signal) {
    let res;
    try { res = await fetch(path, { credentials: 'same-origin', cache: 'no-store', signal }); } catch (e) {
      if (e.name === 'AbortError') throw e;
      throw new ApiError('Network error', 0);
    }
    if (res.status === 401) { sessionEnded('expired'); throw new ApiError('Session ended', 401); }
    if (!res.ok) throw new ApiError(res.status === 404 ? 'This file is missing from the vault' : `Download failed (${res.status})`, res.status);
    idle.touch();
    const total = Number(res.headers.get('Content-Length')) || 0;
    if (!onProgress || !res.body || !total) return new Uint8Array(await res.arrayBuffer());
    const out = new Uint8Array(total);
    const reader = res.body.getReader();
    let offset = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      out.set(value, offset);
      offset += value.length;
      onProgress(offset / total);
    }
    return offset === total ? out : out.subarray(0, offset);
  }

  async function decryptBlob(id, context, onProgress, signal) {
    const bytes = await fetchBytes(`/api/vault/blob/${encodeURIComponent(id)}`, onProgress, signal);
    try { return await V.decrypt(bytes, context, S.keys); } finally { V.wipe(bytes); }
  }

  // Object-URL caches for decrypted media; URLs are revoked on eviction and lock.
  class UrlCache {
    constructor(limit) { this.limit = limit; this.map = new Map(); this.pinned = new Set(); }
    get(key) { const v = this.map.get(key); if (v) { this.map.delete(key); this.map.set(key, v); } return v; }
    set(key, value) {
      const old = this.map.get(key);
      if (old) { URL.revokeObjectURL(old.url); this.map.delete(key); }
      this.map.set(key, value);
      for (const [k, v] of this.map) {
        if (this.map.size <= this.limit) break;
        if (this.pinned.has(k)) continue;
        URL.revokeObjectURL(v.url);
        this.map.delete(k);
      }
    }
    clear() { for (const v of this.map.values()) URL.revokeObjectURL(v.url); this.map.clear(); this.pinned.clear(); }
  }
  const thumbCache = new UrlCache(3000);
  const mediaCache = new UrlCache(4);
  const pending = new Map();

  function once(target, event, timeout) {
    return new Promise((resolve, reject) => {
      const t = setTimeout(() => { target.removeEventListener(event, ok); reject(new Error('timeout')); }, timeout);
      const ok = () => { clearTimeout(t); resolve(); };
      target.addEventListener(event, ok, { once: true });
    });
  }

  const THUMB_EDGE = 400;
  async function makeThumbnail(blob, kind) {
    let cleanup = () => {};
    try {
      let source, w, ht;
      if (kind === 'video') {
        const url = URL.createObjectURL(blob);
        const video = document.createElement('video');
        video.muted = true; video.playsInline = true; video.preload = 'auto'; video.src = url;
        cleanup = () => { video.removeAttribute('src'); video.load(); URL.revokeObjectURL(url); };
        await once(video, 'loadeddata', 10000);
        const t = Math.min(1, (video.duration || 0) / 3);
        if (t > 0.05) { video.currentTime = t; await once(video, 'seeked', 6000); }
        source = video; w = video.videoWidth; ht = video.videoHeight;
      } else {
        source = await createImageBitmap(blob);
        w = source.width; ht = source.height;
        cleanup = () => source.close && source.close();
      }
      if (!w || !ht) return null;
      const k = Math.min(1, THUMB_EDGE / Math.max(w, ht));
      const canvas = document.createElement('canvas');
      canvas.width = Math.max(1, Math.round(w * k));
      canvas.height = Math.max(1, Math.round(ht * k));
      const ctx = canvas.getContext('2d');
      ctx.fillStyle = '#181c24';
      ctx.fillRect(0, 0, canvas.width, canvas.height);
      ctx.imageSmoothingQuality = 'high';
      ctx.drawImage(source, 0, 0, canvas.width, canvas.height);
      const out = await new Promise((resolve) => canvas.toBlob(resolve, 'image/jpeg', 0.82));
      return out ? new Uint8Array(await out.arrayBuffer()) : null;
    } catch (e) {
      return null;
    } finally { cleanup(); }
  }

  async function thumbUrl(item) {
    const key = item.enc_thumb_id;
    if (!key) return null;
    const hit = thumbCache.get(key);
    if (hit) return hit.url;
    if (pending.has(key)) return pending.get(key);
    const job = (async () => {
      const plain = await decryptBlob(key, `thumb:${key}`);
      const url = URL.createObjectURL(new Blob([plain], { type: 'image/jpeg' }));
      V.wipe(plain);
      thumbCache.set(key, { url });
      return url;
    })().finally(() => pending.delete(key));
    pending.set(key, job);
    return job;
  }

  // Large media: parts are fetched and decrypted one at a time (the next one
  // downloads while the current one decrypts) into a Blob that the browser can
  // keep outside the JavaScript heap. At most two parts are in memory at once.
  async function partedBlob(item, onProgress, signal) {
    const ids = V.partIds(item);
    const n = ids.length;
    const partLength = (i) => (i < n - 1 ? item.part_size : item.size - item.part_size * (n - 1));
    const fetchPart = (i) => {
      if (signal && signal.aborted) return Promise.reject(new DOMException('Aborted', 'AbortError'));
      const p = fetchBytes(`/api/vault/blob/${encodeURIComponent(ids[i])}`, null, signal);
      p.catch(() => {});   // awaited below; a prefetch that is never reached must not surface as an unhandled rejection
      return p;
    };
    const pieces = [];
    let kind = null, type = 'application/octet-stream', done = 0;
    let next = fetchPart(0);
    for (let i = 0; i < n; i++) {
      const bytes = await next;
      next = i + 1 < n ? fetchPart(i + 1) : null;
      if (signal && signal.aborted) { V.wipe(bytes); throw new DOMException('Aborted', 'AbortError'); }
      let plain;
      try { plain = await V.decrypt(bytes, V.partContext(item.enc_id, i, n), S.keys); } finally { V.wipe(bytes); }
      if (plain.length !== partLength(i)) { V.wipe(plain); throw new Error('A part of this item has the wrong size'); }
      if (i === 0) [kind, type] = sniff(plain);
      pieces.push(new Blob([plain]));
      done += plain.length;
      V.wipe(plain);
      if (onProgress) onProgress(done / item.size);
    }
    return { blob: new Blob(pieces, { type: kind ? type : 'application/octet-stream' }), kind, type };
  }

  // Duplicate check for large media, one part in memory at a time: a hash of the
  // part hashes (a different value from a whole-file hash, so it only matches
  // another large copy of the same file).
  async function partedFingerprint(item) {
    const ids = V.partIds(item);
    const hashes = [];
    for (let i = 0; i < ids.length; i++) {
      const plain = await decryptBlob(ids[i], V.partContext(item.enc_id, i, ids.length));
      try { hashes.push(await V.sha256(plain)); } finally { V.wipe(plain); }
    }
    return `parts:${V.toHex(await V.sha256(V.concat(...hashes)))}`;
  }

  // Media loads in progress, so deleting an item can cancel its load before its
  // files disappear from the server (a large item is fetched part by part).
  const mediaLoads = new Map();   // enc_id -> Set<AbortController>
  function cancelMediaLoads(ids) {
    for (const id of ids) for (const controller of mediaLoads.get(id) || []) controller.abort();
  }

  async function mediaBlob(item, onProgress, signal) {
    const own = new AbortController();
    const relay = () => own.abort();
    if (signal) { if (signal.aborted) own.abort(); else signal.addEventListener('abort', relay, { once: true }); }
    let loads = mediaLoads.get(item.enc_id);
    if (!loads) mediaLoads.set(item.enc_id, (loads = new Set()));
    loads.add(own);
    try {
      if (V.isParted(item)) return await partedBlob(item, onProgress, own.signal);
      const plain = await decryptBlob(item.enc_id, `media:${item.enc_id}`, onProgress, own.signal);
      const [kind, type] = sniff(plain);
      const blob = new Blob([plain], { type: kind ? type : 'application/octet-stream' });
      V.wipe(plain);
      return { blob, kind, type };
    } finally {
      loads.delete(own);
      if (!loads.size) mediaLoads.delete(item.enc_id);
      if (signal) signal.removeEventListener('abort', relay);
    }
  }

  async function mediaUrl(item, onProgress, signal) {
    const hit = mediaCache.get(item.enc_id);
    if (hit) return hit;
    const key = `m:${item.enc_id}`;
    if (pending.has(key)) return pending.get(key);
    const job = (async () => {
      const { blob, kind, type } = await mediaBlob(item, onProgress, signal);
      const parted = V.isParted(item);
      // Keep at most one large item decrypted besides the one on screen.
      if (parted) for (const [k, v] of [...mediaCache.map]) if (v.parted && !mediaCache.pinned.has(k)) { URL.revokeObjectURL(v.url); mediaCache.map.delete(k); }
      const entry = { url: URL.createObjectURL(blob), kind, type, blob, parted };
      mediaCache.set(item.enc_id, entry);
      return entry;
    })().finally(() => pending.delete(key));
    pending.set(key, job);
    return job;
  }

  // Missing thumbnails are generated here (never on the server), then stored
  // encrypted and recorded in the index in small batches.
  const thumbJobs = { queue: [], running: false, assigned: [], timer: null, tried: new Set() };
  function queueThumbnail(item, blob, kind) {
    if (item.enc_thumb_id || thumbJobs.tried.has(item.enc_id)) return;
    thumbJobs.tried.add(item.enc_id);
    thumbJobs.queue.push({ item, blob, kind });
    if (!thumbJobs.running) runThumbnailJobs();
  }
  async function runThumbnailJobs() {
    thumbJobs.running = true;
    while (thumbJobs.queue.length && S.keys) {
      const job = thumbJobs.queue.shift();
      try {
        let blob = job.blob, kind = job.kind;
        if (!blob) {
          if (job.item.size > 40 * 1024 * 1024) continue;
          ({ blob, kind } = await mediaBlob(job.item));
        }
        const thumb = await makeThumbnail(blob, kind === 'video' ? 'video' : 'image');
        if (!thumb) continue;
        const id = V.newId('enc_t_', 8);
        await putBlob(id, await V.encrypt(thumb, `thumb:${id}`, S.keys.aes));
        thumbCache.set(id, { url: URL.createObjectURL(new Blob([thumb], { type: 'image/jpeg' })) });
        thumbJobs.assigned.push([job.item.enc_id, id]);
        clearTimeout(thumbJobs.timer);
        thumbJobs.timer = setTimeout(flushThumbnailAssignments, 1200);
      } catch (e) { /* best effort */ }
    }
    thumbJobs.running = false;
  }
  async function flushThumbnailAssignments() {
    const batch = thumbJobs.assigned.splice(0);
    if (!batch.length) return;
    const map = new Map(batch);
    try {
      await commitIndex((ix) => { for (const item of ix) if (map.has(item.enc_id) && !item.enc_thumb_id) item.enc_thumb_id = map.get(item.enc_id); });
      for (const [encId] of batch) { const f = byId.get(encId); if (f) refreshTileThumb(f); }
    } catch (e) {
      req('/api/vault/delete', { method: 'POST', json: { ids: batch.map((b) => b[1]) } }).catch(() => {});
    }
  }

  // ── Derived data ───────────────────────────────────────────────────────
  function viewItem(item) {
    // Current Live Photos are stored as plain photos with a live_video_id link so
    // older CryptHaven versions show a normal photo; the gallery treats them as Live.
    return { ...item, is_live_photo: Boolean(item.is_live_photo || item.live_video_id), raw_size: item.size, has_thumb: Boolean(item.enc_thumb_id) };
  }

  function rebuild() {
    const counts = new Map();
    const folders = new Set();
    let all = 0, fav = 0, root = 0;
    for (const item of S.index) {
      if (item.subfolder) folders.add(item.subfolder);
      if (!isMedia(item)) continue;
      all++;
      if (item.starred) fav++;
      if (!item.subfolder) root++;
      else counts.set(item.subfolder, (counts.get(item.subfolder) || 0) + 1);
    }
    S.folders = [...folders];
    S.direct = counts;
    S.specialCounts = { __ALL__: all, __FAVORITES__: fav, __UNCATEGORIZED__: root };
  }

  function viewFiles() {
    const items = S.index.filter(isMedia);
    if (S.view === '__ALL__') return items;
    if (S.view === '__FAVORITES__') return items.filter((i) => i.starred);
    if (S.view === '__UNCATEGORIZED__') return items.filter((i) => !i.subfolder);
    return items.filter((i) => i.subfolder === S.view);
  }

  // ── Folder tree ────────────────────────────────────────────────────────
  function folderTree() {
    const root = { name: '', path: '', children: new Map() };
    for (const path of S.folders) {
      let node = root;
      let acc = '';
      for (const part of path.split('/')) {
        acc = acc ? `${acc}/${part}` : part;
        if (!node.children.has(part)) node.children.set(part, { name: part, path: acc, children: new Map() });
        node = node.children.get(part);
      }
    }
    const total = (node) => {
      node.total = (S.direct.get(node.path) || 0);
      for (const child of node.children.values()) node.total += total(child);
      return node.total;
    };
    total(root);
    return root;
  }
  const cmpName = (a, b) => a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: 'base' });
  const allFolderPaths = () => {
    const out = [];
    const walk = (node) => { for (const c of [...node.children.values()].sort(cmpName)) { out.push(c.path); walk(c); } };
    walk(folderTree());
    return out;
  };

  function renderSidebar() {
    for (const key of Object.keys(SPECIAL)) {
      const el = $(`.count[data-count="${key}"]`);
      if (el) el.textContent = S.specialCounts[key] !== undefined ? numberFormat.format(S.specialCounts[key]) : '';
    }
    $$('.nav-item[data-view]').forEach((b) => b.setAttribute('aria-current', b.dataset.view === S.view ? 'page' : 'false'));
    const tree = $('#folder-tree');
    tree.replaceChildren();
    const root = folderTree();
    const drawLevel = (node, depth) => {
      for (const child of [...node.children.values()].sort(cmpName)) {
        const hasKids = child.children.size > 0;
        const open = S.expanded.has(child.path) || S.view === child.path || S.view.startsWith(`${child.path}/`);
        const twisty = h('span', { class: `twisty${hasKids ? '' : ' leaf'}`, 'aria-expanded': String(open), role: 'button', 'aria-label': open ? 'Collapse' : 'Expand' }, icon('chevron-right', 'icon sm'));
        const item = h('button', {
          class: 'nav-item', role: 'treeitem', 'aria-current': S.view === child.path ? 'page' : 'false',
          'aria-expanded': hasKids ? String(open) : null, title: child.path,
        }, twisty, icon('folder'), h('span', { class: 'label-text', text: child.name }),
        h('span', { class: 'count', text: child.total ? numberFormat.format(child.total) : '' }));
        item.style.paddingLeft = `${10 + depth * 14}px`;
        item.addEventListener('click', (e) => {
          if (hasKids && e.target.closest('.twisty')) { toggleExpand(child.path); return; }
          navigate(child.path);
        });
        const menuBtn = h('button', { class: 'icon-btn row-menu', 'aria-label': `Folder options for ${child.name}`, 'aria-haspopup': 'menu' }, icon('more', 'icon sm fill'));
        menuBtn.addEventListener('click', (e) => { e.stopPropagation(); folderMenu(menuBtn, child.path); });
        tree.append(h('div', { class: 'tree-row' }, item, menuBtn));
        if (hasKids && open) drawLevel(child, depth + 1);
      }
    };
    drawLevel(root, 0);
    if (!root.children.size) {
      const empty = h('div', { class: 'hint', text: 'No folders yet' });
      empty.style.padding = '4px 10px';
      tree.append(empty);
    }
  }
  function toggleExpand(path) {
    if (S.expanded.has(path)) S.expanded.delete(path); else S.expanded.add(path);
    store.set('expanded', [...S.expanded]);
    renderSidebar();
  }

  function folderMenu(anchor, path) {
    showMenu(anchor, [
      { text: 'Open', icon: 'folder', action: () => navigate(path) },
      { text: 'New subfolder…', icon: 'folder-plus', action: () => createFolder(path) },
      { text: 'Rename…', icon: 'pencil', action: () => renameFolder(path) },
      '-',
      { text: 'Delete folder…', icon: 'trash', danger: true, action: () => deleteFolder(path) },
    ]);
  }

  const FOLDER_NAME_PROBLEM = (v) => {
    if (!v) return 'Enter a name';
    if (v.length > 120) return 'Use 120 characters or fewer';
    if (/[\\/]/.test(v)) return 'Names cannot contain / or \\';
    if (v === '.' || v === '..' || v.startsWith('__')) return 'That name is reserved';
    if (/[\u0000-\u001f\u007f]/.test(v)) return 'Names cannot contain control characters';
    return null;
  };
  const folderTaken = (ix, path) => {
    const lower = path.toLowerCase();
    return ix.some((i) => i.subfolder && (i.subfolder.toLowerCase() === lower || i.subfolder.toLowerCase().startsWith(`${lower}/`)));
  };

  function folderPicker({ initial = '', allowRoot = true, onPick }) {
    const list = h('div', { class: 'folder-picker', role: 'listbox' });
    const filter = h('input', { class: 'input', placeholder: 'Find a folder', 'aria-label': 'Find a folder' });
    let selected = initial;
    const draw = () => {
      list.replaceChildren();
      const q = filter.value.trim().toLowerCase();
      const entries = (allowRoot ? [''] : []).concat(allFolderPaths()).filter((p) => !q || p.toLowerCase().includes(q));
      for (const p of entries) {
        const depth = p ? p.split('/').length - 1 : 0;
        const btn = h('button', { type: 'button', role: 'option', 'aria-selected': String(p === selected) },
          icon(p ? 'folder' : 'inbox', 'icon sm'), h('span', { class: 'path', text: p ? p.split('/').pop() : 'Uncategorized (top level)' }));
        btn.style.paddingLeft = `${10 + depth * 14}px`;
        btn.title = p || 'Top level';
        btn.addEventListener('click', () => { selected = p; onPick && onPick(p); draw(); });
        list.append(btn);
      }
      if (!entries.length) list.append(h('div', { class: 'hint', text: 'No matching folders' }));
    };
    filter.addEventListener('input', draw);
    draw();
    return { node: h('div', { class: 'field' }, filter, list), value: () => selected };
  }

  async function createFolder(parent = null, { navigateAfter = true } = {}) {
    const defaultParent = parent !== null ? parent : (SPECIAL[S.view] ? '' : S.view);
    const picker = folderPicker({ initial: defaultParent });
    const name = await promptDialog({
      title: 'New folder', label: 'Folder name', iconName: 'folder-plus', confirmText: 'Create', validate: FOLDER_NAME_PROBLEM,
      extra: h('div', { class: 'field' }, h('span', { class: 'label', text: 'Location' }), picker.node),
    });
    if (!name) return null;
    const path = picker.value() ? `${picker.value()}/${name}` : name;
    try {
      await commitIndex((ix) => {
        if (folderTaken(ix, path)) throw new Error(`A folder named “${path}” already exists.`);
        ix.push({ enc_id: V.newId('enc_folder_', 16), name: '.folder_placeholder', subfolder: path, rel_path: `${path}/.folder_placeholder`,
          size: 0, is_video: false, is_live_photo: false, mtime: Date.now() / 1000, starred: false, enc_thumb_id: null });
      });
      toast(`Created “${name}”`, { kind: 'success' });
      if (picker.value()) S.expanded.add(picker.value());
      renderSidebar();
      if (navigateAfter) navigate(path);
      return path;
    } catch (e) { fail(e); return null; }
  }

  async function renameFolder(path) {
    const current = path.split('/').pop();
    const name = await promptDialog({ title: 'Rename folder', label: 'New name', value: current, confirmText: 'Rename', validate: (v) => FOLDER_NAME_PROBLEM(v) || (v === current ? 'Enter a different name' : null) });
    if (!name) return;
    const parent = path.includes('/') ? path.slice(0, path.lastIndexOf('/')) : '';
    const target = parent ? `${parent}/${name}` : name;
    try {
      await commitIndex((ix) => {
        if (target.toLowerCase() !== path.toLowerCase() && folderTaken(ix, target)) throw new Error(`A folder named “${target}” already exists.`);
        for (const item of ix) {
          if (item.subfolder === path || item.subfolder.startsWith(`${path}/`)) {
            item.subfolder = target + item.subfolder.slice(path.length);
            item.rel_path = `${item.subfolder}/${item.name}`;
          }
        }
      });
      toast(`Renamed to “${name}”`, { kind: 'success' });
      if (S.view === path || S.view.startsWith(`${path}/`)) navigate(target + S.view.slice(path.length)); else refreshView();
    } catch (e) { fail(e); }
  }

  async function deleteFolder(path) {
    let node = folderTree();
    for (const part of path.split('/')) node = node.children.get(part) || { total: 0, children: new Map() };
    const count = node.total || 0;
    const keep = h('input', { type: 'radio', name: 'mode', value: 'keep_files', checked: true });
    const purge = h('input', { type: 'radio', name: 'mode', value: 'delete_files' });
    const confirmField = h('input', { class: 'input', autocomplete: 'off', spellcheck: 'false', disabled: true, 'aria-label': 'Type the folder name to confirm' });
    const folderName = path.split('/').pop();
    const sync = () => { confirmField.disabled = !purge.checked; if (!purge.checked) confirmField.value = ''; };
    keep.addEventListener('change', sync); purge.addEventListener('change', sync);
    const body = h('div', { class: 'dlg-body' },
      h('p', { text: `“${path}” and its subfolders contain ${plural(count, 'item')}.` }),
      h('label', { class: 'check' }, keep, h('div', {}, h('strong', { text: 'Keep the items' }), h('span', { text: 'Remove the folder and move its items to Uncategorized.' }))),
      h('label', { class: 'check' }, purge, h('div', {}, h('strong', { text: 'Delete everything' }), h('span', { text: `Permanently delete the folder and all ${plural(count, 'item')}. This cannot be undone.` }))),
      h('div', { class: 'field' }, h('label', { text: `To delete everything, type “${folderName}”` }), confirmField));
    const ok = await dialog({
      title: 'Delete folder', iconName: 'trash', danger: true, body,
      actions: [{ text: 'Cancel', kind: 'ghost', value: false }, { text: 'Delete folder', kind: 'danger', run: async () => {
        if (purge.checked && confirmField.value.trim() !== folderName) { confirmField.setAttribute('aria-invalid', 'true'); confirmField.focus(); return undefined; }
        const inside = (i) => i.subfolder === path || i.subfolder.startsWith(`${path}/`);
        if (purge.checked) {
          const doomed = S.index.filter((i) => inside(i) && isMedia(i)).map((i) => i.enc_id);
          await deleteIds(doomed, { removePlaceholdersUnder: path });
          toast(`Deleted the folder and ${plural(doomed.length, 'item')}`, { kind: 'success' });
        } else {
          let moved = 0;
          await commitIndex((ix) => {
            moved = 0;
            for (let i = ix.length - 1; i >= 0; i--) {
              if (!inside(ix[i])) continue;
              if (isPlaceholder(ix[i])) { ix.splice(i, 1); continue; }
              ix[i].subfolder = ''; ix[i].rel_path = ix[i].name;
              if (isMedia(ix[i])) moved++;
            }
          });
          toast(`Folder removed; ${plural(moved, 'item')} moved to Uncategorized`, { kind: 'success' });
        }
        return true;
      } }],
    });
    if (!ok) return;
    S.expanded.delete(path);
    if (S.view === path || S.view.startsWith(`${path}/`)) navigate('__ALL__'); else refreshView();
  }

  // ── Views ──────────────────────────────────────────────────────────────
  function refreshView({ keepScroll = true } = {}) {
    S.files = viewFiles().map(viewItem);
    byId.clear();
    for (const f of S.files) byId.set(f.enc_id, f);
    renderSidebar();
    applyFilters({ keepScroll });
    if (!$('#storage').hidden) storageMeter();
  }

  function sortFiles(list) {
    const by = {
      newest: (a, b) => b.mtime - a.mtime,
      oldest: (a, b) => a.mtime - b.mtime,
      name: (a, b) => a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: 'base' }),
      size_desc: (a, b) => b.raw_size - a.raw_size,
      size_asc: (a, b) => a.raw_size - b.raw_size,
    }[S.sort] || ((a, b) => b.mtime - a.mtime);
    return list.slice().sort(by);
  }

  function applyFilters({ keepScroll = false } = {}) {
    const q = S.query.trim().toLowerCase();
    const match = {
      all: () => true,
      photos: (f) => !f.is_video && !f.is_live_photo,
      videos: (f) => f.is_video && !f.is_live_photo,
      live: (f) => f.is_live_photo,
    }[S.type];
    S.visible = sortFiles(S.files.filter((f) => match(f) && (!q || f.name.toLowerCase().includes(q))));
    for (const id of [...S.selected]) if (!byId.has(id)) S.selected.delete(id);
    renderHeader();
    renderGrid({ keepScroll });
    updateSelection();
  }

  function renderHeader() {
    const special = SPECIAL[S.view];
    const title = special ? special.title : S.view.split('/').pop();
    $('#view-title').textContent = title;
    document.title = `${title} · CryptHaven`;
    const crumbs = $('#crumbs');
    crumbs.replaceChildren();
    if (!special && S.view.includes('/')) {
      const parts = S.view.split('/');
      parts.slice(0, -1).forEach((part, i) => {
        const target = parts.slice(0, i + 1).join('/');
        crumbs.append(h('button', { text: part, onclick: () => navigate(target) }), icon('chevron-right', 'icon sm'));
      });
    }
    const n = S.visible.length, total = S.files.length;
    $('#view-sub').textContent = n === total ? plural(n, 'item') : `${numberFormat.format(n)} of ${plural(total, 'item')}`;
    $('#drop-target').textContent = `into ${special ? 'Uncategorized' : S.view}`;
  }

  const content = $('#content');
  let thumbObserver = null;
  let renderToken = 0;

  function childFolders() {
    if (SPECIAL[S.view]) return [];
    let node = folderTree();
    for (const part of S.view.split('/')) { node = node.children.get(part); if (!node) return []; }
    return [...node.children.values()].sort(cmpName);
  }

  function renderGrid({ keepScroll = false } = {}) {
    const token = ++renderToken;
    const scroll = keepScroll ? content.scrollTop : 0;
    thumbObserver && thumbObserver.disconnect();
    thumbObserver = new IntersectionObserver(onThumbsVisible, { root: content, rootMargin: '500px 0px' });
    const fragment = document.createDocumentFragment();
    const kids = childFolders();
    if (kids.length && !S.query) {
      const row = h('div', { class: 'filterbar subfolders', role: 'list', 'aria-label': 'Subfolders' });
      for (const kid of kids) {
        row.append(h('button', { class: 'chip', role: 'listitem', onclick: () => navigate(kid.path) }, icon('folder', 'icon sm'), h('span', { text: kid.name }), h('span', { class: 'count', text: kid.total ? ` ${numberFormat.format(kid.total)}` : '' })));
      }
      fragment.append(row);
    }
    if (!S.visible.length) {
      content.replaceChildren(fragment);
      const emptyArt = S.query ? ['search', 'No matches', `Nothing here is named like “${S.query}”.`]
        : S.view === '__FAVORITES__' ? ['star', 'No favorites yet', 'Tap the star on any photo or video to collect it here.']
        : S.files.length ? ['images', 'Nothing of this type', 'Try a different filter.']
        : ['upload', kids.length ? 'No items directly in this folder' : 'This folder is empty', 'Drop photos and videos anywhere on this page, or use Upload.'];
      const action = !S.files.length && !S.query ? h('button', { class: 'btn primary', onclick: () => $('#file-input').click() }, icon('upload', 'icon sm'), 'Upload') : null;
      content.append(h('div', { class: 'empty' }, h('div', { class: 'art' }, icon(emptyArt[0])), h('h3', { text: emptyArt[1] }), h('p', { text: emptyArt[2] }), action));
      return;
    }
    const grouped = S.sort === 'newest' || S.sort === 'oldest';
    const sections = [];
    let current = null;
    S.visible.forEach((f, index) => {
      const key = grouped ? (f.mtime ? monthFormat.format(new Date(f.mtime * 1000)) : 'Unknown date') : '';
      if (!current || current.key !== key) { current = { key, items: [] }; sections.push(current); }
      current.items.push(index);
    });
    content.replaceChildren(fragment);
    let si = 0;
    const step = () => {
      if (token !== renderToken) return;
      const until = performance.now() + 12;
      while (si < sections.length && performance.now() < until) {
        const section = sections[si++];
        const grid = h('div', { class: 'grid' });
        for (const index of section.items) grid.append(tileFor(S.visible[index], index));
        const head = section.key ? h('div', { class: 'section-head' },
          h('h2', { text: section.key }), h('span', { class: 'n', text: numberFormat.format(section.items.length) }),
          h('button', { class: 'btn ghost sel-all', text: 'Select', onclick: () => selectRange(section.items) })) : null;
        content.append(h('div', { class: 'section' }, head, grid));
      }
      if (si < sections.length) requestAnimationFrame(step);
      else if (scroll) content.scrollTop = scroll;
    };
    step();
    if (!keepScroll) content.scrollTop = 0;
  }

  function tileFor(f, index) {
    const tile = h('button', {
      class: 'tile loading', 'data-id': f.enc_id, 'data-index': String(index),
      'aria-selected': S.selected.has(f.enc_id) ? 'true' : 'false',
      'aria-label': `${kindOf(f)}: ${f.name}${f.starred ? ', favorite' : ''}`,
      title: f.name,
    });
    tile.append(h('div', { class: 'ph' }, icon(f.is_video && !f.is_live_photo ? 'film' : 'image')));
    const badges = h('div', { class: 'badges' });
    if (f.is_video && !f.is_live_photo) badges.append(icon('play', 'icon fill'));
    if (f.starred) badges.append(h('span', { class: 'star' }, icon('star', 'icon fill')));
    if (badges.childNodes.length) tile.classList.add('has-badge');
    tile.append(h('div', { class: 'shade' }), badges);
    if (f.is_live_photo) tile.append(h('span', { class: 'live', text: 'LIVE' }));
    tile.append(h('span', { class: 'name', text: f.name }), h('span', { class: 'tick' }, icon('check', 'icon')));
    thumbObserver.observe(tile);
    return tile;
  }

  // Bounded concurrency for thumbnail decryption.
  const thumbQueue = { active: 0, waiting: [] };
  function runThumb(task) {
    return new Promise((resolve) => {
      const start = async () => {
        thumbQueue.active++;
        try { resolve(await task()); } catch (e) { resolve(null); } finally {
          thumbQueue.active--;
          const next = thumbQueue.waiting.shift();
          if (next) next();
        }
      };
      if (thumbQueue.active < 8) start(); else thumbQueue.waiting.push(start);
    });
  }

  function onThumbsVisible(entries) {
    for (const entry of entries) {
      if (!entry.isIntersecting) continue;
      const tile = entry.target;
      thumbObserver.unobserve(tile);
      const f = byId.get(tile.dataset.id);
      if (!f) continue;
      if (!f.enc_thumb_id) {
        tile.classList.remove('loading');
        // Posters for small videos are generated in the background too.
        if ((!f.is_video && !f.is_live_photo) || f.raw_size <= 40 * 1024 * 1024) queueThumbnail(f);
        continue;
      }
      runThumb(() => thumbUrl(f)).then((url) => {
        if (!url || !tile.isConnected) { tile.classList.remove('loading'); return; }
        const img = new Image();
        img.decoding = 'async';
        img.alt = '';
        img.draggable = false;
        img.addEventListener('load', () => { tile.classList.remove('loading'); img.classList.add('loaded'); });
        img.addEventListener('error', () => { tile.classList.remove('loading'); img.remove(); });
        img.src = url;
        tile.prepend(img);
      });
    }
  }

  function refreshTileThumb(f) {
    const item = S.index.find((i) => i.enc_id === f.enc_id);
    if (item) { f.enc_thumb_id = item.enc_thumb_id; f.has_thumb = Boolean(item.enc_thumb_id); }
    const tile = content.querySelector(`.tile[data-id="${CSS.escape(f.enc_id)}"]`);
    if (!tile || $('img', tile) || !f.enc_thumb_id) return;
    tile.classList.add('loading');
    thumbObserver.observe(tile);
  }

  function updateTile(f) {
    const tile = content.querySelector(`.tile[data-id="${CSS.escape(f.enc_id)}"]`);
    if (!tile) return;
    const badges = $('.badges', tile);
    $('.star', badges)?.remove();
    if (f.starred) badges.append(h('span', { class: 'star' }, icon('star', 'icon fill')));
    tile.classList.toggle('has-badge', badges.childNodes.length > 0);
    tile.setAttribute('aria-label', `${kindOf(f)}: ${f.name}${f.starred ? ', favorite' : ''}`);
  }

  // ── Grid interaction ───────────────────────────────────────────────────
  let longPress = null;
  content.addEventListener('pointerdown', (e) => {
    const tile = e.target.closest('.tile[data-id]');
    if (!tile || e.pointerType === 'mouse') return;
    const start = { x: e.clientX, y: e.clientY };
    clearTimeout(longPress?.timer);
    longPress = { tile, start, fired: false, timer: setTimeout(() => {
      longPress.fired = true;
      if (navigator.vibrate) navigator.vibrate(12);
      setSelecting(true);
      toggleSelect(tile.dataset.id, Number(tile.dataset.index), false);
    }, 450) };
  });
  content.addEventListener('pointermove', (e) => {
    if (longPress && Math.hypot(e.clientX - longPress.start.x, e.clientY - longPress.start.y) > 10) clearTimeout(longPress.timer);
  });
  content.addEventListener('pointerup', () => longPress && clearTimeout(longPress.timer));
  content.addEventListener('pointercancel', () => longPress && clearTimeout(longPress.timer));
  content.addEventListener('click', (e) => {
    const tile = e.target.closest('.tile[data-id]');
    if (!tile) return;
    if (longPress && longPress.fired && longPress.tile === tile) { longPress = null; e.preventDefault(); return; }
    const id = tile.dataset.id, index = Number(tile.dataset.index);
    if (e.shiftKey && S.anchor !== null) { setSelecting(true); selectBetween(S.anchor, index); return; }
    if (e.ctrlKey || e.metaKey || e.target.closest('.tick')) { setSelecting(true); toggleSelect(id, index); return; }
    if (S.selecting) { toggleSelect(id, index); return; }
    viewer.open(index);
  });
  content.addEventListener('contextmenu', (e) => {
    const tile = e.target.closest('.tile[data-id]');
    if (!tile) return;
    e.preventDefault();
    if (longPress && longPress.fired) return;
    const f = byId.get(tile.dataset.id);
    if (!f) return;
    tile.focus({ preventScroll: true });
    showMenu(tile, itemMenu(f, Number(tile.dataset.index)));
  });
  content.addEventListener('keydown', (e) => {
    const tile = e.target.closest('.tile[data-id]');
    if (!tile) return;
    const index = Number(tile.dataset.index);
    const cols = Math.max(1, Math.round(tile.parentElement.offsetWidth / (tile.offsetWidth + 2)));
    const move = { ArrowRight: 1, ArrowLeft: -1, ArrowDown: cols, ArrowUp: -cols }[e.key];
    if (move) {
      e.preventDefault();
      const next = content.querySelector(`.tile[data-index="${Math.max(0, Math.min(S.visible.length - 1, index + move))}"]`);
      next && next.focus();
    } else if (e.key === ' ' && S.selecting) { e.preventDefault(); toggleSelect(tile.dataset.id, index); }
    else if (e.key === 'Delete') { e.preventDefault(); deleteItems(S.selecting && S.selected.size ? [...S.selected] : [tile.dataset.id]); }
  });

  function itemMenu(f, index) {
    return [
      { text: 'Open', icon: 'image', action: () => viewer.open(index) },
      { text: f.starred ? 'Remove from favorites' : 'Add to favorites', icon: 'star', action: () => toggleStar(f) },
      { text: 'Move to…', icon: 'folder-move', action: () => moveItems([f.enc_id]) },
      S.session.allow_downloads ? { text: 'Download original', icon: 'download', action: () => download(f) } : null,
      { text: 'Select', icon: 'select', action: () => { setSelecting(true); toggleSelect(f.enc_id, index); } },
      '-',
      { text: 'Delete…', icon: 'trash', danger: true, action: () => deleteItems([f.enc_id]) },
    ].filter(Boolean);
  }

  // ── Selection ──────────────────────────────────────────────────────────
  function setSelecting(on) {
    S.selecting = on;
    document.body.classList.toggle('selecting', on);
    $('#selbar').inert = !on;
    $('#select-btn').setAttribute('aria-pressed', String(on));
    if (!on) { S.selected.clear(); S.anchor = null; $$('.tile[aria-selected="true"]', content).forEach((t) => t.setAttribute('aria-selected', 'false')); }
    updateSelection();
  }
  function toggleSelect(id, index, setAnchor = true) {
    if (S.selected.has(id)) S.selected.delete(id); else S.selected.add(id);
    if (setAnchor) S.anchor = index;
    const tile = content.querySelector(`.tile[data-id="${CSS.escape(id)}"]`);
    tile && tile.setAttribute('aria-selected', String(S.selected.has(id)));
    updateSelection();
  }
  function selectBetween(a, b) {
    const [lo, hi] = a < b ? [a, b] : [b, a];
    selectRange(Array.from({ length: hi - lo + 1 }, (_, i) => lo + i));
  }
  function selectRange(indices) {
    setSelecting(true);
    for (const i of indices) {
      const f = S.visible[i];
      if (!f) continue;
      S.selected.add(f.enc_id);
      const tile = content.querySelector(`.tile[data-index="${i}"]`);
      tile && tile.setAttribute('aria-selected', 'true');
    }
    updateSelection();
  }
  function updateSelection() {
    const n = S.selected.size;
    $('#sel-count').textContent = n ? `${numberFormat.format(n)} selected` : 'Select items';
    for (const id of ['sel-star', 'sel-move', 'sel-delete', 'sel-download']) $(`#${id}`).disabled = n === 0;
    for (const id of ['sel-star', 'sel-move', 'sel-delete']) $(`#${id}`).hidden = false;
    const allStarred = n > 0 && [...S.selected].every((id) => byId.get(id)?.starred);
    $('#sel-star .txt').textContent = allStarred ? 'Unfavorite' : 'Favorite';
    $('#sel-download').hidden = !S.session.allow_downloads;
  }

  // ── Item actions ───────────────────────────────────────────────────────
  async function toggleStar(f) {
    // Optimistic: the star flips at once and the encrypted index catches up in
    // the background (a whole-index upload can take seconds on a remote phone).
    // The intended value is applied, so a retry after a conflict stays correct.
    const want = !f.starred;
    const show = (value) => { f.starred = value; updateTile(f); viewer.refreshChrome(); };
    show(want);
    try {
      await commitIndex((ix) => {
        const item = ix.find((i) => i.enc_id === f.enc_id);
        if (!item) throw new Error('This item no longer exists');
        item.starred = want;
      });
      renderSidebar();
      if (S.view === '__FAVORITES__' && !want) refreshView();
    } catch (e) {
      show(!want);
      fail(e);
    }
  }

  async function bulkStar() {
    const ids = new Set(S.selected);
    const starred = ![...ids].every((id) => byId.get(id)?.starred);
    try {
      const count = await commitIndex((ix) => { let n = 0; for (const item of ix) if (ids.has(item.enc_id)) { item.starred = starred; n++; } return n; });
      toast(`${starred ? 'Added' : 'Removed'} ${plural(count, 'item')} ${starred ? 'to' : 'from'} favorites`, { kind: 'success' });
      setSelecting(false);
      refreshView();
    } catch (e) { fail(e); }
  }

  async function moveItems(ids) {
    const from = ids.length === 1 ? (byId.get(ids[0])?.subfolder || '') : null;
    let picker = folderPicker({ initial: from ?? (SPECIAL[S.view] ? '' : S.view) });
    const holder = h('div', {}, picker.node);
    const body = h('div', { class: 'dlg-body' }, h('p', { text: `Choose where to move ${ids.length === 1 ? `“${byId.get(ids[0])?.name}”` : plural(ids.length, 'item')}.` }), holder,
      h('button', { class: 'btn ghost', type: 'button', onclick: async () => {
        const path = await createFolder(picker.value(), { navigateAfter: false });
        if (!path) return;
        picker = folderPicker({ initial: path });
        holder.replaceChildren(picker.node);
      } }, icon('folder-plus', 'icon sm'), 'New folder'));
    const target = await dialog({
      title: 'Move to folder', iconName: 'folder-move', body,
      actions: [{ text: 'Cancel', kind: 'ghost', value: null }, { text: 'Move here', kind: 'primary', run: () => ({ path: picker.value() }) }],
    });
    if (!target) return false;
    const set = new Set(ids);
    try {
      const count = await commitIndex((ix) => {
        let n = 0;
        const all = new Set([...set, ...companionsOf(ix, set)]);
        for (const item of ix) {
          if (!all.has(item.enc_id)) continue;
          item.subfolder = target.path;
          item.rel_path = target.path ? `${target.path}/${item.name}` : item.name;
          if (set.has(item.enc_id)) n++;
        }
        return n;
      });
      toast(`Moved ${plural(count, 'item')} to ${target.path || 'Uncategorized'}`, { kind: 'success' });
      setSelecting(false);
      refreshView();
      return true;
    } catch (e) { fail(e); return false; }
  }

  // Commit the index first, then remove ciphertext nobody references any more.
  async function deleteIds(ids, { removePlaceholdersUnder } = {}) {
    const removed = await commitIndex((ix) => {
      const doomed = new Set(ids);
      for (const id of companionsOf(ix, doomed)) doomed.add(id);
      const out = [];
      for (let i = ix.length - 1; i >= 0; i--) {
        const item = ix[i];
        const underFolder = removePlaceholdersUnder && isPlaceholder(item) && (item.subfolder === removePlaceholdersUnder || item.subfolder.startsWith(`${removePlaceholdersUnder}/`));
        if (doomed.has(item.enc_id) || underFolder) { out.push(item); ix.splice(i, 1); }
      }
      return out;
    });
    const live = new Set();
    for (const item of S.index) { for (const id of mediaFileIds(item)) live.add(id); if (item.enc_thumb_id) live.add(item.enc_thumb_id); }
    const files = [];
    for (const item of removed) {
      if (isPlaceholder(item)) continue;
      for (const id of [...mediaFileIds(item), item.enc_thumb_id]) if (id && !live.has(id)) files.push(id);
    }
    cancelMediaLoads(removed.map((item) => item.enc_id));
    for (let i = 0; i < files.length; i += 5000) await req('/api/vault/delete', { method: 'POST', json: { ids: files.slice(i, i + 5000) } });
    return removed.filter(isMedia).length;
  }

  async function deleteItems(ids) {
    if (!ids.length) return false;
    const name = ids.length === 1 ? `“${byId.get(ids[0])?.name || 'this item'}”` : plural(ids.length, 'item');
    const ok = await confirmDialog({
      title: ids.length === 1 ? 'Delete item?' : `Delete ${plural(ids.length, 'item')}?`,
      message: `${name} will be permanently deleted from the vault. This cannot be undone.`,
      confirmText: 'Delete', danger: true, iconName: 'trash',
      typeToConfirm: ids.length >= 25 ? 'DELETE' : null,
    });
    if (!ok) return false;
    try {
      const count = await deleteIds(ids);
      toast(`Deleted ${plural(count, 'item')}`, { kind: 'success' });
      setSelecting(false);
      refreshView();
      return true;
    } catch (e) { fail(e); return false; }
  }

  function saveBlob(blob, name) {
    const url = URL.createObjectURL(blob);
    const a = h('a', { href: url, download: name });
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 30000);
  }

  async function download(f) {
    if (!S.session.allow_downloads) return;
    try {
      if (f.live_video_id) {
        const motion = S.index.find((i) => i.enc_id === f.live_video_id);
        const still = await decryptBlob(f.enc_id, `media:${f.enc_id}`);
        const clip = motion ? await decryptBlob(motion.enc_id, `media:${motion.enc_id}`) : null;
        const stem = f.name.replace(/\.[^.]+$/, '');
        const parts = [{ name: f.name, data: still }];
        if (clip) parts.push({ name: motion.name && !motion.name.startsWith('.') ? motion.name : `${stem}.MOV`, data: clip });
        saveBlob(zipStore(parts), `${stem} (Live Photo).zip`);
        V.wipe(still); if (clip) V.wipe(clip);
        return;
      }
      const { blob } = await mediaBlob(f);
      saveBlob(blob, f.name);
    } catch (e) { fail(e); }
  }

  // Minimal ZIP (stored, no compression) so several decrypted files can be
  // saved at once without any server-side plaintext.
  const CRC_TABLE = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
  function crc32(bytes) { let c = 0xffffffff; for (let i = 0; i < bytes.length; i++) c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; }
  function zipStore(files) {
    const enc = new TextEncoder();
    const parts = [], central = [];
    let offset = 0;
    const used = new Set();
    for (const file of files) {
      let name = file.name.replace(/[\\/:*?"<>|\u0000-\u001f]/g, '_');
      let n = 2;
      const clean = name;
      while (used.has(name.toLowerCase())) { const dot = clean.lastIndexOf('.'); name = dot > 0 ? `${clean.slice(0, dot)} (${n})${clean.slice(dot)}` : `${clean} (${n})`; n++; }
      used.add(name.toLowerCase());
      const nameBytes = enc.encode(name);
      const crc = crc32(file.data);
      const local = new DataView(new ArrayBuffer(30));
      local.setUint32(0, 0x04034b50, true); local.setUint16(4, 20, true); local.setUint16(6, 0x0800, true);
      local.setUint32(14, crc, true); local.setUint32(18, file.data.length, true); local.setUint32(22, file.data.length, true);
      local.setUint16(26, nameBytes.length, true);
      parts.push(new Uint8Array(local.buffer), nameBytes, file.data);
      const cd = new DataView(new ArrayBuffer(46));
      cd.setUint32(0, 0x02014b50, true); cd.setUint16(4, 20, true); cd.setUint16(6, 20, true); cd.setUint16(8, 0x0800, true);
      cd.setUint32(16, crc, true); cd.setUint32(20, file.data.length, true); cd.setUint32(24, file.data.length, true);
      cd.setUint16(28, nameBytes.length, true); cd.setUint32(42, offset, true);
      central.push(new Uint8Array(cd.buffer), nameBytes);
      offset += 30 + nameBytes.length + file.data.length;
    }
    const cdSize = central.reduce((s, p) => s + p.length, 0);
    const end = new DataView(new ArrayBuffer(22));
    end.setUint32(0, 0x06054b50, true); end.setUint16(8, files.length, true); end.setUint16(10, files.length, true);
    end.setUint32(12, cdSize, true); end.setUint32(16, offset, true);
    return new Blob([...parts, ...central, new Uint8Array(end.buffer)], { type: 'application/zip' });
  }

  async function downloadMany(ids) {
    if (!S.session.allow_downloads || !ids.length) return;
    if (ids.length === 1) { const f = byId.get(ids[0]); if (f) download(f); return; }
    if (ids.some((id) => V.isParted(byId.get(id) || {}))) { toast('Large videos download one at a time. Open one and use Download original.', { kind: 'error' }); return; }
    const total = ids.reduce((s, id) => s + (byId.get(id)?.raw_size || 0), 0);
    if (total > 1.5 * 1024 ** 3) { toast('That selection is too large for one download. Select less than 1.5 GB.', { kind: 'error' }); return; }
    const prog = progressDialog(`Preparing ${plural(ids.length, 'file')}`, 'download');
    const files = [];
    try {
      for (let i = 0; i < ids.length; i++) {
        if (prog.cancelled) break;
        const f = byId.get(ids[i]);
        prog.update(i, ids.length, `Decrypting ${i + 1} of ${ids.length}: ${f.name}`);
        const plain = await decryptBlob(f.enc_id, `media:${f.enc_id}`);
        files.push({ name: f.name, data: plain });
        const motion = f.live_video_id && S.index.find((i) => i.enc_id === f.live_video_id);
        if (motion) files.push({ name: motion.name.startsWith('.') ? f.name.replace(/\.[^.]+$/, '.MOV') : motion.name, data: await decryptBlob(motion.enc_id, `media:${motion.enc_id}`) });
      }
      if (!prog.cancelled) saveBlob(zipStore(files), `CryptHaven ${new Date().toISOString().slice(0, 10)}.zip`);
    } catch (e) { fail(e); } finally { for (const f of files) V.wipe(f.data); prog.close(); }
  }

  // ── Viewer ─────────────────────────────────────────────────────────────
  const viewer = (() => {
    let root = null, stage, track, slides, infoPanel, titleEl, subEl, starBtn, infoBtn, prevBtn, nextBtn, zoomOut, liveTag, dlBtn, delBtn, zoomPill;
    const resumeAt = new Map();
    let index = 0;
    let zoom = { s: 1, x: 0, y: 0 };
    const pointers = new Map();
    let gesture = null;
    let idleTimer = null;
    let lastTap = 0;
    let slideTimer = null;
    let aborter = null;

    function build() {
      root = h('div', { class: 'viewer', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'Media viewer', tabindex: '-1' });
      stage = h('div', { class: 'stage' });
      track = h('div', { class: 'track' });
      slides = [0, 1, 2].map(() => h('div', { class: 'slide' }));
      track.append(...slides);
      stage.append(track);
      titleEl = h('b');
      subEl = h('span');
      starBtn = h('button', { class: 'icon-btn', 'aria-label': 'Favorite', title: 'Favorite (F)', 'aria-pressed': 'false', onclick: () => { const f = current(); f && toggleStar(f); } }, icon('star'));
      infoBtn = h('button', { class: 'icon-btn info-toggle', 'aria-label': 'Details', title: 'Details (I)', 'aria-pressed': 'false', onclick: () => toggleInfo() }, icon('info'));
      dlBtn = h('button', { class: 'icon-btn hide-sm-v', 'aria-label': 'Download original', title: 'Download (D)', onclick: () => { const f = current(); f && download(f); } }, icon('download'));
      delBtn = h('button', { class: 'icon-btn', 'aria-label': 'Delete', title: 'Delete (Del)', onclick: () => removeCurrent() }, icon('trash'));
      const moreBtn = h('button', { class: 'icon-btn', 'aria-label': 'More', 'aria-haspopup': 'menu' }, icon('more', 'icon fill'));
      moreBtn.addEventListener('click', () => {
        const f = current(); if (!f) return;
        showMenu(moreBtn, [
          { text: 'Move to…', icon: 'folder-move', action: () => moveItems([f.enc_id]).then(() => {
            if (!S.visible.length) { close(); return; }
            index = Math.min(index, S.visible.length - 1);
            slides.forEach(clearSlide);
            loadAll();
          }) },
          f.subfolder ? { text: `Open “${f.subfolder.split('/').pop()}”`, icon: 'folder', action: () => { close(); navigate(f.subfolder); } } : null,
          S.session.allow_downloads ? { text: 'Download original', icon: 'download', action: () => download(f) } : null,
          { text: 'Details', icon: 'info', action: () => toggleInfo(true) },
        ].filter(Boolean));
      });
      const top = h('div', { class: 'vbar top' },
        h('button', { class: 'icon-btn', 'aria-label': 'Close viewer', title: 'Close (Esc)', onclick: () => close() }, icon('arrow-left')),
        h('div', { class: 'title' }, titleEl, subEl), starBtn, infoBtn, dlBtn, delBtn, moreBtn);
      prevBtn = h('button', { class: 'nav prev', 'aria-label': 'Previous', onclick: () => go(-1) }, icon('chevron-left', 'icon lg'));
      nextBtn = h('button', { class: 'nav next', 'aria-label': 'Next', onclick: () => go(1) }, icon('chevron-right', 'icon lg'));
      zoomOut = h('output', { text: '100%' });
      const pill = zoomPill = h('div', { class: 'zoom-pill' },
        h('button', { class: 'icon-btn', 'aria-label': 'Zoom out', onclick: () => zoomBy(1 / 1.5) }, icon('zoom-out', 'icon sm')), zoomOut,
        h('button', { class: 'icon-btn', 'aria-label': 'Zoom in', onclick: () => zoomBy(1.5) }, icon('zoom-in', 'icon sm')));
      liveTag = h('button', { class: 'live-tag', hidden: true, 'aria-label': 'Play Live Photo', title: 'Play Live Photo (press and hold the photo, or hover here)' }, icon('live', 'icon sm'), h('span', { text: 'LIVE' }));
      liveTag.addEventListener('click', () => slides[1].live && slides[1].live.play(true));
      liveTag.addEventListener('mouseenter', () => slides[1].live && slides[1].live.play(false));
      liveTag.addEventListener('mouseleave', () => slides[1].live && slides[1].live.stop());
      stage.append(top, prevBtn, nextBtn, pill, liveTag);
      infoPanel = h('aside', { class: 'info', hidden: true, 'aria-label': 'Details' });
      root.append(stage, infoPanel);
      wireGestures();
      document.addEventListener('keydown', (e) => {
        if (root && root.isConnected && !document.querySelector('dialog[open]')) onKey(e);
      });
      // A touch tap can also synthesize a mousemove, undoing the tap's toggle.
      root.addEventListener('pointermove', (e) => { if (e.pointerType === 'mouse') wake(); });
      root.addEventListener('contextmenu', (e) => { if (!S.session.allow_downloads || (slides[1].live && e.target.closest('.media-box'))) e.preventDefault(); });
      root.addEventListener('dragstart', (e) => e.preventDefault());
      window.addEventListener('resize', () => { if (root?.isConnected) { layout(); resetZoom(); } });
    }

    const current = () => S.visible[index];
    const hasStill = (f) => f.is_live_photo ? Boolean(f.live_video_id) : !f.is_video;
    const width = () => stage.clientWidth;

    function open(i) {
      if (!root) build();
      index = Math.max(0, Math.min(S.visible.length - 1, i));
      root.classList.toggle('no-save', !S.session.allow_downloads);
      dlBtn.hidden = !S.session.allow_downloads;
      if (!root.isConnected) {
        document.body.append(root);
        overlays.push(root, () => close(true));
      }
      infoPanel.hidden = !store.get('viewer.info', false) || window.innerWidth <= 760;
      infoBtn.setAttribute('aria-pressed', String(!infoPanel.hidden));
      loadAll();
      root.focus({ preventScroll: true });
      wake();
    }

    function close(fromHistory = false) {
      if (!root?.isConnected) return;
      resetGestures();
      aborter && aborter.abort();
      slides.forEach(clearSlide);
      mediaCache.pinned.clear();
      root.remove();
      clearTimeout(idleTimer);
      if (!fromHistory) overlays.remove(root);
      const tile = content.querySelector(`.tile[data-index="${index}"]`);
      if (tile) { tile.scrollIntoView({ block: 'nearest' }); tile.focus({ preventScroll: true }); }
    }

    function clearSlide(slide) {
      if (slide.player) { slide.player.destroy(); slide.player = null; }
      slide.live = null;
      for (const v of $$('video', slide)) { v.pause(); v.removeAttribute('src'); v.load(); }
      slide.replaceChildren();
      slide.classList.remove('ready');
      delete slide.dataset.id;
    }

    function stateBox(iconName, title, text, action) {
      return h('div', { class: 'state' }, iconName ? icon(iconName, 'icon lg') : h('div', { class: 'spinner' }), title ? h('b', { text: title }) : null, text ? h('span', { text }) : null, action || null);
    }

    const fmtTime = (t) => {
      if (!Number.isFinite(t)) return '0:00';
      const s2 = Math.floor(t % 60), m = Math.floor(t / 60) % 60, hrs = Math.floor(t / 3600);
      return hrs ? `${hrs}:${String(m).padStart(2, '0')}:${String(s2).padStart(2, '0')}` : `${m}:${String(s2).padStart(2, '0')}`;
    };

    // A real video player: big play button, scrubber, time, volume, speed,
    // loop, picture-in-picture (when saving is allowed) and full screen.
    function createPlayer(url, f) {
      const video = h('video', { class: 'full', src: url, playsinline: true, 'webkit-playsinline': true, preload: 'auto' });
      if (!S.session.allow_downloads) { video.setAttribute('controlslist', 'nodownload'); video.disablePictureInPicture = true; }
      video.volume = Math.min(1, Math.max(0, store.get('player.volume', 1)));
      video.muted = store.get('player.muted', false);
      const wrap = h('div', { class: 'player' });
      const big = h('button', { class: 'player-big', 'aria-label': 'Play' }, icon('play', 'icon fill'));
      const playBtn = h('button', { class: 'icon-btn', 'aria-label': 'Play' }, icon('play', 'icon fill'));
      const time = h('span', { class: 'player-time', text: '0:00 / 0:00' });
      const buffer = h('div', { class: 'player-buffer' });
      const progress = h('div', { class: 'player-progress' });
      const thumb = h('div', { class: 'player-thumb' });
      const trackEl = h('div', { class: 'player-track', role: 'slider', tabindex: '0', 'aria-label': 'Seek', 'aria-valuemin': '0' }, buffer, progress, thumb);
      const muteBtn = h('button', { class: 'icon-btn', 'aria-label': 'Mute' }, icon('volume'));
      const volume = h('input', { class: 'player-volume', type: 'range', min: '0', max: '1', step: '0.05', value: String(video.volume), 'aria-label': 'Volume' });
      const speedBtn = h('button', { class: 'player-speed', 'aria-label': 'Playback speed', 'aria-haspopup': 'menu', text: '1×' });
      const loopBtn = h('button', { class: 'icon-btn', 'aria-label': 'Loop', 'aria-pressed': 'false', title: 'Loop' }, icon('repeat'));
      const pipBtn = document.pictureInPictureEnabled && S.session.allow_downloads ? h('button', { class: 'icon-btn pip-btn', 'aria-label': 'Picture in picture' }, icon('pip')) : null;
      const fsBtn = h('button', { class: 'icon-btn', 'aria-label': 'Full screen' }, icon('maximize'));
      const bar = h('div', { class: 'player-bar' }, playBtn, time, trackEl, muteBtn, volume, speedBtn, loopBtn, pipBtn, fsBtn);
      wrap.append(video, big, bar);
      let dragging = false;
      const sync = () => {
        const d = video.duration || 0, t = video.currentTime || 0;
        const pct = d ? (t / d) * 100 : 0;
        progress.style.width = `${pct}%`;
        thumb.style.left = `${pct}%`;
        time.textContent = `${fmtTime(t)} / ${fmtTime(d)}`;
        trackEl.setAttribute('aria-valuemax', String(Math.round(d)));
        trackEl.setAttribute('aria-valuenow', String(Math.round(t)));
        trackEl.setAttribute('aria-valuetext', `${fmtTime(t)} of ${fmtTime(d)}`);
        if (video.buffered.length && d) buffer.style.width = `${(video.buffered.end(video.buffered.length - 1) / d) * 100}%`;
      };
      const setIcon = () => {
        const paused = video.paused;
        wrap.classList.toggle('playing', !paused);
        for (const b of [playBtn, big]) { b.replaceChildren(icon(paused ? 'play' : 'pause', 'icon fill')); b.setAttribute('aria-label', paused ? 'Play' : 'Pause'); }
        muteBtn.replaceChildren(icon(video.muted || video.volume === 0 ? 'volume-x' : 'volume'));
        muteBtn.setAttribute('aria-label', video.muted ? 'Unmute' : 'Mute');
      };
      const toggle = () => { if (video.paused) video.play().catch(() => {}); else video.pause(); };
      const seekBy = (delta) => { if (video.duration) video.currentTime = Math.max(0, Math.min(video.duration, video.currentTime + delta)); sync(); };
      const seekTo = (clientX) => {
        const r = trackEl.getBoundingClientRect();
        const k = Math.max(0, Math.min(1, (clientX - r.left) / r.width));
        if (video.duration) video.currentTime = k * video.duration;
        sync();
      };
      const ripple = (dir) => {
        const node = h('div', { class: `seek-ripple ${dir < 0 ? 'back' : 'fwd'}`, text: dir < 0 ? '« 10 s' : '10 s »' });
        wrap.append(node);
        setTimeout(() => node.remove(), 700);
      };
      video.addEventListener('timeupdate', () => { if (!dragging) sync(); if (video.currentTime > 2 && video.duration - video.currentTime > 3) resumeAt.set(f.enc_id, video.currentTime); });
      video.addEventListener('loadedmetadata', () => { const at = resumeAt.get(f.enc_id); if (at && at < video.duration - 3) video.currentTime = at; sync(); });
      video.addEventListener('progress', sync);
      video.addEventListener('play', setIcon);
      video.addEventListener('pause', setIcon);
      video.addEventListener('volumechange', () => { setIcon(); volume.value = String(video.muted ? 0 : video.volume); store.set('player.volume', video.volume); store.set('player.muted', video.muted); });
      video.addEventListener('ended', () => { resumeAt.delete(f.enc_id); setIcon(); });
      big.addEventListener('click', toggle);
      playBtn.addEventListener('click', toggle);
      muteBtn.addEventListener('click', () => { video.muted = !video.muted; if (!video.muted && video.volume === 0) video.volume = 0.6; });
      volume.addEventListener('input', () => { video.volume = Number(volume.value); video.muted = video.volume === 0; });
      loopBtn.addEventListener('click', () => { video.loop = !video.loop; loopBtn.setAttribute('aria-pressed', String(video.loop)); });
      speedBtn.addEventListener('click', () => showMenu(speedBtn, [{ label: 'Speed' }, ...[0.5, 1, 1.25, 1.5, 2].map((r) => ({
        text: r === 1 ? 'Normal' : `${r}×`, checked: video.playbackRate === r, action: () => { video.playbackRate = r; speedBtn.textContent = `${r}×`; },
      }))]));
      pipBtn && pipBtn.addEventListener('click', () => { (document.pictureInPictureElement ? document.exitPictureInPicture() : video.requestPictureInPicture()).catch(() => {}); });
      fsBtn.addEventListener('click', () => {
        if (document.fullscreenElement) { document.exitFullscreen().catch(() => {}); return; }
        if (root.requestFullscreen && document.fullscreenEnabled) root.requestFullscreen().catch(() => {});
        else if (video.webkitEnterFullscreen) video.webkitEnterFullscreen();
      });
      const onFs = () => fsBtn.replaceChildren(icon(document.fullscreenElement ? 'minimize' : 'maximize'));
      document.addEventListener('fullscreenchange', onFs);
      trackEl.addEventListener('pointerdown', (e) => { dragging = true; trackEl.classList.add('dragging'); trackEl.setPointerCapture(e.pointerId); seekTo(e.clientX); });
      trackEl.addEventListener('pointermove', (e) => { if (dragging) seekTo(e.clientX); });
      const stopDrag = () => { dragging = false; trackEl.classList.remove('dragging'); };
      trackEl.addEventListener('pointerup', stopDrag);
      trackEl.addEventListener('pointercancel', stopDrag);
      trackEl.addEventListener('keydown', (e) => {
        if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') { e.preventDefault(); e.stopPropagation(); seekBy(e.key === 'ArrowLeft' ? -5 : 5); }
        else if (e.key === 'Home') { e.preventDefault(); video.currentTime = 0; }
        else if (e.key === 'End') { e.preventDefault(); video.currentTime = video.duration || 0; }
      });
      // Taps on the picture arrive through the viewer's gesture handler, so a
      // swipe still moves to the next item and a downward swipe still closes.
      video.addEventListener('error', () => {
        const action = S.session.allow_downloads ? h('button', { class: 'btn', text: 'Download to watch', onclick: () => download(f) }) : null;
        wrap.replaceChildren(stateBox('alert', 'This browser can’t play this video', 'HEVC (H.265) videos from iPhones play in Safari. The file itself is intact.', action));
      });
      setIcon();
      return {
        node: wrap, video,
        toggle, seekBy,
        fullscreen() { fsBtn.click(); },
        doubleTap(clientX) {
          const r = video.getBoundingClientRect();
          const k = (clientX - r.left) / r.width;
          if (k < 0.35) { seekBy(-10); ripple(-1); } else if (k > 0.65) { seekBy(10); ripple(1); } else toggle();
        },
        mute() { video.muted = !video.muted; },
        volumeBy(d) { video.muted = false; video.volume = Math.max(0, Math.min(1, video.volume + d)); },
        destroy() { document.removeEventListener('fullscreenchange', onFs); video.pause(); },
      };
    }

    // Live Photos: the still is shown; the motion clip plays once when the
    // photo opens, again while the photo is pressed (with sound), or while the
    // LIVE badge is hovered.
    function attachLive(slide, box, f, poster) {
      const motionItem = f.live_video_id ? S.index.find((i) => i.enc_id === f.live_video_id) : f;
      if (!motionItem) return;
      mediaUrl(motionItem).then((entry) => {
        if (slide.dataset.id !== f.enc_id) return;
        const clip = h('video', { class: 'live-motion', src: entry.url, playsinline: true, 'webkit-playsinline': true, preload: 'auto' });
        clip.muted = true;
        if (poster) clip.poster = poster;
        box.append(clip);
        box.classList.add('has-live');   // press-and-hold plays it, so no long-press callout
        const stop = () => { clip.pause(); box.classList.remove('live-playing'); liveTag.setAttribute('aria-pressed', 'false'); };
        const play = (sound) => {
          clip.currentTime = 0;
          clip.muted = !sound;
          box.classList.add('live-playing');
          liveTag.setAttribute('aria-pressed', 'true');
          clip.play().catch(() => { clip.muted = true; clip.play().catch(stop); });
        };
        clip.addEventListener('ended', stop);
        clip.addEventListener('error', () => { slide.live = null; liveTag.hidden = true; });
        slide.live = { play, stop };
        clip.addEventListener('loadeddata', () => { if (!f.live_video_id && !f.enc_thumb_id) queueThumbnail(f, entry.blob, 'video'); }, { once: true });
        if (slide === slides[1]) play(false);
      }).catch(() => { liveTag.hidden = true; });
    }

    // A neighbouring photo is decoded ahead of time. When it becomes the current
    // one, keep that image and add only what the current slide needs, instead
    // of rebuilding it from the blurred preview (a visible flash on every swipe).
    function promote(slide, f) {
      if (!hasStill(f)) return false;
      const box = $('.media-box', slide);
      if (!box || !$('img.full.loaded', slide)) return false;
      slide.dataset.active = 'true';
      aborter && aborter.abort();
      aborter = null;
      mediaCache.pinned.clear();
      mediaCache.pinned.add(f.enc_id);
      if (!f.enc_thumb_id) { const entry = mediaCache.get(f.enc_id); if (entry) queueThumbnail(f, entry.blob, 'image'); }
      if (f.live_video_id) attachLive(slide, box, f, null);
      return true;
    }

    function fillSlide(slide, f, active) {
      if (!f) { clearSlide(slide); return; }
      if (slide.dataset.id === f.enc_id && slide.dataset.active === String(active)) return;
      if (active && slide.dataset.id === f.enc_id && promote(slide, f)) return;
      clearSlide(slide);
      slide.dataset.id = f.enc_id;
      slide.dataset.active = String(active);
      const box = h('div', { class: 'media-box' });
      slide.append(box);
      const legacyLive = f.is_live_photo && !f.live_video_id;      // motion clip only (older imports)
      const isVideo = f.is_video && !f.is_live_photo;
      if (f.enc_thumb_id) {
        thumbUrl(f).then((url) => {
          if (!url || slide.dataset.id !== f.enc_id) return;
          // A video shows its still frame until the player replaces it (no black flash).
          if (isVideo) { if (!slide.player) box.append(h('img', { class: 'full loaded', src: url, alt: '', draggable: 'false' })); }
          else if (legacyLive) { box.prepend(h('img', { class: 'full loaded', src: url, alt: f.name, draggable: 'false' })); slide.classList.add('ready'); if (active) attachLive(slide, box, f, url); }
          else if (!isVideo) box.append(h('img', { class: 'preview', src: url, alt: '', draggable: 'false' }));
        }).catch(() => {});
      } else if (isVideo && !active) {
        box.append(stateBox('film', f.name, ''));
      } else if (legacyLive && active) {
        attachLive(slide, box, f, null);
      }
      if (legacyLive) return;
      if (!active && isVideo) return;
      if (!active) {
        mediaUrl(f).then((entry) => {
          if (slide.dataset.id !== f.enc_id) return;
          const img = h('img', { class: 'full', alt: f.name, draggable: 'false', decoding: 'async' });
          img.addEventListener('load', () => { img.classList.add('loaded'); slide.classList.add('ready'); });
          img.src = entry.url;
          box.prepend(img);
        }).catch(() => {});
        return;
      }
      const progressLine = h('div', { class: 'progress-line indeterminate' }, h('i'));
      progressLine.style.width = '160px';
      const spinner = stateBox(null, '', isVideo && f.raw_size > 20 * 1024 * 1024 ? `Decrypting ${formatBytes(f.raw_size)} on this device…` : '', progressLine);
      const slow = setTimeout(() => box.append(spinner), 300);
      aborter && aborter.abort();
      aborter = new AbortController();
      mediaCache.pinned.clear();
      mediaCache.pinned.add(f.enc_id);
      mediaUrl(f, (p) => { progressLine.classList.remove('indeterminate'); $('i', progressLine).style.width = `${Math.round(p * 100)}%`; }, aborter.signal).then((entry) => {
        clearTimeout(slow); spinner.remove();
        if (slide.dataset.id !== f.enc_id) return;
        if (isVideo || (entry.kind === 'video' && !f.live_video_id)) {
          const player = createPlayer(entry.url, f);
          slide.player = player;
          box.replaceChildren(player.node);
          player.video.addEventListener('loadeddata', () => { if (!f.enc_thumb_id) queueThumbnail(f, entry.blob, 'video'); }, { once: true });
          player.video.play().catch(() => {});
          return;
        }
        const img = h('img', { class: 'full', alt: f.name, draggable: 'false', decoding: 'async' });
        img.addEventListener('load', () => {
          img.classList.add('loaded'); slide.classList.add('ready'); layout(); applyZoom(false);
          if (!f.enc_thumb_id) queueThumbnail(f, entry.blob, 'image');
          if (f.live_video_id) attachLive(slide, box, f, null);
        });
        img.addEventListener('error', () => {
          img.remove();
          const heic = entry.type === 'image/heic' || entry.type === 'image/tiff';
          if (f.live_video_id && f.enc_thumb_id) {
            // HEIC Live Photo outside Safari: show the preview frame and keep the motion playable.
            thumbUrl(f).then((url) => {
              if (!url || slide.dataset.id !== f.enc_id) return;
              const still = h('img', { class: 'full loaded', src: url, alt: f.name, draggable: 'false' });
              box.prepend(still);
              slide.append(h('div', { class: 'viewer-note', text: heic ? 'Preview — HEIC shows in full quality in Safari' : 'Preview' }));
              slide.classList.add('ready');
              layout();
              attachLive(slide, box, f, null);
            }).catch(() => {});
            return;
          }
          if (f.live_video_id) attachLive(slide, box, f, null);
          const action = S.session.allow_downloads ? h('button', { class: 'btn', text: 'Download original', onclick: () => download(f) }) : null;
          box.append(stateBox('alert', heic ? 'This browser can’t display this format' : 'This photo could not be displayed',
            heic ? 'HEIC and TIFF photos display in Safari. The file itself is intact.' : 'It may be damaged or in an unsupported format.', action));
        });
        img.src = entry.url;
        box.prepend(img);
      }).catch((error) => {
        clearTimeout(slow); spinner.remove();
        if (error.name === 'AbortError' || slide.dataset.id !== f.enc_id) return;
        const retry = h('button', { class: 'btn', text: 'Try again', onclick: () => { slide.dataset.id = ''; fillSlide(slide, f, true); } });
        box.append(stateBox('alert', 'Could not decrypt this item', error.message, retry));
      });
    }

    function resetGestures() {
      clearTimeout(slideTimer);
      slideTimer = null;
      clearTimeout(gesture?.holdTimer);
      pointers.clear();
      gesture = null;
      lastTap = 0;
      root.style.background = '';
    }

    function loadAll() {
      resetGestures();
      const f = current();
      if (!f) { close(); return; }
      fillSlide(slides[1], f, true);
      fillSlide(slides[0], S.visible[index - 1], false);
      fillSlide(slides[2], S.visible[index + 1], false);
      for (const s of slides) s.dataset.active = String(s === slides[1]);
      resetZoom();
      layout();
      refreshChrome();
    }

    function layout(dx = 0, animate = false) {
      const w = width();
      track.style.transition = animate ? 'transform 0.28s cubic-bezier(0.2, 0.8, 0.2, 1)' : 'none';
      slides[0].style.transform = `translateX(${-w}px)`;
      slides[1].style.transform = 'translateX(0)';
      slides[2].style.transform = `translateX(${w}px)`;
      track.style.transform = `translateX(${dx}px)`;
    }

    function refreshChrome() {
      if (!root || !root.isConnected) return;
      const f = current();
      if (!f) return;
      titleEl.textContent = f.name;
      subEl.textContent = `${numberFormat.format(index + 1)} of ${numberFormat.format(S.visible.length)} · ${f.mtime ? dateFormat.format(new Date(f.mtime * 1000)) : 'Unknown date'}`;
      starBtn.setAttribute('aria-pressed', String(Boolean(f.starred)));
      starBtn.replaceChildren(icon('star', f.starred ? 'icon fill' : 'icon'));
      prevBtn.disabled = index <= 0;
      nextBtn.disabled = index >= S.visible.length - 1;
      liveTag.hidden = !f.is_live_photo;
      zoomPill.hidden = !hasStill(f);
      if (!infoPanel.hidden) drawInfo(f);
    }

    function drawInfo(f) {
      const folder = f.subfolder
        ? h('button', { class: 'folder-link', text: f.subfolder, onclick: () => { close(); navigate(f.subfolder); } })
        : document.createTextNode('Uncategorized');
      infoPanel.replaceChildren(
        h('h3', {}, h('span', { text: 'Details' }), h('button', { class: 'icon-btn', 'aria-label': 'Close details', onclick: () => toggleInfo(false) }, icon('x'))),
        h('dl', { class: 'kv' },
          h('dt', { text: 'Name' }), h('dd', { text: f.name }),
          h('dt', { text: 'Folder' }), h('dd', {}, folder),
          h('dt', { text: 'Date' }), h('dd', { text: f.mtime ? dateFormat.format(new Date(f.mtime * 1000)) : 'Unknown' }),
          h('dt', { text: 'Type' }), h('dd', { text: `${kindOf(f)}${extOf(f.name) ? ` · ${extOf(f.name)}` : ''}` }),
          h('dt', { text: 'Size' }), h('dd', { text: formatBytes(f.raw_size) }),
          h('dt', { text: 'Favorite' }), h('dd', { text: f.starred ? 'Yes' : 'No' }),
          h('dt', { text: 'Encryption' }), h('dd', { text: 'AES-256-GCM, decrypted only on this device' })));
    }

    function toggleInfo(force) {
      const show = force === undefined ? infoPanel.hidden : force;
      infoPanel.hidden = !show;
      infoBtn.setAttribute('aria-pressed', String(show));
      store.set('viewer.info', show);
      if (show) drawInfo(current());
      requestAnimationFrame(() => { layout(); applyZoom(false); });
    }

    function go(step, animate = true) {
      if (slideTimer !== null) return;
      const next = index + step;
      if (next < 0 || next >= S.visible.length) { layout(0, true); return; }
      const w = width();
      if (animate) { layout(-step * w, true); slideTimer = setTimeout(() => commit(step), 230); } else commit(step);
    }
    function commit(step) {
      index += step;
      if (step === 1) { const first = slides.shift(); clearSlide(first); slides.push(first); }
      else if (step === -1) { const last = slides.pop(); clearSlide(last); slides.unshift(last); }
      for (const s of slides) delete s.dataset.active;
      layout(0, false);
      loadAll();
    }

    async function removeCurrent() {
      const f = current();
      if (!f) return;
      if (await deleteItems([f.enc_id])) {
        if (!S.visible.length) { close(); return; }
        index = Math.min(index, S.visible.length - 1);
        slides.forEach(clearSlide);
        loadAll();
      }
    }

    function mediaRect() {
      const f = current();
      if (!f || !hasStill(f)) return null;
      const el = $('img.full.loaded', slides[1]);
      if (!el) return null;
      const w = el.naturalWidth, ht = el.naturalHeight;
      if (!w || !ht) return null;
      const sw = stage.clientWidth, sh = stage.clientHeight;
      if (!sw || !sh) return null;
      const k = Math.min(sw / w, sh / ht, 1);
      return { w: w * k, h: ht * k, sw, sh, native: 1 / k, width: w, height: ht };
    }
    function applyZoom(animate) {
      const box = $('.media-box', slides[1]);
      if (!box) return;
      const r = mediaRect();
      if (r && zoom.s > 1) {
        const maxX = Math.max(0, (r.w * zoom.s - r.sw) / 2), maxY = Math.max(0, (r.h * zoom.s - r.sh) / 2);
        const cx = (r.sw * (1 - zoom.s)) / 2, cy = (r.sh * (1 - zoom.s)) / 2;
        zoom.x = Math.min(cx + maxX, Math.max(cx - maxX, zoom.x));
        zoom.y = Math.min(cy + maxY, Math.max(cy - maxY, zoom.y));
      } else if (zoom.s <= 1) { zoom = { s: 1, x: 0, y: 0 }; }
      if (r) {
        // Start at the original's integer dimensions. Scaling a fitted layer
        // magnifies rounding errors, especially at fractional display scales.
        const dpr = window.devicePixelRatio || 1;
        const snap = (v) => Math.round(v * dpr) / dpr;
        const x = zoom.x + (r.sw - r.w) * zoom.s / 2;
        const y = zoom.y + (r.sh - r.h) * zoom.s / 2;
        box.classList.add('photo');
        box.classList.toggle('animate-zoom', animate);
        box.style.width = `${r.width}px`;
        box.style.height = `${r.height}px`;
        box.style.transform = `translate(${snap(x)}px, ${snap(y)}px) scale(${zoom.s / r.native})`;
      }
      zoomOut.textContent = `${Math.round(zoom.s * 100)}%`;
    }
    function zoomAt(scale, px, py, animate = false) {
      const r = mediaRect();
      if (!r) return;
      const max = Math.max(4, r.native * 2);
      const s = Math.max(1, Math.min(max, scale));
      const rect = stage.getBoundingClientRect();
      const x = px - rect.left, y = py - rect.top;
      zoom.x = x - ((x - zoom.x) * s) / zoom.s;
      zoom.y = y - ((y - zoom.y) * s) / zoom.s;
      zoom.s = s;
      applyZoom(animate);
    }
    function zoomBy(factor) { const r = stage.getBoundingClientRect(); zoomAt(zoom.s * factor, r.left + r.width / 2, r.top + r.height / 2, true); }
    function resetZoom(animate = false) { zoom = { s: 1, x: 0, y: 0 }; applyZoom(animate); }

    function wireGestures() {
      stage.addEventListener('wheel', (e) => {
        if (e.target.closest('.vbar, .zoom-pill')) return;
        e.preventDefault();
        zoomAt(zoom.s * Math.exp(-e.deltaY * (e.ctrlKey ? 0.01 : 0.0022)), e.clientX, e.clientY);
      }, { passive: false });
      stage.addEventListener('pointerdown', (e) => {
        if (e.target.closest('button, input, .vbar, .zoom-pill, .player-bar')) return;
        stage.setPointerCapture(e.pointerId);
        pointers.set(e.pointerId, { x: e.clientX, y: e.clientY });
        if (pointers.size === 1) {
          gesture = { type: null, x0: e.clientX, y0: e.clientY, t0: performance.now(), zx: zoom.x, zy: zoom.y };
          const live = slides[1].live;
          if (live) {
            const g = gesture;
            g.holdTimer = setTimeout(() => { if (gesture === g && !g.type) { g.type = 'live-hold'; live.play(true); } }, 260);
          }
        }
        else if (pointers.size === 2) {
          clearTimeout(gesture.holdTimer);
          if (gesture.type === 'live-hold') slides[1].live?.stop();
          if (gesture.type === 'swipe' || gesture.type === 'dismiss') {
            root.style.background = '';
            layout();
          }
          const [a, b] = [...pointers.values()];
          gesture = { type: 'pinch', d0: Math.max(1, Math.hypot(a.x - b.x, a.y - b.y)), s0: zoom.s,
            x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 };
        }
      });
      stage.addEventListener('pointermove', (e) => {
        if (!pointers.has(e.pointerId) || !gesture) return;
        pointers.set(e.pointerId, { x: e.clientX, y: e.clientY });
        if (gesture.type === 'pinch' && pointers.size >= 2) {
          const [a, b] = [...pointers.values()];
          const x = (a.x + b.x) / 2, y = (a.y + b.y) / 2;
          zoom.x += x - gesture.x;
          zoom.y += y - gesture.y;
          gesture.x = x;
          gesture.y = y;
          zoomAt((gesture.s0 * Math.hypot(a.x - b.x, a.y - b.y)) / gesture.d0, x, y);
          return;
        }
        const dx = e.clientX - gesture.x0, dy = e.clientY - gesture.y0;
        if (gesture.type === 'live-hold') return;
        if (!gesture.type) {
          if (Math.hypot(dx, dy) < 8) return;
          clearTimeout(gesture.holdTimer);
          gesture.type = zoom.s > 1 ? 'pan' : Math.abs(dx) > Math.abs(dy) ? 'swipe' : (dy > 0 ? 'dismiss' : 'none');
        }
        if (gesture.type === 'pan') { zoom.x = gesture.zx + dx; zoom.y = gesture.zy + dy; applyZoom(false); }
        else if (gesture.type === 'swipe') {
          const edge = (dx > 0 && index === 0) || (dx < 0 && index === S.visible.length - 1);
          layout(edge ? dx / 3 : dx);
        } else if (gesture.type === 'dismiss') {
          slides[1].style.transform = `translate(0, ${Math.max(0, dy)}px) scale(${1 - Math.min(0.2, dy / 1500)})`;
          root.style.background = `rgba(0, 0, 0, ${Math.max(0.35, 1 - dy / 500)})`;
        }
      });
      const end = (e) => {
        if (!pointers.has(e.pointerId)) return;
        pointers.delete(e.pointerId);
        if (!gesture) return;
        const g = gesture;
        if (g.type === 'pinch') {
          if (!pointers.size) { gesture = null; applyZoom(true); }
          else if (pointers.size === 1 && zoom.s > 1) {
            const [p] = pointers.values();
            gesture = { type: 'pan', x0: p.x, y0: p.y, zx: zoom.x, zy: zoom.y };
          }
          return;
        }
        if (pointers.size) return;
        gesture = null;
        clearTimeout(g.holdTimer);
        if (g.type === 'live-hold') { slides[1].live && slides[1].live.stop(); return; }
        if (e.type === 'pointercancel') {
          root.style.background = '';
          layout(0, true);
          return;
        }
        const dx = e.clientX - g.x0, dy = e.clientY - g.y0, dt = performance.now() - g.t0;
        if (g.type === 'swipe') {
          const fast = Math.abs(dx) / dt > 0.5;
          if ((Math.abs(dx) > width() * 0.18 || fast) && Math.abs(dx) > 30) go(dx < 0 ? 1 : -1); else layout(0, true);
        } else if (g.type === 'dismiss') {
          root.style.background = '';
          if (dy > 110) close(); else { slides[1].style.transition = 'transform 0.2s'; slides[1].style.transform = ''; setTimeout(() => { slides[1].style.transition = ''; }, 220); }
        } else if (g.type === 'pan') {
          applyZoom(true);
        } else if (!g.type && slides[1].player) {
          // Video: mouse click plays/pauses, double-click is full screen; a touch
          // tap shows or hides the controls, a double-tap at either side seeks 10 s.
          const player = slides[1].player;
          const now = performance.now();
          const double = now - lastTap < 300;
          lastTap = double ? 0 : now;
          if (e.pointerType === 'mouse') { player.toggle(); if (double) player.fullscreen(); }
          else if (double) player.doubleTap(e.clientX);
          else toggleControlsAfterTap(now, player);
        } else if (!g.type) {
          const now = performance.now();
          if (now - lastTap < 300) {
            lastTap = 0;
            const r = mediaRect();
            if (zoom.s > 1) resetZoom(true);
            else if (r) {
              // Show one image pixel per device pixel when that gives a useful jump.
              const actual = r.native / (window.devicePixelRatio || 1);
              zoomAt(actual >= 2 ? actual : 2.5, e.clientX, e.clientY, true);
            }
          } else {
            lastTap = now;
            if (e.pointerType !== 'mouse') toggleControlsAfterTap(now);
          }
        }
      };
      stage.addEventListener('pointerup', end);
      stage.addEventListener('pointercancel', end);
    }

    function toggleControlsAfterTap(now, player) {
      const hidden = root.classList.contains('idle');
      setTimeout(() => {
        if (lastTap !== now) return;
        if (hidden || player?.video.paused) wake();
        else root.classList.add('idle');
      }, 300);
    }

    function wake() {
      if (!root) return;
      root.classList.remove('idle');
      clearTimeout(idleTimer);
      idleTimer = setTimeout(() => { if (!openMenu) root.classList.add('idle'); }, 2800);
    }

    function onKey(e) {
      if (e.defaultPrevented || openMenu || (e.target.closest && e.target.closest('input, textarea'))) return;
      const f = current();
      const key = e.key;
      if (e.shiftKey && slides[1].player && (key === 'ArrowRight' || key === 'ArrowLeft')) { e.preventDefault(); slides[1].player.seekBy(key === 'ArrowRight' ? 5 : -5); }
      else if (key === 'ArrowRight') { e.preventDefault(); go(1); }
      else if (key === 'ArrowLeft') { e.preventDefault(); go(-1); }
      else if (key === 'Home') { e.preventDefault(); index = 0; slides.forEach(clearSlide); loadAll(); }
      else if (key === 'End') { e.preventDefault(); index = S.visible.length - 1; slides.forEach(clearSlide); loadAll(); }
      else if (key === 'Escape') { e.preventDefault(); if (zoom.s > 1) resetZoom(true); else close(); }
      else if (key === 'f' || key === 'F') { e.preventDefault(); f && toggleStar(f); }
      else if (key === 'i' || key === 'I') { e.preventDefault(); toggleInfo(); }
      else if ((key === 'd' || key === 'D') && S.session.allow_downloads) { e.preventDefault(); f && download(f); }
      else if (key === 'Delete') { e.preventDefault(); removeCurrent(); }
      else if (key === '+' || key === '=') { e.preventDefault(); zoomBy(1.5); }
      else if (key === '-') { e.preventDefault(); zoomBy(1 / 1.5); }
      else if (key === '0') { e.preventDefault(); resetZoom(true); }
      else if ((key === ' ' || key === 'k' || key === 'K') && slides[1].player) { e.preventDefault(); slides[1].player.toggle(); }
      else if ((key === 'j' || key === 'J') && slides[1].player) { e.preventDefault(); slides[1].player.seekBy(-10); }
      else if ((key === 'l' || key === 'L') && slides[1].player) { e.preventDefault(); slides[1].player.seekBy(10); }
      else if ((key === 'm' || key === 'M') && slides[1].player) { e.preventDefault(); slides[1].player.mute(); }
      else if (key === 'ArrowUp' && slides[1].player) { e.preventDefault(); slides[1].player.volumeBy(0.1); }
      else if (key === 'ArrowDown' && slides[1].player) { e.preventDefault(); slides[1].player.volumeBy(-0.1); }
      else if (key === ' ' && slides[1].live) { e.preventDefault(); slides[1].live.play(true); }
      else return;
      wake();
    }

    return { open, close, refreshChrome, isOpen: () => Boolean(root && root.isConnected) };
  })();

  // ── Large files (one-time vault upgrade) ───────────────────────────────
  async function requireFreeSpace(bytes) {
    const s = await req('/api/session');
    Object.assign(S.session, s);
    const usable = (s.free_disk_bytes || 0) - (s.min_free_bytes || 0);
    if (bytes > usable) throw new Error(`Not enough free space on the PC: this file needs ${formatBytes(bytes)} and ${formatBytes(Math.max(0, usable))} can be used.`);
  }

  // The data key is re-wrapped, unchanged, in a version 2 envelope. Nothing is
  // re-encrypted. Releases before 0.3.5 refuse to unlock a version 2 vault, so
  // none of them can misread, clean up or re-key its part files.
  async function upgradeForLargeFiles(password) {
    const material = await V.deriveMaterial(password, S.pub.kdf);
    let raw = null, oldToken;
    try {
      const keyInfo = await req('/api/vault/keys');
      if (keyInfo.state !== 'v3') throw new Error('Only a current (v3) vault can store large files.');
      try { raw = await V.unwrapEnvelope(keyInfo.envelope, material); } catch (e) { throw new Error('That password is not correct.'); }
      oldToken = await V.authToken(material);
    } finally { V.wipe(material); }
    try {
      // Prove this is the key the library is encrypted with before re-wrapping it.
      const { bytes } = await req('/api/vault/index', { raw: true });
      await V.decryptIndex(bytes, { aes: await V.importDek(raw), allowV2: false });
      const fresh = await V.createEnvelope(password, raw, undefined, 2);
      await req('/api/vault/upgrade', { method: 'POST', json: { feature: 'large-files', old_token: oldToken, envelope: fresh.envelope, verifier: fresh.verifier } });
    } finally { V.wipe(raw); }
    S.pub = await req('/api/vault/public');
    Object.assign(S.session, await req('/api/session'));
    if (!S.session.large_files) throw new Error('The vault did not record the change. Nothing was uploaded.');
  }

  function enableLargeFiles({ reason } = {}) {
    if (S.session.large_files) return Promise.resolve(true);
    if (S.session.state !== 'v3') return Promise.reject(new Error('Only a current (v3) vault can store large files.'));
    const pw = passwordField('Master password', 'current-password');
    const backed = h('input', { type: 'checkbox' });
    const error = h('p', { class: 'hint', hidden: true });
    const body = h('div', { class: 'dlg-body' },
      reason ? h('p', { text: reason }) : null,
      h('p', { text: 'Large videos and photos are stored as encrypted 16 MB parts, so there is no size limit and they also upload through remote access. Your existing photos and videos are not touched or re-encrypted.' }),
      h('p', {}, h('strong', { text: 'This is one-way. ' }), 'Afterwards this vault opens only in CryptHaven 0.3.5 or later. Older versions report a wrong password and change nothing, so update every copy of CryptHaven you use with this vault, including the remote-access launcher.'),
      h('label', { class: 'check' }, backed, h('div', {}, h('strong', { text: 'I have a current backup of this vault' }), h('span', { text: 'Recommended before any one-way change.' }))),
      pw.node, error);
    return dialog({
      title: 'Allow large files in this vault?', iconName: 'upload', body,
      actions: [
        { text: 'Cancel', kind: 'ghost', value: false },
        { text: 'Allow large files', kind: 'primary', busy: 'Checking on this device…', run: async () => {
          error.hidden = true;
          const problem = !backed.checked ? 'Confirm that you have a current backup first.' : !pw.input.value ? 'Enter the master password.' : null;
          if (problem) { error.textContent = problem; error.hidden = false; return undefined; }
          try { await upgradeForLargeFiles(pw.input.value); } catch (e) { error.textContent = e.message || 'The vault could not be changed.'; error.hidden = false; return undefined; }
          pw.input.value = '';
          return true;
        } },
      ],
      onOpen: () => backed.focus(),
    }).then(Boolean);
  }

  // ── Uploads (encrypted in the browser before they leave the device) ────
  const uploads = (() => {
    let panel = null, list, totalBar, title, queue = [], active = 0, done = 0, failed = 0, totalBytes = 0, sentBytes = 0;
    const CONCURRENCY = 2;
    const additions = [];
    const flushWaiters = [];
    let flushTimer = null;

    function ensurePanel() {
      if (panel) return;
      title = h('b', { text: 'Uploading' });
      totalBar = h('i');
      const toggle = h('button', { class: 'icon-btn', 'aria-label': 'Collapse uploads' }, icon('chevron-down', 'icon sm'));
      const closeBtn = h('button', { class: 'icon-btn', 'aria-label': 'Close uploads' }, icon('x', 'icon sm'));
      toggle.addEventListener('click', () => panel.classList.toggle('collapsed'));
      closeBtn.addEventListener('click', () => { if (active || queue.length) return; panel.remove(); panel = null; });
      list = h('ul');
      panel = h('section', { class: 'uploads', 'aria-label': 'Uploads' }, h('header', {}, icon('upload', 'icon sm'), title, toggle, closeBtn), h('div', { class: 'total' }, totalBar), list);
      document.body.append(panel);
      done = failed = totalBytes = sentBytes = 0;
    }

    function validName(name) {
      return name && name !== '.' && name !== '..' && name.length <= 255 && !/[\\/\u0000-\u001f\u007f]/.test(name);
    }

    function add(fileList, folder) {
      const files = Array.from(fileList || []);
      if (!files.length) return;
      ensurePanel();
      // An iPhone Live Photo exported or AirDropped to a PC arrives as a still
      // (IMG_0001.HEIC/.JPG) and a short clip with the same name (IMG_0001.MOV).
      // Pair them back into one Live Photo.
      const stem = (name) => name.replace(/\.[^.]+$/, '').toLowerCase();
      const groups = new Map();
      for (const file of files) {
        const key = `${stem(file.name)}`;
        if (!groups.has(key)) groups.set(key, []);
        groups.get(key).push(file);
      }
      const motionFor = new Map(), isMotion = new Set();
      for (const group of groups.values()) {
        const stills = group.filter((f) => LIVE_STILL_RE.test(f.name));
        const clips = group.filter((f) => LIVE_MOTION_RE.test(f.name) && f.size <= LIVE_MOTION_MAX_BYTES);
        if (stills.length === 1 && clips.length === 1) { motionFor.set(stills[0], clips[0]); isMotion.add(clips[0]); }
      }
      const needLargeFiles = [];
      for (const file of files) {
        if (isMotion.has(file)) continue;
        const motion = motionFor.get(file) || null;
        // Too big for one piece in a vault without large files: ask once, after the rest are queued.
        if (!motion && file.size > S.session.max_upload_bytes && file.size <= MAX_FILE_BYTES && !S.session.large_files && S.session.state === 'v3') { needLargeFiles.push(file); continue; }
        const label = motion ? `${file.name} + ${extOf(motion.name)}` : file.name;
        const row = uploadRow(label, Boolean(motion));
        const size = file.size + (motion ? motion.size : 0);
        const parted = !motion && Boolean(S.session.large_files) && file.size > PARTED_ABOVE_BYTES;
        if (file.size > MAX_FILE_BYTES) { mark(row, 'error', `Larger than ${formatBytes(MAX_FILE_BYTES)}`); failed++; continue; }
        if (!parted && file.size > S.session.max_upload_bytes) { mark(row, 'error', `Larger than ${formatBytes(S.session.max_upload_bytes)}`); failed++; continue; }
        if (!file.size || (motion && !motion.size)) { mark(row, 'error', 'Empty file'); failed++; continue; }
        if (!validName(file.name) || (motion && !validName(motion.name))) { mark(row, 'error', 'Unsupported file name'); failed++; continue; }
        totalBytes += size;
        queue.push({ file, motion, size, row, folder, sent: 0, parted });
      }
      pump();
      if (needLargeFiles.length) offerLargeFiles(needLargeFiles, folder);
    }

    function uploadRow(label, live) {
      const row = h('li', {}, h('span', { class: 'fname', title: label }, live ? h('span', { class: 'live-chip', text: 'LIVE' }) : null, label), h('span', { class: 'state', text: 'Waiting' }), h('div', { class: 'bar' }, h('i')));
      list.append(row);
      return row;
    }

    async function offerLargeFiles(files, folder) {
      const ok = await enableLargeFiles({ reason: `${plural(files.length, 'file')} ${files.length === 1 ? 'is' : 'are'} larger than ${formatBytes(S.session.max_upload_bytes)}.` }).catch((e) => { fail(e); return false; });
      if (ok) { add(files, folder); return; }
      ensurePanel();
      for (const file of files) { mark(uploadRow(file.name, false), 'error', `Larger than ${formatBytes(S.session.max_upload_bytes)} (large files are off)`); failed++; }
      pump();
    }

    function mark(row, cls, text) {
      row.classList.remove('done', 'error');
      if (cls) row.classList.add(cls);
      $('.state', row).textContent = text;
      if (cls) $('.bar i', row).style.width = '100%';
    }

    function pump() {
      while (active < CONCURRENCY && queue.length) send(queue.shift());
      title.textContent = active || queue.length ? `Encrypting & uploading ${plural(active + queue.length, 'item')}` : `${plural(done, 'upload')} complete${failed ? `, ${failed} failed` : ''}`;
      if (!active && !queue.length) finished();
    }

    async function send(job) {
      active++;
      const setProgress = (p) => {
        $('.bar i', job.row).style.width = `${Math.round(p * 100)}%`;
        $('.state', job.row).textContent = `${Math.round(p * 100)}%`;
        const sentNow = p * job.size;
        sentBytes += Math.max(0, sentNow - job.sent);
        job.sent = sentNow;
        totalBar.style.width = `${Math.min(100, (sentBytes / Math.max(1, totalBytes)) * 100)}%`;
      };
      const written = [];
      try {
        $('.state', job.row).textContent = 'Encrypting…';
        if (job.parted) {
          await sendParted(job, setProgress, written);
          done++;
          setProgress(1);
          mark(job.row, 'done', 'Encrypted');
          return;
        }
        const plain = new Uint8Array(await job.file.arrayBuffer());
        const [kind, type] = sniff(plain);
        if (!kind) { V.wipe(plain); throw new Error('Not a photo or video'); }
        if (job.motion && kind !== 'image') { V.wipe(plain); throw new Error('Live Photo still is not an image'); }
        let thumb = await makeThumbnail(new Blob([plain], { type }), kind);
        const id = V.newId('enc_', 16);
        const share = job.motion ? job.file.size / job.size : 1;
        const ct = await V.encrypt(plain, `media:${id}`, S.keys.aes);
        V.wipe(plain);
        await putBlob(id, ct, (p) => setProgress(Math.min(0.97, p * share)));
        written.push(id);
        let motionItem = null;
        if (job.motion) {
          const clip = new Uint8Array(await job.motion.arrayBuffer());
          const [clipKind, clipType] = sniff(clip);
          if (clipKind !== 'video') { V.wipe(clip); throw new Error('Live Photo motion is not a video'); }
          if (!thumb) thumb = await makeThumbnail(new Blob([clip], { type: clipType }), 'video');   // HEIC stills outside Safari
          const motionId = V.newId('enc_', 16);
          const clipCt = await V.encrypt(clip, `media:${motionId}`, S.keys.aes);
          V.wipe(clip);
          await putBlob(motionId, clipCt, (p) => setProgress(Math.min(0.97, share + p * (1 - share))));
          written.push(motionId);
          motionItem = {
            enc_id: motionId, name: job.motion.name, live_parent: id,
            subfolder: job.folder, rel_path: job.folder ? `${job.folder}/${job.motion.name}` : job.motion.name,
            size: job.motion.size, is_video: true, is_live_photo: false,
            mtime: (job.motion.lastModified || Date.now()) / 1000, starred: false, enc_thumb_id: null,
          };
        }
        let thumbId = null;
        if (thumb) {
          thumbId = V.newId('enc_t_', 8);
          await putBlob(thumbId, await V.encrypt(thumb, `thumb:${thumbId}`, S.keys.aes));
          written.push(thumbId);
          thumbCache.set(thumbId, { url: URL.createObjectURL(new Blob([thumb], { type: 'image/jpeg' })) });
        }
        additions.push({
          enc_id: id, name: job.file.name, subfolder: job.folder, rel_path: job.folder ? `${job.folder}/${job.file.name}` : job.file.name,
          size: job.file.size, is_video: kind === 'video', is_live_photo: false,
          ...(motionItem ? { live_video_id: motionItem.enc_id, live_video_size: motionItem.size } : {}),
          mtime: (job.file.lastModified || Date.now()) / 1000, starred: false, enc_thumb_id: thumbId,
        });
        if (motionItem) additions.push(motionItem);
        written.length = 0;
        await flush();
        done++;
        setProgress(1);
        mark(job.row, 'done', 'Encrypted');
      } catch (error) {
        failed++;
        // Blobs written before the failure are not in the index yet; remove them.
        if (written.length) req('/api/vault/delete', { method: 'POST', json: { ids: written } }).catch(() => {});
        mark(job.row, 'error', error.message || 'Failed');
      } finally {
        active--;
        pump();
      }
    }

    // Large media: read, encrypt and upload one 16 MB part at a time, so memory
    // use stays small whatever the file size. Each part counts only once the PC
    // confirms its stored copy, and the item enters the index only after every
    // part is stored; until then nothing references the parts.
    async function sendParted(job, setProgress, written) {
      const file = job.file;
      const [kind] = sniff(new Uint8Array(await file.slice(0, 64).arrayBuffer()));
      if (!kind) throw new Error('Not a photo or video');
      await requireFreeSpace(file.size);
      $('.state', job.row).textContent = 'Preparing…';
      const thumb = await makeThumbnail(file, kind);
      const id = V.newId('enc_', 16);
      const n = Math.ceil(file.size / V.PART_SIZE);
      if (n > V.MAX_PARTS) throw new Error('This file is too large');
      for (let i = 0; i < n; i++) {
        const start = i * V.PART_SIZE;
        const end = Math.min(file.size, start + V.PART_SIZE);
        const plain = new Uint8Array(await file.slice(start, end).arrayBuffer());
        if (plain.length !== end - start) { V.wipe(plain); throw new Error('The file changed while it was being read'); }
        const ct = await V.encrypt(plain, V.partContext(id, i, n), S.keys.aes);
        V.wipe(plain);
        const pid = V.partId(id, i);
        written.push(pid);   // before the request: if the reply is lost, the cleanup still removes the part
        try {
          await putBlob(pid, ct, (p) => setProgress(Math.min(0.97, (start + p * (end - start)) / file.size)));
        } catch (e) {
          if (e.status === 409) written.pop();   // an existing file with this name is never ours to remove
          throw e;
        }
      }
      let thumbId = null;
      if (thumb) {
        thumbId = V.newId('enc_t_', 8);
        await putBlob(thumbId, await V.encrypt(thumb, `thumb:${thumbId}`, S.keys.aes));
        written.push(thumbId);
        thumbCache.set(thumbId, { url: URL.createObjectURL(new Blob([thumb], { type: 'image/jpeg' })) });
      }
      additions.push({
        enc_id: id, name: file.name, subfolder: job.folder, rel_path: job.folder ? `${job.folder}/${file.name}` : file.name,
        size: file.size, parts: n, part_size: V.PART_SIZE, is_video: kind === 'video', is_live_photo: false,
        mtime: (file.lastModified || Date.now()) / 1000, starred: false, enc_thumb_id: thumbId,
      });
      written.length = 0;
      await flush();
    }

    // Uploads that finish close together are added to the index in one commit.
    // Every caller waits for the commit that carries its items; restarting the
    // timer must not drop an earlier caller's promise (it left a row at 97%).
    function flush() {
      clearTimeout(flushTimer);
      return new Promise((resolve, reject) => {
        flushWaiters.push({ resolve, reject });
        flushTimer = setTimeout(async () => {
          const batch = additions.splice(0);
          const waiters = flushWaiters.splice(0);
          if (!batch.length) { waiters.forEach((w) => w.resolve()); return; }
          try {
            await commitIndex((ix) => { ix.push(...batch); });
            waiters.forEach((w) => w.resolve());
          } catch (e) {
            req('/api/vault/delete', { method: 'POST', json: { ids: batch.flatMap((b) => [...mediaFileIds(b), b.enc_thumb_id].filter(Boolean)) } }).catch(() => {});
            waiters.forEach((w) => w.reject(e));
          }
        }, 250);
      });
    }

    function finished() {
      totalBar.style.width = '100%';
      if (done) {
        toast(`${plural(done, 'item')} encrypted on this device and added${failed ? ` · ${failed} failed` : ''}`, { kind: failed ? 'info' : 'success' });
        refreshView();
      } else if (failed) toast('No files were uploaded', { kind: 'error' });
      const p = panel;
      if (!failed) setTimeout(() => { if (p === panel && !active && !queue.length && panel) { panel.remove(); panel = null; } }, 3500);
    }

    return { add };
  })();

  function uploadTarget() { return SPECIAL[S.view] ? '' : S.view; }

  // ── Maintenance (all client-side) ──────────────────────────────────────
  // media: file id -> its item and encryption context (a large item has one entry per part).
  function referencedIds() {
    const media = new Map(), thumbs = new Map(), damaged = [];
    for (const item of S.index) {
      if (isPlaceholder(item)) continue;
      if (V.isParted(item)) {
        let ids;
        try { ids = V.partIds(item); } catch (e) { damaged.push(item); ids = mediaFileIds(item); }
        ids.forEach((id, i) => media.set(id, { item, context: V.partContext(item.enc_id, i, ids.length) }));
      } else {
        media.set(item.enc_id, { item, context: `media:${item.enc_id}` });
      }
      if (item.enc_thumb_id) thumbs.set(item.enc_thumb_id, item);
    }
    return { media, thumbs, damaged };
  }

  async function integrityReport() {
    const inv = await req('/api/vault/inventory');
    const files = new Map(inv.files.map((f) => [f.id, f]));
    const { media, thumbs, damaged } = referencedIds();
    // An item is missing if any of its files is (for large media, any part).
    const missing = new Set(damaged);
    for (const [id, ref] of media) if (!files.has(id)) missing.add(ref.item);
    const missingMedia = [...missing];
    const missingThumbs = [...thumbs.values()].filter((i) => !files.has(i.enc_thumb_id));
    const unindexed = inv.files.filter((f) => !media.has(f.id) && !thumbs.has(f.id));
    const conflicts = [...media.keys()].filter((id) => thumbs.has(id));
    const legacy = S.pub.state === 'v3' ? inv.files.filter((f) => f.format !== 3 && (media.has(f.id) || thumbs.has(f.id))) : [];
    return { missingMedia, missingThumbs, unindexed, unexpected: inv.unexpected, conflicts, legacy, inv, media,
      healthy: !(missingMedia.length || missingThumbs.length || unindexed.length || inv.unexpected.length || conflicts.length) };
  }

  async function rewriteVault({ password, label }) {
    // Re-encrypts every payload in the browser under a new data key, stages it
    // on the server, and commits through the server's journaled swap.
    const report = await integrityReport();
    if (!report.healthy) throw new Error('Run the integrity scan and repair every issue first.');
    const material = await V.deriveMaterial(password, S.pub.kdf);
    let oldKeys;
    try {
      const keyInfo = await req('/api/vault/keys');
      oldKeys = await keysFromMaterial(material, keyInfo);
      oldKeys.allowV2 = S.pub.state !== 'v3' || !S.session.sealed;
    } catch (e) { throw new Error('That password is not correct.'); } finally { V.wipe(material); }
    const newRaw = V.randomBytes(32);
    const newAes = await V.importDek(newRaw);
    const { media, thumbs } = referencedIds();
    const ids = report.inv.files.map((f) => f.id);
    const prog = progressDialog(label, 'key');
    let token = null;
    try {
      token = (await req('/api/vault/rewrite/begin', { method: 'POST', json: {} })).token;
      let doneCount = 0;
      const work = ids.slice();
      const worker = async () => {
        while (work.length) {
          if (prog.cancelled) throw new Error('Cancelled');
          const id = work.shift();
          const context = media.has(id) ? media.get(id).context : `thumb:${id}`;
          const bytes = await fetchBytes(`/api/vault/blob/${encodeURIComponent(id)}`);
          const plain = await V.decrypt(bytes, context, oldKeys);
          const ct = await V.encrypt(plain, context, newAes);
          V.wipe(plain, bytes);
          const sent = V.toHex(await V.sha256(ct));
          const staged = await req(`/api/vault/rewrite/${token}/blob/${encodeURIComponent(id)}`, { method: 'PUT', body: ct, headers: { 'Content-Type': 'application/octet-stream' } });
          if (staged.sha256 !== sent) throw new Error('The PC did not store an exact copy of a re-encrypted file. Nothing was changed.');
          doneCount++;
          prog.update(doneCount, ids.length, `Re-encrypting ${numberFormat.format(doneCount)} of ${numberFormat.format(ids.length)} files on this device…`);
        }
      };
      await Promise.all([worker(), worker(), worker()]);
      prog.update(ids.length, ids.length, 'Sealing the new key…');
      const fresh = await V.createEnvelope(password, newRaw, undefined, envelopeVersion());
      const index = await V.encryptIndex(S.index, newAes);
      await req(`/api/vault/rewrite/${token}/commit`, { method: 'POST', json: { index: V.toB64(index), envelope: fresh.envelope, verifier: fresh.verifier } });
      token = null;
      S.keys = { aes: newAes, allowV2: false };
      S.pub = await req('/api/vault/public');
      S.session = Object.assign(S.session, await req('/api/session'));
      await loadIndex();
      thumbCache.clear();
      mediaCache.clear();
      refreshView();
      return ids.length;
    } finally {
      V.wipe(newRaw);
      if (token) req(`/api/vault/rewrite/${token}/abort`, { method: 'POST', json: {} }).catch(() => {});
      prog.close();
    }
  }

  // ── Settings ───────────────────────────────────────────────────────────
  async function openSettings(tab = 'overview') {
    const nav = h('nav', { 'aria-label': 'Settings sections' }, h('h2', { text: 'Settings' }));
    const pane = h('div', { class: 'pane' });
    const tabs = [
      ['overview', 'Overview', 'database'],
      ['security', 'Security', 'shield'],
      ['maintenance', 'Maintenance', 'activity'],
      ['data', 'Data & backup', 'drive'],
      ['appearance', 'Appearance', 'contrast'],
    ];
    let finishDialog = null;
    const show = (key) => {
      $$('.nav-item', nav).forEach((b) => b.setAttribute('aria-current', b.dataset.tab === key ? 'page' : 'false'));
      pane.replaceChildren();
      pane.scrollTop = 0;
      ({ overview: paneOverview, security: paneSecurity, maintenance: paneMaintenance, data: paneData, appearance: paneAppearance }[key])(pane, () => finishDialog && finishDialog(null));
    };
    for (const [key, label, iconName] of tabs) {
      nav.append(h('button', { class: 'nav-item', dataset: { tab: key }, onclick: () => show(key) }, icon(iconName), h('span', { class: 'label-text', text: label })));
    }
    const closeBtn = h('button', { class: 'icon-btn settings-close', 'aria-label': 'Close settings' }, icon('x'));
    const body = h('div', { class: 'settings' }, nav, pane, closeBtn);
    await dialog({ wide: true, body, onOpen: (dlg, finish) => { finishDialog = finish; closeBtn.addEventListener('click', () => finish(null)); show(tab); } });
  }

  function paneHeader(pane, title, iconName) {
    pane.append(h('header', {}, h('span', { class: 'dlg-icon' }, icon(iconName)), h('h3', { text: title })));
  }

  async function paneOverview(pane) {
    paneHeader(pane, 'Overview', 'database');
    const items = S.index.filter(isMedia);
    const videos = items.filter((i) => i.is_video && !i.is_live_photo).length;
    const live = items.filter((i) => i.is_live_photo || i.live_video_id).length;
    const photos = items.length - videos;
    const bytes = S.index.reduce((s, i) => s + (i.size || 0), 0);   // includes Live Photo motion clips
    const stat = (k, v) => h('div', { class: 'stat' }, h('div', { class: 'k', text: k }), h('div', { class: 'v', text: v }));
    pane.append(h('div', { class: 'stats' },
      stat('Items', numberFormat.format(items.length)), stat('Photos', live ? `${numberFormat.format(photos)} · ${numberFormat.format(live)} Live` : numberFormat.format(photos)), stat('Videos', numberFormat.format(videos)),
      stat('Favorites', numberFormat.format(items.filter((i) => i.starred).length)), stat('Library size', formatBytes(bytes)),
      stat('Free disk', formatBytes(S.session.free_disk_bytes || 0))));
    pane.append(h('div', { class: 'zk-note' }, icon('shield', 'icon sm'),
      h('span', { text: 'Zero-knowledge: your password, keys and decrypted photos never leave this device. The CryptHaven server only stores and sends ciphertext.' })));
    const formatBadge = S.pub.state === 'v3' ? h('span', { class: 'badge ok', text: S.session.sealed ? 'Current · sealed' : 'Current' })
      : h('span', { class: 'badge warn', text: 'Upgrade available' });
    pane.append(h('div', { class: 'card' }, h('h4', { text: 'Vault' }), h('dl', { class: 'kv' },
      h('dt', { text: 'Format' }), h('dd', {}, `${S.pub.state} `, formatBadge),
      h('dt', { text: 'Encryption' }), h('dd', { text: 'AES-256-GCM with per-item context binding' }),
      h('dt', { text: 'Key derivation' }), h('dd', { text: `Argon2id (${Math.round(S.pub.kdf.memory_cost / 1024)} MiB, ${S.pub.kdf.time_cost} passes, ${S.pub.kdf.parallelism} lanes), in this browser` }),
      h('dt', { text: 'Auto-lock' }), h('dd', { text: 'After 15 minutes of inactivity' }),
      h('dt', { text: 'App version' }), h('dd', { text: S.session.version || '' }))));
    const connCard = h('div', { class: 'card' }, h('h4', { text: 'This connection' }), h('div', { class: 'spinner' }));
    pane.append(connCard);
    try {
      const t = await connectionInfo();
      const tunnel = t.via === 'cloudflare-tunnel';
      const leg = t.origin_leg || {};
      connCard.replaceChildren(h('h4', { text: tunnel ? 'This connection (via Cloudflare Tunnel)' : 'This connection' }),
        ...(tunnel ? [h('p', { class: 'muted', text: 'Your browser’s encrypted connection ends at Cloudflare, which forwards it to this PC through an encrypted tunnel. Cloudflare sees only ciphertext and the sign-in token; decryption still happens only in this browser.' })] : []),
        h('dl', { class: 'kv' },
        h('dt', { text: 'Protocol' }), h('dd', { text: `${t.tls_version || '?'} · ${t.cipher || ''}` }),
        h('dt', { text: 'Key exchange' }), h('dd', {}, `${t.key_exchange_group || 'unknown'} `, t.hybrid_post_quantum_key_exchange ? h('span', { class: 'badge ok', text: 'Post-quantum hybrid' }) : h('span', { class: 'badge warn', text: 'Classical' })),
        h('dt', { text: 'Server identity' }), h('dd', {}, `${t.server_signature || 'unknown'} `,
          t.post_quantum_authentication ? h('span', { class: 'badge ok', text: 'Post-quantum (ML-DSA-65)' }) : h('span', { class: 'badge warn', text: 'Classical' })),
        h('dt', { text: 'Certificate' }), h('dd', { text: t.certificate || '' }),
        ...(t.server_offers_post_quantum_certificate && !t.post_quantum_authentication
          ? [h('dt', { text: '' }), h('dd', { class: 'muted', text: 'CryptHaven also offers an ML-DSA-65 (post-quantum) certificate. This browser didn’t ask for one, so it was given the classical certificate.' })]
          : []),
        ...(tunnel ? [h('dt', { text: 'Tunnel to this PC' }), h('dd', { text: `${leg.tls_version || '?'} · ${leg.key_exchange_group || '?'} · ${leg.server_signature || '?'}` })] : []),
        h('dt', { text: 'Server policy' }), h('dd', { text: t.server_policy || '' })));
    } catch (e) { connCard.remove(); }
  }

  function passwordField(label, autocomplete) {
    const input = h('input', { class: 'input', type: 'password', autocomplete, spellcheck: 'false', autocapitalize: 'off' });
    return { input, node: h('div', { class: 'field' }, h('label', { text: label }), input) };
  }

  function paneSecurity(pane) {
    paneHeader(pane, 'Security', 'shield');
    const current = passwordField('Current password', 'current-password');
    const next = passwordField('New password', 'new-password');
    const again = passwordField('Confirm new password', 'new-password');
    const msg = h('span', { class: 'hint' });
    const submit = h('button', { class: 'btn primary', text: 'Change password' });
    submit.addEventListener('click', async () => {
      msg.textContent = '';
      if (next.input.value.length < 12) { msg.textContent = 'The new password needs at least 12 characters.'; next.input.focus(); return; }
      if (next.input.value !== again.input.value) { msg.textContent = 'The new passwords do not match.'; again.input.focus(); return; }
      submit.disabled = true;
      submit.replaceChildren(h('span', { class: 'spinner' }), h('span', { text: 'Deriving keys on this device…' }));
      try {
        const material = await V.deriveMaterial(current.input.value, S.pub.kdf);
        let raw = null;
        try {
          const keyInfo = await req('/api/vault/keys');
          raw = keyInfo.state === 'v3' ? await V.unwrapEnvelope(keyInfo.envelope, material) : await V.unwrapLegacyDek(keyInfo.wrapped_dek, material);
        } catch (e) { throw new Error('Current password is incorrect.'); }
        const oldToken = await V.authToken(material);
        V.wipe(material);
        const fresh = await V.createEnvelope(next.input.value, raw, undefined, envelopeVersion());
        V.wipe(raw);
        await req('/api/vault/password', { method: 'POST', json: { old_token: oldToken, envelope: fresh.envelope, verifier: fresh.verifier } });
        S.pub = await req('/api/vault/public');
        current.input.value = next.input.value = again.input.value = '';
        toast('Master password changed. Other signed-in devices were signed out.', { kind: 'success' });
      } catch (e) { fail(e); } finally { submit.disabled = false; submit.replaceChildren(document.createTextNode('Change password')); }
    });
    pane.append(
      h('div', { class: 'card' }, h('h4', { text: 'Change master password' }),
        h('p', { text: 'Re-wraps the vault key with a new password, on this device. Your media is not re-encrypted.' }),
        current.node, next.node, again.node, h('div', { class: 'row' }, submit, msg)),
      h('div', { class: 'card' }, h('h4', {}, 'Large files ', h('span', { class: S.session.large_files ? 'badge ok' : 'badge', text: S.session.large_files ? 'On' : 'Off' })),
        h('p', { text: S.session.large_files
          ? 'Photos and videos over 64 MB are stored as encrypted 16 MB parts, so there is no size limit. This vault opens only in CryptHaven 0.3.5 or later.'
          : `Uploads are limited to ${formatBytes(S.session.max_upload_bytes)}. Allowing large files stores bigger photos and videos as encrypted parts. It is one-way: afterwards this vault opens only in CryptHaven 0.3.5 or later.` }),
        S.session.large_files ? null : h('div', { class: 'row' }, h('button', {
          class: 'btn', disabled: S.session.state !== 'v3',
          onclick: async () => {
            try { if (await enableLargeFiles()) { toast('Large files are on for this vault.', { kind: 'success' }); pane.replaceChildren(); paneSecurity(pane); } } catch (e) { fail(e); }
          },
        }, icon('upload', 'icon sm'), 'Allow large files…'))),
      h('div', { class: 'card' }, h('h4', { text: 'Lock everywhere' }),
        h('p', { text: 'Signs out every device. Each browser forgets its keys and needs the password again.' }),
        h('div', { class: 'row' }, h('button', { class: 'btn', onclick: lock }, icon('lock', 'icon sm'), 'Lock vault'))));
  }

  function paneMaintenance(pane) {
    paneHeader(pane, 'Maintenance', 'activity');
    const integrityOut = h('div', { class: 'card', hidden: true });
    const dupOut = h('div', { class: 'card', hidden: true });
    const scanBtn = h('button', { class: 'btn', onclick: () => runIntegrity(integrityOut, scanBtn) }, icon('activity', 'icon sm'), 'Run integrity scan');
    const dupBtn = h('button', { class: 'btn', onclick: () => runDuplicates(dupOut, dupBtn) }, icon('copy', 'icon sm'), 'Find duplicates');
    pane.append(
      h('div', { class: 'card' }, h('h4', { text: 'Integrity scan' }),
        h('p', { text: 'Compares your decrypted index with the encrypted files on disk: missing items, missing thumbnails, and stray files. Read-only until you choose a repair.' }),
        h('div', { class: 'row' }, scanBtn)),
      integrityOut,
      h('div', { class: 'card' }, h('h4', { text: 'Duplicates' }),
        h('p', { text: 'Decrypts and fingerprints every item on this device to find identical copies. Large libraries take a while; best done on a computer.' }),
        h('div', { class: 'row' }, dupBtn)),
      dupOut);

    const pw = passwordField('Master password', 'current-password');
    const legacy = S.pub.state !== 'v3';
    const go = h('button', { class: legacy ? 'btn primary' : 'btn' }, icon(legacy ? 'upgrade' : 'key', 'icon sm'), legacy ? 'Migrate to v3' : 'Rotate data key');
    go.addEventListener('click', async () => {
      if (!pw.input.value) { pw.input.focus(); return; }
      const ok = await confirmDialog({
        title: legacy ? 'Migrate vault to v3?' : 'Rotate the data key?',
        message: `${legacy ? 'Every item is re-encrypted in the v3 format' : 'Every photo, video and thumbnail is re-encrypted'} under a brand-new key, here on this device, then swapped in atomically on the server. Afterwards no older copy of the encrypted files can be mixed back in. Keep this page open; large libraries take several minutes. Keep an independent backup first.`,
        confirmText: legacy ? 'Migrate' : 'Rotate key', iconName: 'key',
      });
      if (!ok) return;
      go.disabled = true;
      try {
        const count = await rewriteVault({ password: pw.input.value, label: legacy ? 'Migrating vault' : 'Rotating data key' });
        pw.input.value = '';
        toast(`${plural(count, 'file')} re-encrypted under a new key.`, { kind: 'success', timeout: 9000 });
        pane.replaceChildren(); paneMaintenance(pane);
      } catch (e) { fail(e); } finally { go.disabled = false; }
    });
    const keyCard = h('div', { class: 'card' }, h('h4', {}, legacy ? 'Vault format upgrade ' : 'Rotate data key ', legacy ? h('span', { class: 'badge warn', text: 'Recommended' }) : null),
      h('p', { text: legacy ? 'This vault uses an older format. Migrating re-encrypts everything in this browser, binds every item to its identity and generates a new key.' : 'Re-encrypts the whole vault under a fresh key in this browser. Use it if old copies of the vault folder may exist somewhere you do not control.' }),
      pw.node, h('div', { class: 'row' }, go));
    if (legacy) pane.insertBefore(keyCard, pane.children[1]); else pane.append(keyCard);
  }

  async function runIntegrity(out, btn) {
    btn.disabled = true;
    out.hidden = false;
    out.replaceChildren(h('div', { class: 'row' }, h('div', { class: 'spinner' }), 'Scanning…'));
    try {
      const r = await integrityReport();
      out.replaceChildren(h('div', { class: 'row' }, r.healthy ? h('span', { class: 'badge ok', text: 'Healthy' }) : h('span', { class: 'badge warn', text: 'Issues found' }),
        h('span', { class: 'hint', text: `${plural(r.inv.files.length, 'encrypted file')} checked` })));
      if (r.legacy.length) out.append(issueList(`Legacy-format items (${r.legacy.length})`, r.legacy.map((f) => [`${formatBytes(f.size)} v2 file`, f.id]), null,
        'These files use the older format without identity binding. Rotating the data key re-encrypts them.'));
      const repair = async (kind, ids) => {
        if (kind === 'thumbs') {
          await req('/api/vault/snapshot', { method: 'POST', json: { reason: 'integrity' } });
          const set = new Set(ids);
          await commitIndex((ix) => { for (const i of ix) if (set.has(i.enc_id)) i.enc_thumb_id = null; });
        } else if (kind === 'media') {
          if (!(await confirmDialog({ title: 'Remove missing items?', message: `Remove ${plural(ids.length, 'record')} whose encrypted file no longer exists? A recovery copy of the index is kept.`, confirmText: 'Remove', danger: true, typeToConfirm: 'REMOVE' }))) return;
          await req('/api/vault/snapshot', { method: 'POST', json: { reason: 'integrity' } });
          const set = new Set(ids);
          const thumbs = [];
          await commitIndex((ix) => { for (let i = ix.length - 1; i >= 0; i--) if (set.has(ix[i].enc_id)) { if (ix[i].enc_thumb_id) thumbs.push(ix[i].enc_thumb_id); ix.splice(i, 1); } });
          if (thumbs.length) await req('/api/vault/quarantine', { method: 'POST', json: { ids: thumbs } });
        } else if (kind === 'unindexed') {
          if (!(await confirmDialog({ title: 'Quarantine stray files?', message: `Move ${plural(ids.length, 'file')} out of the data folder into a recovery bundle? Nothing is deleted.`, confirmText: 'Quarantine' }))) return;
          await req('/api/vault/quarantine', { method: 'POST', json: { ids } });
        }
        toast('Repaired. A recovery bundle was saved in the vault folder.', { kind: 'success' });
        refreshView();
        runIntegrity(out, btn);
      };
      const section = (items, titleText, rows, label, kind, ids) => {
        if (!items.length) return;
        const action = label ? h('button', { class: kind === 'thumbs' ? 'btn' : 'btn subtle-danger', text: label, onclick: () => repair(kind, ids).catch(fail) }) : null;
        out.append(issueList(`${titleText} (${items.length})`, rows, action));
      };
      section(r.missingThumbs, 'Missing thumbnails', r.missingThumbs.map((i) => [i.name, i.enc_thumb_id]), 'Clear references (they regenerate)', 'thumbs', r.missingThumbs.map((i) => i.enc_id));
      section(r.missingMedia, 'Missing media', r.missingMedia.map((i) => [displayName(i), i.enc_id]), 'Remove records…', 'media', r.missingMedia.map((i) => i.enc_id));
      section(r.unindexed, 'Unindexed encrypted files', r.unindexed.map((f) => [`${formatBytes(f.size)} encrypted file`, f.id]), 'Quarantine…', 'unindexed', r.unindexed.map((f) => f.id));
      section(r.unexpected, 'Unexpected entries in data folder', r.unexpected.map((x) => [x.name, x.type]));
      section(r.conflicts, 'Identifier conflicts', r.conflicts.map((id) => [id, 'used as media and thumbnail']));
    } catch (e) { fail(e); out.hidden = true; } finally { btn.disabled = false; }
  }

  function issueList(title, rows, action, note) {
    const ul = h('ul');
    for (const [a, b] of rows.slice(0, 500)) ul.append(h('li', {}, h('span', { class: 'grow', text: a, title: a }), h('span', { class: 'mono', text: b || '' })));
    if (rows.length > 500) ul.append(h('li', { text: `…and ${numberFormat.format(rows.length - 500)} more` }));
    return h('div', { class: 'issue' }, h('header', {}, h('b', { text: title }), action), note ? h('p', { class: 'hint', text: note }) : null, ul);
  }

  async function runDuplicates(out, btn) {
    btn.disabled = true;
    out.hidden = false;
    const items = S.index.filter(isMedia);
    const bar = h('i');
    const label = h('span', { class: 'hint', text: 'Starting…' });
    const stop = h('button', { class: 'btn ghost', text: 'Stop' });
    let stopped = false;
    stop.addEventListener('click', () => { stopped = true; });
    out.replaceChildren(h('div', { class: 'row' }, h('div', { class: 'progress-line grow' }, bar), label, stop));
    try {
      const groups = new Map();
      let n = 0;
      const work = items.slice();
      const worker = async () => {
        while (work.length && !stopped) {
          const item = work.shift();
          try {
            const key = V.isParted(item) ? await partedFingerprint(item) : await (async () => {
              const plain = await decryptBlob(item.enc_id, `media:${item.enc_id}`);
              try { return V.toHex(await V.sha256(plain)); } finally { V.wipe(plain); }
            })();
            if (!groups.has(key)) groups.set(key, []);
            groups.get(key).push(item);
          } catch (e) { /* missing or damaged items are the integrity scan's job */ }
          n++;
          bar.style.width = `${(n / items.length) * 100}%`;
          label.textContent = `${numberFormat.format(n)} of ${numberFormat.format(items.length)} fingerprinted on this device`;
        }
      };
      await Promise.all([worker(), worker(), worker()]);
      const dupes = [...groups.values()].filter((g) => g.length > 1).map((g) => g.sort((a, b) => a.mtime - b.mtime)).sort((a, b) => b[0].size - a[0].size);
      out.replaceChildren();
      if (!dupes.length) { out.append(h('div', { class: 'row' }, h('span', { class: 'badge ok', text: 'No duplicates' }), h('span', { class: 'hint', text: stopped ? 'Stopped early.' : 'Every item is unique.' }))); return; }
      const waste = dupes.reduce((s, g) => s + g[0].size * (g.length - 1), 0);
      const marked = new Set();
      const delBtn = h('button', { class: 'btn danger', disabled: true, text: 'Delete selected' });
      const autoBtn = h('button', { class: 'btn', text: 'Select all extra copies' });
      const count = h('span', { class: 'hint' });
      const sync = () => {
        delBtn.disabled = !marked.size;
        count.textContent = marked.size ? `${plural(marked.size, 'copy', 'copies')} marked` : '';
        $$('.dup-item', out).forEach((b) => b.setAttribute('aria-pressed', String(marked.has(b.dataset.id))));
      };
      autoBtn.addEventListener('click', () => { for (const g of dupes) g.slice(1).forEach((x) => marked.add(x.enc_id)); sync(); });
      delBtn.addEventListener('click', async () => { if (await deleteItems([...marked])) runDuplicates(out, btn); });
      out.append(h('div', { class: 'row' }, h('span', { class: 'badge warn', text: plural(dupes.length, 'group') }), h('span', { class: 'hint', text: `${formatBytes(waste)} reclaimable` }), h('span', { class: 'grow' }), count, autoBtn, delBtn));
      for (const g of dupes.slice(0, 200)) {
        const row = h('div', { class: 'dup-items' });
        g.forEach((x, i) => {
          const tileImg = h('div', { class: 'ph dup-ph' }, icon(x.is_video ? 'film' : 'image'));
          const b = h('button', { class: 'dup-item', dataset: { id: x.enc_id }, 'aria-pressed': 'false', title: x.name },
            tileImg, i === 0 ? h('span', { class: 'keep', text: 'Oldest' }) : null,
            h('div', { class: 'meta' }, h('b', { text: x.name }), x.subfolder || 'Uncategorized'));
          if (x.enc_thumb_id) thumbUrl(x).then((url) => { if (url) tileImg.replaceWith(h('img', { src: url, alt: '' })); }).catch(() => {});
          b.addEventListener('click', () => { if (marked.has(x.enc_id)) marked.delete(x.enc_id); else marked.add(x.enc_id); sync(); });
          row.append(b);
        });
        out.append(h('div', { class: 'dup-group' }, h('header', {}, `${plural(g.length, 'copy', 'copies')} · ${formatBytes(g[0].size)}`), row));
      }
    } catch (e) { fail(e); out.hidden = true; } finally { btn.disabled = false; }
  }

  function paneData(pane, closeSettings) {
    paneHeader(pane, 'Data & backup', 'drive');
    const backupBtn = h('button', { class: 'btn' }, icon('cloud', 'icon sm'), 'Back up encrypted vault');
    backupBtn.addEventListener('click', async () => {
      backupBtn.disabled = true;
      try { const d = await req('/api/admin/cloud_backup', { method: 'POST', json: {} }); toast(`${d.message} ${plural(d.synced_count, 'file')} updated.`, { kind: 'success', timeout: 8000 }); }
      catch (e) { fail(e); } finally { backupBtn.disabled = false; }
    });
    const allIds = () => S.index.filter(isMedia).map((i) => i.enc_id);
    const zipBtn = h('button', { class: 'btn', disabled: !S.session.allow_downloads }, icon('download', 'icon sm'), 'Download this view as ZIP');
    zipBtn.addEventListener('click', () => { closeSettings(); downloadMany(S.visible.map((f) => f.enc_id)); });
    pane.append(
      h('div', { class: 'card' }, h('h4', { text: 'Encrypted backup to Google Drive' }),
        h('p', { text: 'Copies the encrypted index, key envelope and data into your Google Drive for desktop folder. Nothing is decrypted, so Google only ever sees ciphertext.' }),
        h('div', { class: 'row' }, backupBtn)),
      h('div', { class: 'card' }, h('h4', {}, 'Download decrypted copies ', S.session.allow_downloads ? null : h('span', { class: 'badge', text: 'Disabled' })),
        h('p', { text: S.session.allow_downloads ? `Decrypts on this device and saves a ZIP. The server never handles plaintext. Your library holds ${plural(allIds().length, 'item')}.` : 'Downloads are turned off for this session. Enable “Allow media saving” in the launcher to use this.' }),
        h('div', { class: 'row' }, zipBtn)));
    if (S.session.enable_remote_shutdown) {
      const off = h('button', { class: 'btn danger' }, icon('power', 'icon sm'), 'Shut down PC');
      off.addEventListener('click', async () => {
        if (!(await confirmDialog({ title: 'Shut down the PC?', message: 'The computer running CryptHaven shuts down in 5 seconds.', confirmText: 'Shut down', danger: true, iconName: 'power' }))) return;
        try { const d = await req('/shutdown', { method: 'POST', json: {} }); toast(d.message, { kind: 'info' }); closeSettings(); } catch (e) { fail(e); }
      });
      pane.append(h('div', { class: 'card danger-zone' }, h('h4', { text: 'Remote shutdown' }), h('p', { text: 'Turns off the computer that hosts this vault.' }), h('div', { class: 'row' }, off)));
    }
  }

  function paneAppearance(pane) {
    paneHeader(pane, 'Appearance', 'contrast');
    const theme = store.get('theme', 'system');
    const themeRow = h('div', { class: 'row' });
    for (const [value, label, iconName] of [['system', 'System', 'contrast'], ['dark', 'Dark', 'moon'], ['light', 'Light', 'sun']]) {
      const b = h('button', { class: 'chip', 'aria-pressed': String(theme === value) }, icon(iconName, 'icon sm'), label);
      b.addEventListener('click', () => {
        store.set('theme', value);
        try { if (value === 'system') localStorage.removeItem('ch.theme'); else localStorage.setItem('ch.theme', value); } catch (e) { /* ignore */ }
        if (value === 'system') document.documentElement.removeAttribute('data-theme'); else document.documentElement.setAttribute('data-theme', value);
        $$('.chip', themeRow).forEach((c) => c.setAttribute('aria-pressed', String(c === b)));
      });
      themeRow.append(b);
    }
    const names = h('input', { type: 'checkbox', checked: document.body.classList.contains('show-names') });
    names.addEventListener('change', () => { document.body.classList.toggle('show-names', names.checked); store.set('names', names.checked); });
    const size = h('input', { type: 'range', min: '90', max: '300', step: '2', value: String(store.get('tile', 168)), 'aria-label': 'Thumbnail size' });
    size.addEventListener('input', () => setTile(Number(size.value)));
    pane.append(
      h('div', { class: 'card' }, h('h4', { text: 'Theme' }), themeRow),
      h('div', { class: 'card' }, h('h4', { text: 'Gallery' }),
        h('label', { class: 'check' }, names, h('div', {}, h('strong', { text: 'Show file names' }), h('span', { text: 'Display each name under its thumbnail.' }))),
        h('div', { class: 'field' }, h('span', { class: 'label', text: 'Thumbnail size' }), size)),
      h('div', { class: 'card' }, h('h4', { text: 'Keyboard shortcuts' }), h('dl', { class: 'kv' },
        ...[['/', 'Search'], ['S', 'Select mode'], ['U', 'Upload'], ['Ctrl + A', 'Select everything in view'], ['Esc', 'Cancel selection / close'],
          ['← →', 'Previous / next in viewer'], ['F', 'Favorite in viewer'], ['I', 'Details in viewer'], ['+ − 0', 'Zoom in viewer'], ['Delete', 'Delete']]
          .flatMap(([k, v]) => [h('dt', {}, h('span', { class: 'kbd', text: k })), h('dd', { text: v })]))));
  }

  // ── Navigation & chrome ────────────────────────────────────────────────
  function navigate(view, { replace = false } = {}) {
    if (overlays.skipPop) { overlays.after = () => navigate(view, { replace }); return; }
    const hash = SPECIAL[view] ? `#/${view === '__ALL__' ? 'all' : view === '__FAVORITES__' ? 'favorites' : 'uncategorized'}` : `#/folder/${encodeURIComponent(view)}`;
    if (location.hash !== hash) (replace ? history.replaceState : history.pushState).call(history, history.state, '', hash);
    setView(view);
    document.body.classList.remove('drawer-open');
  }
  function viewFromHash() {
    const hash = location.hash || '';
    if (hash.startsWith('#/folder/')) { try { return decodeURIComponent(hash.slice(9)); } catch (e) { return '__ALL__'; } }
    return { '#/favorites': '__FAVORITES__', '#/uncategorized': '__UNCATEGORIZED__' }[hash] || '__ALL__';
  }
  function setView(view) {
    if (view === S.view && S.files.length) { renderSidebar(); return; }
    S.view = view;
    S.query = '';
    $('#search').value = '';
    $('#search-clear').hidden = true;
    if (S.selecting) setSelecting(false);
    refreshView({ keepScroll: false });
  }
  window.addEventListener('hashchange', () => { if (!S.keys) return; const v = viewFromHash(); if (v !== S.view) setView(v); });

  function setTile(px) {
    document.documentElement.style.setProperty('--tile', `${px}px`);
    $('#density').value = String(px);
    store.set('tile', px);
  }

  async function lock() {
    try { await req('/api/vault/lock', { method: 'POST', json: {} }); } catch (e) { /* already signed out */ }
    sessionEnded('locked');
  }

  function wireChrome() {
    $$('.nav-item[data-view]').forEach((b) => b.addEventListener('click', () => navigate(b.dataset.view)));
    $('#new-folder-btn').addEventListener('click', () => createFolder());
    $('#settings-btn').addEventListener('click', () => openSettings());
    $('#lock-btn').addEventListener('click', lock);
    $('#menu-btn').addEventListener('click', () => document.body.classList.add('drawer-open'));
    $('#scrim').addEventListener('click', () => document.body.classList.remove('drawer-open'));
    $('#select-btn').addEventListener('click', () => setSelecting(!S.selecting));
    $('#sel-cancel').addEventListener('click', () => setSelecting(false));
    $('#sel-all').addEventListener('click', () => selectRange(S.visible.map((_, i) => i)));
    $('#sel-star').addEventListener('click', bulkStar);
    $('#sel-move').addEventListener('click', () => moveItems([...S.selected]));
    $('#sel-delete').addEventListener('click', () => deleteItems([...S.selected]));
    $('#sel-download').addEventListener('click', () => downloadMany([...S.selected]));
    $('#upload-btn').addEventListener('click', () => $('#file-input').click());
    $('#file-input').addEventListener('change', (e) => { uploads.add(e.target.files, uploadTarget()); e.target.value = ''; });
    $('#sort-btn').addEventListener('click', (e) => {
      const set = (v) => { S.sort = v; store.set('sort', v); applyFilters(); };
      showMenu(e.currentTarget, [
        { label: 'Sort by' },
        ...[['newest', 'Newest first'], ['oldest', 'Oldest first'], ['name', 'Name'], ['size_desc', 'Largest first'], ['size_asc', 'Smallest first']]
          .map(([v, t]) => ({ text: t, checked: S.sort === v, action: () => set(v) })),
      ]);
    });
    $$('.chip[data-type]').forEach((chip) => chip.addEventListener('click', () => {
      S.type = chip.dataset.type;
      $$('.chip[data-type]').forEach((c) => c.setAttribute('aria-pressed', String(c === chip)));
      applyFilters();
    }));
    const search = $('#search');
    let searchTimer = null;
    search.addEventListener('input', () => {
      $('#search-clear').hidden = !search.value;
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => { S.query = search.value; applyFilters(); }, 120);
    });
    search.addEventListener('keydown', (e) => { if (e.key === 'Escape') { search.value = ''; S.query = ''; applyFilters(); search.blur(); document.body.classList.remove('searching'); } });
    $('#search-clear').addEventListener('click', () => { search.value = ''; S.query = ''; $('#search-clear').hidden = true; applyFilters(); search.focus(); });
    $('#search-toggle').addEventListener('click', () => { document.body.classList.add('searching'); search.focus(); });
    search.addEventListener('blur', () => { if (!search.value) document.body.classList.remove('searching'); });
    $('#density').addEventListener('input', (e) => setTile(Number(e.target.value)));

    let dragDepth = 0;
    const hasFiles = (e) => e.dataTransfer && Array.from(e.dataTransfer.types || []).includes('Files');
    window.addEventListener('dragenter', (e) => { if (!S.keys || !hasFiles(e) || viewer.isOpen()) return; e.preventDefault(); dragDepth++; $('#drop-overlay').classList.add('active'); });
    window.addEventListener('dragover', (e) => { if (hasFiles(e)) e.preventDefault(); });
    window.addEventListener('dragleave', (e) => { if (!hasFiles(e)) return; dragDepth = Math.max(0, dragDepth - 1); if (!dragDepth) $('#drop-overlay').classList.remove('active'); });
    window.addEventListener('drop', (e) => {
      if (!hasFiles(e)) return;
      e.preventDefault(); dragDepth = 0; $('#drop-overlay').classList.remove('active');
      if (S.keys && !viewer.isOpen()) uploads.add(e.dataTransfer.files, uploadTarget());
    });

    document.addEventListener('keydown', (e) => {
      if (!S.keys || viewer.isOpen() || document.querySelector('dialog[open]')) return;
      if (e.target.closest('input, textarea, select')) return;
      if (e.key === '/') { e.preventDefault(); document.body.classList.add('searching'); search.focus(); }
      else if ((e.key === 's' || e.key === 'S') && !e.ctrlKey && !e.metaKey) { setSelecting(!S.selecting); }
      else if ((e.key === 'u' || e.key === 'U') && !e.ctrlKey && !e.metaKey) { $('#file-input').click(); }
      else if ((e.ctrlKey || e.metaKey) && (e.key === 'a' || e.key === 'A')) { e.preventDefault(); selectRange(S.visible.map((_, i) => i)); }
      else if (e.key === 'Escape') { if (S.selecting) setSelecting(false); document.body.classList.remove('drawer-open'); }
    });

    const shield = (on) => { if (S.keys && !S.session.allow_downloads) document.body.classList.toggle('shielded', on); };
    document.addEventListener('visibilitychange', () => shield(document.hidden));
    document.addEventListener('keydown', (e) => { if (e.key === 'PrintScreen') { shield(true); setTimeout(() => shield(false), 1500); } });
    document.addEventListener('contextmenu', (e) => { if (!S.session.allow_downloads && e.target.closest('img, video')) e.preventDefault(); }, true);
    document.addEventListener('dragstart', (e) => { if (e.target.closest && e.target.closest('img, video')) e.preventDefault(); }, true);
    window.addEventListener('pagehide', wipeKeys);
  }

  // ── Lock screen ────────────────────────────────────────────────────────
  const lockScreen = (() => {
    const form = $('#login-form');
    const password = $('#password');
    const confirmInput = $('#confirm');
    const submit = $('#submit');
    const errorBox = $('#login-error');
    const notice = $('#login-notice');
    const strength = $('#strength');
    const hint = $('#password-hint');
    let mode = 'unlock';
    let busy = false;
    let lockTimer = null;

    const show = (box, text) => { box.querySelector('span').textContent = text; box.hidden = !text; };
    function setBusy(state, label) {
      busy = state;
      submit.disabled = state;
      password.disabled = state;
      confirmInput.disabled = state;
      submit.replaceChildren();
      if (state) submit.append(h('span', { class: 'spinner' }));
      submit.append(h('span', { text: label || (mode === 'create' ? 'Create vault' : 'Unlock') }));
    }
    function scorePassword(value) {
      if (!value) return 0;
      let classes = 0;
      if (/[a-z]/.test(value)) classes++;
      if (/[A-Z]/.test(value)) classes++;
      if (/\d/.test(value)) classes++;
      if (/[^A-Za-z0-9]/.test(value)) classes++;
      if (value.length < 12) return 1;
      if (value.length >= 20 && classes >= 3) return 4;
      if (value.length >= 16 || classes >= 3) return 3;
      return 2;
    }
    function startLockout(seconds) {
      clearInterval(lockTimer);
      let remaining = Math.max(1, seconds | 0);
      const tick = () => {
        const m = Math.floor(remaining / 60), s = String(remaining % 60).padStart(2, '0');
        show(errorBox, `Too many failed attempts. Try again in ${m}:${s}.`);
        submit.disabled = true;
        if (remaining-- <= 0) { clearInterval(lockTimer); show(errorBox, ''); submit.disabled = false; }
      };
      tick();
      lockTimer = setInterval(tick, 1000);
    }
    function setMode(next) {
      mode = next;
      const create = next === 'create';
      $('#login-title').textContent = create ? 'Create your vault' : next === 'remote-setup' ? 'Finish setup on the host' : 'Unlock your vault';
      $('#login-sub').textContent = create ? 'Choose a master password. It encrypts everything on this device and cannot be recovered if lost.'
        : next === 'remote-setup' ? 'This vault was created with an earlier CryptHaven. Unlock it once in a browser on the computer running CryptHaven to enable sign-in from other devices.'
        : 'Your password never leaves this device. Decryption happens right here in the browser.';
      password.autocomplete = create ? 'new-password' : 'current-password';
      $('#confirm-field').hidden = !create;
      strength.hidden = !create;
      hint.hidden = !create;
      hint.textContent = 'At least 12 characters. A long passphrase is best.';
      form.hidden = next === 'remote-setup' || next === 'remote-create';
      if (next === 'remote-create') {
        $('#login-title').textContent = 'No vault here yet';
        $('#login-sub').textContent = 'A new vault can only be created in a browser on the computer running CryptHaven.';
      }
      setBusy(false);
    }

    // A folder this version will not open: say why, and offer no password form.
    function refuse(message) {
      setMode('unlock');
      $('#login-title').textContent = 'This vault can’t be opened';
      $('#login-sub').textContent = '';
      for (const el of form.children) if (el !== errorBox && el !== notice) el.hidden = true;
      show(errorBox, message);
    }

    async function connectionBadge() {
      const badge = $('#conn-badge');
      const text = $('#conn-text');
      try {
        const tls = await connectionInfo();
        const version = (tls.tls_version || '').replace('TLSv', 'TLS ');
        const where = tls.via === 'cloudflare-tunnel' ? ' (via Cloudflare)' : '';
        if (tls.hybrid_post_quantum_key_exchange) {
          badge.classList.add('pq');
          text.textContent = `${version} · Post-quantum hybrid${where}`;
          badge.title = `Key exchange: ${tls.key_exchange_group}. Server identity: ${tls.certificate || 'classical certificate'}.`;
        } else {
          badge.classList.add('classic');
          text.textContent = `${version || 'TLS'} · ${tls.key_exchange_group || 'classical'} key exchange`;
        }
      } catch (e) { text.textContent = 'Encrypted connection'; }
    }

    async function unlock(value) {
      const pub = S.pub;
      setBusy(true, 'Deriving key on this device…');
      const material = await V.deriveMaterial(value, pub.kdf);
      try {
        const token = await V.authToken(material);
        if (pub.auth === 'setup') {
          setBusy(true, 'Setting up sign-in…');
          const boot = await req('/api/vault/bootstrap');
          // Prove the password locally before telling the server what to expect.
          try {
            V.wipe(await keysRawCheck(boot, material));
          } catch (e) { throw new ApiError('That password did not unlock the vault.', 401); }
          await req('/api/vault/bootstrap', { method: 'POST', json: { verifier: await V.verifierFor(token) } });
          pub.auth = 'ready';
        }
        setBusy(true, 'Signing in…');
        const session = await req('/api/session', { allow401: true }).catch(() => null);
        if (!session || !session.version) await req('/login', { method: 'POST', json: { token }, allow401: true });
        setBusy(true, 'Decrypting your library…');
        const keyInfo = await req('/api/vault/keys');
        S.keys = await keysFromMaterial(material, keyInfo);
      } finally { V.wipe(material); }
    }

    async function keysRawCheck(boot, material) {
      if (boot.state === 'v3') return V.unwrapEnvelope(boot.envelope, material);
      return V.unwrapLegacyDek(boot.wrapped_dek, material);
    }

    async function create(value) {
      setBusy(true, 'Generating keys on this device…');
      const raw = V.randomBytes(32);
      try {
        const fresh = await V.createEnvelope(value, raw);
        const aes = await V.importDek(raw);
        const index = await V.encryptIndex([], aes);
        await req('/api/vault/initialize', { method: 'POST', json: { envelope: fresh.envelope, index: V.toB64(index), verifier: fresh.verifier } });
        await req('/login', { method: 'POST', json: { token: fresh.token }, allow401: true });
        S.pub = await req('/api/vault/public');
        S.keys = { aes, allowV2: false };
      } finally { V.wipe(raw); }
    }

    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (busy) return;
      show(errorBox, '');
      const value = password.value;
      if (!value) { password.setAttribute('aria-invalid', 'true'); password.focus(); return; }
      if (mode === 'create') {
        if (value.length < 12) { password.setAttribute('aria-invalid', 'true'); show(errorBox, 'Use at least 12 characters.'); return; }
        if (value !== confirmInput.value) { confirmInput.setAttribute('aria-invalid', 'true'); show(errorBox, 'The passwords do not match.'); confirmInput.focus(); return; }
      }
      try {
        if (mode === 'create') await create(value); else await unlock(value);
        password.value = confirmInput.value = '';
        await enterApp();
      } catch (error) {
        S.keys = null;
        setBusy(false);
        if (error.status === 429) {
          const match = /(\d+)\s*seconds/.exec(error.message || '');
          startLockout(match ? Number(match[1]) : 900);
        } else if (error.data && error.data.needs_bootstrap) {
          setMode('remote-setup');
        } else {
          show(errorBox, error.status === 401 || /unlock|password|OperationError|decrypt/i.test(error.message || '') ? 'That password did not unlock the vault.' : (error.message || 'Something went wrong.'));
          form.classList.remove('shake'); void form.offsetWidth; form.classList.add('shake');
          password.select();
        }
      }
    });

    $('#toggle-password').addEventListener('click', (event) => {
      const button = event.currentTarget;
      const visible = password.type === 'password';
      password.type = visible ? 'text' : 'password';
      confirmInput.type = password.type;
      button.setAttribute('aria-pressed', String(visible));
      button.setAttribute('aria-label', visible ? 'Hide password' : 'Show password');
      button.querySelector('use').setAttribute('href', visible ? '#i-eye-off' : '#i-eye');
      password.focus();
    });
    password.addEventListener('input', () => { password.removeAttribute('aria-invalid'); if (mode === 'create') strength.dataset.score = String(scorePassword(password.value)); });
    confirmInput.addEventListener('input', () => confirmInput.removeAttribute('aria-invalid'));
    const capsCheck = (event) => { $('#caps-hint').hidden = !(event.getModifierState && event.getModifierState('CapsLock')); };
    password.addEventListener('keydown', capsCheck);
    password.addEventListener('keyup', capsCheck);

    async function start() {
      const params = new URLSearchParams(location.search);
      const reason = params.get('reason');
      if (reason === 'idle') show(notice, 'The vault locked itself after 15 minutes of inactivity.');
      else if (reason === 'locked') show(notice, 'Vault locked. Keys were cleared from this device.');
      else if (reason === 'expired') show(notice, 'Your session ended. Unlock again to continue.');
      if (reason) history.replaceState(null, '', `/${location.hash}`);
      connectionBadge();
      try {
        S.pub = await req('/api/vault/public');
      } catch (e) { show(errorBox, e.message); return; }
      if (S.pub.state === 'empty') setMode(S.pub.local ? 'create' : 'remote-create');
      else if (S.pub.state === 'damaged') refuse('This vault folder looks incomplete or damaged. CryptHaven will not touch it.');
      else if (S.pub.state === 'v1') refuse(S.pub.unsupported || 'This vault uses the original v1 (Fernet) format, which CryptHaven no longer opens. Nothing in it was changed.');
      else if (S.pub.auth === 'setup' && !S.pub.local) setMode('remote-setup');
      else setMode('unlock');
      password.focus();
    }
    return { start };
  })();

  async function enterApp() {
    S.session = Object.assign(S.session, await req('/api/session'));
    if (S.pub.state === 'v3' && S.session.sealed) S.keys.allowV2 = false;
    if (S.session.idle_timeout_seconds) idle.limit = S.session.idle_timeout_seconds * 1000;
    await loadIndex();
    document.body.classList.remove('locked');
    $('#shell').hidden = false;
    document.body.classList.toggle('no-save', !S.session.allow_downloads);
    $('#vault-subtitle').textContent = `Zero-knowledge vault · ${S.session.version || ''}`.trim();
    $('#upload-btn').hidden = false;
    $('#new-folder-btn').hidden = false;
    idle.touch();
    idle.start();
    S.view = '';
    navigate(viewFromHash(), { replace: true });
    storageMeter();
    if (S.pub.state === 'v2') toast('This vault uses an older format. Open Settings › Maintenance to upgrade it.', { kind: 'info', timeout: 9000 });
    if (S.pub.state === 'v3' && S.session.sealed === null) {
      req('/api/vault/seal').then((seal) => { if (seal && seal.sealed && S.keys) { S.keys.allowV2 = false; S.session.sealed = true; } }).catch(() => {});
    }
  }

  function storageMeter() {
    const used = S.index.reduce((s, i) => s + (i.size || 0), 0);
    const free = S.session.free_disk_bytes || 0;
    $('#storage').hidden = false;
    $('#storage-label').textContent = `${formatBytes(used)} encrypted`;
    $('#storage-meter').style.width = `${Math.max(2, Math.min(100, (used / Math.max(1, used + free)) * 100))}%`;
    $('#storage-text').textContent = `${plural(S.specialCounts.__ALL__ || 0, 'item')} · ${formatBytes(free)} free on disk`;
  }

  wireChrome();
  setTile(store.get('tile', window.innerWidth <= 760 ? 108 : 168));
  if (store.get('names', false)) document.body.classList.add('show-names');
  lockScreen.start();
})();
