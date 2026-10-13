import {unwrap, decrypt} from '/crypto.js';
const $ = id => document.getElementById(id);
// A fragment never enters an HTTP request; keeping it makes refresh usable.
const access = new URLSearchParams(location.hash.slice(1)).get('access') || '';
let key = null, index = [], shown = [], session = 0, gridEpoch = 0;
let controller = new AbortController(), mediaController = null;
let observer = null, thumbQueue = [], thumbActive = 0, position = 0, mediaEpoch = 0;
let mediaURL = null, filter = 'all', returnFocus = null, touchStart = null;
const urls = new Set();
async function api(path, {json = false, signal = controller.signal} = {}) {
  const r = await fetch(path, {headers: {Authorization: 'Bearer ' + access}, cache: 'no-store', credentials: 'omit', signal});
  if (!r.ok) throw new Error(r.status === 401 ? 'Access link is missing or invalid.' : 'Ciphertext unavailable.');
  return json ? r.json() : r.arrayBuffer();
}
function status(text, kind = '') { $('status').textContent = text; $('status').className = 'status ' + kind; }
function revoke(url) { if (url) { URL.revokeObjectURL(url); urls.delete(url); } }
function blobURL(bytes, type) {
  const url = URL.createObjectURL(new Blob([bytes], {type})); bytes.fill(0); urls.add(url); return url;
}
function clearMedia() {
  mediaEpoch++; mediaController?.abort(); mediaController = null;
  const video = $('media').querySelector('video');
  if (video) { video.pause(); video.removeAttribute('src'); video.load(); }
  $('media').replaceChildren(); revoke(mediaURL); mediaURL = null;
  $('stage').classList.remove('zoomed'); $('zoom').setAttribute('aria-pressed', 'false');
  $('media-status').textContent = ''; $('media-status').classList.remove('loading'); $('retry').hidden = true;
}
function closeMedia(restoreFocus = true) {
  clearMedia(); if ($('viewer').open) $('viewer').close(); document.body.classList.remove('viewer-open');
  $('caption').textContent = ''; $('caption').title = ''; $('media-detail').textContent = ''; $('viewer-count').textContent = '';
  if (restoreFocus && returnFocus?.isConnected) returnFocus.focus({preventScroll: true}); returnFocus = null;
}
function clearGrid() {
  gridEpoch++; observer?.disconnect(); observer = null; thumbQueue = [];
  $('grid').replaceChildren(); for (const url of [...urls]) if (url !== mediaURL) revoke(url);
}
function lock() {
  session++; controller.abort(); controller = new AbortController(); key = null; index = []; shown = [];
  closeMedia(false); clearGrid(); for (const url of [...urls]) revoke(url);
  $('password').value = ''; resetPasswordVisibility(); $('folders').replaceChildren(); $('search').value = '';
  $('clear-search').hidden = true; $('count').textContent = ''; $('collection-title').textContent = 'Vault 01';
  $('gallery').hidden = true; $('unlock').hidden = false; $('lock').hidden = true; $('submit').disabled = false;
  $('submit').textContent = 'Unlock vault →'; status('Vault locked.');
}
function resetPasswordVisibility() {
  $('password').type = 'password'; $('show-password').textContent = 'Show';
  $('show-password').setAttribute('aria-label', 'Show password'); $('show-password').setAttribute('aria-pressed', 'false');
}
$('lock').onclick = lock; addEventListener('pagehide', lock);
$('show-password').onclick = () => {
  const show = $('password').type === 'password'; $('password').type = show ? 'text' : 'password';
  $('show-password').textContent = show ? 'Hide' : 'Show';
  $('show-password').setAttribute('aria-label', show ? 'Hide password' : 'Show password'); $('show-password').setAttribute('aria-pressed', String(show));
};
$('form').onsubmit = async event => {
  event.preventDefault(); if (!access) { status('Open the complete access link for this session.', 'error'); return; }
  const current = ++session, signal = controller.signal;
  $('submit').disabled = true; $('submit').textContent = 'Unlocking…'; status('Unlocking your vault…', 'busy');
  let password = $('password').value, plain; $('password').value = ''; resetPasswordVisibility();
  try {
    const envelope = await api('/api/envelope', {json: true});
    const candidate = await unwrap(password, envelope, signal); password = ''; if (current !== session) return;
    status('Opening your collection…', 'busy');
    plain = await decrypt(await api('/api/index'), candidate, 'index');
    const parsed = JSON.parse(new TextDecoder().decode(plain)); plain.fill(0); plain = null;
    if (!Array.isArray(parsed)) throw new Error('Invalid index'); if (current !== session) return;
    key = candidate; index = parsed;
    const folders = [...new Set(index.map(f => f.subfolder || ''))].sort((a, b) => a.localeCompare(b));
    const options = [['*', 'All folders'], ...folders.map(folder => [folder, folder || 'Root folder'])];
    $('folders').replaceChildren(...options.map(([value, text]) => { const o = document.createElement('option'); o.value = value; o.textContent = text; return o; }));
    $('unlock').hidden = true; $('gallery').hidden = false; $('lock').hidden = false;
    status(''); render(); $('password').blur(); window.scrollTo(0, 0);
  } catch (error) {
    if (current === session) { key = null; status(error.message.includes('Access') ? error.message : 'Couldn’t unlock. Check your password and try again.', 'error'); $('password').focus(); }
  } finally {
    password = ''; plain?.fill(0); if (current === session) { $('submit').disabled = false; $('submit').textContent = 'Unlock vault →'; }
  }
};
function render() {
  clearGrid(); const folder = $('folders').value, search = $('search').value.trim().toLocaleLowerCase();
  shown = index.filter(f => (folder === '*' || (f.subfolder || '') === folder) && String(f.name || '').toLocaleLowerCase().includes(search)
    && (filter === 'all' || filter === 'photos' && !f.is_video || filter === 'videos' && f.is_video || filter === 'starred' && f.starred));
  shown.sort($('sort').value === 'name' ? (a, b) => String(a.name || '').localeCompare(String(b.name || ''), undefined, {numeric: true})
    : $('sort').value === 'oldest' ? (a, b) => (a.mtime || 0) - (b.mtime || 0) : (a, b) => (b.mtime || 0) - (a.mtime || 0));
  $('count').textContent = shown.length.toLocaleString() + (shown.length === 1 ? ' item' : ' items');
  $('collection-title').textContent = folder === '*' ? 'Vault 01' : folder || 'Root folder';
  $('clear-search').hidden = !search; $('empty').hidden = shown.length > 0;
  const current = session, epoch = gridEpoch;
  observer = new IntersectionObserver(entries => {
    for (const entry of entries) {
      const tile = entry.target; tile.dataset.visible = String(entry.isIntersecting);
      if (entry.isIntersecting) {
        if (!tile.querySelector('img') && !tile.classList.contains('loading') && tile.dataset.queued !== 'true') {
          tile.dataset.queued = 'true'; thumbQueue.push({tile, file: shown[Number(tile.dataset.pos)], current, epoch});
        }
      } else {
        tile.querySelector('img')?.remove(); revoke(tile.thumbnailURL); tile.thumbnailURL = null;
      }
    } pump();
  }, {rootMargin: '200px'});
  const fragment = document.createDocumentFragment();
  shown.forEach((file, i) => {
    const tile = document.createElement('button'); tile.className = 'tile'; tile.dataset.pos = i;
    tile.setAttribute('aria-label', 'Open ' + (file.name || 'media')); tile.title = file.name || 'Media';
    const placeholder = document.createElement('span'); placeholder.className = 'tile-placeholder';
    const icon = document.createElement('b'); icon.textContent = file.is_video ? '▷' : '◇'; icon.setAttribute('aria-hidden', 'true');
    const hint = document.createElement('span'); hint.textContent = file.is_video ? 'Video' : 'Photo'; placeholder.append(icon, hint); tile.append(placeholder);
    const name = document.createElement('span'); name.className = 'tile-name'; name.textContent = file.name || 'Media'; tile.append(name);
    if (file.is_video) { const badge = document.createElement('span'); badge.className = 'badge'; badge.textContent = '▶ VIDEO'; tile.append(badge); }
    if (file.starred) { const star = document.createElement('span'); star.className = 'badge star'; star.textContent = '★'; tile.append(star); }
    tile.onclick = () => { returnFocus = tile; openMedia(i); }; fragment.append(tile); observer.observe(tile);
  }); $('grid').append(fragment);
}
function pump() {
  while (thumbActive < 3 && thumbQueue.length) { const item = thumbQueue.shift(); thumbActive++; thumbnail(item).finally(() => { thumbActive--; pump(); }); }
}
async function thumbnail({tile, file, current, epoch}) {
  tile.dataset.queued = 'false';
  if (!file?.enc_thumb_id || !key || current !== session || epoch !== gridEpoch || tile.dataset.visible !== 'true') return;
  const activeKey = key; tile.classList.add('loading');
  try {
    const bytes = await decrypt(await api('/api/blob/' + encodeURIComponent(file.enc_thumb_id)), activeKey, 'thumb:' + file.enc_thumb_id);
    if (current !== session || epoch !== gridEpoch || !tile.isConnected || tile.dataset.visible !== 'true') { bytes.fill(0); return; }
    const url = blobURL(bytes, 'image/jpeg'), image = document.createElement('img'); image.alt = ''; image.decoding = 'async'; image.src = url;
    tile.thumbnailURL = url;
    image.onerror = () => { image.remove(); revoke(url); tile.thumbnailURL = null; tile.querySelector('.tile-placeholder span').textContent = 'Tap to open'; }; tile.prepend(image);
  } catch { if (tile.isConnected) tile.querySelector('.tile-placeholder span').textContent = 'Tap to open'; }
  finally { tile.classList.remove('loading'); }
}
function mime(file) {
  const ext = String(file.name || '').split('.').pop().toLowerCase();
  return ({jpg:'image/jpeg',jpeg:'image/jpeg',png:'image/png',gif:'image/gif',webp:'image/webp',heic:'image/heic',heif:'image/heif',avif:'image/avif',bmp:'image/bmp',mp4:'video/mp4',m4v:'video/mp4',mov:'video/quicktime',webm:'video/webm'})[ext] || 'application/octet-stream';
}
function details(file) {
  const parts = []; if (file.subfolder) parts.push(file.subfolder);
  if (file.mtime) parts.push(new Date(file.mtime * 1000).toLocaleDateString(undefined, {month:'short',day:'numeric',year:'numeric'}));
  if (file.size) parts.push(file.size < 1048576 ? Math.ceil(file.size / 1024) + ' KB' : (file.size / 1048576).toFixed(1) + ' MB');
  return parts.join(' · ');
}
async function openMedia(i) {
  if (!key || i < 0 || i >= shown.length) return;
  clearMedia(); position = i; const file = shown[position], current = session, epoch = ++mediaEpoch, activeKey = key;
  mediaController = new AbortController(); const signal = mediaController.signal;
  if (!$('viewer').open) $('viewer').showModal(); document.body.classList.add('viewer-open');
  $('caption').textContent = file.name || 'Media'; $('caption').title = file.name || 'Media'; $('media-detail').textContent = details(file);
  $('viewer-count').textContent = (position + 1) + ' / ' + shown.length;
  $('prev').disabled = position === 0; $('next').disabled = position === shown.length - 1;
  $('zoom').hidden = Boolean(file.is_video); $('zoom').disabled = true;
  $('media-status').textContent = file.is_video ? 'Loading video…' : 'Loading photo…'; $('media-status').classList.add('loading');
  try {
    const bytes = await decrypt(await api('/api/blob/' + encodeURIComponent(file.enc_id), {signal}), activeKey, 'media:' + file.enc_id);
    if (current !== session || epoch !== mediaEpoch) { bytes.fill(0); return; }
    mediaURL = blobURL(bytes, mime(file)); const element = document.createElement(file.is_video ? 'video' : 'img');
    const ready = () => { if (epoch === mediaEpoch) { $('media-status').textContent = ''; $('media-status').classList.remove('loading'); $('zoom').disabled = false; } };
    element.onerror = () => { if (epoch === mediaEpoch) { $('media-status').classList.remove('loading'); $('media-status').textContent = 'This browser may not support this media format.'; } };
    if (file.is_video) { element.controls = true; element.playsInline = true; element.preload = 'metadata'; element.onloadedmetadata = ready; }
    else { element.alt = file.name || 'Image'; element.onload = ready; element.ondblclick = toggleZoom; }
    element.src = mediaURL; $('media').append(element);
  } catch (error) {
    if (current === session && epoch === mediaEpoch && error.name !== 'AbortError') {
      $('media-status').classList.remove('loading'); $('media-status').textContent = 'Couldn’t load this media. Try again.'; $('retry').hidden = false;
    }
  }
}
function toggleZoom() {
  if (!$('media').querySelector('img')) return;
  const zoomed = $('stage').classList.toggle('zoomed'); $('zoom').setAttribute('aria-pressed', String(zoomed));
  if (!zoomed) { $('stage').scrollTop = 0; $('stage').scrollLeft = 0; }
}
$('zoom').onclick = toggleZoom; $('retry').onclick = () => openMedia(position); $('close').onclick = () => closeMedia();
$('prev').onclick = () => openMedia(position - 1); $('next').onclick = () => openMedia(position + 1);
$('viewer').addEventListener('cancel', event => { event.preventDefault(); closeMedia(); });
addEventListener('keydown', event => {
  if (!$('viewer').open || event.target.closest('video') || event.altKey || event.ctrlKey || event.metaKey) return;
  if (event.key === 'ArrowLeft') { event.preventDefault(); openMedia(position - 1); }
  if (event.key === 'ArrowRight') { event.preventDefault(); openMedia(position + 1); }
});
$('stage').addEventListener('touchstart', event => {
  touchStart = event.touches.length === 1 && !event.target.closest('video,button') && !$('stage').classList.contains('zoomed')
    ? {x:event.touches[0].clientX,y:event.touches[0].clientY} : null;
}, {passive:true});
$('stage').addEventListener('touchmove', event => { if (event.touches.length > 1) touchStart = null; }, {passive:true});
$('stage').addEventListener('touchend', event => {
  if (!touchStart || !event.changedTouches.length) return;
  const dx = event.changedTouches[0].clientX - touchStart.x, dy = event.changedTouches[0].clientY - touchStart.y; touchStart = null;
  if (Math.abs(dx) > 60 && Math.abs(dx) > Math.abs(dy) * 1.5) openMedia(position + (dx < 0 ? 1 : -1));
}, {passive:true});
$('stage').addEventListener('touchcancel', () => { touchStart = null; });
$('folders').onchange = render; $('sort').onchange = render;
let searchTimer;
$('search').oninput = () => { clearTimeout(searchTimer); searchTimer = setTimeout(() => { if (key) render(); }, 150); };
$('clear-search').onclick = () => { $('search').value = ''; render(); $('search').focus(); };
document.querySelectorAll('[data-filter]').forEach(button => { button.onclick = () => {
  filter = button.dataset.filter; document.querySelectorAll('[data-filter]').forEach(b => b.setAttribute('aria-pressed', String(b === button))); render();
}; });
$('names').onclick = () => { const names = $('grid').classList.toggle('show-names'); $('names').setAttribute('aria-pressed', String(names)); $('names').setAttribute('aria-label', names ? 'Hide filenames' : 'Show filenames'); };
$('reset-filters').onclick = () => {
  $('search').value = ''; $('folders').value = '*'; filter = 'all';
  document.querySelectorAll('[data-filter]').forEach(button => button.setAttribute('aria-pressed', String(button.dataset.filter === 'all'))); render();
};
if (!access) status('Open the complete access link for this session.', 'error');
