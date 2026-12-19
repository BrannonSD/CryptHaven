"""Headless end-to-end session against a running CryptHaven (synthetic vault only).

Drives the real web UI with Playwright: sign-in, browsing, search, filters, the
viewer, favorites, selection, move, upload, folders, settings, maintenance,
theme, lock. Fails on any console error, CSP violation, script dialog or page
error, and writes screenshots for visual review.

    python tools/e2e_smoke.py --base-url https://127.0.0.1:28443 --password ... --out shots
           [--browser edge|webkit|both] [--skip-mutations]

Requires: pip install playwright (Edge is used through channel="msedge";
WebKit needs `playwright install webkit`).
"""
import argparse
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import time

from playwright.sync_api import Error as PlaywrightError, expect, sync_playwright

PHOTO_TILE = ".tile[data-id]"


class Session:
    def __init__(self, page, name, out, password):
        self.page, self.name, self.out = page, name, out
        self.problems = []
        self.steps = []
        self.password = password.encode("utf-8")
        self.requests = 0
        self.shooting = False
        self.ciphertext_responses = 0
        page.on("console", self._console)
        page.on("response", self._response)
        page.on("request", self._request)
        page.on("pageerror", lambda error: self.problems.append(f"pageerror: {error}"))
        page.on("dialog", self._dialog)

    def _console(self, message):
        text = message.text
        if text.startswith("Failed to load resource"):
            return  # reported with its URL by _response
        if self.shooting and "Content Security Policy" in text:
            return  # Playwright's WebKit screenshot injects a stylesheet; the page itself has none

        if message.type == "error" or "Content Security Policy" in text or "Refused to" in text:
            # Expected 404/415 noise for synthetic videos without thumbnails is not an error the user sees.
            if re.search(r"status of (404|415)", text) and "/thumb/" in text:
                return
            # The wrong-password step and the final lock legitimately produce 401s.
            if "status of 401" in text:
                return
            where = message.location or {}
            self.problems.append(f"console {message.type}: {text} @ {where.get('url', '')}:{where.get('lineNumber', '')} [{self.steps[-1] if self.steps else 'start'}]")

    def _request(self, request):
        # Zero-knowledge check: the password must never be sent anywhere.
        self.requests += 1
        body = request.post_data_buffer
        if body and self.password in body:
            self.problems.append(f"PASSWORD SENT to {request.url}")

    def _response(self, response):
        path_only = "/" + response.url.split("://", 1)[-1].split("/", 1)[-1].split("?")[0]
        content_type = (response.headers.get("content-type") or "").split(";")[0]
        if response.request.method == "GET" and (path_only.startswith("/api/vault/blob/") or path_only == "/api/vault/index"):
            self.ciphertext_responses += 1
            if content_type != "application/octet-stream":
                self.problems.append(f"blob served as {content_type}")
        elif (content_type.startswith(("image/", "video/")) and not path_only.startswith("/assets/")
              and not response.url.startswith("blob:")):
            self.problems.append(f"PLAINTEXT MEDIA from server: {content_type} {path_only}")
        if response.status < 400:
            return
        path = response.url.split("://", 1)[-1].split("/", 1)[-1]
        if response.status == 401 and (path.startswith("login") or path.startswith("api/")):
            return  # wrong-password step and post-lock requests
        self.problems.append(f"HTTP {response.status} /{path.split('?')[0]}")

    def _dialog(self, dialog):
        self.problems.append(f"unexpected script dialog: {dialog.type} {dialog.message!r}")
        dialog.dismiss()

    def shot(self, label, full_page=False):
        path = os.path.join(self.out, f"{self.name}-{label}.png")
        # caret="initial": Playwright otherwise injects a stylesheet that a strict CSP (correctly) refuses.
        self.shooting = True
        try:
            self.page.screenshot(path=path, full_page=full_page, caret="initial")
            self.page.wait_for_timeout(150)
        finally:
            self.shooting = False
        return path

    def step(self, label):
        self.steps.append(label)
        print(f"  [{self.name}] {label}", flush=True)


def synthetic_jpeg(background=(30, 120, 200), size=(900, 600)):
    from PIL import Image, ImageDraw
    image = Image.new("RGB", size, background)
    ImageDraw.Draw(image).ellipse((300, 150, 600, 450), fill=(250, 200, 40))
    buffer = io.BytesIO()
    image.save(buffer, "JPEG", quality=88)
    return buffer.getvalue()


def sign_in(s, base, password):
    page = s.page
    page.goto(f"{base}/", wait_until="networkidle")
    expect(page.locator("#login-title")).to_have_text("Unlock your vault")
    expect(page.locator("#conn-text")).not_to_have_text("Checking connection…", timeout=10000)
    s.step(f"connection badge: {page.locator('#conn-text').inner_text()}")
    s.shot("01-login")
    page.fill("#password", "definitely the wrong password")
    page.click("#submit")
    expect(page.locator("#login-error")).to_be_visible(timeout=20000)
    s.step("wrong password rejected with inline error")
    s.shot("02-login-error")
    started = time.time()
    page.fill("#password", password)
    page.click("#submit")
    page.wait_for_url(re.compile(r".*/#/all$"), timeout=60000)
    expect(page.locator(PHOTO_TILE).first).to_be_visible(timeout=30000)
    s.step(f"unlocked in {time.time() - started:.1f}s (Argon2id + unwrap + index decrypt in the browser)")


def browse(s):
    page = s.page
    page.wait_for_function("() => document.querySelectorAll('.tile img.loaded').length > 10", timeout=30000)
    count = page.locator(PHOTO_TILE).count()
    assert count > 100, f"expected a large library, saw {count} tiles"
    sub = page.locator("#view-sub").inner_text()
    loaded = page.locator(".tile img.loaded").count()
    s.step(f"all media: {count} tiles, header '{sub}', {loaded} thumbnails decrypted so far")
    page.wait_for_function("() => [...document.querySelectorAll('.tile')].slice(0, 6).every((t) => t.querySelector('img.loaded') || !t.classList.contains('loading'))", timeout=20000)
    s.step("the first visible tiles decrypted first")
    page.wait_for_timeout(400)
    s.shot("03-gallery")
    # Sidebar navigation into a nested folder.
    open_drawer(page)
    if page.evaluate("innerWidth <= 760"):
        s.shot("04-drawer")
    page.locator("#folder-tree .nav-item", has_text="Trips").first.click()
    expect(page.locator("#view-title")).to_have_text("Trips")
    expect(page.locator(".chip", has_text="Japan 2025")).to_be_visible()
    page.locator(".chip", has_text="Japan 2025").click()
    page.locator(".chip", has_text="Kyoto").click()
    expect(page.locator("#view-title")).to_have_text("Kyoto")
    expect(page.locator(".skeleton-grid")).to_have_count(0, timeout=10000)
    s.step(f"nested folder Trips › Japan 2025 › Kyoto: {page.locator(PHOTO_TILE).count()} tiles")
    s.shot("05-folder")
    page.go_back()
    expect(page.locator("#view-title")).to_have_text("Japan 2025")
    s.step("browser Back returns to the parent folder")
    page.goto(page.url.split("#")[0] + "#/all")
    expect(page.locator("#view-title")).to_have_text("All media")
    # Filters and search.
    page.locator(".chip[data-type='videos']").click()
    page.wait_for_timeout(400)
    videos = page.locator(PHOTO_TILE).count()
    s.step(f"videos filter: {videos} tiles")
    assert 0 < videos < 200, videos
    page.locator(".chip[data-type='live']").click()
    page.wait_for_timeout(300)
    assert page.locator(".tile .live").count() >= 1, "live photos missing"
    page.locator(".chip[data-type='all']").click()
    if not page.locator("#search").is_visible():
        page.click("#search-toggle")
    page.fill("#search", "<img")
    page.wait_for_timeout(400)
    tiles = page.locator(PHOTO_TILE)
    assert tiles.count() == 1, f"markup-named file search returned {tiles.count()}"
    assert page.locator("img[src='x']").count() == 0, "filename markup was rendered as HTML"
    s.step("file named '<img src=x onerror=alert(1)>.jpg' renders as inert text")
    clear_search(page)


def viewer(s, mobile):
    page = s.page
    page.locator(".chip[data-type='photos']").click()
    page.wait_for_timeout(300)
    tile = page.locator(PHOTO_TILE).nth(2)
    if mobile:
        # Real touch events exercise WebKit's synthetic hover and the otherwise
        # invisible selection hit target in the top-left corner of a tile.
        tile.tap()
        expect(page.locator(".viewer")).to_be_visible()
        expect(tile.locator(".tick")).to_have_css("opacity", "0")
        page.locator(".viewer button[aria-label='Close viewer']").tap()
        expect(page.locator(".viewer")).to_have_count(0)
        page.locator("#select-btn").tap()
        tile.tap()
        expect(page.locator("#sel-count")).to_have_text("1 selected")
        assert page.locator("#selbar").evaluate("e => e.scrollWidth <= e.clientWidth")
        page.locator("#sel-cancel").tap()
        tile.tap(position={"x": 19, "y": 19})
    else:
        tile.hover()
        tile.locator(".tick").click()
        expect(page.locator("#sel-count")).to_have_text("1 selected")
        page.click("#sel-cancel")
        tile.click()
    expect(page.locator(".viewer")).to_be_visible()
    expect(page.locator(".viewer .slide[data-active='true'] img.full.loaded")).to_be_visible(timeout=15000)
    title = page.locator(".viewer .vbar .title b").inner_text()
    s.step(f"viewer opened on '{title}'")
    page.wait_for_timeout(400)
    s.shot("06-viewer")
    # The next photo is decoded ahead of time. Moving to it must keep that image,
    # not rebuild it from the blurred preview (a visible blurry flash).
    page.wait_for_function("""() => {
        const next = [...document.querySelectorAll('.viewer .slide')].find((n) => n.dataset.active === 'false' && /translateX\\([1-9]/.test(n.style.transform));
        const img = next && next.querySelector('img.full.loaded');
        if (img) img.dataset.e2eKept = '1';
        return Boolean(img);
    }""", timeout=15000)
    if mobile:
        box = page.locator(".viewer .stage").bounding_box()
        y = box["y"] + box["height"] / 2
        expect(page.locator(".viewer.idle")).to_have_count(1, timeout=5000)
        page.touchscreen.tap(box["x"] + box["width"] / 2, y)
        page.wait_for_timeout(500)
        expect(page.locator(".viewer.idle")).to_have_count(0)
        s.step("one tap opens a photo anywhere on its tile, selection is explicit, tap restores controls")
        page.mouse.move(box["x"] + box["width"] * 0.8, y)
        page.mouse.down()
        page.mouse.move(box["x"] + box["width"] * 0.2, y, steps=8)
        page.mouse.up()
    else:
        page.keyboard.press("ArrowRight")
    page.wait_for_timeout(600)
    title2 = page.locator(".viewer .vbar .title b").inner_text()
    assert title2 != title, "next item did not open"
    kept = page.evaluate("""() => { const i = document.querySelector('.viewer .slide[data-active="true"] img.full'); return Boolean(i && i.dataset.e2eKept && i.classList.contains('loaded')); }""")
    assert kept, "the next photo was rebuilt from the blurred preview instead of keeping its decoded image"
    s.step(f"next item via {'swipe' if mobile else 'arrow key'}: '{title2}', shown at once from the decoded image")
    star = page.locator(".viewer .vbar button[aria-label='Favorite']")
    before = star.get_attribute("aria-pressed")
    star.click()
    expect(star).not_to_have_attribute("aria-pressed", before, timeout=5000)
    star.click()
    expect(star).to_have_attribute("aria-pressed", before, timeout=5000)
    s.step("favorite toggled on and off from the viewer")
    page.locator(".viewer button[aria-label='Details']").click()
    expect(page.locator(".viewer .info")).to_be_visible()
    s.shot("07-viewer-details")
    page.locator(".viewer button[aria-label='Close details']").click()
    if not mobile:
        page.keyboard.press("+")
        page.wait_for_timeout(300)
        zoom = page.locator(".viewer .zoom-pill output").inner_text()
        assert zoom != "100%", zoom
        s.step(f"zoomed to {zoom}")
        page.keyboard.press("0")
    page.locator(".viewer button[aria-label='Close viewer']").click()
    expect(page.locator(".viewer")).to_have_count(0)
    # Video playback in the gallery's own player.
    page.locator(".chip[data-type='videos']").click()
    page.wait_for_timeout(300)
    page.locator(PHOTO_TILE).first.click()
    page.wait_for_function("""() => {
        const v = document.querySelector('.viewer .slide[data-active="true"] .player video');
        const failed = [...document.querySelectorAll('.viewer .slide[data-active="true"] .state')].some((n) => /can.t play/.test(n.textContent));
        return (v && v.readyState >= 2) || failed;
    }""", timeout=30000)
    vid = ".viewer .slide[data-active='true'] .player video"
    if page.locator(vid).count() == 0:
        s.step("video: this browser build cannot decode H.264; the player shows a clear message instead")
    else:
        page.wait_for_function("""() => { const v = document.querySelector('.viewer .slide[data-active="true"] .player video'); return v && v.currentTime > 0.3; }""", timeout=10000)
        s.step("player: video decoded and playing")
        page.keyboard.press("k")
        page.wait_for_timeout(200)
        assert page.evaluate("""() => document.querySelector('.viewer .slide[data-active="true"] .player video').paused"""), "K did not pause"
        expect(page.locator(".viewer .player-big")).to_be_visible()
        track = page.locator(".viewer .player-track").bounding_box()
        page.mouse.click(track["x"] + track["width"] * 0.5, track["y"] + track["height"] / 2)
        info = page.evaluate("""() => { const v = document.querySelector('.viewer .slide[data-active="true"] .player video'); return { t: v.currentTime, d: v.duration }; }""")
        assert abs(info["t"] - info["d"] / 2) < 0.6, f"seek bar click went to {info}"
        s.step(f"player: K pauses, the seek bar jumps to {info['t']:.1f}s of {info['d']:.1f}s")
        page.keyboard.press("m")
        expect(page.locator(".viewer .player-bar button[aria-label='Unmute']")).to_be_visible()
        page.keyboard.press("m")
        page.locator(".viewer .player-speed").click()
        page.locator(".menu button", has_text="1.5×").click()
        assert page.evaluate("""() => document.querySelector('.viewer .slide[data-active="true"] .player video').playbackRate""") == 1.5
        loop = page.locator(".viewer .player-bar button[aria-label='Loop']")
        loop.click()
        expect(loop).to_have_attribute("aria-pressed", "true")
        s.step("player: mute, 1.5× speed and loop controls work")
        page.mouse.move(400, 300)
        page.wait_for_timeout(300)
        s.shot("08-video")
        stage = page.locator(".viewer .stage").bounding_box()
        paused = lambda: page.evaluate("""() => document.querySelector('.viewer .slide[data-active="true"] .player video').paused""")
        before = paused()
        page.mouse.click(stage["x"] + stage["width"] * 0.25, stage["y"] + stage["height"] * 0.5)
        page.wait_for_timeout(350)
        assert paused() != before, "clicking the picture did not play/pause"
        title = page.locator(".viewer .vbar .title b").inner_text()
        page.keyboard.press("ArrowRight")
        page.wait_for_timeout(500)
        assert page.locator(".viewer .vbar .title b").inner_text() != title, "arrow key did not move past a video"
        s.step("player: clicking the picture plays/pauses; arrow keys still move to the next video")
    page.keyboard.press("Escape")
    expect(page.locator(".viewer")).to_have_count(0)
    page.locator(".chip[data-type='all']").click()


def search_for(page, text):
    if not page.locator("#search").is_visible():
        page.click("#search-toggle")
    page.fill("#search", text)
    page.wait_for_timeout(450)


def clear_search(page):
    page.fill("#search", "")
    page.keyboard.press("Escape")
    page.wait_for_timeout(300)


def live_photos(s):
    """Current-model Live Photos: still + motion clip, plays on open and on press-and-hold."""
    page = s.page
    search_for(page, "IMG_0050")
    tiles = page.locator(PHOTO_TILE)
    expect(tiles, "IMG_0050 must be one tile (the motion clip is hidden)").to_have_count(1, timeout=10000)
    expect(tiles.first.locator(".live")).to_be_visible()
    tiles.first.click()
    expect(page.locator(".viewer .slide[data-active='true'] img.full.loaded")).to_be_visible(timeout=15000)
    page.wait_for_function("""() => { const v = document.querySelector('.viewer .slide[data-active="true"] video.live-motion'); return v && (v.readyState >= 2 || v.error); }""", timeout=20000)
    if page.evaluate("""() => Boolean(document.querySelector('.viewer .slide[data-active="true"] video.live-motion').error)"""):
        expect(page.locator(".viewer .live-tag")).to_be_hidden()
        s.step("live photo: still shown; this browser build cannot decode the H.264 motion clip, so the LIVE control hides")
    else:
        expect(page.locator(".viewer .live-tag")).to_be_visible()
        title = page.locator(".viewer .vbar .title b").inner_text()
        # Plays once (muted) when opened, then returns to the still.
        page.wait_for_function("""() => !document.querySelector('.viewer .slide[data-active="true"] .media-box').classList.contains('live-playing')""", timeout=15000)
        s.step("live photo: motion played once on open and returned to the still")
        box = page.locator(".viewer .stage").bounding_box()
        page.mouse.move(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
        page.mouse.down()
        # After the hold delay the clip seeks back to 0 and starts with sound. The
        # first unmuted start can take most of a second in headless Edge, so wait
        # (up to 3 s) for this playback to advance instead of sampling at a fixed
        # moment. Before the hold the clip rests at its end, so require the
        # playing state too, not just currentTime.
        try:
            page.wait_for_function("""() => { const b = document.querySelector('.viewer .slide[data-active="true"] .media-box'); const v = b && b.querySelector('video.live-motion'); return v && b.classList.contains('live-playing') && !v.paused && v.currentTime > 0.1; }""", timeout=3000)
        except PlaywrightError:
            pass  # reported by the assertion below
        playing = page.evaluate("""() => { const b = document.querySelector('.viewer .slide[data-active="true"] .media-box'); const v = b.querySelector('video.live-motion'); return { playing: b.classList.contains('live-playing'), muted: v.muted, t: v.currentTime }; }""")
        s.shot("08b-live-hold")
        page.mouse.up()
        page.wait_for_timeout(300)
        assert playing["playing"] and playing["t"] > 0.1, f"press-and-hold did not play the motion: {playing}"
        assert not page.locator(".viewer .slide[data-active='true'] .media-box.live-playing").count(), "motion kept playing after release"
        assert page.locator(".viewer .vbar .title b").inner_text() == title, "press-and-hold navigated away"
        s.step(f"live photo: press-and-hold plays the motion{' with sound' if not playing['muted'] else ' (muted: autoplay policy)'}, release returns to the still")
        # The hold may outlast the 2.8 s idle timer, which hides the controls; a mouse move wakes them, as it would for a person.
        page.mouse.move(box["x"] + 40, box["y"] + 40)
        page.locator(".viewer .live-tag").click()
        expect(page.locator(".viewer .slide[data-active='true'] .media-box.live-playing")).to_have_count(1, timeout=3000)
        s.step("live photo: the LIVE badge replays the motion")
    page.keyboard.press("Escape")
    expect(page.locator(".viewer")).to_have_count(0)
    # HEIC still (the iPhone default): full quality in Safari, preview frame elsewhere.
    search_for(page, "IMG_0051")
    page.locator(PHOTO_TILE).first.click()
    expect(page.locator(".viewer .slide[data-active='true'] img.full.loaded")).to_be_visible(timeout=15000)
    note = page.locator(".viewer .viewer-note").count()
    s.step("HEIC live photo: " + ("shown as its preview frame with a note (no HEIC decoder in this browser)" if note else "displayed at full quality"))
    page.wait_for_timeout(700)
    s.shot("08c-live-heic")
    page.keyboard.press("Escape")
    expect(page.locator(".viewer")).to_have_count(0)
    clear_search(page)


def live_upload_pair(out):
    """IMG_x.JPG + IMG_x.MOV as an iPhone exports a Live Photo, or None without ffmpeg."""
    import shutil
    import subprocess
    ffmpeg = next((c for c in (shutil.which("ffmpeg"), r"C:\ffmpeg\bin\ffmpeg.exe") if c and os.path.isfile(c)), None)
    if not ffmpeg:
        return None
    mov = os.path.join(out, "E2E_LIVE.MOV")
    jpg = os.path.join(out, "E2E_LIVE.JPG")
    subprocess.run([ffmpeg, "-y", "-loglevel", "error", "-f", "lavfi", "-i", "testsrc2=duration=1.5:size=320x240:rate=30",
                    "-f", "lavfi", "-i", "sine=frequency=440:duration=1.5", "-pix_fmt", "yuv420p", "-c:v", "libx264",
                    "-preset", "ultrafast", "-c:a", "aac", "-shortest", "-movflags", "+faststart", mov], check=True)
    subprocess.run([ffmpeg, "-y", "-loglevel", "error", "-ss", "0.7", "-i", mov, "-frames:v", "1", "-q:v", "3", jpg], check=True)
    return jpg, mov


def portrait_video(out):
    """A short 9:16 H.264 MP4, or None without ffmpeg."""
    ffmpeg = next((c for c in (shutil.which("ffmpeg"), r"C:\ffmpeg\bin\ffmpeg.exe") if c and os.path.isfile(c)), None)
    if not ffmpeg:
        return None
    path = os.path.join(out, "e2e-portrait.mp4")
    subprocess.run([ffmpeg, "-y", "-loglevel", "error", "-f", "lavfi", "-i", "testsrc2=duration=2:size=360x640:rate=30",
                    "-pix_fmt", "yuv420p", "-c:v", "libx264", "-preset", "ultrafast", "-movflags", "+faststart", path], check=True)
    return path


PART_SIZE = 16 * 1024 * 1024
PLAYING = """() => { const v = document.querySelector('.viewer .slide[data-active="true"] .player video'); return Boolean(v && v.readyState >= 2 && v.currentTime > 0.3); }"""


def big_video(out):
    """A real H.264 MP4 over 64 MB, so it is stored as 16 MB parts; None without ffmpeg."""
    ffmpeg = next((c for c in (shutil.which("ffmpeg"), r"C:\ffmpeg\bin\ffmpeg.exe") if c and os.path.isfile(c)), None)
    if not ffmpeg:
        return None
    path = os.path.join(out, "e2e-big.mp4")
    subprocess.run([ffmpeg, "-y", "-loglevel", "error", "-f", "lavfi", "-i", "testsrc2=size=1280x720:rate=30", "-t", "24",
                    "-pix_fmt", "yuv420p", "-c:v", "libx264", "-preset", "ultrafast", "-b:v", "26M", "-minrate", "26M",
                    "-maxrate", "26M", "-bufsize", "26M", "-x264-params", "nal-hrd=cbr", "-movflags", "+faststart", path], check=True)
    target = 70 * 1024 * 1024
    size = os.path.getsize(path)
    if size < target:   # a top-level 'free' box, which players skip
        with open(path, "ab") as handle:
            handle.write((target - size).to_bytes(4, "big") + b"free" + bytes(target - size - 8))
    return path


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def part_files(page):
    inventory = page.evaluate("() => fetch('/api/vault/inventory').then((r) => r.json())")
    return [f for f in inventory["files"] if re.fullmatch(r"enc_[0-9a-f]{32}\.p[0-9]{5}\.enc", f["id"])]


def play_large_video(s, digest, label):
    """Open the first 'e2e-big' result, play it, seek into its last parts and (when downloads are on) check its bytes."""
    page = s.page
    search_for(page, "e2e-big")
    page.locator(PHOTO_TILE).first.click()
    page.wait_for_function(PLAYING, timeout=180000)
    info = page.evaluate("""async () => {
        const v = document.querySelector('.viewer .slide[data-active="true"] .player video');
        const seeked = new Promise((resolve) => v.addEventListener('seeked', resolve, { once: true }));
        v.currentTime = v.duration * 0.85;
        await seeked;
        return { t: v.currentTime, d: v.duration };
    }""")
    assert info["d"] > 20 and abs(info["t"] - info["d"] * 0.85) < 1.0, f"seek into the last parts failed: {info}"
    page.wait_for_function(PLAYING, timeout=15000)
    note = f"played and seeked to {info['t']:.1f}s of {info['d']:.1f}s"
    if page.evaluate("() => fetch('/api/session').then((r) => r.json()).then((x) => x.allow_downloads)"):
        with page.expect_download(timeout=180000) as download:
            page.locator(".viewer button[aria-label='Download original']").click()
        assert sha256_file(download.value.path()) == digest, "the downloaded original differs from the uploaded file"
        note += "; the downloaded original is byte-identical (SHA-256)"
    s.step(f"{label}: {note}")
    page.keyboard.press("Escape")
    expect(page.locator(".viewer")).to_have_count(0)
    clear_search(page)


def allow_large_files(s):
    """Settings › Security › Allow large files (the one-way key envelope upgrade), unless it is already on."""
    page = s.page
    if page.evaluate("() => fetch('/api/session').then((r) => r.json()).then((x) => x.large_files)"):
        s.step("large files already allowed in this vault")
        return
    open_settings(page)
    settings_dialog = page.locator("dialog[open]").first
    settings_dialog.locator(".nav-item", has_text="Security").click()
    settings_dialog.locator("button", has_text="Allow large files").click()
    upgrade = page.locator("dialog[open]").last
    upgrade.locator(".dlg-foot button", has_text="Allow large files").click()
    expect(upgrade.locator(".hint", has_text="current backup")).to_be_visible()   # refuses without the backup check
    upgrade.locator("input[type=checkbox]").check()
    upgrade.locator("input[type=password]").fill(s.password.decode("utf-8"))
    s.shot("17-allow-large-files")
    upgrade.locator(".dlg-foot button", has_text="Allow large files").click()
    expect(page.locator(".toast", has_text="Large files are on")).to_be_visible(timeout=60000)
    expect(settings_dialog.locator(".badge", has_text="On")).to_be_visible()
    page.keyboard.press("Escape")
    expect(page.locator("dialog[open]")).to_have_count(0)
    if page.evaluate("document.body.classList.contains('drawer-open')"):
        page.keyboard.press("Escape")   # the phone layout opened the drawer to reach Settings
    session = page.evaluate("() => fetch('/api/session').then((r) => r.json())")
    assert session["large_files"] and session["envelope_version"] == 2, session
    s.step("allowed large files: key envelope is now version 2, so releases before 0.3.5 cannot open this vault")


def large_files_phone(s):
    """On the phone layout: upload one large video as parts, open it (decrypted part by part) and delete it."""
    page = s.page
    big = big_video(s.out)
    if not big:
        s.step("large files: skipped (no ffmpeg to make a test video)")
        return
    phone = os.path.join(s.out, "e2e-big-phone.mp4")
    shutil.copyfile(big, phone)
    parts = -(-os.path.getsize(phone) // PART_SIZE)
    allow_large_files(s)
    before = len(part_files(page))
    expect(page.locator(".uploads")).to_have_count(0, timeout=10000)
    page.set_input_files("#file-input", phone)
    expect(page.locator(".uploads li.done")).to_have_count(1, timeout=300000)
    assert len(part_files(page)) == before + parts
    s.step(f"phone: uploaded a {os.path.getsize(phone) / 2**20:.0f} MB video as {parts} encrypted parts")
    expect(page.locator(".uploads")).to_have_count(0, timeout=10000)
    search_for(page, "e2e-big-phone")
    page.locator(PHOTO_TILE).first.click()
    # The player appears only once every part is decrypted; this WebKit build may then lack an H.264 decoder.
    page.wait_for_function("""() => {
        const v = document.querySelector('.viewer .slide[data-active="true"] .player video');
        const failed = [...document.querySelectorAll('.viewer .slide[data-active="true"] .state')].some((n) => /can.t play/.test(n.textContent));
        return (v && v.readyState >= 2) || failed;
    }""", timeout=180000)
    plays = page.locator(".viewer .slide[data-active='true'] .player video").count() > 0
    s.step("phone: large video decrypted part by part " + ("and playing" if plays else "(this WebKit build cannot decode H.264; the player says so)"))
    page.locator(".viewer button[aria-label='Delete']").click()
    page.locator("dialog[open]").last.locator(".dlg-foot button", has_text="Delete").click()
    expect(page.locator(".viewer")).to_have_count(0, timeout=30000)
    clear_search(page)
    assert len(part_files(page)) == before, "deleting the large video left part files behind"
    s.step("phone: deleted the large video, its parts went with it")


def large_files(s):
    """Allow large files, upload two copies of a ~75 MB video as parts, then play, scan, rotate and delete them."""
    page = s.page
    big = big_video(s.out)
    if not big:
        s.step("large files: skipped (no ffmpeg to make a test video)")
        return
    copy = os.path.join(s.out, "e2e-big-2.mp4")
    shutil.copyfile(big, copy)
    digest, size = sha256_file(big), os.path.getsize(big)
    parts = -(-size // PART_SIZE)
    password = s.password.decode("utf-8")
    allow_large_files(s)

    expect(page.locator(".uploads")).to_have_count(0, timeout=10000)
    page.set_input_files("#file-input", [big, copy])
    expect(page.locator(".uploads li")).to_have_count(2)
    expect(page.locator(".uploads li.done")).to_have_count(2, timeout=300000)
    found = part_files(page)
    assert len(found) == 2 * parts, f"expected {2 * parts} part files, found {len(found)}"
    assert all(f["format"] == 3 and f["size"] <= PART_SIZE + 29 for f in found), found
    s.step(f"uploaded two {size / 2**20:.0f} MB videos at once: {len(found)} encrypted parts of at most 16 MB each")

    play_large_video(s, digest, "large video")
    s.shot("18-large-video")

    open_settings(page)
    dialog = page.locator("dialog[open]")
    dialog.locator(".nav-item", has_text="Maintenance").click()
    dialog.locator("button", has_text="Run integrity scan").click()
    expect(dialog.locator(".badge", has_text="Healthy")).to_be_visible(timeout=60000)
    dialog.locator("button", has_text="Find duplicates").click()
    expect(dialog.locator(".dup-item[title='e2e-big-2.mp4']")).to_be_visible(timeout=300000)
    s.step("integrity scan healthy with parts; duplicates scan matched the two large copies")
    key_card = dialog.locator(".card", has_text="Rotate data key")
    key_card.locator("input[type=password]").fill(password)
    key_card.locator("button", has_text="Rotate data key").click()
    page.locator("dialog[open]").last.locator(".dlg-foot button", has_text="Rotate key").click()
    expect(page.locator(".toast", has_text="re-encrypted under a new key")).to_be_visible(timeout=600000)
    page.keyboard.press("Escape")
    expect(page.locator("dialog[open]")).to_have_count(0)
    session = page.evaluate("() => fetch('/api/session').then((r) => r.json())")
    assert session["envelope_version"] == 2, session
    assert len(part_files(page)) == 2 * parts
    s.step("rotated the data key: every part re-encrypted, envelope still version 2")
    play_large_video(s, digest, "large video after key rotation")

    search_for(page, "e2e-big")
    page.locator(PHOTO_TILE).first.click()
    for _ in range(2):
        expect(page.locator(".viewer .vbar .title b")).to_have_text(re.compile(r"e2e-big"), timeout=15000)
        title = page.locator(".viewer .vbar .title b").inner_text()
        page.locator(".viewer button[aria-label='Delete']").click()
        page.locator("dialog[open]").last.locator(".dlg-foot button", has_text="Delete").click()
        # The viewer moves on to the other copy, or closes after the last one.
        page.wait_for_function("(t) => { const b = document.querySelector('.viewer .vbar .title b'); return !b || b.textContent !== t; }",
                               arg=title, timeout=30000)
    expect(page.locator(".viewer")).to_have_count(0, timeout=10000)
    clear_search(page)
    assert not part_files(page), "deleting the large videos left part files behind"
    s.step("deleted both large videos: no part files left")


def photo_detail(s):
    """Check actual screen pixels after zooming, not just the zoom readout."""
    from PIL import Image, ImageDraw
    page = s.page
    path = os.path.join(s.out, "e2e-detail.png")
    photo = Image.new("L", (3024, 4032), 128)
    draw = ImageDraw.Draw(photo)
    for x in range(1100, 1900):
        draw.line((x, 1600, x, 2400), fill=255 if x % 4 < 2 else 0)
    photo.save(path)
    expect(page.locator(".uploads")).to_have_count(0, timeout=10000)
    page.set_input_files("#file-input", path)
    expect(page.locator(".uploads li.done")).to_have_count(1, timeout=30000)
    search_for(page, "e2e-detail")
    page.locator(PHOTO_TILE).first.click()
    img = page.locator(".viewer .slide[data-active='true'] img.full.loaded")
    expect(img).to_be_visible(timeout=15000)
    fit = img.bounding_box()
    cx, cy = fit["x"] + fit["width"] / 2, fit["y"] + fit["height"] / 2
    page.mouse.dblclick(cx, cy)
    page.wait_for_timeout(350)
    dpr = page.evaluate("devicePixelRatio")
    zoomed = img.bounding_box()
    assert abs(zoomed["width"] * dpr - photo.width) < 1, "expected native zoom"
    page.mouse.down()
    page.mouse.move(cx + 31, cy, steps=4)
    page.mouse.up()
    page.wait_for_timeout(350)
    box = img.bounding_box()
    assert abs(box["x"] - zoomed["x"] - 31) < 1, "photo did not pan with the pointer"
    with Image.open(s.shot("11d-detail")) as shot:
        x, y = round(cx * dpr), round(cy * dpr)
        strip = shot.crop((x, y, x + 100, y + 1)).convert("L")
        start = x - round(box["x"] * dpr)
        expected = photo.crop((start, 2016, start + 100, 2017))
        error = sum(abs(a - b) for a, b in zip(strip.tobytes(), expected.tobytes())) / strip.width
        assert error < 5, f"lost fine detail at native zoom (mean pixel error {error:.1f})"
    page.keyboard.press("0")
    page.wait_for_timeout(350)
    assert abs(img.bounding_box()["width"] - fit["width"]) < 1
    page.keyboard.press("Escape")
    expect(page.locator(".viewer")).to_have_count(0)
    clear_search(page)
    s.step(f"native zoom and pan preserved fine lines (mean pixel error {error:.1f}/255), reset to fit")


def selection_and_mutations(s, base):
    page = s.page
    page.click("#select-btn")
    tiles = page.locator(PHOTO_TILE)
    for i in (0, 1, 2):
        tiles.nth(i).click()
    expect(page.locator("#sel-count")).to_have_text("3 selected")
    s.shot("09-selection")
    page.click("#sel-move")
    dialog = page.locator("dialog[open]")
    expect(dialog).to_be_visible()
    dialog.locator(".folder-picker button", has_text="Family").first.click()
    s.shot("10-move-dialog")
    dialog.locator("button", has_text="Move here").click()
    expect(page.locator(".toast.success")).to_be_visible()
    s.step("moved 3 items to Family")
    # Upload a new photo through the real file input.
    path = os.path.join(s.out, "e2e-upload.jpg")
    with open(path, "wb") as handle:
        handle.write(synthetic_jpeg())
    before = int(re.sub(r"\D", "", page.locator(".count[data-count='__ALL__']").inner_text()) or 0)
    page.set_input_files("#file-input", path)
    expect(page.locator(".uploads")).to_be_visible()
    expect(page.locator(".uploads li.done")).to_have_count(1, timeout=30000)
    s.shot("11-upload")
    expect(page.locator(".count[data-count='__ALL__']")).not_to_have_text(str(before), timeout=10000)
    s.step("uploaded and encrypted a new photo")
    # Several at once: uploads run two at a time and finish within moments of
    # each other, so their index commits are batched. Every row must finish.
    expect(page.locator(".uploads")).to_have_count(0, timeout=10000)
    before = int(re.sub(r"\D", "", page.locator(".count[data-count='__ALL__']").inner_text()) or 0)
    batch = []
    for i, color in enumerate([(200, 60, 60), (60, 160, 90), (120, 80, 200), (220, 150, 40)]):
        batch.append(os.path.join(s.out, f"e2e-batch-{i}.jpg"))
        with open(batch[-1], "wb") as handle:
            handle.write(synthetic_jpeg(color))
    batch.append(os.path.join(s.out, "e2e-tall.jpg"))
    with open(batch[-1], "wb") as handle:
        handle.write(synthetic_jpeg((40, 40, 60), size=(600, 1800)))
    page.set_input_files("#file-input", batch)
    expect(page.locator(".uploads li")).to_have_count(len(batch))
    expect(page.locator(".uploads li.done")).to_have_count(len(batch), timeout=30000)
    expect(page.locator(".uploads header b")).to_have_text(f"{len(batch)} uploads complete")
    expected = r"[^\d]?".join(str(before + len(batch)))   # the count is shown with digit grouping (1,555)
    expect(page.locator(".count[data-count='__ALL__']")).to_have_text(re.compile(rf"^\s*{expected}\s*$"), timeout=10000)
    s.step(f"uploaded {len(batch)} photos at once: every row finished")
    # A tall photo fits the screen in the viewer instead of overflowing it.
    search_for(page, "e2e-tall")
    page.locator(PHOTO_TILE).first.click()
    expect(page.locator(".viewer .slide[data-active='true'] img.full.loaded")).to_be_visible(timeout=15000)
    page.wait_for_timeout(400)
    fit = page.evaluate("""() => {
        const s = document.querySelector('.viewer .slide[data-active="true"]').getBoundingClientRect();
        const i = document.querySelector('.viewer .slide[data-active="true"] img.full').getBoundingClientRect();
        return { slide: [s.top, s.bottom, s.height], img: [i.top, i.bottom, i.height] };
    }""")
    s.shot("11b-tall-photo")
    (s_top, s_bottom, s_height), (i_top, i_bottom, i_height) = fit["slide"], fit["img"]
    assert i_top >= s_top - 1 and i_bottom <= s_bottom + 1 and i_height >= s_height - 2, f"tall photo does not fit the viewer: {fit}"
    s.step(f"tall photo fits the viewer ({i_height:.0f}px of {s_height:.0f}px)")
    page.keyboard.press("Escape")
    expect(page.locator(".viewer")).to_have_count(0)
    clear_search(page)
    portrait = portrait_video(s.out)
    if portrait:
        # A portrait video fits the screen too (the player is its own grid).
        expect(page.locator(".uploads")).to_have_count(0, timeout=10000)
        page.set_input_files("#file-input", portrait)
        expect(page.locator(".uploads li.done")).to_have_count(1, timeout=30000)
        search_for(page, "e2e-portrait")
        page.locator(PHOTO_TILE).first.click()
        page.wait_for_function("""() => {
            const v = document.querySelector('.viewer .slide[data-active="true"] .player video');
            const failed = [...document.querySelectorAll('.viewer .slide[data-active="true"] .state')].some((n) => /can.t play/.test(n.textContent));
            return (v && v.readyState >= 1 && v.videoHeight > 0) || failed;
        }""", timeout=30000)
    if portrait and page.locator(".viewer .slide[data-active='true'] .player video").count() == 0:
        s.step("portrait video: this browser build cannot decode H.264, so its fit is checked in the other browser")
        page.keyboard.press("Escape")
        expect(page.locator(".viewer")).to_have_count(0)
        clear_search(page)
    elif portrait:
        page.wait_for_timeout(300)
        fit = page.evaluate("""() => {
            const s = document.querySelector('.viewer .slide[data-active="true"]').getBoundingClientRect();
            const v = document.querySelector('.viewer .slide[data-active="true"] .player video');
            const r = v.getBoundingClientRect();
            // The picture inside the element (object-fit: contain letterboxes it).
            const scale = Math.min(r.width / v.videoWidth, r.height / v.videoHeight);
            return { slide: [s.top, s.bottom, s.height, s.width], video: [r.top, r.bottom, r.height],
                     picture: [v.videoWidth * scale, v.videoHeight * scale] };
        }""")
        s.shot("11c-portrait-video")
        (s_top, s_bottom, s_height, s_width), (v_top, v_bottom, _), (p_width, p_height) = fit["slide"], fit["video"], fit["picture"]
        assert v_top >= s_top - 1 and v_bottom <= s_bottom + 1, f"portrait video overflows the viewer: {fit}"
        assert p_height >= s_height - 2 or p_width >= s_width - 2, f"portrait video is shrunk instead of filling the viewer: {fit}"
        s.step(f"portrait video fits the viewer ({p_width:.0f}x{p_height:.0f} in {s_width:.0f}x{s_height:.0f})")
        page.keyboard.press("Escape")
        expect(page.locator(".viewer")).to_have_count(0)
        clear_search(page)
    pair = live_upload_pair(s.out)
    if pair:
        expect(page.locator(".uploads")).to_have_count(0, timeout=10000)
        search_for(page, "E2E_LIVE")
        existing = page.locator(PHOTO_TILE).count()   # earlier browsers in a --browser both run share the vault
        clear_search(page)
        page.set_input_files("#file-input", list(pair))
        expect(page.locator(".uploads li")).to_have_count(1)
        expect(page.locator(".uploads li .live-chip")).to_have_count(1)
        expect(page.locator(".uploads li.done")).to_have_count(1, timeout=30000)
        search_for(page, "E2E_LIVE")
        tiles = page.locator(PHOTO_TILE)
        assert tiles.count() == existing + 1, f"live upload added {tiles.count() - existing} tiles"
        expect(tiles.locator(".live")).to_have_count(existing + 1)
        clear_search(page)
        s.step("uploaded E2E_LIVE.JPG + E2E_LIVE.MOV together: paired into one Live Photo")
    # Folder lifecycle.
    open_drawer(page)
    page.click("#new-folder-btn")
    dialog = page.locator("dialog[open]")
    dialog.locator("input.input").first.fill("E2E Album")
    dialog.locator("button", has_text="Create").click()
    expect(page.locator("#view-title")).to_have_text("E2E Album")
    s.step("created folder 'E2E Album'")
    open_drawer(page)
    row = page.locator(".tree-row", has_text="E2E Album")
    row.hover()
    row.locator(".row-menu").click()
    page.locator(".menu button", has_text="Rename").click()
    dialog = page.locator("dialog[open]")
    dialog.locator("input.input").fill("E2E Album Renamed")
    dialog.locator("button", has_text="Rename").click()
    expect(page.locator("#view-title")).to_have_text("E2E Album Renamed")
    open_drawer(page)
    row = page.locator(".tree-row", has_text="E2E Album Renamed")
    row.hover()
    row.locator(".row-menu").click()
    page.locator(".menu button", has_text="Delete folder").click()
    dialog = page.locator("dialog[open]")
    s.shot("12-delete-folder")
    dialog.locator("button", has_text="Delete folder").click()
    expect(page.locator("#view-title")).to_have_text("All media")
    s.step("renamed and deleted the folder (items kept)")


def open_drawer(page):
    """On phone layouts the sidebar is a drawer; open it unless it already is."""
    if page.evaluate("innerWidth <= 760") and not page.evaluate("document.body.classList.contains('drawer-open')"):
        page.click("#menu-btn")
        page.wait_for_timeout(350)


def open_settings(page):
    open_drawer(page)
    page.click("#settings-btn")


def settings(s, run_duplicates):
    page = s.page
    open_settings(page)
    dialog = page.locator("dialog[open]")
    expect(dialog.locator(".stat").first).to_be_visible(timeout=15000)
    row = lambda label: dialog.locator("dt", has_text=label).locator("xpath=following-sibling::dd[1]").locator(".badge")
    kex, identity = row("Key exchange"), row("Server identity")
    expect(kex).to_have_text(re.compile("Post-quantum hybrid|Classical"), timeout=10000)
    expect(identity).to_have_text(re.compile(r"Post-quantum \(ML-DSA-65\)|Classical"))
    s.shot("13-settings-overview")
    s.step(f"settings overview shows stats; key exchange '{kex.inner_text()}', server identity '{identity.inner_text()}'")
    dialog.locator(".nav-item", has_text="Maintenance").click()
    dialog.locator("button", has_text="Run integrity scan").click()
    expect(dialog.locator(".badge", has_text="Healthy")).to_be_visible(timeout=60000)
    s.step("integrity scan: healthy")
    if run_duplicates:
        dialog.locator("button", has_text="Find duplicates").click()
        expect(dialog.locator(".badge", has_text=re.compile("duplicates|group"))).to_be_visible(timeout=180000)
        s.step(f"duplicates scan: {dialog.locator('.badge').last.inner_text()}")
    s.shot("14-settings-maintenance")
    dialog.locator(".nav-item", has_text="Security").click()
    s.shot("15-settings-security")
    dialog.locator(".nav-item", has_text="Appearance").click()
    dialog.locator(".chip", has_text="Light").click()
    page.keyboard.press("Escape")
    expect(page.locator("dialog[open]")).to_have_count(0)
    page.wait_for_timeout(500)
    s.shot("16-gallery-light")
    open_settings(page)
    dialog = page.locator("dialog[open]")
    dialog.locator(".nav-item", has_text="Appearance").click()
    dialog.locator(".chip", has_text="Dark").click()
    page.keyboard.press("Escape")
    s.step("theme switched to light and back")


def lock(s):
    page = s.page
    open_drawer(page)
    page.click("#lock-btn")
    expect(page.locator("#lock-screen")).to_be_visible(timeout=15000)
    expect(page.locator("#login-notice")).to_be_visible(timeout=15000)
    assert page.locator(".tile").count() == 0, "gallery content survived the lock"
    s.step("locked; page reloaded, keys and decrypted media dropped")
    s.shot("17-locked")


def run(browser_name, base, password, out, mutations):
    results = {}
    with sync_playwright() as pw:
        if browser_name == "edge":
            browser = pw.chromium.launch(channel="msedge", headless=True)
            context = browser.new_context(viewport={"width": 1440, "height": 900}, device_scale_factor=1,
                                          ignore_https_errors=True, color_scheme="dark")
            mobile = False
        else:
            browser = pw.webkit.launch(headless=True)
            device = dict(pw.devices["iPhone 14 Pro"])
            device.pop("default_browser_type", None)
            context = browser.new_context(**device, ignore_https_errors=True, color_scheme="dark")
            mobile = True
        # Remote runs (e.g. through Cloudflare Access with a service token):
        # CRYPTHAVEN_E2E_HEADERS='{"CF-Access-Client-Id": "...", ...}'
        extra_headers = os.environ.get("CRYPTHAVEN_E2E_HEADERS")
        if extra_headers:
            context.set_extra_http_headers(json.loads(extra_headers))
        page = context.new_page()
        s = Session(page, browser_name, out, password)
        started = time.time()
        try:
            sign_in(s, base, password)
            browse(s)
            viewer(s, mobile)
            live_photos(s)
            if mutations:
                selection_and_mutations(s, base)
                photo_detail(s)
                large_files_phone(s) if mobile else large_files(s)
            settings(s, run_duplicates=not mobile)
            lock(s)
            ok = not s.problems
        except (AssertionError, PlaywrightError) as exc:
            # Keep Playwright's call log: it names the element that blocked an action.
            detail = "\n      ".join(line[:240] for line in str(exc).splitlines()[:30])
            s.problems.append(f"FAILED: {type(exc).__name__}: {detail}")
            try:
                s.shot("zz-failure")
            except PlaywrightError:
                pass
            ok = False
        if not s.ciphertext_responses:
            s.problems.append("no ciphertext responses were observed")
            ok = False
        s.steps.append(f"zero-knowledge check: {s.requests} requests, {s.ciphertext_responses} ciphertext responses, "
                       "no password and no plaintext media on the wire")
        results = {"browser": browser_name, "ok": ok and not s.problems, "seconds": round(time.time() - started, 1),
                   "steps": s.steps, "problems": s.problems}
        context.close()
        browser.close()
    return results


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--browser", choices=["edge", "webkit", "both"], default="both")
    parser.add_argument("--skip-mutations", action="store_true")
    args = parser.parse_args()
    os.makedirs(args.out, exist_ok=True)
    report = []
    for name in (["edge", "webkit"] if args.browser == "both" else [args.browser]):
        print(f"== {name}", flush=True)
        report.append(run(name, args.base_url.rstrip("/"), args.password, args.out, not args.skip_mutations))
    with open(os.path.join(args.out, "e2e-report.json"), "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
    for entry in report:
        print(f"{entry['browser']}: {'PASS' if entry['ok'] else 'FAIL'} in {entry['seconds']}s")
        for problem in entry["problems"]:
            print(f"   ! {problem}")
    sys.exit(0 if all(entry["ok"] for entry in report) else 1)


if __name__ == "__main__":
    main()
