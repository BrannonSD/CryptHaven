"""Create a synthetic CryptHaven test vault (never touches a real vault).

The default "vault01" profile mirrors the shape of a long-lived production vault
(v3 index + key envelope, ~1,550 media objects with thumbnails for all but a
few, a recovery bundle) and adds the awkward cases a gallery must survive:
nested and Unicode folders, an empty folder placeholder, favourites, live
photos, HEIC, EXIF-rotated JPEGs, transparent PNG, animated GIF, WebP,
panoramas, videos and an optional very large video.

Everything is written through CryptHaven's own encryption functions, so the
result is byte-for-byte what the application itself would produce.

    python tools/make_test_vault.py --out <empty dir> [--profile vault01|small]
                                    [--format v3|v2|v1] [--large-video-mb 100]
"""
import argparse
import base64
import datetime
import io
import json
import os
import random
import secrets
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from PIL import Image, ImageDraw, ImageFont  # noqa: E402
import pillow_heif  # noqa: E402

import crypthaven_server as cs  # noqa: E402

pillow_heif.register_heif_opener()
DEFAULT_PASSWORD = "Synthetic-Test-Vault-Password-2026!"
FOLDERS = [
    "Camera Roll", "Camera Roll/2024", "Camera Roll/2025", "Trips/Japan 2025/Kyoto",
    "Trips/Japan 2025/Tokyo", "Trips/Iceland", "Family", "Screenshots",
    "Été 🌞 Summer", "Projects/A folder with a deliberately long name to test truncation in narrow sidebars",
]
EMPTY_FOLDER = "Albums/Empty album"


def ffmpeg_path():
    for candidate in (shutil.which("ffmpeg"), r"C:\ffmpeg\bin\ffmpeg.exe"):
        if candidate and os.path.isfile(candidate):
            return candidate
    return None


def make_video(seconds=2, size="320x240", rate=15, bitrate=None):
    ffmpeg = ffmpeg_path()
    if not ffmpeg:
        # Not a playable video, but exercises the byte/Range path.
        return b"\x00\x00\x00\x18ftypmp42" + secrets.token_bytes(4096)
    with tempfile.TemporaryDirectory() as temp:
        out = os.path.join(temp, "clip.mp4")
        command = [ffmpeg, "-y", "-loglevel", "error", "-f", "lavfi", "-i",
                   f"testsrc2=duration={seconds}:size={size}:rate={rate}",
                   "-pix_fmt", "yuv420p", "-c:v", "libx264", "-preset", "ultrafast",
                   "-movflags", "+faststart"]
        if bitrate:
            command += ["-b:v", bitrate, "-minrate", bitrate, "-maxrate", bitrate, "-bufsize", bitrate]
        subprocess.run(command + [out], check=True)
        with open(out, "rb") as handle:
            return handle.read()


def make_live_pair(source=None, seconds=2.5, size=(640, 480), still_format="JPEG"):
    """An iPhone-style Live Photo: a still plus a short clip with sound.

    The still is a frame from the middle of the clip, as on an iPhone. With a
    source image the clip is a slow push-in on it; otherwise a test pattern.
    """
    ffmpeg = ffmpeg_path()
    if not ffmpeg:
        return None
    width, height = size
    with tempfile.TemporaryDirectory() as temp:
        clip = os.path.join(temp, "motion.mov")
        audio = ["-f", "lavfi", "-i", f"sine=frequency=330:duration={seconds}"]
        if source is not None:
            src = os.path.join(temp, "source.png")
            source.convert("RGB").save(src)
            frames = int(seconds * 30)
            video = ["-loop", "1", "-i", src]
            vf = (f"scale={width * 2}:{height * 2}:force_original_aspect_ratio=increase,crop={width * 2}:{height * 2},"
                  f"zoompan=z='1+0.10*on/{frames}':x='iw/2-(iw/zoom/2)':y='ih/2-(ih/zoom/2)':d={frames}:s={width}x{height}:fps=30")
        else:
            video = ["-f", "lavfi", "-i", f"testsrc2=duration={seconds}:size={width}x{height}:rate=30"]
            vf = "null"
        subprocess.run([ffmpeg, "-y", "-loglevel", "error", *video, *audio, "-t", str(seconds), "-vf", vf,
                        "-pix_fmt", "yuv420p", "-c:v", "libx264", "-preset", "veryfast", "-crf", "26",
                        "-c:a", "aac", "-b:a", "96k", "-shortest", "-movflags", "+faststart", clip], check=True)
        frame = os.path.join(temp, "still.png")
        subprocess.run([ffmpeg, "-y", "-loglevel", "error", "-ss", str(seconds / 2), "-i", clip,
                        "-frames:v", "1", frame], check=True)
        with Image.open(frame) as image:
            buffer = io.BytesIO()
            image.convert("RGB").save(buffer, still_format, quality=88)
        with open(clip, "rb") as handle:
            return buffer.getvalue(), handle.read()


def label_font(size):
    try:
        return ImageFont.load_default(size=size)
    except TypeError:
        return ImageFont.load_default()


def make_photo(rng, index, width, height, fmt="JPEG", orientation=None, label=None):
    hue = rng.random()
    base = Image.linear_gradient("L").resize((width, height)).rotate(rng.choice([0, 90, 180, 270]), expand=False)
    colour_a = tuple(int(255 * c) for c in __import__("colorsys").hsv_to_rgb(hue, 0.65, 0.95))
    colour_b = tuple(int(255 * c) for c in __import__("colorsys").hsv_to_rgb((hue + 0.35) % 1, 0.75, 0.35))
    from PIL import ImageOps
    image = ImageOps.colorize(base, colour_b, colour_a).convert("RGB")
    draw = ImageDraw.Draw(image)
    for _ in range(6):
        x, y = rng.randrange(width), rng.randrange(height)
        r = rng.randrange(min(width, height) // 12, min(width, height) // 4)
        draw.ellipse((x - r, y - r, x + r, y + r), outline=(255, 255, 255), width=max(2, r // 12))
    text = label or f"#{index}"
    draw.text((width // 20, height // 20), text, fill=(255, 255, 255), font=label_font(max(18, height // 10)))
    if orientation:
        # Store the pixels rotated and tag the EXIF orientation, like a phone camera does.
        image = image.rotate(90 if orientation == 6 else -90, expand=True)
    buffer = io.BytesIO()
    if fmt == "JPEG":
        exif = Image.Exif()
        if orientation:
            exif[0x0112] = orientation
        image.save(buffer, "JPEG", quality=82, exif=exif.tobytes())
    elif fmt == "PNG-ALPHA":
        rgba = image.convert("RGBA")
        alpha = Image.new("L", rgba.size, 0)
        ImageDraw.Draw(alpha).ellipse((0, 0, rgba.size[0], rgba.size[1]), fill=255)
        rgba.putalpha(alpha)
        rgba.save(buffer, "PNG")
    elif fmt == "GIF":
        frames = [image.rotate(angle) for angle in (0, 8, 16, 24)]
        frames[0].save(buffer, "GIF", save_all=True, append_images=frames[1:], duration=200, loop=0)
    else:
        image.save(buffer, fmt, quality=80)
    return buffer.getvalue()


def make_thumbnail(data):
    from PIL import ImageOps
    with Image.open(io.BytesIO(data)) as image:
        image = ImageOps.exif_transpose(image)
        image.thumbnail((200, 200))
        if image.mode != "RGB":
            image = image.convert("RGB")
        buffer = io.BytesIO()
        image.save(buffer, "JPEG", quality=75)
        return buffer.getvalue()


def build_items(rng, profile, large_video_mb):
    """Yield (name, subfolder, bytes, is_video, is_live, thumb_bytes_or_None)."""
    start = datetime.datetime(2023, 1, 1, tzinfo=datetime.timezone.utc).timestamp()
    span = 3 * 365 * 24 * 3600
    count = 1547 if profile == "vault01" else 60
    small_video = make_video()
    special = [
        ("IMG_0001_rotated.JPG", "Camera Roll/2025", make_photo(rng, 1, 1200, 900, orientation=6, label="EXIF rotated 90°"), False, False),
        ("IMG_0002.HEIC", "Camera Roll/2025", None, False, False),
        ("transparent-logo.png", "Projects/A folder with a deliberately long name to test truncation in narrow sidebars", make_photo(rng, 3, 600, 600, fmt="PNG-ALPHA", label="PNG alpha"), False, False),
        ("animated.gif", "Screenshots", make_photo(rng, 4, 320, 240, fmt="GIF", label="GIF"), False, False),
        ("sticker.webp", "Screenshots", make_photo(rng, 5, 512, 512, fmt="WEBP", label="WebP"), False, False),
        ("Panorama wide.jpg", "Trips/Iceland", make_photo(rng, 6, 3000, 600, label="Panorama"), False, False),
        ("Tall portrait.jpg", "Trips/Iceland", make_photo(rng, 7, 600, 1800, label="Tall"), False, False),
        ("tiny.png", "Screenshots", make_photo(rng, 8, 24, 24, fmt="PNG", label=""), False, False),
        ("Café — naïve ünïcode 写真.jpg", "Été 🌞 Summer", make_photo(rng, 9, 900, 600, label="Unicode"), False, False),
        ("<img src=x onerror=alert(1)>.jpg", "Family", make_photo(rng, 10, 640, 480, label="markup-name"), False, False),
        ("VID_20250214_birthday.mp4", "Family", make_video(4, "640x360", 24), True, False),
        ("IMG_0042.MOV", "Camera Roll/2024", small_video, True, True),
        ("IMG_0043.MOV", "Camera Roll/2024", small_video, True, True),
    ]
    heif = Image.new("RGB", (1008, 756), (40, 90, 160))
    ImageDraw.Draw(heif).text((40, 40), "HEIC", fill=(255, 255, 255), font=label_font(96))
    heif_buffer = io.BytesIO()
    heif.save(heif_buffer, format="HEIF", quality=70)
    special[1] = (special[1][0], special[1][1], heif_buffer.getvalue(), False, False)
    live_pairs = []
    for stem, fmt in (("IMG_0050", "JPEG"), ("IMG_0051", "HEIF")):
        pair = make_live_pair(size=(640, 480), still_format=fmt)
        if pair:
            live_pairs.append((f"{stem}.{'HEIC' if fmt == 'HEIF' else 'JPG'}", "Camera Roll/2025", pair[0], f"{stem}.MOV", pair[1]))
    if large_video_mb:
        seconds = max(4, int(large_video_mb / 2))
        special.append(("Large drone flight 4K.mp4", "Trips/Iceland",
                        make_video(seconds, "1920x1080", 30, bitrate="16M"), True, False))

    regular = count - len(special)
    for index in range(regular):
        folder = rng.choice(FOLDERS + [""] * 3)
        kind = rng.random()
        if kind < 0.04:
            yield (f"VID_{20230000 + index}.mp4", folder, small_video, True, False, None, start + rng.random() * span)
            continue
        width, height = rng.choice([(800, 600), (600, 800), (960, 540), (720, 720)])
        name = (f"Screenshot {index:04d}.png" if folder == "Screenshots" else f"IMG_{index + 100:04d}.JPG")
        data = make_photo(rng, index + 100, width, height, fmt="PNG" if name.endswith(".png") else "JPEG")
        yield (name, folder, data, False, False, make_thumbnail(data), start + rng.random() * span)
    for name, folder, data, is_video, is_live in special:
        thumb = None if is_video else make_thumbnail(data)
        yield (name, folder, data, is_video, is_live, thumb, start + rng.random() * span)
    for name, folder, still, motion_name, motion in live_pairs:
        yield (name, folder, still, False, True, make_thumbnail(still), start + span, (motion_name, motion))


def showcase_items(rng):
    """README/demo profile: the repository's public sample photos plus tasteful variants."""
    from PIL import ImageEnhance, ImageOps
    root = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sample_media")
    folders = {"landscapes": "Travel/Landscapes", "architecture": "Travel/Cities", "nature": "Nature"}
    sources = []
    for sub, folder in folders.items():
        for name in sorted(os.listdir(os.path.join(root, sub))):
            if name.lower().endswith(".jpg"):
                with Image.open(os.path.join(root, sub, name)) as image:
                    sources.append((folder, os.path.splitext(name)[0], image.convert("RGB")))
    start = datetime.datetime(2025, 3, 1, tzinfo=datetime.timezone.utc).timestamp()
    index = 0
    for round_ in range(6):
        for folder, stem, image in sources:
            variant = image
            w, h = variant.size
            if round_:
                zoom = 0.55 + 0.4 * rng.random()
                cw, ch = int(w * zoom), int(h * zoom)
                x, y = rng.randrange(0, w - cw + 1), rng.randrange(0, h - ch + 1)
                variant = variant.crop((x, y, x + cw, y + ch))
                if rng.random() < 0.4:
                    variant = ImageOps.mirror(variant)
                variant = ImageEnhance.Color(variant).enhance(0.8 + 0.5 * rng.random())
                variant = ImageEnhance.Brightness(variant).enhance(0.9 + 0.2 * rng.random())
                if rng.random() < 0.25:
                    variant = variant.rotate(90, expand=True)
            variant.thumbnail((1600, 1600))
            buffer = io.BytesIO()
            variant.save(buffer, "JPEG", quality=88)
            data = buffer.getvalue()
            index += 1
            name = f"{stem.replace('_', ' ').title()} {index:02d}.jpg"
            yield (name, folder if round_ < 4 else "", data, False, False, make_thumbnail(data),
                   start + index * 86400 * 4 + rng.random() * 3600)
    city = next((image for folder, _stem, image in sources if folder == "Travel/Cities"), None)
    pan = make_live_pair(city, seconds=8, size=(1280, 720)) if city is not None else None
    clip = pan[1] if pan else make_video(4, "640x360", 24)
    yield ("City walk.MOV" if pan else "City walk.mp4", "Travel/Cities", clip, True, False, None, start + 30 * 86400)
    landscape = next((image for folder, _stem, image in sources if folder == "Travel/Landscapes"), None)
    if landscape is not None:
        w, h = landscape.size
        size = (1280, int(1280 * h / w) // 2 * 2) if w >= h else (int(960 * w / h) // 2 * 2, 960)
        pair = make_live_pair(landscape, seconds=2.5, size=size)
        if pair:
            yield ("IMG_3107.JPG", "", pair[0], False, True, make_thumbnail(pair[0]), start + 400 * 86400, ("IMG_3107.MOV", pair[1]))
    yield ("IMG_2041.MOV", "Nature", make_video(2, "480x640", 15), True, True, None, start + 60 * 86400)


def write_v3(out, password, profile, large_video_mb, seed):
    rng = random.Random(seed)
    cs.set_vault_folder(out)
    ok, message = cs.load_vault(password, allow_initialize=True)
    if not ok:
        raise SystemExit(f"initialization failed: {message}")
    index = []
    thumbless = 0
    items_source = showcase_items(rng) if profile == "showcase" else build_items(rng, profile, large_video_mb)
    for name, folder, data, is_video, is_live, thumb, mtime, *extra in items_source:
        enc_id = f"enc_{secrets.token_hex(16)}.enc"
        cs.atomic_write(cs.safe_vault_path(enc_id), cs.vault_encrypt(data, cs.ACTIVE_DEK, context=f"media:{enc_id}"))
        enc_thumb_id = None
        # Like the reference vault, leave a handful of photos without a stored thumbnail.
        if thumb is not None and not (profile == "vault01" and thumbless < 4 and rng.random() < 0.01):
            enc_thumb_id = f"enc_t_{secrets.token_hex(8)}.enc"
            cs.atomic_write(cs.safe_vault_path(enc_thumb_id),
                            cs.vault_encrypt(thumb, cs.ACTIVE_DEK, context=f"thumb:{enc_thumb_id}"))
        elif thumb is not None:
            thumbless += 1
        item = {
            "enc_id": enc_id, "name": name, "subfolder": folder,
            "rel_path": f"{folder}/{name}" if folder else name, "size": len(data),
            "is_video": is_video, "is_live_photo": is_live, "mtime": mtime,
            "starred": rng.random() < (0.18 if profile == "showcase" else 0.05), "enc_thumb_id": enc_thumb_id,
        }
        index.append(item)
        if extra:
            # Live Photo, current model: the still is the item; the clip is a
            # companion item under its own name, linked both ways (older
            # CryptHaven versions show it as an ordinary video).
            motion_name, motion = extra[0]
            motion_id = f"enc_{secrets.token_hex(16)}.enc"
            cs.atomic_write(cs.safe_vault_path(motion_id), cs.vault_encrypt(motion, cs.ACTIVE_DEK, context=f"media:{motion_id}"))
            # is_live_photo stays false so older versions show a normal photo.
            item.update({"live_video_id": motion_id, "live_video_size": len(motion), "is_live_photo": False, "starred": False})
            index.append({
                "enc_id": motion_id, "name": motion_name, "live_parent": enc_id,
                "subfolder": folder, "rel_path": f"{folder}/{motion_name}" if folder else motion_name,
                "size": len(motion), "is_video": True, "is_live_photo": False, "mtime": mtime,
                "starred": False, "enc_thumb_id": None,
            })
    index.append({
        "enc_id": f"enc_folder_{secrets.token_hex(16)}.enc", "name": ".folder_placeholder",
        "subfolder": EMPTY_FOLDER, "rel_path": f"{EMPTY_FOLDER}/.folder_placeholder", "size": 0,
        "is_video": False, "is_live_photo": False, "mtime": time.time(), "starred": False,
    })
    # One dangling thumbnail reference, repaired below so a recovery bundle exists.
    dangling = next(item for item in index if item.get("enc_thumb_id") and not item.get("live_video_id"))
    os.remove(cs.safe_vault_path(dangling["enc_thumb_id"]))
    cs.DECRYPTED_INDEX[:] = index
    cs.ENC_ID_LOOKUP = {item["enc_id"]: item for item in index}
    cs.save_index()
    cs.repair_vault_integrity("clear_missing_thumbnails", [dangling["enc_thumb_id"]])
    report = cs.scan_vault_integrity()
    cs.lock_vault()
    return {"items": len(index), "media": sum(1 for i in index if not i["name"].startswith(".")),
            "thumbnails": sum(1 for i in index if i.get("enc_thumb_id")), "integrity_healthy": report["healthy"]}


def write_legacy(out, password, version, seed):
    """Small v2 (AES-GCM, no context binding) vault for migration tests, or a v1
    (Fernet) layout whose files are opaque stand-ins: CryptHaven no longer opens
    v1, so a v1 folder only needs to be recognised and refused."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    rng = random.Random(seed)
    cs.set_vault_folder(out)
    items = []
    if version == "v1":
        cs.atomic_write(cs.SALT_PATH, secrets.token_bytes(16))

        def encrypt(plaintext):
            return b"gAAAAA" + base64.urlsafe_b64encode(secrets.token_bytes(len(plaintext) % 4096 + 64))
    else:
        salt = secrets.token_bytes(cs.KEK_SALT_SIZE)
        dek = cs.generate_dek()
        cs.atomic_write(cs.SALT_PATH, salt)
        cs.atomic_write(cs.DEK_PATH, cs.wrap_dek(dek, cs.derive_kek(password, salt)))

        def encrypt(plaintext):
            nonce = secrets.token_bytes(cs.NONCE_SIZE)
            return b"\x02" + nonce + AESGCM(dek).encrypt(nonce, plaintext, None)
    for index in range(12):
        data = make_photo(rng, index, 640, 480, label=f"{version} #{index}")
        enc_id = f"enc_{secrets.token_hex(16)}.enc"
        enc_thumb_id = f"enc_t_{secrets.token_hex(8)}.enc"
        cs.atomic_write(cs.safe_vault_path(enc_id), encrypt(data))
        cs.atomic_write(cs.safe_vault_path(enc_thumb_id), encrypt(make_thumbnail(data)))
        folder = rng.choice(["", "Legacy album"])
        items.append({"enc_id": enc_id, "name": f"legacy_{index}.jpg", "subfolder": folder,
                      "rel_path": f"{folder}/legacy_{index}.jpg" if folder else f"legacy_{index}.jpg",
                      "size": len(data), "is_video": False, "is_live_photo": False,
                      "mtime": time.time() - index * 86400, "starred": index == 0, "enc_thumb_id": enc_thumb_id})
    cs.atomic_write(cs.INDEX_PATH, encrypt(json.dumps(items).encode("utf-8")))
    return {"items": len(items), "format": version}


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", required=True)
    parser.add_argument("--profile", choices=["vault01", "small", "showcase"], default="vault01")
    parser.add_argument("--format", choices=["v3", "v2", "v1"], default="v3")
    parser.add_argument("--password", default=DEFAULT_PASSWORD)
    parser.add_argument("--large-video-mb", type=int, default=0)
    parser.add_argument("--seed", type=int, default=20261203)
    args = parser.parse_args()
    out = os.path.abspath(args.out)
    if os.path.exists(out) and os.listdir(out):
        raise SystemExit(f"Refusing to write into a non-empty directory: {out}")
    os.makedirs(out, exist_ok=True)
    started = time.time()
    if args.format == "v3":
        summary = write_v3(out, args.password, args.profile, args.large_video_mb, args.seed)
    else:
        summary = write_legacy(out, args.password, args.format, args.seed)
    summary.update({"path": out, "seconds": round(time.time() - started, 1)})
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
