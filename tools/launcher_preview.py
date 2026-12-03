"""Render the launcher windows invisibly and save screenshots (synthetic data only).

Uses a throwaway APPDATA, so the real recent-vault list and TLS store are never
read or written. Windows only (captures with PrintWindow).

    python tools/launcher_preview.py --out shots [--theme dark|light|both]
"""
import argparse
import ctypes
import os
import queue
import sys
import tempfile
from ctypes import wintypes

SANDBOX = tempfile.mkdtemp(prefix="crypthaven-launcher-preview-")
os.environ["APPDATA"] = os.path.join(SANDBOX, "appdata")
os.environ["CRYPTHAVEN_TLS_DIR"] = os.path.join(SANDBOX, "tls")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import crypthaven_launcher as L  # noqa: E402
from crypthaven_server import draw_brand_mark, vault_metadata_state  # noqa: E402
from PIL import Image  # noqa: E402



def show_invisibly(root, ui, on_shown):
    """Windows only paints visible windows, so show it on-screen but fully transparent,
    without activating it (it never takes keyboard focus or appears to the user)."""
    root.geometry("+40+40")
    root.update_idletasks()
    L.style_titlebar(root, ui.p, ui.dark)
    root.attributes("-alpha", 0.0)
    ctypes.windll.user32.ShowWindow(int(root.wm_frame(), 16), 4)  # SW_SHOWNOACTIVATE
    root.after(900, on_shown)
    root.mainloop()


def capture(root, path):
    """PrintWindow(PW_RENDERFULLCONTENT) works for windows outside the visible desktop."""
    user32, gdi32, dwm = ctypes.windll.user32, ctypes.windll.gdi32, ctypes.windll.dwmapi
    for fn in (user32.GetWindowDC, gdi32.CreateCompatibleDC, gdi32.CreateCompatibleBitmap, gdi32.SelectObject):
        fn.restype = ctypes.c_void_p
    user32.GetWindowDC.argtypes = [wintypes.HWND]
    gdi32.CreateCompatibleDC.argtypes = [ctypes.c_void_p]
    gdi32.CreateCompatibleBitmap.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int]
    gdi32.SelectObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    gdi32.GetDIBits.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wintypes.UINT, wintypes.UINT, ctypes.c_void_p, ctypes.c_void_p, wintypes.UINT]
    gdi32.DeleteObject.argtypes = [ctypes.c_void_p]
    gdi32.DeleteDC.argtypes = [ctypes.c_void_p]
    user32.ReleaseDC.argtypes = [wintypes.HWND, ctypes.c_void_p]
    user32.PrintWindow.argtypes = [wintypes.HWND, ctypes.c_void_p, wintypes.UINT]
    root.update()
    hwnd = int(root.wm_frame(), 16)
    # Off-screen windows get no WM_PAINT on their own; force a full repaint first.
    user32.RedrawWindow.argtypes = [wintypes.HWND, ctypes.c_void_p, ctypes.c_void_p, wintypes.UINT]
    user32.RedrawWindow(hwnd, None, None, 0x0001 | 0x0004 | 0x0080 | 0x0100 | 0x0400)  # INVALIDATE|ERASE|ALLCHILDREN|UPDATENOW|FRAME
    root.update()
    rect, frame = wintypes.RECT(), wintypes.RECT()
    user32.GetWindowRect(hwnd, ctypes.byref(rect))
    dwm.DwmGetWindowAttribute(hwnd, 9, ctypes.byref(frame), ctypes.sizeof(frame))  # extended frame bounds
    w, h = rect.right - rect.left, rect.bottom - rect.top
    hdc = user32.GetWindowDC(hwnd)
    mem = gdi32.CreateCompatibleDC(hdc)
    bmp = gdi32.CreateCompatibleBitmap(hdc, w, h)
    gdi32.SelectObject(mem, bmp)
    user32.PrintWindow(hwnd, mem, 2)

    class BITMAPINFOHEADER(ctypes.Structure):
        _fields_ = [("biSize", wintypes.DWORD), ("biWidth", wintypes.LONG), ("biHeight", wintypes.LONG),
                    ("biPlanes", wintypes.WORD), ("biBitCount", wintypes.WORD), ("biCompression", wintypes.DWORD),
                    ("biSizeImage", wintypes.DWORD), ("biXPelsPerMeter", wintypes.LONG), ("biYPelsPerMeter", wintypes.LONG),
                    ("biClrUsed", wintypes.DWORD), ("biClrImportant", wintypes.DWORD)]
    header = BITMAPINFOHEADER(ctypes.sizeof(BITMAPINFOHEADER), w, -h, 1, 32, 0, 0, 0, 0, 0, 0)
    buffer = ctypes.create_string_buffer(w * h * 4)
    gdi32.GetDIBits(mem, bmp, 0, h, buffer, ctypes.byref(header), 0)
    gdi32.DeleteObject(bmp)
    gdi32.DeleteDC(mem)
    user32.ReleaseDC(hwnd, hdc)
    image = Image.frombuffer("RGBA", (w, h), buffer, "raw", "BGRA", 0, 1).convert("RGB")
    crop = (frame.left - rect.left, frame.top - rect.top, frame.right - rect.left, frame.bottom - rect.top)
    if crop[2] > crop[0] and crop[3] > crop[1]:
        image = image.crop(crop)
    image.save(path)
    print("wrote", path, image.size)


# Fictional paths: screenshots may be published, so they must not show real folders or user names.
FAKE_VAULTS = {
    r"D:\Photos\Family Photos": "v3",
    r"D:\Photos\Travel 2019–2024": "v3",
    r"E:\Backups\Archive vault": "missing",
    r"D:\Old phone backup": "legacy",
    r"D:\Photos\New album": "empty",
    r"D:\Downloads": "folder",
}


def synthetic_history():
    L.describe_folder = lambda path, state_fn: FAKE_VAULTS.get(path, "missing")
    return list(FAKE_VAULTS)


def picker(out, dark, history, suffix):
    p = L.VaultPicker(version="v0.3.3-alpha", history=history, state_fn=vault_metadata_state, brand_mark=draw_brand_mark,
                      initialize=lambda path: True, remove_from_history=lambda path: None,
                      options={"allow_downloads": False, "allow_shutdown": False}, save_options=lambda o: None,
                      dark=dark)
    show_invisibly(p.root, p.ui, lambda: (capture(p.root, os.path.join(out, f"launcher-{suffix}.png")), p.close()))


def status(out, dark, suffix):
    actions = queue.Queue()
    w = L.StatusWindow(version="v0.3.3-alpha", vault_path=r"D:\Photos\Family Photos",
                       local_url="https://127.0.0.1:8443", lan_urls=["https://192.168.1.20:8443"],
                       lan_note="", tls_summary="HTTPS prefers post-quantum hybrid key exchange (X25519MLKEM768). "
                                                "The certificate is RSA-2048, so server authentication is classical.",
                       brand_mark=draw_brand_mark, open_gallery=lambda: None, notify=lambda m: None,
                       actions=actions, dark=dark)
    show_invisibly(w.root, w.ui, lambda: (capture(w.root, os.path.join(out, f"status-{suffix}.png")), w.root.destroy()))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    parser.add_argument("--theme", choices=["dark", "light", "both"], default="both")
    args = parser.parse_args()
    os.makedirs(args.out, exist_ok=True)
    history = synthetic_history()
    for theme in (["dark", "light"] if args.theme == "both" else [args.theme]):
        dark = theme == "dark"
        picker(args.out, dark, history, theme)
        picker(args.out, dark, [], f"empty-{theme}")
        status(args.out, dark, theme)


if __name__ == "__main__":
    main()
