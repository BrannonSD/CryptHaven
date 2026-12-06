"""CryptHaven's desktop windows: the vault picker and the "running" window.

Tk + Pillow only. Nothing here touches vault keys or the network; the server
passes in data and callbacks. Colours, type and shapes follow the web gallery
(web/assets/app.css) so the desktop and browser feel like one product.
"""
import concurrent.futures
import ctypes
import os
import queue
import sys
import time
import tkinter as tk
from tkinter import filedialog, messagebox
from tkinter import font as tkfont

from PIL import Image, ImageDraw, ImageTk

# ── Platform helpers ──────────────────────────────────────────────────────


def enable_dpi_awareness():
    """Render crisply on scaled displays (call before the first Tk window)."""
    if sys.platform != "win32":
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)  # system DPI aware
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("CryptHaven.Vault")
    except Exception:
        pass


def system_prefers_dark() -> bool:
    if sys.platform != "win32":
        return True
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize") as key:
            return winreg.QueryValueEx(key, "AppsUseLightTheme")[0] == 0
    except OSError:
        return True


def _colorref(hex_color: str) -> int:
    r, g, b = (int(hex_color[i:i + 2], 16) for i in (1, 3, 5))
    return r | (g << 8) | (b << 16)


def style_titlebar(root, palette, dark: bool):
    """Match the Windows title bar to the window (Windows 10 20H1+/11; ignored elsewhere)."""
    if sys.platform != "win32":
        return
    try:
        hwnd = ctypes.windll.user32.GetParent(root.winfo_id())
        dwm = ctypes.windll.dwmapi
        for attribute, value in ((20, 1 if dark else 0), (35, _colorref(palette["bg"])),
                                 (36, _colorref(palette["text"]))):
            data = ctypes.c_int(value)
            dwm.DwmSetWindowAttribute(hwnd, attribute, ctypes.byref(data), ctypes.sizeof(data))
    except Exception:
        pass


def copy_to_clipboard(text: str) -> bool:
    """Put text on the Windows clipboard (survives the window closing)."""
    if sys.platform != "win32":
        return False
    from ctypes import wintypes
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    user32.OpenClipboard.argtypes = [wintypes.HWND]
    user32.OpenClipboard.restype = wintypes.BOOL
    user32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
    user32.SetClipboardData.restype = wintypes.HANDLE
    kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    kernel32.GlobalAlloc.restype = wintypes.HGLOBAL
    kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalFree.argtypes = [wintypes.HGLOBAL]
    data = (text + "\0").encode("utf-16-le")
    for _ in range(20):
        if user32.OpenClipboard(None):
            break
        time.sleep(0.02)
    else:
        return False
    try:
        user32.EmptyClipboard()
        handle = kernel32.GlobalAlloc(0x0002, len(data))  # GMEM_MOVEABLE
        if not handle:
            return False
        pointer = kernel32.GlobalLock(handle)
        ctypes.memmove(pointer, data, len(data))
        kernel32.GlobalUnlock(handle)
        if not user32.SetClipboardData(13, handle):  # CF_UNICODETEXT
            kernel32.GlobalFree(handle)
            return False
        return True
    finally:
        user32.CloseClipboard()


# ── Design tokens (from web/assets/app.css) ───────────────────────────────


def _mix(a: str, b: str, amount: float) -> str:
    """amount of colour a over colour b."""
    ca = [int(a[i:i + 2], 16) for i in (1, 3, 5)]
    cb = [int(b[i:i + 2], 16) for i in (1, 3, 5)]
    return "#" + "".join(f"{round(y + (x - y) * amount):02x}" for x, y in zip(ca, cb))


def palette(dark: bool) -> dict:
    if dark:
        p = dict(bg="#0a0c10", surface="#141821", surface2="#1a1f2a", surface3="#232a37",
                 text="#e9edf4", text2="#a7b0c0", text3="#6d778a",
                 accent="#38bdf8", accent_strong="#0284c7", accent_hover="#0ea5e9",
                 danger="#f87171", warning="#fbbf24", success="#34d399", knob="#ffffff")
        p["hover"] = _mix("#ffffff", p["surface"], 0.05)
        p["border"] = _mix("#ffffff", p["bg"], 0.09)
        p["border_strong"] = _mix("#ffffff", p["surface"], 0.16)
        p["track_off"] = "#2c3443"
        p["hover_bg"] = _mix("#ffffff", p["bg"], 0.07)
    else:
        p = dict(bg="#f4f6f9", surface="#ffffff", surface2="#f1f4f8", surface3="#e6ebf2",
                 text="#111827", text2="#4b5565", text3="#8a93a3",
                 accent="#0369a1", accent_strong="#0284c7", accent_hover="#0ea5e9",
                 danger="#dc2626", warning="#b45309", success="#047857", knob="#ffffff")
        p["hover"] = _mix("#0f172a", p["surface"], 0.04)
        p["border"] = _mix("#0f172a", p["bg"], 0.10)
        p["border_strong"] = _mix("#0f172a", p["surface"], 0.18)
        p["track_off"] = "#c5cdd9"
        p["hover_bg"] = _mix("#0f172a", p["bg"], 0.06)
    for name in ("accent", "danger", "warning", "success"):
        p[f"{name}_soft"] = _mix(p[name], p["surface"], 0.14 if dark else 0.10)
    p["selected"] = _mix(p["accent"], p["surface"], 0.10 if dark else 0.07)
    p["press"] = _mix("#000000", p["accent_strong"], 0.15)
    return p


def _downsample(img, factor):
    """Supersampled shape -> final size. Premultiplied box filter: smooth edges, no halo."""
    return img.convert("RGBa").reduce(factor).convert("RGBA")


class UI:
    """Per-window shared state: palette, scale, fonts and an image cache."""

    def __init__(self, root, dark=None):
        self.root = root
        self.dark = system_prefers_dark() if dark is None else dark
        self.p = palette(self.dark)
        self.scale = max(1.0, root.winfo_fpixels("1i") / 96.0)
        self._images = {}
        self.cards = []
        families = set(tkfont.families(root))
        base = "Segoe UI" if "Segoe UI" in families else "TkDefaultFont"
        semi = "Segoe UI Semibold" if "Segoe UI Semibold" in families else base
        self.f_title = tkfont.Font(root, family=semi, size=17)
        self.f_head = tkfont.Font(root, family=semi, size=11)
        self.f_body = tkfont.Font(root, family=base, size=10)
        self.f_strong = tkfont.Font(root, family=semi, size=10)
        self.f_small = tkfont.Font(root, family=base, size=9)
        self.f_pill = tkfont.Font(root, family=semi, size=8)
        root.configure(bg=self.p["bg"])

    def settle(self):
        """Lay out a window that is still hidden: cards can only measure their
        content after Tk has computed it, so fit them between layout passes."""
        for _ in range(2):
            self.root.update_idletasks()
            for card in self.cards:
                card.fit()
        self.root.update_idletasks()

    def px(self, value) -> int:
        return int(round(value * self.scale))

    def image(self, key, build):
        if key not in self._images:
            self._images[key] = ImageTk.PhotoImage(build(), master=self.root)
        return self._images[key]

    def rounded(self, w, h, radius, fill, outline=None, outline_width=1):
        w, h = max(1, int(w)), max(1, int(h))

        def build():
            ss = 4
            img = Image.new("RGBA", (w * ss, h * ss), (0, 0, 0, 0))
            box = (0, 0, w * ss - 1, h * ss - 1)
            ImageDraw.Draw(img).rounded_rectangle(
                box, radius=radius * ss, fill=fill, outline=outline,
                width=max(1, round(outline_width * ss)) if outline else 0)
            return _downsample(img, ss)
        return self.image(("rr", w, h, radius, fill, outline, outline_width), build)

    def glyph(self, kind, size, color):
        """Small icons drawn with Pillow (no icon font dependency)."""
        def build():
            ss = 4
            s = size * ss
            img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
            d = ImageDraw.Draw(img)
            u = s / 24
            if kind == "folder":
                d.rounded_rectangle((2 * u, 4 * u, 11 * u, 9 * u), radius=1.6 * u, fill=color)
                d.rounded_rectangle((2 * u, 6.5 * u, 22 * u, 20 * u), radius=2.2 * u, fill=color)
            elif kind == "check":
                d.line([(5 * u, 12.5 * u), (10 * u, 17 * u), (19 * u, 7 * u)], fill=color, width=round(2.6 * u), joint="curve")
            elif kind == "copy":
                d.rounded_rectangle((8 * u, 8 * u, 20 * u, 20 * u), radius=2.5 * u, outline=color, width=round(2 * u))
                d.rounded_rectangle((4 * u, 4 * u, 16 * u, 16 * u), radius=2.5 * u, outline=color, width=round(2 * u))
            elif kind == "shield":
                d.polygon([(12 * u, 2.5 * u), (20 * u, 5.5 * u), (20 * u, 12 * u), (12 * u, 21.5 * u), (4 * u, 12 * u), (4 * u, 5.5 * u)], fill=color)
            elif kind == "dot":
                d.ellipse((7 * u, 7 * u, 17 * u, 17 * u), fill=color)
            return _downsample(img, ss)
        return self.image(("glyph", kind, size, color), build)


# ── Widgets ───────────────────────────────────────────────────────────────


class Button(tk.Canvas):
    """Rounded button with hover, press, disabled and keyboard-focus states."""

    def __init__(self, master, ui, text, command, kind="secondary", bg=None, icon=None, min_width=0):
        self.ui, self.text, self.command, self.kind, self.icon = ui, text, command, kind, icon
        self.font = ui.f_strong
        self.parent_bg = bg or ui.p["bg"]
        icon_w = ui.px(22) if icon else 0
        w = max(ui.px(min_width), self.font.measure(text) + icon_w + ui.px(32))
        h = ui.px(36)
        super().__init__(master, width=w, height=h, bg=self.parent_bg, highlightthickness=0, bd=0,
                         takefocus=1, cursor="hand2")
        self.w, self.h = w, h
        self.enabled, self.hover, self.pressed, self.focused = True, False, False, False
        self.bind("<Enter>", lambda e: self._set(hover=True))
        self.bind("<Leave>", lambda e: self._set(hover=False, pressed=False))
        self.bind("<ButtonPress-1>", lambda e: self._set(pressed=True))
        self.bind("<ButtonRelease-1>", self._release)
        self.bind("<FocusIn>", lambda e: self._set(focused=True))
        self.bind("<FocusOut>", lambda e: self._set(focused=False))
        self.bind("<KeyPress-space>", lambda e: self.invoke())
        self.bind("<Return>", lambda e: self.invoke())
        self._draw()

    def _set(self, **state):
        for key, value in state.items():
            setattr(self, key, value)
        self._draw()

    def _release(self, event):
        was = self.pressed
        self._set(pressed=False)
        if was and self.hover:
            self.invoke()

    def invoke(self):
        if self.enabled and self.command:
            self.command()

    def set_enabled(self, enabled: bool):
        self.enabled = bool(enabled)
        self.configure(cursor="hand2" if self.enabled else "arrow", takefocus=1 if self.enabled else 0)
        self._draw()

    def set_text(self, text):
        self.text = text
        self._draw()

    def _colors(self):
        p = self.ui.p
        if not self.enabled:
            return (p["surface3"] if self.kind != "ghost" else self.parent_bg), None, p["text3"]
        if self.kind == "primary":
            fill = p["press"] if self.pressed else p["accent_hover"] if self.hover else p["accent_strong"]
            return fill, None, "#ffffff"
        if self.kind == "secondary":
            fill = p["surface3"] if self.hover or self.pressed else p["surface2"]
            return fill, p["border_strong"], p["text"]
        if self.kind == "danger":
            return (p["danger_soft"] if self.hover else self.parent_bg), None, p["danger"]
        hover = p["hover"] if self.parent_bg == p["surface"] else p["hover_bg"]
        return (hover if self.hover else self.parent_bg), None, p["text2"]

    def _draw(self):
        self.delete("all")
        ui = self.ui
        fill, outline, fg = self._colors()
        r = ui.px(9)
        if self.focused and self.enabled:
            self.create_image(0, 0, anchor="nw", image=ui.rounded(self.w, self.h, r, ui.p["accent"]))
            self.create_image(ui.px(2), ui.px(2), anchor="nw",
                              image=ui.rounded(self.w - ui.px(4), self.h - ui.px(4), r - ui.px(2), fill))
        elif fill != self.parent_bg or outline:
            self.create_image(0, 0, anchor="nw", image=ui.rounded(self.w, self.h, r, fill, outline))
        x = self.w / 2
        if self.icon:
            size = ui.px(16)
            total = size + ui.px(6) + self.font.measure(self.text)
            left = (self.w - total) / 2
            self.create_image(left, self.h / 2, anchor="w", image=ui.glyph(self.icon, size, fg))
            x = left + size + ui.px(6) + self.font.measure(self.text) / 2
        self.create_text(x, self.h / 2, text=self.text, font=self.font, fill=fg)


class Toggle(tk.Canvas):
    """iOS/Windows-style switch bound to a BooleanVar."""

    def __init__(self, master, ui, variable, bg, on_change=None):
        self.ui, self.var, self.on_change = ui, variable, on_change
        self.w, self.h = ui.px(42), ui.px(24)
        super().__init__(master, width=self.w + ui.px(6), height=self.h + ui.px(6), bg=bg,
                         highlightthickness=0, bd=0, takefocus=1, cursor="hand2")
        self.focused = False
        self.bind("<Button-1>", lambda e: self.toggle())
        self.bind("<KeyPress-space>", lambda e: self.toggle())
        self.bind("<FocusIn>", lambda e: self._focus(True))
        self.bind("<FocusOut>", lambda e: self._focus(False))
        variable.trace_add("write", lambda *a: self._draw())
        self._draw()

    def _focus(self, value):
        self.focused = value
        self._draw()

    def toggle(self):
        self.var.set(not self.var.get())
        if self.on_change:
            self.on_change()

    def _draw(self):
        ui, p = self.ui, self.ui.p
        on = bool(self.var.get())
        self.delete("all")
        o = ui.px(3)
        if self.focused:
            self.create_image(0, 0, anchor="nw", image=ui.rounded(self.w + 2 * o, self.h + 2 * o, (self.h + 2 * o) // 2, p["accent"]))
            self.create_image(ui.px(1.5), ui.px(1.5), anchor="nw", image=ui.rounded(self.w + 2 * o - ui.px(3), self.h + 2 * o - ui.px(3), (self.h + 2 * o - ui.px(3)) // 2, self["bg"]))
        self.create_image(o, o, anchor="nw", image=ui.rounded(self.w, self.h, self.h // 2, p["accent_strong"] if on else p["track_off"]))
        k = self.h - ui.px(6)
        x = o + (self.w - k - ui.px(3) if on else ui.px(3))
        self.create_image(x, o + ui.px(3), anchor="nw", image=ui.rounded(k, k, k // 2, p["knob"]))


class Card(tk.Canvas):
    """Rounded surface that sizes itself to its content frame (self.body)."""

    def __init__(self, master, ui, pad=16, bg=None, fill=None, outline=None):
        self.ui = ui
        self.pad = ui.px(pad)
        self.fill = fill or ui.p["surface"]
        self.outline = outline if outline is not None else ui.p["border"]
        super().__init__(master, bg=bg or ui.p["bg"], highlightthickness=0, bd=0, height=10)
        self.body = tk.Frame(self, bg=self.fill)
        self._bg_item = self.create_image(0, 0, anchor="nw")
        self._win = self.create_window(self.pad, self.pad, anchor="nw", window=self.body)
        self.body.bind("<Configure>", self.fit)
        self.bind("<Configure>", self._draw)
        ui.cards.append(self)

    def fit(self, _event=None):
        height = self.body.winfo_reqheight() + 2 * self.pad
        if int(self["height"]) != height:
            self.configure(height=height)

    def _draw(self, _event=None):
        w, h = self.winfo_width(), self.winfo_height()
        if w < 4 or h < 4:
            return
        self.itemconfigure(self._bg_item, image=self.ui.rounded(w, h, self.ui.px(14), self.fill, self.outline))
        self.itemconfigure(self._win, width=w - 2 * self.pad)


def label(master, ui, text, font=None, color="text", bg=None, **kw):
    return tk.Label(master, text=text, font=font or ui.f_body, fg=ui.p[color], bg=bg or master["bg"],
                    anchor="w", justify="left", **kw)


def elide_middle(font, text, max_px):
    if max_px <= 0 or font.measure(text) <= max_px:
        return text
    left, right = len(text) // 2, len(text) - len(text) // 2
    while left > 1 or right > 1:
        if left >= right:
            left -= 1
        else:
            right -= 1
        candidate = text[:left] + "…" + text[len(text) - right:]
        if font.measure(candidate) <= max_px:
            return candidate
    return "…"


# ── Vault picker ──────────────────────────────────────────────────────────

VAULT_STATES = {
    # state: (pill text, tone, icon)
    "checking": ("Checking…", "neutral", "folder"),
    "v3": ("Vault", "success", "vault"),
    "v2": ("Vault · older format", "success", "vault"),
    "legacy": ("Vault · v1, not supported", "danger", "vault"),
    "damaged": ("Incomplete", "warning", "vault"),
    "empty": ("Empty folder", "neutral", "folder"),
    "folder": ("Not a vault", "neutral", "folder"),
    "missing": ("Not found", "danger", "missing"),
}


def describe_folder(path, state_fn):
    """Classify a folder for the picker. Never writes anything."""
    if not os.path.isdir(path):
        return "missing"
    try:
        state = state_fn(path)
    except OSError:
        return "missing"
    if state == "empty":
        try:
            with os.scandir(path) as entries:
                if any(entry.name not in ("data", "desktop.ini") for entry in entries):
                    return "folder"
        except OSError:
            return "missing"
    return state if state in VAULT_STATES else "damaged"


class VaultRow(tk.Canvas):
    def __init__(self, master, picker, path):
        self.picker, self.ui, self.path, self.state = picker, picker.ui, path, "checking"
        self.selected = self.hover = False
        super().__init__(master, height=self.ui.px(66), bg=self.ui.p["bg"], highlightthickness=0, bd=0, cursor="hand2")
        self.bind("<Configure>", lambda e: self.draw())
        self.bind("<Enter>", lambda e: self._hover(True))
        self.bind("<Leave>", lambda e: self._hover(False))
        self.bind("<Button-1>", lambda e: picker.select(self))
        self.bind("<Double-Button-1>", lambda e: picker.open_selected())
        picker.bind_scroll(self)

    def _hover(self, value):
        self.hover = value
        self.draw()

    def draw(self):
        ui, p = self.ui, self.ui.p
        w, h = self.winfo_width(), int(self["height"])
        if w < 20:
            return
        self.delete("all")
        gap = ui.px(6)
        bh = h - gap
        if self.selected:
            fill, outline, ow = p["selected"], p["accent"], 1.5
        elif self.hover:
            fill, outline, ow = p["hover"], p["border_strong"], 1
        else:
            fill, outline, ow = p["surface"], p["border"], 1
        self.create_image(0, 0, anchor="nw", image=ui.rounded(w, bh, ui.px(12), fill, outline, ow * ui.scale))
        pill_text, tone, icon = VAULT_STATES[self.state]
        size = ui.px(36)
        cy = bh / 2
        if icon == "vault":
            img = ui.image(("mark", size), lambda: self.picker.brand_mark(size))
        else:
            img = ui.glyph("folder", size, p["danger"] if icon == "missing" else p["text3"])
        self.create_image(ui.px(14), cy, anchor="w", image=img)
        # status pill (right)
        tone_fg = {"success": p["success"], "warning": p["warning"], "danger": p["danger"], "neutral": p["text2"]}[tone]
        tone_bg = {"success": p["success_soft"], "warning": p["warning_soft"], "danger": p["danger_soft"], "neutral": p["surface3"]}[tone]
        pw = ui.f_pill.measure(pill_text) + ui.px(18)
        ph = ui.px(22)
        px0 = w - ui.px(14) - pw
        self.create_image(px0, cy - ph / 2, anchor="nw", image=ui.rounded(pw, ph, ph // 2, tone_bg))
        self.create_text(px0 + pw / 2, cy, text=pill_text, font=ui.f_pill, fill=tone_fg)
        # name + path
        x = ui.px(14) + size + ui.px(14)
        room = px0 - x - ui.px(12)
        name = os.path.basename(os.path.normpath(self.path)) or self.path
        self.create_text(x, cy - ui.px(10), anchor="w", text=elide_middle(ui.f_strong, name, room), font=ui.f_strong, fill=p["text"])
        self.create_text(x, cy + ui.px(11), anchor="w", text=elide_middle(ui.f_small, self.path, room), font=ui.f_small, fill=p["text3"])


class VaultPicker:
    def __init__(self, *, version, history, state_fn, brand_mark, initialize, remove_from_history,
                 options, save_options, dark=None, on_ready=None):
        enable_dpi_awareness()
        self.root = root = tk.Tk()
        root.withdraw()
        self.ui = ui = UI(root, dark)
        self.version, self.history = version, list(history)
        self.state_fn, self.brand_mark = state_fn, brand_mark
        self.initialize, self.remove_from_history = initialize, remove_from_history
        self.save_options = save_options
        self.on_ready = on_ready
        self.result = None
        self.rows, self.selected = [], None
        self._states = queue.Queue()
        self._pool = concurrent.futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix="vault-check")
        self.downloads = tk.BooleanVar(master=root, value=bool(options.get("allow_downloads")))
        self.shutdown = tk.BooleanVar(master=root, value=bool(options.get("allow_shutdown")))

        root.title("CryptHaven")
        try:
            icon = ImageTk.PhotoImage(brand_mark(64), master=root)
            root.iconphoto(True, icon)
            self._icon = icon
        except Exception:
            pass
        w, h = ui.px(780), ui.px(660)
        root.minsize(ui.px(640), ui.px(520))
        x = (root.winfo_screenwidth() - w) // 2
        y = max(0, (root.winfo_screenheight() - h) // 2 - ui.px(20))
        root.geometry(f"{w}x{h}+{x}+{y}")
        self._build()
        ui.settle()
        root.protocol("WM_DELETE_WINDOW", self.close)
        for sequence, handler in (("<Up>", lambda e: self.move(-1)), ("<Down>", lambda e: self.move(1)),
                                  ("<Return>", lambda e: self.open_selected()), ("<Delete>", lambda e: self.remove_selected()),
                                  ("<Control-o>", lambda e: self.browse()), ("<Control-n>", lambda e: self.new_vault()),
                                  ("<Escape>", lambda e: self.close())):
            root.bind(sequence, handler)

    # layout
    def _build(self):
        ui, p, root = self.ui, self.ui.p, self.root
        outer = tk.Frame(root, bg=p["bg"], padx=ui.px(28), pady=ui.px(24))
        outer.pack(fill="both", expand=True)

        header = tk.Frame(outer, bg=p["bg"])
        header.pack(fill="x")
        mark = ui.image(("mark", ui.px(48)), lambda: self.brand_mark(ui.px(48)))
        tk.Label(header, image=mark, bg=p["bg"]).pack(side="left", padx=(0, ui.px(14)))
        titles = tk.Frame(header, bg=p["bg"])
        titles.pack(side="left", fill="x", expand=True)
        label(titles, ui, "CryptHaven", ui.f_title).pack(anchor="w")
        label(titles, ui, "Choose a vault to open your private gallery.", ui.f_body, "text2").pack(anchor="w")
        chip_text = self.version
        cw, ch = ui.f_pill.measure(chip_text) + ui.px(20), ui.px(24)
        chip = tk.Canvas(header, width=cw, height=ch, bg=p["bg"], highlightthickness=0, bd=0)
        chip.create_image(0, 0, anchor="nw", image=ui.rounded(cw, ch, ch // 2, p["surface2"], p["border"]))
        chip.create_text(cw / 2, ch / 2, text=chip_text, font=ui.f_pill, fill=p["text2"])
        chip.pack(side="right", anchor="n", pady=(ui.px(6), 0))

        section = tk.Frame(outer, bg=p["bg"])
        section.pack(fill="x", pady=(ui.px(22), ui.px(8)))
        label(section, ui, "Recent vaults", ui.f_head).pack(side="left")
        self.hint = label(section, ui, "Double-click or press Enter to open", ui.f_small, "text3")
        self.hint.pack(side="right")

        # Footer first so it keeps its space when the window is short.
        footer = tk.Frame(outer, bg=p["bg"])
        footer.pack(side="bottom", fill="x", pady=(ui.px(16), 0))
        self.open_btn = Button(footer, ui, "Open vault", self.open_selected, "primary", min_width=124)
        self.open_btn.pack(side="right")
        Button(footer, ui, "Open folder…", self.browse, "secondary").pack(side="left")
        Button(footer, ui, "New vault…", self.new_vault, "secondary").pack(side="left", padx=(ui.px(8), 0))
        self.remove_btn = Button(footer, ui, "Remove from list", self.remove_selected, "ghost")
        self.remove_btn.pack(side="left", padx=(ui.px(8), 0))

        options = Card(outer, ui, pad=16)
        options.pack(side="bottom", fill="x", pady=(ui.px(14), 0))
        self._option(options.body, "Show download buttons in the gallery",
                     "Signed-in devices can save originals and ZIPs. Anyone who can unlock the vault can still save what they see.",
                     self.downloads)
        tk.Frame(options.body, bg=p["border"], height=max(1, ui.px(1))).pack(fill="x", pady=ui.px(12))
        self._option(options.body, "Allow “Shut down this PC” from the gallery",
                     "Adds a power-off action to Settings for signed-in devices.", self.shutdown)

        # Scrollable list
        self.list_frame = tk.Frame(outer, bg=p["bg"])
        self.list_frame.pack(fill="both", expand=True)
        self.canvas = tk.Canvas(self.list_frame, bg=p["bg"], highlightthickness=0, bd=0)
        self.bar = tk.Canvas(self.list_frame, width=ui.px(8), bg=p["bg"], highlightthickness=0, bd=0)
        self.inner = tk.Frame(self.canvas, bg=p["bg"])
        self._inner_win = self.canvas.create_window(0, 0, anchor="nw", window=self.inner)
        self.canvas.pack(side="left", fill="both", expand=True)
        self.inner.bind("<Configure>", lambda e: self._sync_scroll())
        self.canvas.bind("<Configure>", lambda e: (self.canvas.itemconfigure(self._inner_win, width=e.width), self._sync_scroll()))
        self.bind_scroll(self.canvas)
        self.bind_scroll(self.inner)
        self.bar.bind("<B1-Motion>", self._drag_bar)
        self.bar.bind("<Button-1>", self._drag_bar)
        self._populate()

    def _option(self, parent, title, text, variable):
        ui, p = self.ui, self.ui.p
        row = tk.Frame(parent, bg=p["surface"])
        row.pack(fill="x")
        toggle = Toggle(row, ui, variable, bg=p["surface"], on_change=self._options_changed)
        toggle.pack(side="right", padx=(ui.px(16), 0))
        texts = tk.Frame(row, bg=p["surface"])
        texts.pack(side="left", fill="x", expand=True)
        head = label(texts, ui, title, ui.f_strong, bg=p["surface"], cursor="hand2")
        head.pack(anchor="w")
        head.bind("<Button-1>", lambda e: toggle.toggle())
        body = label(texts, ui, text, ui.f_small, "text2", bg=p["surface"])
        body.pack(anchor="w", fill="x")
        texts.bind("<Configure>", lambda e: body.configure(wraplength=max(ui.px(200), e.width)))

    def _options_changed(self):
        try:
            self.save_options({"allow_downloads": bool(self.downloads.get()), "allow_shutdown": bool(self.shutdown.get())})
        except Exception:
            pass

    def _populate(self):
        ui, p = self.ui, self.ui.p
        for child in self.inner.winfo_children():
            child.destroy()
        self.rows, self.selected = [], None
        if not self.history:
            empty = tk.Frame(self.inner, bg=p["bg"])
            empty.pack(fill="both", expand=True, pady=ui.px(36))
            mark = ui.image(("mark", ui.px(56)), lambda: self.brand_mark(ui.px(56)))
            tk.Label(empty, image=mark, bg=p["bg"]).pack()
            label(empty, ui, "No vaults yet", ui.f_head).pack(pady=(ui.px(12), ui.px(2)))
            label(empty, ui, "Create a new vault in an empty folder, or open a folder that already holds one.",
                  ui.f_small, "text2").pack()
            self.hint.configure(text="")
        else:
            for path in self.history:
                row = VaultRow(self.inner, self, path)
                row.pack(fill="x")
                self.rows.append(row)
                self._pool.submit(self._check, path)
            self.select(self.rows[0])
            self.root.after_idle(lambda: (self.canvas.yview_moveto(0), self._draw_bar()))
            self.root.after(60, self._drain_states)
        self._update_buttons()

    def _check(self, path):
        self._states.put((path, describe_folder(path, self.state_fn)))

    def _drain_states(self):
        try:
            while True:
                path, state = self._states.get_nowait()
                for row in self.rows:
                    if row.path == path:
                        row.state = state
                        row.draw()
        except queue.Empty:
            pass
        if any(row.state == "checking" for row in self.rows):
            self.root.after(80, self._drain_states)

    # scrolling
    def bind_scroll(self, widget):
        widget.bind("<MouseWheel>", lambda e: self._scroll(-e.delta / 120))

    def _scroll(self, steps):
        if self.inner.winfo_reqheight() > self.canvas.winfo_height():
            self.canvas.yview_scroll(int(steps * 3), "units")
            self._draw_bar()

    def _sync_scroll(self):
        self.canvas.configure(scrollregion=(0, 0, self.canvas.winfo_width(), self.inner.winfo_reqheight()))
        needs = self.inner.winfo_reqheight() > self.canvas.winfo_height() + 1
        if needs and not self.bar.winfo_ismapped():
            self.bar.pack(side="right", fill="y", padx=(self.ui.px(6), 0))
        elif not needs and self.bar.winfo_ismapped():
            self.bar.pack_forget()
            self.canvas.yview_moveto(0)
        self._draw_bar()

    def _draw_bar(self):
        self.bar.delete("all")
        top, bottom = self.canvas.yview()
        if bottom - top >= 1:
            return
        h = self.bar.winfo_height()
        y0, y1 = top * h, bottom * h
        w = self.ui.px(6)
        self.bar.create_image(self.ui.px(1), y0, anchor="nw",
                              image=self.ui.rounded(w, max(self.ui.px(24), y1 - y0), w // 2, self.ui.p["border_strong"]))

    def _drag_bar(self, event):
        h = max(1, self.bar.winfo_height())
        top, bottom = self.canvas.yview()
        self.canvas.yview_moveto(max(0, min(1, event.y / h - (bottom - top) / 2)))
        self._draw_bar()

    # selection and actions
    def select(self, row):
        if self.selected is not None and self.selected is not row:
            self.selected.selected = False
            self.selected.draw()
        self.selected = row
        if row is not None:
            row.selected = True
            row.draw()
            self._ensure_visible(row)
        self._update_buttons()

    def _ensure_visible(self, row):
        self.root.update_idletasks()
        if row.winfo_height() <= 1 or not self.canvas.winfo_ismapped():
            return
        total = max(1, self.inner.winfo_reqheight())
        top, bottom = self.canvas.yview()
        y0, y1 = row.winfo_y() / total, (row.winfo_y() + row.winfo_height()) / total
        if y0 < top:
            self.canvas.yview_moveto(y0)
        elif y1 > bottom:
            self.canvas.yview_moveto(y1 - (bottom - top))
        self._draw_bar()

    def move(self, delta):
        if not self.rows:
            return
        index = self.rows.index(self.selected) if self.selected in self.rows else -1
        self.select(self.rows[max(0, min(len(self.rows) - 1, index + delta))])

    def _update_buttons(self):
        self.open_btn.set_enabled(self.selected is not None)
        self.remove_btn.set_enabled(self.selected is not None)

    def open_selected(self):
        if self.selected is None:
            return
        row = self.selected
        state = describe_folder(row.path, self.state_fn) if row.state == "checking" else row.state
        self.open_path(row.path, state)

    def open_path(self, path, state):
        ask = lambda title, text, icon="question": messagebox.askyesno(title, text, icon=icon, parent=self.root, default="no" if icon == "warning" else "yes")
        if state == "missing":
            messagebox.showerror("Folder not found",
                                 f"{path}\n\nThis folder can’t be found. If it’s on a removable or network drive, connect the drive and try again.",
                                 parent=self.root)
            return
        if state == "legacy":
            messagebox.showerror("This vault format is no longer supported",
                                 f"{path}\n\nThis vault uses the original v1 (Fernet) format, which this version of CryptHaven "
                                 "no longer opens. Nothing in it was changed.",
                                 parent=self.root)
            return
        if state == "empty":
            if not ask("Set up a new vault?",
                       f"{path}\n\nThis folder is empty. CryptHaven will set it up as a new vault.\n\n"
                       "You’ll choose the vault password the first time you unlock it, in the browser on this PC."):
                return
            if not self.initialize(path):
                messagebox.showerror("Couldn’t set up the vault", f"CryptHaven couldn’t write to:\n{path}", parent=self.root)
                return
        elif state == "folder":
            if not ask("This folder isn’t a vault",
                       f"{path}\n\nSet up a new vault in this folder anyway?\n\n"
                       "The files already in it stay exactly as they are. They won’t be encrypted or added to the vault. "
                       "To add photos, upload them in the gallery after unlocking.", icon="warning"):
                return
            if not self.initialize(path):
                messagebox.showerror("Couldn’t set up the vault", f"CryptHaven couldn’t write to:\n{path}", parent=self.root)
                return
        elif state == "damaged":
            if not ask("This vault looks incomplete",
                       f"{path}\n\nSome of this vault’s key or index files are missing.\n\n"
                       "If a migration was interrupted, CryptHaven finishes or rolls it back when the vault opens. "
                       "Otherwise, restore the vault from a backup.\n\nOpen it anyway?", icon="warning"):
                return
        self._options_changed()
        self.result = (path, bool(self.downloads.get()), bool(self.shutdown.get()))
        self.close()

    def browse(self):
        folder = filedialog.askdirectory(title="Choose a vault folder", parent=self.root, mustexist=True)
        if folder:
            folder = os.path.abspath(folder)
            self.open_path(folder, describe_folder(folder, self.state_fn))

    def new_vault(self):
        folder = filedialog.askdirectory(title="Choose an empty folder for the new vault", parent=self.root)
        if not folder:
            return
        folder = os.path.abspath(folder)
        state = describe_folder(folder, self.state_fn)
        if state in ("v3", "v2", "legacy", "damaged"):
            if messagebox.askyesno("This folder already holds a vault",
                                   f"{folder}\n\nThis folder already contains a CryptHaven vault. Open it instead?",
                                   parent=self.root):
                self.open_path(folder, state)
            return
        if state == "missing":
            try:
                os.makedirs(folder, exist_ok=True)
                state = "empty"
            except OSError:
                pass
        self.open_path(folder, state)

    def remove_selected(self):
        row = self.selected
        if row is None:
            return
        index = self.rows.index(row)
        self.remove_from_history(row.path)
        self.history.remove(row.path)
        self._populate()
        if self.rows:
            self.select(self.rows[min(index, len(self.rows) - 1)])

    def close(self):
        self._pool.shutdown(wait=False, cancel_futures=True)
        self.root.destroy()

    def run(self):
        root = self.root
        root.update_idletasks()
        style_titlebar(root, self.ui.p, self.ui.dark)
        if self.on_ready:
            root.deiconify()
            root.after(400, lambda: self.on_ready(self))
        else:
            root.deiconify()
            root.lift()
            root.attributes("-topmost", True)
            root.after(200, lambda: root.attributes("-topmost", False))
            root.focus_force()
        root.mainloop()
        return self.result


def choose_vault(**kwargs):
    """Show the picker. Returns (path, allow_downloads, allow_shutdown) or None."""
    return VaultPicker(**kwargs).run()


# ── "CryptHaven is running" window ────────────────────────────────────────


class StatusWindow:
    """Small control window shown while the server runs; closing hides it to the tray."""

    def __init__(self, *, version, vault_path, local_url, lan_urls, lan_note, tls_summary, brand_mark,
                 open_gallery, notify, actions, dark=None, on_ready=None):
        enable_dpi_awareness()
        self.root = root = tk.Tk()
        root.withdraw()
        self.ui = ui = UI(root, dark)
        self.actions, self.notify, self.open_gallery = actions, notify, open_gallery
        self.on_ready = on_ready
        self.result = "quit"
        self._hidden_once = False
        root.title("CryptHaven")
        try:
            self._icon = ImageTk.PhotoImage(brand_mark(64), master=root)
            root.iconphoto(True, self._icon)
        except Exception:
            pass
        root.resizable(False, False)
        p = ui.p
        outer = tk.Frame(root, bg=p["bg"], padx=ui.px(24), pady=ui.px(22))
        outer.pack(fill="both", expand=True)

        header = tk.Frame(outer, bg=p["bg"])
        header.pack(fill="x")
        mark = ui.image(("mark", ui.px(44)), lambda: brand_mark(ui.px(44)))
        tk.Label(header, image=mark, bg=p["bg"]).pack(side="left", padx=(0, ui.px(14)))
        titles = tk.Frame(header, bg=p["bg"])
        titles.pack(side="left", fill="x", expand=True)
        top = tk.Frame(titles, bg=p["bg"])
        top.pack(anchor="w", fill="x")
        label(top, ui, "CryptHaven is running", ui.f_title).pack(side="left")
        name = os.path.basename(os.path.normpath(vault_path)) or vault_path
        label(titles, ui, f"Vault: {name}", ui.f_body, "text2").pack(anchor="w")
        label(titles, ui, elide_middle(ui.f_small, vault_path, ui.px(420)), ui.f_small, "text3").pack(anchor="w")
        pill_text = "Online"
        pw, ph = ui.f_pill.measure(pill_text) + ui.px(30), ui.px(24)
        pill = tk.Canvas(header, width=pw, height=ph, bg=p["bg"], highlightthickness=0, bd=0)
        pill.create_image(0, 0, anchor="nw", image=ui.rounded(pw, ph, ph // 2, p["success_soft"]))
        pill.create_image(ui.px(7), ph / 2, anchor="w", image=ui.glyph("dot", ui.px(12), p["success"]))
        pill.create_text(ui.px(20), ph / 2, anchor="w", text=pill_text, font=ui.f_pill, fill=p["success"])
        pill.pack(side="right", anchor="n", pady=(ui.px(6), 0))

        here = Card(outer, ui, pad=16)
        here.pack(fill="x", pady=(ui.px(20), 0))
        self._link_row(here.body, "On this PC", local_url,
                       lambda row: Button(row, ui, "Open gallery", open_gallery, "primary", bg=p["surface"]))

        phone = Card(outer, ui, pad=16)
        phone.pack(fill="x", pady=(ui.px(12), 0))
        label(phone.body, ui, "On your phone or tablet", ui.f_strong, bg=p["surface"]).pack(anchor="w")
        if lan_urls:
            for url in lan_urls:
                def make(row, u=url):
                    btn = Button(row, ui, "Copy link", None, "secondary", bg=p["surface"], icon="copy", min_width=112)
                    btn.command = lambda: self._copy(u, btn)
                    return btn
                self._link_row(phone.body, None, url, make, pady=(ui.px(8), 0))
            note = ("Connect to the same Wi-Fi and open the link. The first time, the browser warns about "
                    "CryptHaven’s self-signed certificate; that is expected on your own network.")
        else:
            note = lan_note
        label(phone.body, ui, note, ui.f_small, "text2", bg=p["surface"], wraplength=ui.px(470)).pack(anchor="w", pady=(ui.px(10), 0))

        security = tk.Frame(outer, bg=p["bg"])
        security.pack(fill="x", pady=(ui.px(14), 0))
        tk.Label(security, image=ui.glyph("shield", ui.px(14), p["text3"]), bg=p["bg"]).pack(side="left", padx=(ui.px(2), ui.px(8)))
        label(security, ui, tls_summary, ui.f_small, "text3", wraplength=ui.px(470)).pack(side="left", fill="x")

        footer = tk.Frame(outer, bg=p["bg"])
        footer.pack(fill="x", pady=(ui.px(20), 0))
        Button(footer, ui, "Hide to tray", self.hide, "secondary").pack(side="right")
        Button(footer, ui, "Switch vault…", lambda: self.finish("switch"), "ghost").pack(side="left")
        Button(footer, ui, "Quit CryptHaven", lambda: self.finish("quit"), "danger").pack(side="left", padx=(ui.px(6), 0))
        label(footer, ui, version, ui.f_small, "text3").pack(side="right", padx=(0, ui.px(14)))

        root.protocol("WM_DELETE_WINDOW", self.hide)
        root.bind("<Escape>", lambda e: self.hide())
        ui.settle()
        w, h = max(ui.px(560), root.winfo_reqwidth()), root.winfo_reqheight()
        x = root.winfo_screenwidth() - w - ui.px(36)
        y = root.winfo_screenheight() - h - ui.px(96)
        root.geometry(f"{w}x{h}+{max(0, x)}+{max(0, y)}")

    def _link_row(self, parent, title, url, make_button, pady=(0, 0)):
        ui, p = self.ui, self.ui.p
        row = tk.Frame(parent, bg=p["surface"])
        row.pack(fill="x", pady=pady)
        make_button(row).pack(side="right", padx=(ui.px(12), 0))
        texts = tk.Frame(row, bg=p["surface"])
        texts.pack(side="left", fill="x", expand=True)
        if title:
            label(texts, ui, title, ui.f_strong, bg=p["surface"]).pack(anchor="w")
        link = label(texts, ui, url, ui.f_body, "accent", bg=p["surface"], cursor="hand2")
        link.pack(anchor="w")
        link.bind("<Enter>", lambda e: link.configure(font=tkfont.Font(self.root, font=ui.f_body, underline=True)))
        link.bind("<Leave>", lambda e: link.configure(font=ui.f_body))
        link.bind("<Button-1>", lambda e: self._copy(url, None) if title is None else self.open_gallery())

    def _copy(self, url, button):
        ok = copy_to_clipboard(url)
        if not ok:
            self.root.clipboard_clear()
            self.root.clipboard_append(url)
        if button is not None:
            button.set_text("Copied")
            button.icon = "check"
            button._draw()
            self.root.after(1600, lambda: (button.set_text("Copy link"), setattr(button, "icon", "copy"), button._draw()))

    def show(self):
        self.root.deiconify()
        self.root.lift()
        self.root.focus_force()

    def hide(self):
        self.root.withdraw()
        if not self._hidden_once and self.notify:
            self._hidden_once = True
            self.notify("CryptHaven is still running. Open the gallery or this window from its icon in the notification area.")

    def finish(self, result):
        self.result = result
        self.root.destroy()

    def _poll(self):
        try:
            while True:
                action = self.actions.get_nowait()
                if action == "show":
                    self.show()
                elif action in ("switch", "quit"):
                    self.finish(action)
                    return
        except queue.Empty:
            pass
        self.root.after(150, self._poll)

    def run(self, show=True):
        root = self.root
        root.update_idletasks()
        style_titlebar(root, self.ui.p, self.ui.dark)
        if show:
            root.deiconify()
        if self.on_ready:
            root.after(400, lambda: self.on_ready(self))
        root.after(150, self._poll)
        root.mainloop()
        return self.result


def run_status_window(show=True, **kwargs):
    """Block until the user switches vault or quits. Returns "switch" or "quit"."""
    return StatusWindow(**kwargs).run(show=show)
