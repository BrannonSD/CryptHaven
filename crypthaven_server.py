import os
import sys
import json
import base64
import secrets
import io
import time
import shutil
import string
import hashlib
import threading
import webbrowser
import urllib.parse
import datetime
import ssl
import socket
import subprocess
import argparse
import importlib
import ipaddress
import tempfile
import re
import warnings
from collections import defaultdict, OrderedDict
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from PIL import Image, ImageDraw, ImageOps
import pillow_heif

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from argon2.low_level import hash_secret_raw, Type as Argon2Type

pillow_heif.register_heif_opener()
# Line-buffered, so redirected output (remote_vault.ps1's logs, a Linux service
# journal) is complete even after a forced stop. Frozen builds ignore PYTHONUNBUFFERED.
for _stream in (sys.stdout, sys.stderr):
    if _stream is not None and hasattr(_stream, 'reconfigure'):
        _stream.reconfigure(encoding='utf-8', line_buffering=True)

# ---------------------------------------------------------------------------
#  CryptHaven — Encrypted Media Vault Server
#  https://github.com/BrannonSD/CryptHaven
# ---------------------------------------------------------------------------

# ── Configuration ──────────────────────────────────────────────────────────
VERSION = "v0.3.5-alpha"
PORT = int(os.environ.get('CRYPTHAVEN_PORT', 8080))
HTTPS_PORT = int(os.environ.get('CRYPTHAVEN_HTTPS_PORT', 8443))
ALLOW_DOWNLOADS = os.environ.get('CRYPTHAVEN_ALLOW_DOWNLOADS', 'false').lower() == 'true'
ENABLE_REMOTE_SHUTDOWN = os.environ.get('CRYPTHAVEN_ENABLE_SHUTDOWN', 'false').lower() == 'true'
MAX_UPLOAD_BYTES = int(os.environ.get('CRYPTHAVEN_MAX_UPLOAD_MB', 128)) * 1024 * 1024
# Optional loopback-only port for a tunnel connector (cloudflared). Off by default.
TUNNEL_PORT = int(os.environ.get('CRYPTHAVEN_TUNNEL_PORT', 0) or 0)
MAX_REQUEST_METADATA_BYTES = 1024 * 1024
MAX_LOGIN_BODY_BYTES = 16 * 1024
MIN_PASSWORD_LENGTH = 12
SESSION_ABSOLUTE_TIMEOUT_SECONDS = 8 * 60 * 60
MAX_CONCURRENT_KDF_OPERATIONS = 1
REQUEST_IDLE_TIMEOUT_SECONDS = 30
TLS_HANDSHAKE_TIMEOUT_SECONDS = 10
MAX_CONCURRENT_CONNECTIONS = 128
MAX_ACTIVE_SESSIONS = 64
MAX_FILENAME_LENGTH = 255
MAX_FOLDER_SEGMENT_LENGTH = 120
MAX_FOLDER_PATH_LENGTH = 512
MAX_BULK_IDS = 20000
# Images above this pixel count are never fully decoded on the server.
MEDIA_DECODE_MAX_PIXELS = 120_000_000
THUMBNAIL_EDGE = 400
PREVIEW_MAX_EDGE = 2560
CONVERTED_MAX_EDGE = 8192
PREVIEW_CACHE_BYTES = 96 * 1024 * 1024
PLAINTEXT_CACHE_MAX_BYTES = 320 * 1024 * 1024
# Hard ceiling for Pillow itself; CryptHaven applies its own, lower decode budget.
Image.MAX_IMAGE_PIXELS = MEDIA_DECODE_MAX_PIXELS * 4
warnings.simplefilter("error", Image.DecompressionBombWarning)

# ── Encryption Constants (v2 — AES-256-GCM) ───────────────────────────────
VAULT_FORMAT_VERSION = 3
NONCE_SIZE = 12   # 96-bit nonce for AES-256-GCM (NIST SP 800-38D)
DEK_SIZE = 32     # 256-bit data encryption key
KEK_SALT_SIZE = 32  # 256-bit salt for Argon2id
KEY_ENVELOPE_MAGIC = "CryptHaven-KeyEnvelope"
KEY_ENVELOPE_VERSION = 1
# Envelope version 2 marks a vault that may store large media as parts. Every
# CryptHaven release before 0.3.5 refuses to unlock it, so no older version can
# misread, clean up or re-key those part files. The upgrade is one-way.
LARGE_FILES_ENVELOPE_VERSION = 2
KEY_ENVELOPE_VERSIONS = (KEY_ENVELOPE_VERSION, LARGE_FILES_ENVELOPE_VERSION)
# Part i of item enc_<32 hex>.enc is stored as enc_<32 hex>.p<i, 5 digits>.enc.
PART_ID_RE = re.compile(r"enc_[0-9a-f]{32}\.p[0-9]{5}\.enc")
# Writes that would leave less than this free on the vault's drive are refused,
# so the index can always be saved (default 1 GiB).
MIN_FREE_BYTES = int(os.environ.get('CRYPTHAVEN_MIN_FREE_MB', 1024)) * 1024 * 1024
CONTENT_AAD_PREFIX = b"CryptHaven:v3:"
ARGON2_TIME_COST = 3
ARGON2_MEMORY_COST = 65536
ARGON2_PARALLELISM = 4



RFC1918_NETWORKS = tuple(
    ipaddress.ip_network(network) for network in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')
)


def is_lan_ipv4(value: str) -> bool:
    """Accept private LAN IPv4 addresses while excluding VPN/CGNAT/link-local ranges."""
    try:
        address = ipaddress.ip_address(value)
        return address.version == 4 and any(address in network for network in RFC1918_NETWORKS)
    except ValueError:
        return False


def detect_lan_ips() -> list[str]:
    """Discover stable RFC1918 addresses without preferring the default VPN route."""
    candidates = set()
    try:
        for result in socket.getaddrinfo(
            socket.gethostname(), None, socket.AF_INET, socket.SOCK_STREAM
        ):
            address = result[4][0]
            if is_lan_ipv4(address):
                candidates.add(address)
    except OSError:
        pass

    # A route-derived address remains a useful fallback on hosts whose name is
    # not registered locally, but only when it is a genuine RFC1918 address.
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(('8.8.8.8', 80))
            route_address = s.getsockname()[0]
            if is_lan_ipv4(route_address):
                candidates.add(route_address)
    except OSError:
        pass
    return sorted(candidates, key=lambda value: int(ipaddress.ip_address(value)))


LAN_IPS = detect_lan_ips()
LOCAL_IP = LAN_IPS[0] if LAN_IPS else '127.0.0.1'

APP_MUTEX = None
SINGLE_INSTANCE_SOCKET = None


def show_already_running_popup():
    """Display a popup notification when another instance is already active."""
    msg = (
        "CryptHaven is already running.\n\n"
        "Use the CryptHaven icon in the notification area, near the clock, to open the gallery, "
        "copy the phone link or switch vaults."
    )
    title = "CryptHaven"

    if sys.platform == 'win32':
        import ctypes
        # MB_OK (0x0) | MB_ICONINFORMATION (0x40) | MB_SYSTEMMODAL (0x1000)
        ctypes.windll.user32.MessageBoxW(0, msg, title, 0x40 | 0x1000)
    else:
        try:
            import tkinter as tk
            from tkinter import messagebox
            root = tk.Tk()
            root.withdraw()
            root.attributes('-topmost', True)
            messagebox.showwarning(title, msg, parent=root)
            root.destroy()
        except Exception as e:
            print(f"CryptHaven is already running! (Notice: {e})")


def ensure_single_instance():
    """Ensure only one instance of CryptHaven is running at a time."""
    global APP_MUTEX, SINGLE_INSTANCE_SOCKET
    if sys.platform == 'win32':
        import ctypes
        mutex_name = "Local\\CryptHaven_SingleInstance_Mutex_98a7b3c2"
        APP_MUTEX = ctypes.windll.kernel32.CreateMutexW(None, False, mutex_name)
        last_error = ctypes.windll.kernel32.GetLastError()
        ERROR_ALREADY_EXISTS = 183

        if last_error == ERROR_ALREADY_EXISTS:
            show_already_running_popup()
            sys.exit(0)
    else:
        import socket
        try:
            SINGLE_INSTANCE_SOCKET = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            SINGLE_INSTANCE_SOCKET.bind(('127.0.0.1', 59483))
        except Exception:
            show_already_running_popup()
            sys.exit(0)

# ── Vault Path Management & Dynamic Resolution ──────────────────────────────
VAULT_FOLDER = ""
DATA_DIR = ""
SALT_PATH = ""
INDEX_PATH = ""
DEK_PATH = ""
KEY_ENVELOPE_PATH = ""
CERT_PATH = ""
KEY_PATH = ""
KEY_SECRET_PATH = ""
TLS_STORE_DIR = ""
LEGACY_CERT_PATH = ""
LEGACY_KEY_PATH = ""
MIGRATION_JOURNAL_PATH = ""
AUTH_PATH = ""
RECOVERY_DIR = ""


def set_vault_folder(folder_path: str):
    """Dynamically set the active vault folder and resolve associated paths."""
    global VAULT_FOLDER, DATA_DIR, SALT_PATH, INDEX_PATH, DEK_PATH
    global KEY_ENVELOPE_PATH, MIGRATION_JOURNAL_PATH, LEGACY_CERT_PATH, LEGACY_KEY_PATH, AUTH_PATH, RECOVERY_DIR
    VAULT_FOLDER = os.path.abspath(folder_path)
    DATA_DIR = os.path.join(VAULT_FOLDER, "data")
    SALT_PATH = os.path.join(VAULT_FOLDER, "vault_salt.bin")
    INDEX_PATH = os.path.join(VAULT_FOLDER, "vault_index.json")
    DEK_PATH = os.path.join(VAULT_FOLDER, "vault_dek.bin")
    KEY_ENVELOPE_PATH = os.path.join(VAULT_FOLDER, "vault_key_envelope.json")
    # Pre-0.3.3 builds kept the TLS certificate and an unencrypted private key
    # here; they are imported into the per-user TLS store and then removed.
    LEGACY_CERT_PATH = os.path.join(VAULT_FOLDER, "vault_cert.pem")
    LEGACY_KEY_PATH = os.path.join(VAULT_FOLDER, "vault_key.pem")
    if not TLS_STORE_DIR:
        configure_tls_store()
    MIGRATION_JOURNAL_PATH = os.path.join(VAULT_FOLDER, "vault_migration.json")
    AUTH_PATH = os.path.join(VAULT_FOLDER, "vault_auth.json")
    RECOVERY_DIR = os.path.join(VAULT_FOLDER, "vault_recovery")
    REWRITE_STATE["token"] = None
    start_header_scan()
    os.makedirs(DATA_DIR, exist_ok=True)
    recover_interrupted_migration()


def _retry_sharing_violation(operation, *args, attempts: int = 12):
    """Retry a replace/remove that Windows refused because another handle (an
    antivirus scanner, a backup tool, or a short header read) briefly has the
    file open. Gives up after about two seconds."""
    delay = 0.01
    for attempt in range(attempts):
        try:
            return operation(*args)
        except PermissionError:
            if sys.platform != 'win32' or attempt == attempts - 1:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 0.4)


def atomic_write(path: str, data: bytes, mode: int | None = None):
    """Durably replace one file without exposing a partially written destination."""
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, temp_path = tempfile.mkstemp(prefix=f".{os.path.basename(path)}.", suffix=".tmp", dir=parent)
    try:
        with os.fdopen(fd, 'wb') as temp_file:
            temp_file.write(data)
            temp_file.flush()
            os.fsync(temp_file.fileno())
        if mode is not None:
            os.chmod(temp_path, mode)
        _retry_sharing_violation(os.replace, temp_path, path)
    except Exception:
        try:
            os.remove(temp_path)
        except OSError:
            pass
        raise


def _migration_paths(token: str) -> dict:
    if len(token) != 32 or any(ch not in string.hexdigits for ch in token):
        raise ValueError("Invalid migration token")
    return {
        "stage": os.path.join(VAULT_FOLDER, f".migration-stage-{token}"),
        "backup_data": os.path.join(VAULT_FOLDER, f".migration-backup-data-{token}"),
        "backup_index": os.path.join(VAULT_FOLDER, f".migration-backup-index-{token}"),
        "backup_envelope": os.path.join(VAULT_FOLDER, f".migration-backup-envelope-{token}"),
    }


def _safe_remove_tree(path: str):
    vault_root = os.path.abspath(VAULT_FOLDER)
    target = os.path.abspath(path)
    if os.path.commonpath([vault_root, target]) != vault_root or target == vault_root:
        raise ValueError("Refusing to remove path outside vault")
    if os.path.isdir(target):
        shutil.rmtree(target)


def recover_interrupted_migration():
    """Finish cleanup or roll back a journaled vault migration after interruption."""
    if not MIGRATION_JOURNAL_PATH or not os.path.exists(MIGRATION_JOURNAL_PATH):
        return
    try:
        with open(MIGRATION_JOURNAL_PATH, 'r', encoding='utf-8') as journal_file:
            journal = json.load(journal_file)
        paths = _migration_paths(journal["token"])
        expected_hash = journal.get("new_envelope_sha256", "")
        envelope_committed = False
        if expected_hash and os.path.exists(KEY_ENVELOPE_PATH):
            with open(KEY_ENVELOPE_PATH, 'rb') as envelope_file:
                envelope_committed = secrets.compare_digest(
                    hashlib.sha256(envelope_file.read()).hexdigest(), expected_hash
                )

        if not envelope_committed:
            if os.path.isdir(paths["backup_data"]):
                if os.path.isdir(DATA_DIR):
                    _safe_remove_tree(DATA_DIR)
                os.replace(paths["backup_data"], DATA_DIR)
            if os.path.exists(paths["backup_index"]):
                os.replace(paths["backup_index"], INDEX_PATH)
            if os.path.exists(paths["backup_envelope"]):
                os.replace(paths["backup_envelope"], KEY_ENVELOPE_PATH)
            elif journal.get("previous_envelope") is False and os.path.exists(KEY_ENVELOPE_PATH):
                os.remove(KEY_ENVELOPE_PATH)
        elif journal.get("remove_legacy_keys") is True:
            for legacy_key_path in (SALT_PATH, DEK_PATH):
                if os.path.exists(legacy_key_path):
                    os.remove(legacy_key_path)

        for cleanup_path in (paths["stage"], paths["backup_data"]):
            _safe_remove_tree(cleanup_path)
        for cleanup_path in (paths["backup_index"], paths["backup_envelope"]):
            if os.path.exists(cleanup_path):
                os.remove(cleanup_path)
        os.remove(MIGRATION_JOURNAL_PATH)
    except Exception as exc:
        raise RuntimeError(f"Vault migration recovery failed: {exc}") from exc


def vault_metadata_state(folder_path: str) -> str:
    """Classify a vault without converting damaged metadata into a new vault."""
    salt = os.path.exists(os.path.join(folder_path, "vault_salt.bin"))
    index = os.path.exists(os.path.join(folder_path, "vault_index.json"))
    dek = os.path.exists(os.path.join(folder_path, "vault_dek.bin"))
    envelope = os.path.exists(os.path.join(folder_path, "vault_key_envelope.json"))
    data_dir = os.path.join(folder_path, "data")
    has_data = os.path.isdir(data_dir) and any(
        os.path.isfile(os.path.join(data_dir, name)) for name in os.listdir(data_dir)
    )

    if index and envelope:
        return "v3"
    if index and salt and dek:
        return "v2"
    if index and salt and not dek and not envelope:
        return "legacy"
    if not any((salt, index, dek, envelope, has_data)):
        return "empty"
    return "damaged"


def is_valid_vault(folder_path: str) -> bool:
    """Check if a directory contains existing CryptHaven vault metadata."""
    if not folder_path or not os.path.isdir(folder_path):
        return False
    return vault_metadata_state(folder_path) in {"legacy", "v2", "v3"}


def initialize_vault_folder(folder_path: str) -> bool:
    """Prepare a directory structure to serve as a CryptHaven vault."""
    try:
        os.makedirs(os.path.join(folder_path, "data"), exist_ok=True)
        return True
    except Exception as e:
        print(f"Error initializing vault folder: {e}")
        return False


def get_config_path() -> str:
    """Get persistent configuration file path for CryptHaven."""
    if sys.platform == "win32":
        base_dir = os.environ.get("APPDATA", os.path.expanduser("~"))
    else:
        # XDG Base Directory spec; ~/.config when unset.
        base_dir = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    config_dir = os.path.join(base_dir, "CryptHaven")
    os.makedirs(config_dir, exist_ok=True)
    return os.path.join(config_dir, "config.json")


def default_vault_dir() -> str:
    """Return a stable default that never points inside a PyInstaller extraction."""
    configured = os.environ.get('CRYPTHAVEN_VAULT_DIR')
    if configured:
        return os.path.abspath(os.path.expanduser(configured))
    if sys.platform == "win32":
        return os.path.join(os.path.expanduser("~"), "Documents", "CryptHaven Vault")
    return os.path.join(os.path.expanduser("~"), "CryptHaven Vault")


def is_pyinstaller_temp_path(folder_path: str) -> bool:
    """Identify stale one-file extraction paths accidentally saved by older builds."""
    if not isinstance(folder_path, str) or not folder_path.strip():
        return False
    normalized = os.path.normcase(os.path.abspath(os.path.expanduser(folder_path)))
    components = re.split(r"[\\/]", normalized)
    return any(re.fullmatch(r"_mei[0-9a-z_-]+", component, re.IGNORECASE) for component in components)


def load_vault_history() -> list:
    """Load list of recent vault folder paths from config."""
    cfg_path = get_config_path()
    history = []
    if os.path.exists(cfg_path):
        try:
            with open(cfg_path, "r", encoding="utf-8") as f:
                data = json.load(f)
                history = data.get("recent_vaults", [])
        except Exception:
            pass

    cleaned_history = []
    for entry in history if isinstance(history, list) else []:
        if not isinstance(entry, str) or not entry.strip() or is_pyinstaller_temp_path(entry):
            continue
        normalized = os.path.abspath(os.path.expanduser(entry))
        if normalized not in cleaned_history:
            cleaned_history.append(normalized)
    if cleaned_history != history:
        save_vault_history(cleaned_history)

    return cleaned_history


def save_vault_history(history: list):
    """Save list of recent vault folder paths to config."""
    cfg_path = get_config_path()
    try:
        data = {}
        if os.path.exists(cfg_path):
            try:
                with open(cfg_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
            except Exception:
                data = {}
        data["recent_vaults"] = history
        with open(cfg_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
    except Exception as e:
        print(f"Failed to save vault history: {e}")


def add_to_vault_history(folder_path: str):
    """Add a vault folder path to the recent vault history."""
    folder_path = os.path.abspath(folder_path)
    if is_pyinstaller_temp_path(folder_path):
        return
    history = load_vault_history()
    if folder_path in history:
        history.remove(folder_path)
    history.insert(0, folder_path)
    history = history[:15]
    save_vault_history(history)


def remove_from_vault_history(folder_path: str):
    """Remove a vault folder path from the recent vault history."""
    folder_path = os.path.abspath(folder_path)
    history = load_vault_history()
    if folder_path in history:
        history.remove(folder_path)
        save_vault_history(history)


def load_launcher_options() -> dict:
    """Toggles the user last chose in the launcher (environment variables give the defaults)."""
    options = {"allow_downloads": ALLOW_DOWNLOADS, "allow_shutdown": ENABLE_REMOTE_SHUTDOWN}
    try:
        with open(get_config_path(), "r", encoding="utf-8") as handle:
            saved = json.load(handle).get("launcher", {})
        for key in options:
            if isinstance(saved.get(key), bool):
                options[key] = saved[key]
    except (OSError, ValueError, AttributeError):
        pass
    return options


def save_launcher_options(options: dict):
    cfg_path = get_config_path()
    try:
        data = {}
        if os.path.exists(cfg_path):
            try:
                with open(cfg_path, "r", encoding="utf-8") as handle:
                    data = json.load(handle)
            except ValueError:
                data = {}
        data["launcher"] = {key: bool(options.get(key)) for key in ("allow_downloads", "allow_shutdown")}
        with open(cfg_path, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2)
    except OSError as exc:
        print(f"Failed to save launcher options: {exc}")


def launch_vault_selector_ui() -> str:
    """Show the vault picker (crypthaven_launcher) and apply the chosen options."""
    global ALLOW_DOWNLOADS, ENABLE_REMOTE_SHUTDOWN
    try:
        import crypthaven_launcher
    except ImportError as exc:
        print(f"Launcher UI not available ({exc}). Falling back to the default vault location.")
        default_dir = default_vault_dir()
        initialize_vault_folder(default_dir)
        return default_dir

    choice = crypthaven_launcher.choose_vault(
        version=VERSION,
        history=load_vault_history(),
        state_fn=vault_metadata_state,
        brand_mark=draw_brand_mark,
        initialize=initialize_vault_folder,
        remove_from_history=remove_from_vault_history,
        options=load_launcher_options(),
        save_options=save_launcher_options,
    )
    if not choice:
        return None
    path, ALLOW_DOWNLOADS, ENABLE_REMOTE_SHUTDOWN = choice
    return path

# ── Runtime State ──────────────────────────────────────────────────────────
ACTIVE_SESSIONS = {}
ACTIVE_FERNET = None   # Legacy — kept for Fernet migration fallback
ACTIVE_DEK = None      # v2 — the active Data Encryption Key (AES-256-GCM)
DECRYPTED_INDEX = []
ENC_ID_LOOKUP = {}  # enc_id -> item dict for O(1) lookups
LAST_ACTIVITY_TIME = time.time()
INACTIVITY_TIMEOUT_SECONDS = 900  # 15 minutes auto-lock
FAILED_LOGINS = {}  # IP -> {'count': int, 'lockout_until': float}
FAILED_LOGINS_LOCK = threading.Lock()
LOGIN_KDF_SEMAPHORE = threading.BoundedSemaphore(MAX_CONCURRENT_KDF_OPERATIONS)
VAULT_OPERATION_LOCK = threading.RLock()
MIGRATION_IN_PROGRESS = False

TRAY_ICON = None
SERVER_HTTPD = None
SERVER_HTTPS = None
SERVER_HTTP_LISTENERS = []
SERVER_HTTPS_LISTENERS = []


def configure_tls_store(directory: str | None = None):
    """Select the per-user directory that holds the server certificate and key."""
    global TLS_STORE_DIR, CERT_PATH, KEY_PATH, KEY_SECRET_PATH, _TLS_KEY_PASSPHRASE
    global PQ_CERT_PATH, PQ_KEY_PATH, TRUST_BUNDLE_PATH
    if directory is None:
        override = os.environ.get('CRYPTHAVEN_TLS_DIR')
        directory = os.path.abspath(override) if override else os.path.join(
            os.path.dirname(get_config_path()), "tls"
        )
    os.makedirs(directory, exist_ok=True)
    TLS_STORE_DIR = directory
    CERT_PATH = os.path.join(directory, "server_cert.pem")
    KEY_PATH = os.path.join(directory, "server_key.pem")
    KEY_SECRET_PATH = os.path.join(directory, "server_key.secret")
    # Second, post-quantum (ML-DSA-65) certificate for clients that can verify it.
    PQ_CERT_PATH = os.path.join(directory, "server_cert_mldsa65.pem")
    PQ_KEY_PATH = os.path.join(directory, "server_key_mldsa65.pem")
    # Both certificates: what a client should trust to verify either one.
    TRUST_BUNDLE_PATH = os.path.join(directory, "trust_bundle.pem")
    _TLS_KEY_PASSPHRASE = None


PQ_CERT_PATH = PQ_KEY_PATH = TRUST_BUNDLE_PATH = None
PQ_SIGNATURE_SCHEME = "mldsa65"
PQ_CERT_ENV = "CRYPTHAVEN_PQ_CERT"


def pq_auth_support() -> tuple[bool, str]:
    """Can this runtime serve an ML-DSA-65 certificate? (False, reason) if not or disabled."""
    if os.environ.get(PQ_CERT_ENV, "").strip().lower() in {"0", "off", "false", "no"}:
        return False, f"disabled by {PQ_CERT_ENV}"
    try:
        importlib.import_module("cryptography.hazmat.primitives.asymmetric.mldsa")
    except ImportError:
        return False, "the cryptography package has no ML-DSA support"
    if not hasattr(ssl.SSLContext, "set_server_sigalgs"):
        return False, f"Python {sys.version.split()[0]} cannot select TLS signature algorithms"
    try:
        ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).set_server_sigalgs(PQ_SIGNATURE_SCHEME)
    except (ssl.SSLError, ValueError):
        return False, f"{ssl.OPENSSL_VERSION} has no ML-DSA TLS signatures (OpenSSL 3.5+ is required)"
    return True, ""


_TLS_KEY_PASSPHRASE = None
_DPAPI_ENTROPY = b"CryptHaven TLS server key v1"


def _dpapi(data: bytes, protect: bool) -> bytes:
    """Protect/unprotect bytes for the current Windows user (CryptProtectData)."""
    import ctypes
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    def blob(value: bytes):
        buffer = ctypes.create_string_buffer(value, len(value))
        return DATA_BLOB(len(value), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char))), buffer

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    data_in, data_buffer = blob(data)
    entropy, entropy_buffer = blob(_DPAPI_ENTROPY)
    data_out = DATA_BLOB()
    if protect:
        function = crypt32.CryptProtectData
        function.argtypes = [ctypes.POINTER(DATA_BLOB), wintypes.LPCWSTR, ctypes.POINTER(DATA_BLOB),
                             ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(DATA_BLOB)]
        ok = function(ctypes.byref(data_in), "CryptHaven TLS", ctypes.byref(entropy), None, None, 0x1,
                      ctypes.byref(data_out))
    else:
        function = crypt32.CryptUnprotectData
        function.argtypes = [ctypes.POINTER(DATA_BLOB), ctypes.c_void_p, ctypes.POINTER(DATA_BLOB),
                             ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(DATA_BLOB)]
        ok = function(ctypes.byref(data_in), None, ctypes.byref(entropy), None, None, 0x1,
                      ctypes.byref(data_out))
    if not ok:
        raise OSError(f"DPAPI {'protect' if protect else 'unprotect'} failed ({ctypes.get_last_error()})")
    try:
        return ctypes.string_at(data_out.pbData, data_out.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(data_out.pbData, ctypes.c_void_p))
        del data_buffer, entropy_buffer


def tls_key_passphrase(create: bool = True) -> bytes | None:
    """Passphrase that encrypts the TLS private key, protected by DPAPI on Windows."""
    global _TLS_KEY_PASSPHRASE
    if _TLS_KEY_PASSPHRASE:
        return _TLS_KEY_PASSPHRASE
    if not TLS_STORE_DIR:
        configure_tls_store()
    if os.path.isfile(KEY_SECRET_PATH):
        with open(KEY_SECRET_PATH, 'rb') as secret_file:
            stored = secret_file.read()
        try:
            passphrase = _dpapi(stored, protect=False) if sys.platform == 'win32' else stored
        except OSError:
            if not create:
                return None
            passphrase = None
        if passphrase:
            _TLS_KEY_PASSPHRASE = passphrase
            return passphrase
    if not create:
        return None
    passphrase = base64.urlsafe_b64encode(secrets.token_bytes(32))
    stored = _dpapi(passphrase, protect=True) if sys.platform == 'win32' else passphrase
    atomic_write(KEY_SECRET_PATH, stored, mode=0o600)
    for stale in (CERT_PATH, KEY_PATH, PQ_CERT_PATH, PQ_KEY_PATH, TRUST_BUNDLE_PATH):
        if stale and os.path.exists(stale):
            os.remove(stale)
    _TLS_KEY_PASSPHRASE = passphrase
    return passphrase


def _certificate_pair_covers_listeners(cert_bytes: bytes, key_bytes: bytes, key_password) -> bool:
    try:
        certificate = x509.load_pem_x509_certificate(cert_bytes)
        private_key = serialization.load_pem_private_key(key_bytes, password=key_password)
        certificate_key = certificate.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        private_public_key = private_key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        if not secrets.compare_digest(certificate_key, private_public_key):
            return False
        san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        covered_ips = {str(value) for value in san.get_values_for_type(x509.IPAddress)}
        required_ips = {'127.0.0.1', *LAN_IPS}
        expires_at = getattr(certificate, 'not_valid_after_utc', None)
        if expires_at is None:
            expires_at = certificate.not_valid_after.replace(tzinfo=datetime.timezone.utc)
        return required_ips <= covered_ips and expires_at > (
            datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1)
        )
    except (OSError, ValueError, TypeError, x509.ExtensionNotFound):
        return False


def tls_certificate_is_current(cert_path=None, key_path=None) -> bool:
    """Validate that a stored certificate/encrypted key covers every active LAN listener."""
    if not TLS_STORE_DIR:
        configure_tls_store()
    cert_path, key_path = cert_path or CERT_PATH, key_path or KEY_PATH
    if not (os.path.isfile(cert_path) and os.path.isfile(key_path)):
        return False
    passphrase = tls_key_passphrase(create=False)
    if passphrase is None:
        return False
    try:
        with open(cert_path, 'rb') as cert_file, open(key_path, 'rb') as key_file:
            return _certificate_pair_covers_listeners(cert_file.read(), key_file.read(), passphrase)
    except OSError:
        return False


def _import_legacy_vault_certificate() -> bool:
    """Move a pre-0.3.3 certificate out of the vault folder, encrypting its key."""
    if not (LEGACY_CERT_PATH and os.path.isfile(LEGACY_CERT_PATH) and os.path.isfile(LEGACY_KEY_PATH)):
        return False
    try:
        with open(LEGACY_CERT_PATH, 'rb') as cert_file, open(LEGACY_KEY_PATH, 'rb') as key_file:
            cert_bytes, key_bytes = cert_file.read(), key_file.read()
        if not _certificate_pair_covers_listeners(cert_bytes, key_bytes, None):
            return False
        private_key = serialization.load_pem_private_key(key_bytes, password=None)
        encrypted_key = private_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(tls_key_passphrase()),
        )
        atomic_write(KEY_PATH, encrypted_key, mode=0o600)
        atomic_write(CERT_PATH, cert_bytes, mode=0o644)
        print("🔒 Moved the existing TLS certificate out of the vault folder; its key is now encrypted.")
        return True
    except (OSError, ValueError, TypeError):
        return False


def _remove_legacy_vault_certificate():
    for legacy in (LEGACY_KEY_PATH, LEGACY_CERT_PATH):
        if legacy and os.path.isfile(legacy):
            try:
                os.remove(legacy)
            except OSError as exc:
                print(f"TLS cleanup notice: could not remove {os.path.basename(legacy)}: {exc}")


def build_self_signed_certificate_pair(common_name: str, lan_ips, key_password: bytes | None = None,
                                       algorithm: str = "rsa2048") -> tuple[bytes, bytes]:
    """Return (private_key_pem, certificate_pem) for a self-signed TLS certificate.

    algorithm "rsa2048" (classical, what browsers accept) or "mldsa65"
    (FIPS 204 ML-DSA-65, post-quantum; served only to clients that offer it).
    """
    if algorithm == "mldsa65":
        from cryptography.hazmat.primitives.asymmetric import mldsa
        key, signature_hash = mldsa.MLDSA65PrivateKey.generate(), None
    else:
        key, signature_hash = rsa.generate_private_key(public_exponent=65537, key_size=2048), hashes.SHA256()
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CryptHaven TLS"),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])

    cert = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        issuer
    ).public_key(
        key.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.datetime.now(datetime.timezone.utc)
    ).not_valid_after(
        datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=3650)
    ).add_extension(
        x509.SubjectAlternativeName([
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
            *[x509.IPAddress(ipaddress.ip_address(address)) for address in lan_ips],
        ]),
        critical=False,
    ).sign(key, signature_hash)

    private_key_bytes = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=(serialization.BestAvailableEncryption(key_password)
                              if key_password else serialization.NoEncryption()),
    )
    return private_key_bytes, cert.public_bytes(serialization.Encoding.PEM)


def generate_self_signed_ssl_certificate():
    """Ensure a current self-signed RSA-2048 certificate in the per-user TLS store.

    The private key is stored encrypted (PKCS#8) under a random passphrase that
    Windows DPAPI binds to the current user, never beside the portable vault.
    """
    if not TLS_STORE_DIR:
        configure_tls_store()
    if tls_certificate_is_current() or (_import_legacy_vault_certificate() and tls_certificate_is_current()):
        _remove_legacy_vault_certificate()
        ensure_pq_certificate()
        return True

    try:
        private_key_bytes, certificate_bytes = build_self_signed_certificate_pair(
            LOCAL_IP, LAN_IPS, key_password=tls_key_passphrase()
        )
        atomic_write(KEY_PATH, private_key_bytes, mode=0o600)
        atomic_write(CERT_PATH, certificate_bytes, mode=0o644)

        _remove_legacy_vault_certificate()
        print("🔒 Auto-generated 2048-bit RSA Self-Signed TLS Certificate & Key.")
        ensure_pq_certificate()
        return True
    except Exception as e:
        print(f"SSL Generation Warning: {e}")
        return False


def ensure_pq_certificate() -> bool:
    """Keep an ML-DSA-65 certificate beside the classical one (optional; never blocks HTTPS)."""
    supported, reason = pq_auth_support()
    if not supported:
        for stale in (PQ_CERT_PATH, PQ_KEY_PATH):
            if stale and os.path.exists(stale) and reason.startswith("disabled"):
                os.remove(stale)
        write_trust_bundle()
        return False
    try:
        if not tls_certificate_is_current(PQ_CERT_PATH, PQ_KEY_PATH):
            private_key_bytes, certificate_bytes = build_self_signed_certificate_pair(
                LOCAL_IP, LAN_IPS, key_password=tls_key_passphrase(), algorithm="mldsa65")
            atomic_write(PQ_KEY_PATH, private_key_bytes, mode=0o600)
            atomic_write(PQ_CERT_PATH, certificate_bytes, mode=0o644)
            print("🔒 Auto-generated ML-DSA-65 (post-quantum) self-signed TLS certificate.")
        write_trust_bundle()
        return True
    except Exception as exc:
        print(f"Post-quantum certificate notice: {exc}; serving the classical certificate only.")
        return False


def write_trust_bundle():
    """Both public certificates, for clients that pin or install CryptHaven's certificates."""
    parts = []
    for path in (CERT_PATH, PQ_CERT_PATH):
        if path and os.path.isfile(path):
            with open(path, 'rb') as handle:
                parts.append(handle.read().strip() + b"\n")
    if parts:
        atomic_write(TRUST_BUNDLE_PATH, b"".join(parts), mode=0o644)


# ── Transport Security: TLS key-exchange policy ────────────────────────────
# Governs only the HTTPS listener. Vault data, the key envelope and their
# on-disk formats are unaffected. Key exchange can be hybrid post-quantum
# (X25519 + ML-KEM-768); the server certificate is still RSA-2048/SHA-256, so
# server authentication remains classical.
TLS_HYBRID_GROUP = "X25519MLKEM768"
TLS_MODE_HYBRID = "hybrid"   # default: TLS 1.3 only, hybrid preferred, classical ECDHE fallback
TLS_MODE_STRICT = "strict"   # TLS 1.3 only, hybrid required; classical-only handshakes rejected
TLS_MODE_COMPAT = "compat"   # explicit legacy path: also accepts TLS 1.2 ECDHE clients
TLS_MODES = (TLS_MODE_HYBRID, TLS_MODE_STRICT, TLS_MODE_COMPAT)
TLS_MODE_ENV = "CRYPTHAVEN_TLS_MODE"
# OpenSSL 3.5+ group-list syntax. "/" closes a preference tuple: with the hybrid
# group alone in the first tuple, a client that supports it is moved to it
# (via HelloRetryRequest if needed) even when it led with a classical key share.
TLS_GROUP_POLICY = {
    TLS_MODE_HYBRID: f"{TLS_HYBRID_GROUP}/X25519:secp256r1:secp384r1",
    TLS_MODE_STRICT: TLS_HYBRID_GROUP,
    TLS_MODE_COMPAT: f"{TLS_HYBRID_GROUP}/X25519:secp256r1:secp384r1",
}
# TLS 1.2 is only reachable in compat mode: forward-secret AEAD suites only.
TLS_COMPAT_TLS12_CIPHERS = "ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!eNULL"
TLS_CLASSICAL_PROBE_GROUPS = "X25519:secp256r1:secp384r1"

TLS_MODE = TLS_MODE_HYBRID
TLS_POLICY_STATUS = {}


class TLSPolicyError(RuntimeError):
    """The requested TLS policy cannot be enforced; HTTPS must not start."""


def resolve_tls_mode(cli_value=None, env_value=None) -> str:
    """Choose the TLS mode. Unknown or conflicting settings fail closed."""
    def normalize(value, source):
        if value is None or not str(value).strip():
            return None
        normalized = str(value).strip().lower()
        if normalized not in TLS_MODES:
            raise TLSPolicyError(
                f"Unknown TLS mode {value!r} from {source}. Expected one of: {', '.join(TLS_MODES)}."
            )
        return normalized

    from_cli = normalize(cli_value, "--tls-mode")
    from_env = normalize(env_value, TLS_MODE_ENV)
    if from_cli and from_env and from_cli != from_env:
        raise TLSPolicyError(
            f"Conflicting TLS modes: --tls-mode {from_cli} and {TLS_MODE_ENV}={from_env}. "
            "Refusing to start HTTPS until only one mode is requested."
        )
    return from_cli or from_env or TLS_MODE_HYBRID


def tls_runtime_hybrid_support() -> tuple[bool, str]:
    """Report whether this Python/OpenSSL runtime can configure and observe X25519MLKEM768."""
    if not getattr(ssl, "HAS_TLSv1_3", False):
        return False, f"{ssl.OPENSSL_VERSION} has no TLS 1.3 support"
    if not hasattr(ssl.SSLContext, "set_groups") or not hasattr(ssl.SSLObject, "group"):
        return False, (
            f"Python {sys.version.split()[0]} lacks SSLContext.set_groups()/SSLSocket.group() "
            "(Python 3.15+ is required)"
        )
    probe = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    try:
        probe.set_groups(TLS_HYBRID_GROUP)
    except (ssl.SSLError, ValueError):
        return False, f"{ssl.OPENSSL_VERSION} does not implement {TLS_HYBRID_GROUP} (OpenSSL 3.5+ is required)"
    return True, ""


def build_server_tls_context(mode: str, certfile: str, keyfile: str, key_password=None,
                             pq_chain: tuple[str, str] | None = None) -> ssl.SSLContext:
    """Create the HTTPS server context for one TLS mode, or raise TLSPolicyError.

    pq_chain adds an ML-DSA-65 certificate. OpenSSL then picks the certificate
    per connection from the signature algorithms the client offers: ML-DSA for
    clients that support it, the classical certificate for everyone else.
    """
    if mode not in TLS_MODES:
        raise TLSPolicyError(f"Unknown TLS mode {mode!r}.")
    hybrid_supported, reason = tls_runtime_hybrid_support()
    if mode == TLS_MODE_STRICT and not hybrid_supported:
        raise TLSPolicyError(f"Strict TLS mode requires {TLS_HYBRID_GROUP} key exchange, but {reason}.")

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.options |= ssl.OP_NO_COMPRESSION | ssl.OP_CIPHER_SERVER_PREFERENCE | ssl.OP_NO_RENEGOTIATION
    if mode == TLS_MODE_COMPAT:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers(TLS_COMPAT_TLS12_CIPHERS)
    else:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    if hybrid_supported:
        ctx.set_groups(TLS_GROUP_POLICY[mode])
    ctx.load_cert_chain(certfile=certfile, keyfile=keyfile, password=key_password)
    if pq_chain:
        ctx.load_cert_chain(certfile=pq_chain[0], keyfile=pq_chain[1], password=key_password)
    return ctx


def _tls_memory_handshake(server_ctx: ssl.SSLContext, client_ctx: ssl.SSLContext):
    """Run one in-process TLS handshake over memory BIOs; raise ssl.SSLError on rejection."""
    client_in, client_out, server_in, server_out = (ssl.MemoryBIO() for _ in range(4))
    client = client_ctx.wrap_bio(client_in, client_out, server_side=False, server_hostname="127.0.0.1")
    server = server_ctx.wrap_bio(server_in, server_out, server_side=True)
    client_done = server_done = False
    for _ in range(16):
        if not client_done:
            try:
                client.do_handshake()
                client_done = True
            except ssl.SSLWantReadError:
                pass
        server_in.write(client_out.read())
        if not server_done:
            try:
                server.do_handshake()
                server_done = True
            except ssl.SSLWantReadError:
                pass
        client_in.write(server_out.read())
        if client_done and server_done:
            return server, client
    raise ssl.SSLError("TLS self-check handshake did not complete")


def _tls_probe_client_context(certificate_pem: str, groups: str, maximum_version=None, sigalgs=None) -> ssl.SSLContext:
    """A certificate-validating client that trusts only the server's own certificate(s)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cadata=certificate_pem)
    ctx.set_groups(groups)
    if sigalgs:
        ctx.set_server_sigalgs(sigalgs)
    if maximum_version is not None:
        ctx.maximum_version = maximum_version
    return ctx


# Signature schemes a browser offers today (no ML-DSA): used to prove the
# classical certificate is still what browsers get once ML-DSA is loaded.
TLS_CLASSICAL_SIGALGS = "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384"


def describe_certificate(certificate_pem: bytes) -> str:
    """Summarize the authentication algorithm actually used by the server certificate."""
    certificate = x509.load_pem_x509_certificate(certificate_pem)
    public_key = certificate.public_key()
    if type(public_key).__name__.startswith("MLDSA"):
        return f"{certificate.signature_algorithm_oid._name} self-signed (post-quantum authentication)"
    if isinstance(public_key, rsa.RSAPublicKey):
        key_label = f"RSA-{public_key.key_size}"
    else:
        key_label = type(public_key).__name__
    hash_algorithm = certificate.signature_hash_algorithm
    hash_label = hash_algorithm.name.upper() if hash_algorithm is not None else "unknown hash"
    if re.fullmatch(r"SHA\d+", hash_label):
        hash_label = f"SHA-{hash_label[3:]}"
    return f"{key_label} / {hash_label} self-signed (classical authentication, not post-quantum)"


def verify_tls_policy(server_ctx: ssl.SSLContext, mode: str, certificate_pem: str, pq_auth: bool = False) -> dict:
    """Prove the live server context's key-exchange policy with real in-memory handshakes.

    The probes run against the exact context object that wraps the listeners, in
    the running interpreter (including a packaged executable), and validate the
    certificate like a real client.
    """
    hybrid_supported, reason = tls_runtime_hybrid_support()
    report = {
        "mode": mode,
        "python": sys.version.split()[0],
        "openssl": ssl.OPENSSL_VERSION,
        "hybrid_supported": hybrid_supported,
        "probes": {},
        "failures": [],
    }
    if not hybrid_supported:
        report["verified"] = False
        report["reason"] = reason
        return report

    expectations = {
        # probe name: (client groups, client max TLS version, accept expected, group expected)
        "hybrid_client": (TLS_HYBRID_GROUP, None, True, TLS_HYBRID_GROUP),
        "hybrid_capable_classical_share_first": (f"X25519:{TLS_HYBRID_GROUP}", None, True, TLS_HYBRID_GROUP),
        "classical_only_tls13_client": (TLS_CLASSICAL_PROBE_GROUPS, None, mode != TLS_MODE_STRICT, None),
        "tls12_only_client": ("X25519:secp256r1", ssl.TLSVersion.TLSv1_2, mode == TLS_MODE_COMPAT, None),
    }
    expected_sigalg = {}
    if pq_auth:
        # A browser-like client must still get the classical certificate; an
        # ML-DSA client must get the post-quantum one.
        expectations["classical_signature_client"] = (TLS_HYBRID_GROUP, None, True, TLS_HYBRID_GROUP)
        expectations["pq_signature_client"] = (TLS_HYBRID_GROUP, None, True, TLS_HYBRID_GROUP)
        expected_sigalg = {"classical_signature_client": (TLS_CLASSICAL_SIGALGS, False),
                           "pq_signature_client": (PQ_SIGNATURE_SCHEME, True)}
    for name, (groups, maximum_version, expect_accept, expect_group) in expectations.items():
        sigalgs, want_pq = expected_sigalg.get(name, (None, None))
        try:
            client_ctx = _tls_probe_client_context(certificate_pem, groups, maximum_version, sigalgs)
            server, client = _tls_memory_handshake(server_ctx, client_ctx)
            outcome = {
                "accepted": True,
                "version": server.version(),
                "group": server.group(),
                "client_group": client.group(),
                "server_signature": server.server_sigalg() if hasattr(server, "server_sigalg") else None,
            }
        except ssl.SSLError as exc:
            outcome = {"accepted": False, "error": exc.reason or str(exc)}
        report["probes"][name] = outcome
        if outcome["accepted"] != expect_accept:
            report["failures"].append(
                f"{name}: expected {'accepted' if expect_accept else 'rejected'}, got {outcome}"
            )
        elif expect_group and outcome.get("group") != expect_group:
            report["failures"].append(f"{name}: expected group {expect_group}, got {outcome.get('group')}")
        elif want_pq is not None and (outcome.get("server_signature") == PQ_SIGNATURE_SCHEME) != want_pq:
            report["failures"].append(f"{name}: unexpected server signature {outcome.get('server_signature')}")
    report["verified"] = not report["failures"]
    return report


def prepare_https_context() -> ssl.SSLContext:
    """Build and self-verify the HTTPS context for TLS_MODE; raise TLSPolicyError if unenforceable."""
    global TLS_POLICY_STATUS
    pq_supported, pq_reason = pq_auth_support()
    pq_chain = (PQ_CERT_PATH, PQ_KEY_PATH) if (
        pq_supported and PQ_CERT_PATH and os.path.isfile(PQ_CERT_PATH) and os.path.isfile(PQ_KEY_PATH)) else None
    try:
        ctx = build_server_tls_context(TLS_MODE, CERT_PATH, KEY_PATH, key_password=tls_key_passphrase(), pq_chain=pq_chain)
    except ssl.SSLError as exc:
        if not pq_chain:
            raise
        print(f"Post-quantum certificate notice: OpenSSL refused it ({exc}); serving the classical certificate only.")
        pq_chain, pq_reason = None, f"OpenSSL refused the ML-DSA certificate ({exc})"
        ctx = build_server_tls_context(TLS_MODE, CERT_PATH, KEY_PATH, key_password=tls_key_passphrase())
    with open(CERT_PATH, "rb") as cert_file:
        certificate_pem = cert_file.read()
    trusted = certificate_pem
    pq_pem = None
    if pq_chain:
        with open(PQ_CERT_PATH, "rb") as cert_file:
            pq_pem = cert_file.read()
        trusted = certificate_pem.strip() + b"\n" + pq_pem
    report = verify_tls_policy(ctx, TLS_MODE, trusted.decode("ascii"), pq_auth=bool(pq_chain))
    report["certificate"] = describe_certificate(certificate_pem)
    report["pq_certificate"] = describe_certificate(pq_pem) if pq_pem else None
    report["pq_authentication"] = bool(pq_chain)
    report["pq_authentication_reason"] = "" if pq_chain else (pq_reason or "no ML-DSA certificate")
    report["minimum_tls_version"] = "TLSv1.2" if TLS_MODE == TLS_MODE_COMPAT else "TLSv1.3"
    report["groups"] = TLS_GROUP_POLICY[TLS_MODE] if report["hybrid_supported"] else "OpenSSL defaults"
    if report["hybrid_supported"] and not report["verified"]:
        raise TLSPolicyError(
            f"TLS {TLS_MODE} policy self-check failed; refusing to serve HTTPS: " + "; ".join(report["failures"])
        )
    TLS_POLICY_STATUS = report
    return ctx


def tls_policy_summary() -> str:
    """One human-readable line describing the enforced HTTPS key-exchange policy."""
    status = TLS_POLICY_STATUS
    if not status:
        return "TLS policy not initialized"
    if not status.get("hybrid_supported"):
        return (
            f"mode={status['mode']}, {status['minimum_tls_version']}+, CLASSICAL key exchange only "
            f"({status.get('reason')})"
        )
    fallback = {
        TLS_MODE_STRICT: "classical-only clients rejected",
        TLS_MODE_HYBRID: "classical TLS 1.3 fallback allowed",
        TLS_MODE_COMPAT: "classical TLS 1.2/1.3 fallback allowed",
    }[status["mode"]]
    auth = ("ML-DSA-65 certificate for clients that support it, RSA-2048 otherwise"
            if status.get("pq_authentication") else "RSA-2048 certificate")
    return (
        f"mode={status['mode']}, {status['minimum_tls_version']}+, prefers {TLS_HYBRID_GROUP}, "
        f"{fallback}; {auth}; self-check {'passed' if status.get('verified') else 'FAILED'} ({status['openssl']})"
    )

# ── v2 Encryption Core (AES-256-GCM + DEK/KEK) ───────────────────────────

def derive_kek(password: str, salt: bytes, *, time_cost=ARGON2_TIME_COST,
               memory_cost=ARGON2_MEMORY_COST, parallelism=ARGON2_PARALLELISM) -> bytes:
    """Derive a 256-bit Key Encryption Key from password using Argon2id."""
    return hash_secret_raw(
        secret=password.encode('utf-8'),
        salt=salt,
        time_cost=time_cost,
        memory_cost=memory_cost,
        parallelism=parallelism,
        hash_len=32,
        type=Argon2Type.ID
    )

def generate_dek() -> bytes:
    """Generate a random 256-bit Data Encryption Key."""
    return secrets.token_bytes(DEK_SIZE)

def wrap_dek(dek: bytes, kek: bytes, aad: bytes | None = None) -> bytes:
    """Encrypt the DEK with the KEK using AES-256-GCM. Returns nonce(12) + ciphertext+tag."""
    nonce = secrets.token_bytes(NONCE_SIZE)
    aesgcm = AESGCM(kek)
    ciphertext = aesgcm.encrypt(nonce, dek, aad)
    return nonce + ciphertext

def unwrap_dek(wrapped: bytes, kek: bytes, aad: bytes | None = None) -> bytes:
    """Decrypt the DEK using the KEK. Input: nonce(12) + ciphertext+tag."""
    if len(wrapped) != NONCE_SIZE + DEK_SIZE + 16:
        raise ValueError("Invalid wrapped DEK length")
    nonce = wrapped[:NONCE_SIZE]
    ciphertext = wrapped[NONCE_SIZE:]
    aesgcm = AESGCM(kek)
    return aesgcm.decrypt(nonce, ciphertext, aad)

def content_aad(context: str | bytes | None) -> bytes:
    if context is None:
        context = b"generic"
    elif isinstance(context, str):
        context = context.encode('utf-8')
    return CONTENT_AAD_PREFIX + context


def vault_encrypt(plaintext: bytes, dek: bytes, context: str | bytes | None = None) -> bytes:
    """Encrypt v3 data with AES-256-GCM and bind it to its application context."""
    nonce = secrets.token_bytes(NONCE_SIZE)
    aesgcm = AESGCM(dek)
    ciphertext = aesgcm.encrypt(nonce, plaintext, content_aad(context))
    return b'\x03' + nonce + ciphertext

def vault_decrypt(data: bytes, dek: bytes, fernet_fallback=None,
                  context: str | bytes | None = None) -> bytes:
    """Decrypt v3 context-bound data, v2 AES-GCM data, or legacy Fernet data."""
    if len(data) < 1 + NONCE_SIZE + 16:
        if fernet_fallback is not None and not data.startswith((b'\x02', b'\x03')):
            return fernet_fallback.decrypt(data)
        raise ValueError("Encrypted payload is truncated")
    if data[0:1] in (b'\x02', b'\x03'):
        version = data[0]
        if version == 2 and LEGACY_PAYLOADS_REJECTED:
            raise ValueError("Legacy v2 payload rejected: this vault is sealed to v3")
        nonce = data[1:1 + NONCE_SIZE]
        ciphertext = data[1 + NONCE_SIZE:]
        aesgcm = AESGCM(dek)
        aad = content_aad(context) if version == 3 else None
        return aesgcm.decrypt(nonce, ciphertext, aad)
    else:
        if fernet_fallback is not None:
            return fernet_fallback.decrypt(data)
        raise ValueError("Legacy Fernet format detected but no fallback key provided")


LEGACY_PAYLOADS_REJECTED = False
_FORMAT_CACHE = None


def _locked_payload_version(path: str) -> int:
    """Header read that never overlaps an index commit or deletion of the same file."""
    with VAULT_OPERATION_LOCK:
        return encrypted_payload_version(path)


def encrypted_payload_version(path: str) -> int:
    """Return the on-disk ciphertext version without decrypting the payload."""
    with open(path, 'rb') as payload_file:
        marker = payload_file.read(1)
    if marker == b'\x02':
        return 2
    if marker == b'\x03':
        return 3
    return 1


_SCAN_LOCK = threading.Lock()
_SCAN_STATE = {"generation": 0, "thread": None, "legacy": None}
# Tests that manipulate vault files directly right after unlock run the scan inline.
VAULT_SCAN_IN_BACKGROUND = True


def active_vault_format_version() -> int | None:
    """Exact ciphertext format of the unlocked vault (waits for the unlock-time scan)."""
    if ACTIVE_DEK is None and ACTIVE_FERNET is None:
        return None
    wait_for_vault_scan()
    with _SCAN_LOCK:
        if _FORMAT_CACHE is not None:
            return _FORMAT_CACHE
    return _scan_vault_format_version()


def vault_format_version_estimate() -> int | None:
    """Non-blocking format for UI status: exact once the background scan has finished."""
    if ACTIVE_DEK is None and ACTIVE_FERNET is None:
        return None
    if _FORMAT_CACHE is not None:
        return _FORMAT_CACHE
    if ACTIVE_FERNET is not None and ACTIVE_DEK is None:
        return 1
    if not os.path.exists(KEY_ENVELOPE_PATH):
        return 2
    return 3


def wait_for_vault_scan(timeout: float | None = None):
    thread = _SCAN_STATE.get("thread")
    if thread is not None and thread is not threading.current_thread():
        thread.join(timeout)


def cached_legacy_payloads() -> list:
    wait_for_vault_scan()
    legacy = _SCAN_STATE.get("legacy")
    return list(legacy) if legacy is not None else legacy_payload_items()


def _run_vault_scan(generation: int):
    """One pass over payload headers: exact format version plus the v3 seal decision.

    Runs in the background after unlock so that opening thousands of files (and
    any antivirus inspection of them) never delays sign-in.
    """
    global _FORMAT_CACHE, LEGACY_PAYLOADS_REJECTED
    try:
        version = _scan_vault_format_version()
        legacy = legacy_payload_items() if os.path.exists(KEY_ENVELOPE_PATH) else []
        index_is_v3 = os.path.exists(INDEX_PATH) and _locked_payload_version(INDEX_PATH) == 3
    except (OSError, ValueError):
        return
    with _SCAN_LOCK:
        if generation != _SCAN_STATE["generation"] or (ACTIVE_DEK is None and ACTIVE_FERNET is None):
            return
        _FORMAT_CACHE = version
        _SCAN_STATE["legacy"] = legacy
        LEGACY_PAYLOADS_REJECTED = bool(ACTIVE_DEK is not None and os.path.exists(KEY_ENVELOPE_PATH)
                                        and index_is_v3 and not legacy)


def legacy_payload_items() -> list:
    """Indexed payloads still in the AAD-less v2 format (expected only before migration)."""
    found = []
    for item in list(DECRYPTED_INDEX):
        for identifier, kind in ((item.get('enc_id'), 'media'), (item.get('enc_thumb_id'), 'thumb')):
            if not identifier or is_internal_placeholder(item):
                continue
            try:
                payload_path = safe_vault_path(identifier)
                if os.path.isfile(payload_path) and _locked_payload_version(payload_path) == 2:
                    found.append({'enc_id': identifier, 'name': item.get('name', ''), 'kind': kind})
            except (OSError, ValueError):
                continue
    return found


def _scan_vault_format_version() -> int | None:
    """Report the unlocked vault's actual ciphertext format, not just its metadata layout."""
    if ACTIVE_FERNET is not None and ACTIVE_DEK is None:
        return 1
    if ACTIVE_DEK is not None and os.path.exists(INDEX_PATH):
        # Original v2 vaults use separate salt/wrapped-DEK files. They still need
        # an envelope migration even if a recent index write already emitted v3.
        if not os.path.exists(KEY_ENVELOPE_PATH):
            return 2
        versions = {_locked_payload_version(INDEX_PATH)}
        for item in list(DECRYPTED_INDEX):
            for identifier in (item.get('enc_id'), item.get('enc_thumb_id')):
                if identifier:
                    payload_path = safe_vault_path(identifier)
                    if os.path.isfile(payload_path):
                        versions.add(_locked_payload_version(payload_path))
        if versions <= {3}:
            return 3
        if versions <= {2, 3} and 2 in versions:
            return 2
    return None


def current_envelope_version() -> int | None:
    """Version of the vault's key envelope, or None when there is none (or it is unreadable)."""
    try:
        with open(KEY_ENVELOPE_PATH, 'r', encoding='utf-8') as handle:
            version = json.load(handle).get("version")
    except (OSError, ValueError, AttributeError):
        return None
    return version if version in KEY_ENVELOPE_VERSIONS else None


def large_files_enabled() -> bool:
    return current_envelope_version() == LARGE_FILES_ENVELOPE_VERSION


def key_envelope_header(salt: bytes, *, time_cost=ARGON2_TIME_COST,
                        memory_cost=ARGON2_MEMORY_COST,
                        parallelism=ARGON2_PARALLELISM,
                        version=KEY_ENVELOPE_VERSION) -> dict:
    if version not in KEY_ENVELOPE_VERSIONS:
        raise ValueError("Unsupported key envelope version")
    return {
        "magic": KEY_ENVELOPE_MAGIC,
        "version": version,
        "kdf": "argon2id",
        "time_cost": time_cost,
        "memory_cost": memory_cost,
        "parallelism": parallelism,
        "salt": base64.b64encode(salt).decode('ascii'),
    }


def key_envelope_aad(header: dict) -> bytes:
    return json.dumps(header, sort_keys=True, separators=(',', ':')).encode('utf-8')


def create_key_envelope(password: str, dek: bytes, version: int | None = None) -> bytes:
    """A fresh envelope for dek. It keeps the vault's current version (never downgrades)."""
    salt = secrets.token_bytes(KEK_SALT_SIZE)
    header = key_envelope_header(salt, version=version or current_envelope_version() or KEY_ENVELOPE_VERSION)
    kek = derive_kek(password, salt)
    wrapped = wrap_dek(dek, kek, key_envelope_aad(header))
    envelope = dict(header)
    envelope["wrapped_dek"] = base64.b64encode(wrapped).decode('ascii')
    return (json.dumps(envelope, sort_keys=True, indent=2) + "\n").encode('utf-8')


def read_key_envelope(password: str) -> bytes:
    with open(KEY_ENVELOPE_PATH, 'r', encoding='utf-8') as envelope_file:
        envelope = json.load(envelope_file)
    if envelope.get("magic") != KEY_ENVELOPE_MAGIC or envelope.get("version") not in KEY_ENVELOPE_VERSIONS:
        raise ValueError("Unsupported key envelope")
    if envelope.get("kdf") != "argon2id":
        raise ValueError("Unsupported key derivation function")
    time_cost = int(envelope.get("time_cost", 0))
    memory_cost = int(envelope.get("memory_cost", 0))
    parallelism = int(envelope.get("parallelism", 0))
    if not (1 <= time_cost <= 10 and 8192 <= memory_cost <= 1048576 and 1 <= parallelism <= 16):
        raise ValueError("Unsafe key derivation parameters")
    salt = base64.b64decode(envelope["salt"], validate=True)
    wrapped = base64.b64decode(envelope["wrapped_dek"], validate=True)
    if len(salt) != KEK_SALT_SIZE:
        raise ValueError("Invalid key envelope salt")
    header = key_envelope_header(
        salt, time_cost=time_cost, memory_cost=memory_cost, parallelism=parallelism,
        version=envelope["version"]
    )
    kek = derive_kek(
        password, salt, time_cost=time_cost, memory_cost=memory_cost,
        parallelism=parallelism
    )
    return unwrap_dek(wrapped, kek, key_envelope_aad(header))

def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100_000,
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode('utf-8')))

def save_index():
    """Save the decrypted index to disk, encrypted with the active key.

    Raises when the vault is locked so callers never continue (for example by
    deleting ciphertext) after an index commit that did not happen.
    """
    with VAULT_OPERATION_LOCK:
        if ACTIVE_DEK is None and ACTIVE_FERNET is None:
            raise RuntimeError("Vault is locked; the index was not saved")
        new_json_bytes = json.dumps(DECRYPTED_INDEX, indent=2).encode('utf-8')
        if ACTIVE_DEK is not None:
            ciphertext = vault_encrypt(new_json_bytes, ACTIVE_DEK, context="index")
        else:
            ciphertext = ACTIVE_FERNET.encrypt(new_json_bytes)
        atomic_write(INDEX_PATH, ciphertext)


def validate_encrypted_id(value: str) -> str:
    allowed = set(string.ascii_letters + string.digits + '._-')
    if not isinstance(value, str) or not value or len(value) > 128 or any(ch not in allowed for ch in value):
        raise ValueError("Invalid encrypted file identifier")
    if value in {'.', '..'}:
        raise ValueError("Invalid encrypted file identifier")
    return value

def sanitize_decrypted_index():
    """Ensure every item in DECRYPTED_INDEX has valid, non-null properties."""
    global DECRYPTED_INDEX, ENC_ID_LOOKUP
    valid_items = []
    seen_ids = set()
    for item in DECRYPTED_INDEX:
        if not isinstance(item, dict):
            continue
        if not item.get('enc_id'):
            item['enc_id'] = f"enc_{secrets.token_hex(8)}.enc"
        item['enc_id'] = validate_encrypted_id(item['enc_id'])
        if item['enc_id'] in seen_ids:
            raise ValueError("Duplicate encrypted file identifier in vault index")
        seen_ids.add(item['enc_id'])
        if not item.get('name'):
            item['name'] = 'unnamed'
        if item.get('subfolder') is None:
            item['subfolder'] = ''
        if 'starred' not in item or item['starred'] is None:
            item['starred'] = False
        if 'enc_thumb_id' not in item:
            item['enc_thumb_id'] = None
        elif item['enc_thumb_id'] is not None:
            item['enc_thumb_id'] = validate_encrypted_id(item['enc_thumb_id'])
        if 'is_live_photo' not in item or item['is_live_photo'] is None:
            item['is_live_photo'] = False
        if 'is_video' not in item or item['is_video'] is None:
            item['is_video'] = False
        if 'size' not in item or item['size'] is None:
            item['size'] = 0
        if 'mtime' not in item or item['mtime'] is None:
            item['mtime'] = 0
        valid_items.append(item)

    DECRYPTED_INDEX = valid_items
    ENC_ID_LOOKUP = {item['enc_id']: item for item in DECRYPTED_INDEX}

def load_vault(password: str, *, allow_initialize=False):
    """Unlock a valid vault, or explicitly initialize a provably empty local vault."""
    global ACTIVE_FERNET, ACTIVE_DEK, DECRYPTED_INDEX, ENC_ID_LOOKUP, LAST_ACTIVITY_TIME

    state = vault_metadata_state(VAULT_FOLDER)
    if state == "damaged":
        return False, "Vault metadata is incomplete. Refusing destructive reinitialization."

    if state == "empty":
        if not allow_initialize:
            return False, "Vault initialization is only allowed from the local machine."
        if len(password) < MIN_PASSWORD_LENGTH:
            return False, f"Password must be at least {MIN_PASSWORD_LENGTH} characters."

        dek = generate_dek()
        envelope_bytes = create_key_envelope(password, dek)
        ciphertext = vault_encrypt(
            json.dumps([]).encode('utf-8'), dek, context="index"
        )
        try:
            atomic_write(KEY_ENVELOPE_PATH, envelope_bytes)
            atomic_write(INDEX_PATH, ciphertext)
        except Exception:
            ACTIVE_DEK = None
            DECRYPTED_INDEX = []
            ENC_ID_LOOKUP = {}
            raise

        ACTIVE_DEK = dek
        ACTIVE_FERNET = None
        DECRYPTED_INDEX = []
        ENC_ID_LOOKUP = {}
        LAST_ACTIVITY_TIME = time.time()
        refresh_vault_seal()
        return True, "Vault initialized & unlocked"

    if state in {"v2", "v3"}:
        try:
            if state == "v3":
                dek = read_key_envelope(password)
            else:
                with open(SALT_PATH, 'rb') as sf:
                    salt = sf.read()
                with open(DEK_PATH, 'rb') as df:
                    wrapped_dek = df.read()
                if len(salt) != KEK_SALT_SIZE:
                    raise ValueError("Invalid vault salt")
                dek = unwrap_dek(wrapped_dek, derive_kek(password, salt))
        except Exception:
            return False, "Invalid Password"

        try:
            with open(INDEX_PATH, 'rb') as idx_f:
                ciphertext = idx_f.read()
            plaintext = vault_decrypt(ciphertext, dek, context="index")
            candidate_index = json.loads(plaintext.decode('utf-8'))
            if not isinstance(candidate_index, list):
                raise ValueError("Vault index must be a list")
            DECRYPTED_INDEX = candidate_index
            sanitize_decrypted_index()
        except Exception:
            DECRYPTED_INDEX = []
            ENC_ID_LOOKUP = {}
            return False, "Vault index failed authentication or is corrupt"

        ACTIVE_DEK = dek
        ACTIVE_FERNET = None
        LAST_ACTIVITY_TIME = time.time()
        refresh_vault_seal()
        return True, "Vault unlocked successfully"

    # Legacy Fernet vault.
    with open(SALT_PATH, 'rb') as sf:
        salt = sf.read()
    try:
        fernet = Fernet(derive_key(password, salt))
        with open(INDEX_PATH, 'rb') as idx_f:
            plaintext = fernet.decrypt(idx_f.read())
        candidate_index = json.loads(plaintext.decode('utf-8'))
        if not isinstance(candidate_index, list):
            raise ValueError("Vault index must be a list")
        DECRYPTED_INDEX = candidate_index
        sanitize_decrypted_index()
    except Exception:
        DECRYPTED_INDEX = []
        ENC_ID_LOOKUP = {}
        return False, "Invalid Password"

    ACTIVE_FERNET = fernet
    ACTIVE_DEK = None
    LAST_ACTIVITY_TIME = time.time()
    refresh_vault_seal()
    return True, "Vault unlocked successfully (legacy format — migration available)"


def refresh_vault_seal():
    """Start the background format scan that may seal a fully-v3 vault.

    Once sealed, AAD-less v2 payloads are refused for the rest of the session: a
    v2 payload can only appear in a fully migrated vault if someone swapped an
    old ciphertext in, so it is rejected instead of being served.
    """
    global LEGACY_PAYLOADS_REJECTED, _FORMAT_CACHE
    with _SCAN_LOCK:
        LEGACY_PAYLOADS_REJECTED = False
        _FORMAT_CACHE = None
        _SCAN_STATE["generation"] += 1
        _SCAN_STATE["legacy"] = None
        _SCAN_STATE["thread"] = None
        if ACTIVE_DEK is None and ACTIVE_FERNET is None:
            return
        generation = _SCAN_STATE["generation"]
        if not VAULT_SCAN_IN_BACKGROUND:
            thread = None
        else:
            thread = threading.Thread(target=_run_vault_scan, args=(generation,), daemon=True)
            _SCAN_STATE["thread"] = thread
    if thread is None:
        _run_vault_scan(generation)
    else:
        thread.start()


def lock_vault():
    """Lock the vault — clear all keys, caches and session state from memory."""
    global ACTIVE_FERNET, ACTIVE_DEK, DECRYPTED_INDEX, ENC_ID_LOOKUP, LEGACY_PAYLOADS_REJECTED, _FORMAT_CACHE
    ACTIVE_FERNET = None
    ACTIVE_DEK = None
    DECRYPTED_INDEX = []
    ENC_ID_LOOKUP = {}
    LEGACY_PAYLOADS_REJECTED = False
    _FORMAT_CACHE = None
    with _SCAN_LOCK:
        _SCAN_STATE["generation"] += 1
        _SCAN_STATE["legacy"] = None
    ACTIVE_SESSIONS.clear()
    clear_media_caches()


def change_vault_password(old_password: str, new_password: str):
    """Verify the current password and atomically replace the v3 key envelope."""
    if ACTIVE_DEK is None:
        raise ValueError("Please migrate the legacy vault before changing its password")
    if len(new_password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"New password must be at least {MIN_PASSWORD_LENGTH} characters")

    with VAULT_OPERATION_LOCK:
        if os.path.exists(KEY_ENVELOPE_PATH):
            verified_dek = read_key_envelope(old_password)
        else:
            with open(SALT_PATH, 'rb') as salt_file:
                old_salt = salt_file.read()
            with open(DEK_PATH, 'rb') as wrapped_file:
                wrapped = wrapped_file.read()
            verified_dek = unwrap_dek(wrapped, derive_kek(old_password, old_salt))
        if not secrets.compare_digest(verified_dek, ACTIVE_DEK):
            raise ValueError("Active DEK mismatch")

        atomic_write(KEY_ENVELOPE_PATH, create_key_envelope(new_password, ACTIVE_DEK))
        for legacy_key_path in (SALT_PATH, DEK_PATH):
            try:
                if os.path.exists(legacy_key_path):
                    os.remove(legacy_key_path)
            except OSError:
                pass

def _same_ciphertext_header(left: str, right: str) -> bool:
    """Cheap equality check: size plus format marker and nonce (any re-encryption changes the nonce)."""
    try:
        if os.path.getsize(left) != os.path.getsize(right):
            return False
        with open(left, 'rb') as a, open(right, 'rb') as b:
            return a.read(64) == b.read(64)
    except OSError:
        return False


GDRIVE_CACHE_PATH = None
GDRIVE_CACHE_TIME = 0

def find_google_drive_folder():
    """Detect Google Drive mounted folder on Windows (cached for 60s)."""
    global GDRIVE_CACHE_PATH, GDRIVE_CACHE_TIME
    now = time.time()
    if GDRIVE_CACHE_PATH is not None and (now - GDRIVE_CACHE_TIME < 60):
        if os.path.exists(GDRIVE_CACHE_PATH):
            return GDRIVE_CACHE_PATH

    user_home = os.path.expanduser('~')
    fast_candidates = [
        os.path.join(user_home, "Google Drive", "My Drive"),
        os.path.join(user_home, "Google Drive"),
        os.path.join(user_home, "My Drive"),
        "G:\\My Drive",
        "G:\\Google Drive",
        "GDrive:\\My Drive"
    ]
    for path in fast_candidates:
        if os.path.exists(path) and os.path.isdir(path):
            GDRIVE_CACHE_PATH = path
            GDRIVE_CACHE_TIME = now
            return path

    for letter in string.ascii_uppercase:
        p1 = f"{letter}:\\My Drive"
        p2 = f"{letter}:\\Google Drive"
        if os.path.exists(p1) and os.path.isdir(p1):
            GDRIVE_CACHE_PATH = p1
            GDRIVE_CACHE_TIME = now
            return p1
        if os.path.exists(p2) and os.path.isdir(p2):
            GDRIVE_CACHE_PATH = p2
            GDRIVE_CACHE_TIME = now
            return p2

    GDRIVE_CACHE_PATH = None
    GDRIVE_CACHE_TIME = now
    return None

def perform_google_drive_backup():
    """Copies/updates fully encrypted vault package to Google Drive."""
    gdrive_root = find_google_drive_folder()
    if not gdrive_root:
        return False, "Google Drive folder not found on this computer. Please ensure Google Drive for Desktop is installed and logged in.", None, 0, 0

    target_backup_dir = os.path.join(gdrive_root, "EncryptedVault_Backup")
    target_data_dir = os.path.join(target_backup_dir, "data")
    os.makedirs(target_data_dir, exist_ok=True)

    copied_files_count = 0
    total_bytes_copied = 0

    main_files = [INDEX_PATH]
    if os.path.exists(KEY_ENVELOPE_PATH):
        main_files.append(KEY_ENVELOPE_PATH)
    else:
        main_files.append(SALT_PATH)
        if os.path.exists(DEK_PATH):
            main_files.append(DEK_PATH)

    for main_file in main_files:
        if os.path.exists(main_file):
            dest_file = os.path.join(target_backup_dir, os.path.basename(main_file))
            if not os.path.exists(dest_file) or not _same_ciphertext_header(main_file, dest_file):
                shutil.copy2(main_file, dest_file)
                copied_files_count += 1
                total_bytes_copied += os.path.getsize(main_file)

    if os.path.exists(DATA_DIR):
        for fname in os.listdir(DATA_DIR):
            src_p = os.path.join(DATA_DIR, fname)
            dst_p = os.path.join(target_data_dir, fname)

            if os.path.isfile(src_p):
                if not os.path.exists(dst_p) or not _same_ciphertext_header(src_p, dst_p):
                    shutil.copy2(src_p, dst_p)
                    copied_files_count += 1
                    total_bytes_copied += os.path.getsize(src_p)

    copied_mb = f"{total_bytes_copied / (1024*1024):.2f} MB"
    return True, f"Cloud backup complete to {target_backup_dir}", target_backup_dir, copied_files_count, copied_mb
class MediaError(Exception):
    """A media item cannot be rendered safely."""


MEDIA_DECODE_SLOTS = threading.BoundedSemaphore(2)
_MEDIA_CACHE_LOCK = threading.Lock()
_PREVIEW_CACHE: "OrderedDict[str, tuple[bytes, str]]" = OrderedDict()
_PREVIEW_CACHE_SIZE = 0
_PLAINTEXT_CACHE = {"id": None, "data": None}
NATIVE_IMAGE_TYPES = {'JPEG': 'image/jpeg', 'PNG': 'image/png', 'GIF': 'image/gif', 'WEBP': 'image/webp'}
STILL_IMAGE_BRANDS = {b'heic', b'heix', b'hevc', b'hevx', b'heim', b'heis', b'mif1', b'msf1', b'avif', b'avis'}


def clear_media_caches():
    global _PREVIEW_CACHE_SIZE
    with _MEDIA_CACHE_LOCK:
        _PREVIEW_CACHE.clear()
        _PREVIEW_CACHE_SIZE = 0
        _PLAINTEXT_CACHE["id"] = None
        _PLAINTEXT_CACHE["data"] = None


def preview_cache_get(key: str):
    with _MEDIA_CACHE_LOCK:
        value = _PREVIEW_CACHE.get(key)
        if value is not None:
            _PREVIEW_CACHE.move_to_end(key)
        return value


def preview_cache_put(key: str, value: tuple):
    global _PREVIEW_CACHE_SIZE
    size = len(value[0])
    if size > PREVIEW_CACHE_BYTES // 4:
        return
    with _MEDIA_CACHE_LOCK:
        if key in _PREVIEW_CACHE:
            _PREVIEW_CACHE_SIZE -= len(_PREVIEW_CACHE.pop(key)[0])
        _PREVIEW_CACHE[key] = value
        _PREVIEW_CACHE_SIZE += size
        while _PREVIEW_CACHE_SIZE > PREVIEW_CACHE_BYTES and _PREVIEW_CACHE:
            _, evicted = _PREVIEW_CACHE.popitem(last=False)
            _PREVIEW_CACHE_SIZE -= len(evicted[0])


def sniff_video_type(data: bytes) -> str | None:
    """Content type for video containers browsers can stream, or None."""
    if len(data) >= 12 and data[4:8] == b'ftyp':
        return None if data[8:12] in STILL_IMAGE_BRANDS else 'video/mp4'
    if data[:4] == b'\x1a\x45\xdf\xa3':
        return 'video/webm'
    if data[:4] == b'RIFF' and data[8:12] == b'AVI ':
        return 'video/x-msvideo'
    return None


def identify_image(data: bytes) -> tuple[str, tuple[int, int]]:
    """Format and size from the header only (no pixel decoding)."""
    try:
        with Image.open(io.BytesIO(data)) as image:
            return image.format or '', image.size
    except (Image.DecompressionBombError, Image.DecompressionBombWarning) as exc:
        raise MediaError("Image dimensions exceed the safety limit") from exc
    except Exception as exc:
        raise MediaError("Not a supported image") from exc


def render_image(data: bytes, max_edge: int, quality: int) -> bytes:
    """Decode within a pixel budget, apply EXIF orientation, fit and re-encode as JPEG."""
    with MEDIA_DECODE_SLOTS:
        try:
            with Image.open(io.BytesIO(data)) as image:
                if image.format == 'JPEG':
                    # DCT scaling decodes straight to roughly the target size.
                    image.draft('RGB', (max_edge, max_edge))
                if image.size[0] * image.size[1] > MEDIA_DECODE_MAX_PIXELS:
                    raise MediaError("Image is too large to render safely")
                image.seek(0)
                rendered = ImageOps.exif_transpose(image)
                rendered.thumbnail((max_edge, max_edge), Image.LANCZOS)
                if rendered.mode in ('RGBA', 'LA', 'P', 'PA'):
                    rendered = rendered.convert('RGBA')
                    backdrop = Image.new('RGB', rendered.size, (24, 28, 36))
                    backdrop.paste(rendered, mask=rendered.getchannel('A'))
                    rendered = backdrop
                elif rendered.mode != 'RGB':
                    rendered = rendered.convert('RGB')
                output = io.BytesIO()
                rendered.save(output, 'JPEG', quality=quality, optimize=True, progressive=True)
                return output.getvalue()
        except MediaError:
            raise
        except (Image.DecompressionBombError, Image.DecompressionBombWarning) as exc:
            raise MediaError("Image dimensions exceed the safety limit") from exc
        except Exception as exc:
            raise MediaError("Image could not be decoded") from exc


def classify_upload(data: bytes, filename: str) -> str:
    """Return 'video' or 'image' for acceptable uploads; raise MediaError otherwise."""
    if sniff_video_type(data):
        return 'video'
    identify_image(data)
    return 'image'


def safe_child_path(root: str, *parts: str) -> str:
    """Resolve a child path beneath root, including symlink/junction resolution."""
    root_path = os.path.normcase(os.path.realpath(os.path.abspath(root)))
    full_path = os.path.normcase(os.path.realpath(os.path.abspath(os.path.join(root, *parts))))
    if os.path.commonpath([root_path, full_path]) != root_path or full_path == root_path:
        raise ValueError("Path traversal blocked")
    return full_path


def safe_vault_path(filename: str) -> str:
    return safe_child_path(DATA_DIR, filename)


def validate_filename(filename: str) -> str:
    if not isinstance(filename, str) or not filename or filename in {'.', '..'}:
        raise ValueError("Invalid filename")
    if len(filename) > MAX_FILENAME_LENGTH:
        raise ValueError("Filename is too long")
    if filename != os.path.basename(filename) or '/' in filename or '\\' in filename:
        raise ValueError("Filename must not contain path separators")
    if any(ord(ch) < 32 or ch == '\x7f' for ch in filename):
        raise ValueError("Filename contains control characters")
    return filename


def normalize_subfolder(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("Invalid subfolder")
    normalized = value.strip().replace('\\', '/').strip('/')
    if not normalized or normalized in {'.', '__UNCATEGORIZED__', '__ALL__'}:
        return ''
    parts = [part.strip() for part in normalized.split('/')]
    if any(part in {'', '.', '..'} or part.startswith('__') or len(part) > MAX_FOLDER_SEGMENT_LENGTH
           or any(ord(ch) < 32 or ch == '\x7f' for ch in part) for part in parts):
        raise ValueError("Invalid subfolder")
    joined = '/'.join(parts)
    if len(joined) > MAX_FOLDER_PATH_LENGTH:
        raise ValueError("Folder path is too long")
    return joined


WINDOWS_RESERVED_NAMES = {'CON', 'PRN', 'AUX', 'NUL', *(f'COM{i}' for i in range(1, 10)),
                          *(f'LPT{i}' for i in range(1, 10))}


def export_safe_name(name: str, fallback: str = 'unnamed') -> str:
    """Make one path component safe to create on Windows without changing its meaning much."""
    cleaned = ''.join('_' if ch in '<>:"/\\|?*' or ord(ch) < 32 else ch for ch in str(name))
    cleaned = cleaned.rstrip(' .').strip() or fallback
    if cleaned.split('.')[0].upper() in WINDOWS_RESERVED_NAMES:
        cleaned = f'_{cleaned}'
    return cleaned[:200]


def unique_export_name(used: set, name: str) -> str:
    """Avoid case-insensitive collisions inside one export directory."""
    candidate, counter = name, 2
    stem, dot, extension = name.rpartition('.')
    if not dot:
        stem, extension = name, ''
    while candidate.casefold() in used:
        candidate = f"{stem} ({counter}){'.' + extension if extension else ''}"
        counter += 1
    used.add(candidate.casefold())
    return candidate


def commit_item_deletions(items: list) -> int:
    """Commit index removals before deleting ciphertext, avoiding dangling index entries."""
    if not items:
        return 0
    with VAULT_OPERATION_LOCK:
        original_index = list(DECRYPTED_INDEX)
        removal_ids = {id(item) for item in items}
        DECRYPTED_INDEX[:] = [item for item in DECRYPTED_INDEX if id(item) not in removal_ids]
        try:
            save_index()
        except Exception:
            DECRYPTED_INDEX[:] = original_index
            raise

        live_cipher_ids = {
            identifier
            for item in DECRYPTED_INDEX
            for identifier in (item.get('enc_id'), item.get('enc_thumb_id'))
            if identifier
        }
        for item in items:
            for identifier in (item.get('enc_id'), item.get('enc_thumb_id')):
                if not identifier or identifier in live_cipher_ids:
                    continue
                try:
                    path = safe_vault_path(identifier)
                    if os.path.exists(path):
                        _retry_sharing_violation(os.remove, path)
                except OSError as exc:
                    print(f"Ciphertext cleanup notice for {identifier}: {exc}")
        return len(items)


def is_internal_placeholder(item: dict) -> bool:
    """Return whether an index entry represents metadata rather than ciphertext."""
    return str(item.get('name', '')).startswith('.')


def scan_vault_integrity() -> dict:
    """Serialize a read-only structural inventory with concurrent vault mutations."""
    with VAULT_OPERATION_LOCK:
        return _scan_vault_integrity_unlocked()


def _scan_vault_integrity_unlocked() -> dict:
    """Inventory index/data discrepancies without decrypting or modifying payloads."""
    expected_contexts = {}
    conflicts = defaultdict(set)
    missing_media = []
    missing_thumbnails = []
    placeholder_count = 0

    actual_files = set()
    unexpected_entries = []
    if os.path.isdir(DATA_DIR):
        for entry in os.scandir(DATA_DIR):
            if not entry.is_file(follow_symlinks=False):
                unexpected_entries.append({
                    'name': entry.name,
                    'type': 'symlink' if entry.is_symlink() else 'directory',
                })
                continue
            try:
                validate_encrypted_id(entry.name)
            except ValueError:
                unexpected_entries.append({'name': entry.name, 'type': 'invalid filename'})
                continue
            actual_files.add(entry.name)

    for item in DECRYPTED_INDEX:
        if is_internal_placeholder(item):
            placeholder_count += 1
            continue

        media_id = item.get('enc_id')
        thumb_id = item.get('enc_thumb_id')
        for identifier, kind in ((media_id, 'media'), (thumb_id, 'thumb')):
            if not identifier:
                continue
            validate_encrypted_id(identifier)
            context = f'{kind}:{identifier}'
            expected_contexts.setdefault(identifier, context)
            conflicts[identifier].add(context)

        summary = {
            'enc_id': media_id,
            'name': str(item.get('name', '')),
            'subfolder': str(item.get('subfolder') or ''),
            'size': int(item.get('size') or 0),
        }
        if media_id and media_id not in actual_files:
            missing_media.append(summary)
        if thumb_id and thumb_id not in actual_files:
            missing_thumbnails.append({**summary, 'enc_thumb_id': thumb_id})

    context_conflicts = [
        {'enc_id': identifier, 'contexts': sorted(contexts)}
        for identifier, contexts in conflicts.items() if len(contexts) > 1
    ]
    unindexed = [
        {
            'enc_id': identifier,
            'size': os.path.getsize(safe_vault_path(identifier)),
        }
        for identifier in sorted(actual_files - set(expected_contexts))
    ]
    missing_media.sort(key=lambda item: (item['name'].lower(), item['enc_id']))
    missing_thumbnails.sort(key=lambda item: (item['name'].lower(), item['enc_thumb_id']))
    unexpected_entries.sort(key=lambda item: item['name'].lower())
    context_conflicts.sort(key=lambda item: item['enc_id'])

    healthy = not any((missing_media, missing_thumbnails, unindexed, unexpected_entries, context_conflicts))
    return {
        'healthy': healthy,
        'migration_blocked': bool(missing_media or missing_thumbnails or unindexed or unexpected_entries or context_conflicts),
        'placeholder_count': placeholder_count,
        'missing_media': missing_media,
        'missing_thumbnails': missing_thumbnails,
        'unindexed_ciphertext': unindexed,
        'unexpected_entries': unexpected_entries,
        'context_conflicts': context_conflicts,
        'counts': {
            'missing_media': len(missing_media),
            'missing_thumbnails': len(missing_thumbnails),
            'unindexed_ciphertext': len(unindexed),
            'unexpected_entries': len(unexpected_entries),
            'context_conflicts': len(context_conflicts),
        },
    }


def _create_integrity_recovery(action: str) -> tuple[str, dict]:
    """Create a unique recovery bundle and preserve the encrypted pre-repair index."""
    token = secrets.token_hex(4)
    stamp = datetime.datetime.now().strftime('%Y%m%d-%H%M%S')
    recovery_dir = os.path.join(VAULT_FOLDER, 'vault_recovery', f'integrity-{stamp}-{token}')
    os.makedirs(recovery_dir, exist_ok=False)
    if os.path.isfile(INDEX_PATH):
        shutil.copy2(INDEX_PATH, os.path.join(recovery_dir, 'original-vault_index.json'))
    manifest = {
        'format': 'CryptHaven integrity recovery',
        'version': 1,
        'created_at': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'action': action,
        'vault_format_version': vault_format_version_estimate(),
    }
    return recovery_dir, manifest


def _write_integrity_manifest(recovery_dir: str, manifest: dict):
    atomic_write(
        os.path.join(recovery_dir, 'manifest.json'),
        (json.dumps(manifest, indent=2, sort_keys=True) + '\n').encode('utf-8'),
    )


def repair_vault_integrity(action: str, requested_ids: list) -> dict:
    """Apply one explicitly scoped repair while preserving recovery material."""
    if action not in {'clear_missing_thumbnails', 'remove_missing_media', 'quarantine_unindexed'}:
        raise ValueError('Unsupported integrity repair action')
    if not isinstance(requested_ids, list) or not requested_ids or len(requested_ids) > 10000:
        raise ValueError('Select between 1 and 10,000 ciphertext identifiers')
    identifiers = []
    seen = set()
    for value in requested_ids:
        identifier = validate_encrypted_id(value)
        if identifier not in seen:
            identifiers.append(identifier)
            seen.add(identifier)

    with VAULT_OPERATION_LOCK:
        report = scan_vault_integrity()
        if report['context_conflicts'] or report['unexpected_entries']:
            raise ValueError('Resolve identifier conflicts and unexpected data entries manually before repairing')

        selected = set(identifiers)
        if action == 'clear_missing_thumbnails':
            eligible = {item['enc_thumb_id'] for item in report['missing_thumbnails']}
            stale_error = 'Selection includes a thumbnail that is no longer missing'
        elif action == 'remove_missing_media':
            eligible = {item['enc_id'] for item in report['missing_media']}
            stale_error = 'Selection includes media that is no longer missing'
        else:
            eligible = {item['enc_id'] for item in report['unindexed_ciphertext']}
            stale_error = 'Selection includes ciphertext that is no longer unindexed'
        if not selected <= eligible:
            raise ValueError(stale_error)

        recovery_dir, manifest = _create_integrity_recovery(action)
        manifest['requested_ids'] = identifiers
        manifest['status'] = 'repair started'
        _write_integrity_manifest(recovery_dir, manifest)

        if action == 'clear_missing_thumbnails':
            changed = []
            for item in DECRYPTED_INDEX:
                if item.get('enc_thumb_id') in selected:
                    changed.append({'enc_id': item.get('enc_id'), 'enc_thumb_id': item['enc_thumb_id']})
                    item['enc_thumb_id'] = None
            try:
                save_index()
            except Exception:
                original_refs = {entry['enc_id']: entry['enc_thumb_id'] for entry in changed}
                for item in DECRYPTED_INDEX:
                    if item.get('enc_id') in original_refs:
                        item['enc_thumb_id'] = original_refs[item['enc_id']]
                raise
            manifest['cleared_thumbnail_references'] = changed
            affected = len(changed)

        elif action == 'remove_missing_media':
            items = [item for item in DECRYPTED_INDEX if item.get('enc_id') in selected]
            ciphertext_dir = os.path.join(recovery_dir, 'ciphertext')
            copied = []
            for item in items:
                thumb_id = item.get('enc_thumb_id')
                if thumb_id and os.path.isfile(safe_vault_path(thumb_id)):
                    os.makedirs(ciphertext_dir, exist_ok=True)
                    shutil.copy2(safe_vault_path(thumb_id), os.path.join(ciphertext_dir, thumb_id))
                    copied.append(thumb_id)
            manifest['removed_index_records'] = [
                {'enc_id': item.get('enc_id'), 'enc_thumb_id': item.get('enc_thumb_id')}
                for item in items
            ]
            manifest['preserved_companion_ciphertext'] = copied
            affected = commit_item_deletions(items)

        else:
            ciphertext_dir = os.path.join(recovery_dir, 'ciphertext')
            os.makedirs(ciphertext_dir, exist_ok=True)
            moved = []
            try:
                for identifier in identifiers:
                    source = safe_vault_path(identifier)
                    destination = os.path.join(ciphertext_dir, identifier)
                    os.replace(source, destination)
                    moved.append(identifier)
            except Exception:
                for identifier in reversed(moved):
                    os.replace(os.path.join(ciphertext_dir, identifier), safe_vault_path(identifier))
                raise
            manifest['quarantined_ciphertext'] = moved
            affected = len(moved)

        manifest['affected_count'] = affected
        manifest['status'] = 'completed'
        _write_integrity_manifest(recovery_dir, manifest)
        return {
            'success': True,
            'action': action,
            'affected_count': affected,
            'recovery_path': recovery_dir,
            'report': scan_vault_integrity(),
        }


def migrate_vault_to_v3(password: str, *, _fault_at: str | None = None, rekey: bool = False) -> int:
    """Transactionally migrate an unlocked v1 or v2 vault to context-bound v3.

    With ``rekey=True`` an already-v3 vault is re-encrypted the same way under a
    fresh data key, which makes every older copy of its ciphertext unusable.
    """
    global ACTIVE_DEK, ACTIVE_FERNET, MIGRATION_IN_PROGRESS
    if large_files_enabled():
        # This rewrite only knows whole-file payloads; large files are stored as parts.
        raise ValueError("This vault stores large files. Rotate its data key in the browser (Settings › Maintenance).")
    source_version = active_vault_format_version()
    if source_version not in ((1, 2, 3) if rekey else (1, 2)):
        raise ValueError("No v1 or v2 vault is active")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters")

    if source_version == 1:
        with open(SALT_PATH, 'rb') as salt_file:
            legacy_salt = salt_file.read()
        candidate_fernet = Fernet(derive_key(password, legacy_salt))
        with open(INDEX_PATH, 'rb') as index_file:
            candidate_fernet.decrypt(index_file.read())
        dek = generate_dek()

        def decrypt_source(ciphertext: bytes, context: str) -> bytes:
            return candidate_fernet.decrypt(ciphertext)
    else:
        candidate_fernet = None
        if os.path.exists(KEY_ENVELOPE_PATH):
            verified_dek = read_key_envelope(password)
        else:
            with open(SALT_PATH, 'rb') as salt_file:
                salt = salt_file.read()
            with open(DEK_PATH, 'rb') as wrapped_file:
                wrapped_dek = wrapped_file.read()
            if len(salt) != KEK_SALT_SIZE:
                raise ValueError("Invalid vault salt")
            verified_dek = unwrap_dek(wrapped_dek, derive_kek(password, salt))
        if ACTIVE_DEK is None or not secrets.compare_digest(verified_dek, ACTIVE_DEK):
            raise ValueError("Active DEK mismatch")
        source_dek = ACTIVE_DEK
        # A fresh data key means no ciphertext from before the migration can be
        # swapped back into the v3 vault later.
        dek = generate_dek()

        def decrypt_source(ciphertext: bytes, context: str) -> bytes:
            if not ciphertext.startswith((b'\x02', b'\x03')):
                raise ValueError(f"Expected AES-GCM ciphertext for {context}")
            return vault_decrypt(ciphertext, source_dek, context=context)

    expected_contexts = {}
    media_ids = set()
    for item in DECRYPTED_INDEX:
        if is_internal_placeholder(item):
            continue
        identifiers = (
            (item.get('enc_id'), 'media'),
            (item.get('enc_thumb_id'), 'thumb'),
        )
        for identifier, kind in identifiers:
            if not identifier:
                continue
            validate_encrypted_id(identifier)
            context = f"{kind}:{identifier}"
            previous_context = expected_contexts.setdefault(identifier, context)
            if previous_context != context:
                raise ValueError(f"Ciphertext identifier is reused across contexts: {identifier}")
            if kind == 'media':
                media_ids.add(identifier)

    actual_files = set()
    for filename in os.listdir(DATA_DIR):
        source_path = safe_vault_path(filename)
        if not os.path.isfile(source_path):
            raise ValueError(f"Unexpected directory in encrypted data: {filename}")
        actual_files.add(filename)
    missing_files = sorted(set(expected_contexts) - actual_files)
    unindexed_files = sorted(actual_files - set(expected_contexts))
    if missing_files:
        raise ValueError(f"Indexed ciphertext is missing: {missing_files[0]}")
    if unindexed_files:
        raise ValueError(
            f"Unindexed ciphertext cannot be safely context-bound: {unindexed_files[0]}"
        )

    token = secrets.token_hex(16)
    paths = _migration_paths(token)
    stage_data = os.path.join(paths["stage"], "data")
    os.makedirs(stage_data, exist_ok=False)
    # Always generate a fresh envelope so its hash is an unambiguous commit marker,
    # including v2 vaults that already gained an envelope via a password change.
    new_envelope = create_key_envelope(password, dek)
    new_index = vault_encrypt(
        json.dumps(DECRYPTED_INDEX, indent=2).encode('utf-8'), dek, context="index"
    )
    migrated_count = 0
    journal_written = False

    MIGRATION_IN_PROGRESS = True
    try:
        with VAULT_OPERATION_LOCK:
            for identifier, context in expected_contexts.items():
                source_path = safe_vault_path(identifier)
                with open(source_path, 'rb') as source_file:
                    plaintext = decrypt_source(source_file.read(), context)
                migrated = vault_encrypt(plaintext, dek, context=context)
                destination = os.path.join(stage_data, identifier)
                atomic_write(destination, migrated)
                with open(destination, 'rb') as verify_file:
                    if vault_decrypt(verify_file.read(), dek, context=context) != plaintext:
                        raise ValueError(f"Migration verification failed for {identifier}")
                if identifier in media_ids:
                    migrated_count += 1

            decoded_index = vault_decrypt(new_index, dek, context="index")
            if json.loads(decoded_index.decode('utf-8')) != DECRYPTED_INDEX:
                raise ValueError("Migration index verification failed")

            shutil.copy2(INDEX_PATH, paths["backup_index"])
            previous_envelope = os.path.exists(KEY_ENVELOPE_PATH)
            if previous_envelope:
                shutil.copy2(KEY_ENVELOPE_PATH, paths["backup_envelope"])
            journal = {
                "token": token,
                "source_version": source_version,
                "previous_envelope": previous_envelope,
                "remove_legacy_keys": True,
                "new_envelope_sha256": hashlib.sha256(new_envelope).hexdigest(),
            }
            atomic_write(
                MIGRATION_JOURNAL_PATH,
                (json.dumps(journal, sort_keys=True, indent=2) + "\n").encode('utf-8')
            )
            journal_written = True

            os.replace(DATA_DIR, paths["backup_data"])
            os.replace(stage_data, DATA_DIR)
            if _fault_at == "after_data_swap":
                raise RuntimeError("Injected migration interruption after data swap")
            atomic_write(INDEX_PATH, new_index)
            if _fault_at == "after_index_replace":
                raise RuntimeError("Injected migration interruption after index replacement")
            atomic_write(KEY_ENVELOPE_PATH, new_envelope)

            ACTIVE_DEK = dek
            ACTIVE_FERNET = None
            recover_interrupted_migration()
            clear_media_caches()
            refresh_vault_seal()
            return migrated_count
    except Exception:
        if journal_written:
            recover_interrupted_migration()
        else:
            _safe_remove_tree(paths["stage"])
        raise
    finally:
        MIGRATION_IN_PROGRESS = False


def rotate_data_key(password: str, *, _fault_at: str | None = None) -> int:
    """Re-encrypt every payload of an unlocked vault under a newly generated data key."""
    return migrate_vault_to_v3(password, _fault_at=_fault_at, rekey=True)


def migrate_legacy_vault(password: str, *, _fault_at: str | None = None) -> int:
    """Backward-compatible API name for the v1/v2-to-v3 migration."""
    return migrate_vault_to_v3(password, _fault_at=_fault_at)


def resource_dir() -> str:
    """Directory holding bundled resources (PyInstaller extraction dir when frozen)."""
    return getattr(sys, '_MEIPASS', os.path.dirname(os.path.abspath(__file__)))


WEB_PAGES = {'/': 'app.html'}
WEB_ASSETS = {
    '/assets/app.css': ('assets/app.css', 'text/css; charset=utf-8'),
    '/assets/app.js': ('assets/app.js', 'text/javascript; charset=utf-8'),
    '/assets/vault.js': ('assets/vault.js', 'text/javascript; charset=utf-8'),
    '/assets/kdf-worker.js': ('assets/kdf-worker.js', 'text/javascript; charset=utf-8'),
    '/assets/argon2.js': ('assets/argon2.js', 'text/javascript; charset=utf-8'),
    '/assets/theme.js': ('assets/theme.js', 'text/javascript; charset=utf-8'),
    '/assets/favicon.svg': ('assets/favicon.svg', 'image/svg+xml'),
    '/assets/icon-180.png': ('assets/icon-180.png', 'image/png'),
    '/assets/icon-512.png': ('assets/icon-512.png', 'image/png'),
    '/assets/manifest.webmanifest': ('assets/manifest.webmanifest', 'application/manifest+json'),
    '/favicon.ico': ('assets/icon-180.png', 'image/png'),
}
_WEB_CACHE = {}
_WEB_CACHE_LOCK = threading.Lock()


def web_resource(relative: str) -> bytes:
    """Read a bundled web file once; pages get the icon sprite and version inlined."""
    with _WEB_CACHE_LOCK:
        if relative not in _WEB_CACHE:
            root = os.path.join(resource_dir(), 'web')
            with open(safe_child_path(root, *relative.split('/')), 'rb') as handle:
                data = handle.read()
            if relative.endswith('.html'):
                with open(os.path.join(root, 'icons.svg'), 'rb') as icons:
                    data = data.replace(b'<!--ICONS-->', icons.read())
                data = data.replace(b'{{VERSION}}', VERSION.encode('ascii'))
            _WEB_CACHE[relative] = data
        return _WEB_CACHE[relative]


# 'wasm-unsafe-eval' lets the page compile the bundled Argon2 WebAssembly module;
# it does not permit eval() of JavaScript.
PAGE_CSP = ("default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self'; "
            "img-src 'self' blob:; media-src 'self' blob:; connect-src 'self'; font-src 'self'; manifest-src 'self'; "
            "base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'")


def allowed_request_hosts() -> set:
    """Host header values this server answers to (DNS-rebinding defence)."""
    hosts = {'localhost', '127.0.0.1', '::1', *LAN_IPS}
    try:
        name = socket.gethostname().lower()
        hosts.update({name, f'{name}.local', f'{name}.lan'})
    except OSError:
        pass
    extra = os.environ.get('CRYPTHAVEN_ALLOWED_HOSTS', '')
    hosts.update(part.strip().lower() for part in extra.split(',') if part.strip())
    return hosts


def parse_byte_range(header: str, total: int):
    """Parse a single 'bytes=' range. Returns (start, end), None to ignore, or 'unsatisfiable'."""
    match = re.fullmatch(r'\s*bytes\s*=\s*(\d*)\s*-\s*(\d*)\s*', header or '')
    if not match or total <= 0:
        return None
    first, last = match.groups()
    if not first and not last:
        return None
    if not first:
        suffix = int(last)
        if suffix == 0:
            return 'unsatisfiable'
        return max(0, total - suffix), total - 1
    start = int(first)
    end = int(last) if last else total - 1
    if start >= total or end < start:
        return 'unsatisfiable'
    return start, min(end, total - 1)


def prune_sessions():
    """Drop expired sessions and keep the table bounded (oldest activity first)."""
    now = time.time()
    for token, session in list(ACTIVE_SESSIONS.items()):
        if now - session.get('created', 0) > SESSION_ABSOLUTE_TIMEOUT_SECONDS:
            ACTIVE_SESSIONS.pop(token, None)
    while len(ACTIVE_SESSIONS) >= MAX_ACTIVE_SESSIONS:
        oldest = min(ACTIVE_SESSIONS, key=lambda token: ACTIVE_SESSIONS[token].get('last_seen', 0))
        ACTIVE_SESSIONS.pop(oldest, None)


def find_item(enc_id: str):
    for item in DECRYPTED_INDEX:
        if item.get('enc_id') == enc_id:
            return item
    return None


def read_payload(identifier: str, context: str) -> bytes:
    """Decrypt one stored payload with its context; raises on any failure."""
    with open(safe_vault_path(identifier), 'rb') as handle:
        ciphertext = handle.read()
    if ACTIVE_DEK is not None:
        return vault_decrypt(ciphertext, ACTIVE_DEK, fernet_fallback=ACTIVE_FERNET, context=context)
    if ACTIVE_FERNET is not None:
        return ACTIVE_FERNET.decrypt(ciphertext)
    raise RuntimeError("Vault is locked")


def media_plaintext(item: dict) -> bytes:
    """Decrypted media bytes, keeping the most recent video in memory for range requests."""
    enc_id = item['enc_id']
    with _MEDIA_CACHE_LOCK:
        if _PLAINTEXT_CACHE["id"] == enc_id:
            return _PLAINTEXT_CACHE["data"]
    data = read_payload(enc_id, f"media:{enc_id}")
    if (item.get('is_video') or item.get('is_live_photo')) and len(data) <= PLAINTEXT_CACHE_MAX_BYTES:
        with _MEDIA_CACHE_LOCK:
            _PLAINTEXT_CACHE["id"] = enc_id
            _PLAINTEXT_CACHE["data"] = data
    return data


def store_generated_thumbnail(item: dict, thumbnail: bytes):
    """Persist a lazily generated thumbnail, if the item is still indexed and has none."""
    with VAULT_OPERATION_LOCK:
        if ACTIVE_DEK is None or item.get('enc_thumb_id') or find_item(item['enc_id']) is not item:
            return
        enc_thumb_id = f"enc_t_{secrets.token_hex(8)}.enc"
        atomic_write(safe_vault_path(enc_thumb_id), vault_encrypt(thumbnail, ACTIVE_DEK, context=f"thumb:{enc_thumb_id}"))
        item['enc_thumb_id'] = enc_thumb_id
        try:
            save_index()
        except Exception:
            item['enc_thumb_id'] = None
            try:
                os.remove(safe_vault_path(enc_thumb_id))
            except OSError:
                pass
            raise


# ── Zero-knowledge vault service ───────────────────────────────────────────
# Browsers derive keys and decrypt everything themselves. The server stores
# and returns ciphertext only, and authenticates a client with a one-way token:
#     material = Argon2id(password, salt)            (PBKDF2 for v1 vaults)
#     token    = SHA-256("CryptHaven-auth-v1:" || material)
#     verifier = SHA-256(token)                      (stored in vault_auth.json)
# Neither value lets the server unwrap the data key.
AUTH_TOKEN_DOMAIN = b"CryptHaven-auth-v1:"
AUTH_RECORD_VERSION = 1
MAX_INDEX_BYTES = 64 * 1024 * 1024
V1_PBKDF2_ITERATIONS = 100_000
REWRITE_STATE = {"token": None, "started": 0.0, "touched": 0.0}
REWRITE_IDLE_TIMEOUT_SECONDS = 600
_HEADER_SCAN = {"generation": 0, "thread": None, "result": None}
_HEADER_SCAN_LOCK = threading.Lock()


def vault_state() -> str:
    state = vault_metadata_state(VAULT_FOLDER)
    return "v1" if state == "legacy" else state


def current_kdf_salt() -> bytes | None:
    """The public salt that the browser needs for key derivation (never secret)."""
    state = vault_state()
    try:
        if state == "v3":
            with open(KEY_ENVELOPE_PATH, 'r', encoding='utf-8') as handle:
                return base64.b64decode(json.load(handle)["salt"], validate=True)
        if state in {"v2", "v1"}:
            with open(SALT_PATH, 'rb') as handle:
                return handle.read()
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return None


def public_kdf_parameters() -> dict | None:
    state = vault_state()
    salt = current_kdf_salt()
    if salt is None:
        return None
    if state == "v3":
        with open(KEY_ENVELOPE_PATH, 'r', encoding='utf-8') as handle:
            envelope = json.load(handle)
        return {"kind": "argon2id", "salt": base64.b64encode(salt).decode('ascii'),
                "time_cost": int(envelope["time_cost"]), "memory_cost": int(envelope["memory_cost"]),
                "parallelism": int(envelope["parallelism"])}
    if state == "v2":
        return {"kind": "argon2id", "salt": base64.b64encode(salt).decode('ascii'), "time_cost": ARGON2_TIME_COST,
                "memory_cost": ARGON2_MEMORY_COST, "parallelism": ARGON2_PARALLELISM}
    return {"kind": "pbkdf2-sha256", "salt": base64.b64encode(salt).decode('ascii'), "iterations": V1_PBKDF2_ITERATIONS}


def salt_fingerprint(salt: bytes) -> str:
    return hashlib.sha256(b"CryptHaven-salt:" + salt).hexdigest()


def read_auth_record() -> dict | None:
    """The stored verifier, only if it belongs to the vault's current salt."""
    salt = current_kdf_salt()
    if salt is None or not AUTH_PATH or not os.path.isfile(AUTH_PATH):
        return None
    try:
        with open(AUTH_PATH, 'r', encoding='utf-8') as handle:
            record = json.load(handle)
        if (record.get("version") != AUTH_RECORD_VERSION
                or not re.fullmatch(r"[0-9a-f]{64}", str(record.get("verifier", "")))
                or not secrets.compare_digest(str(record.get("salt_fingerprint", "")), salt_fingerprint(salt))):
            return None
        return record
    except (OSError, ValueError, TypeError):
        return None


def write_auth_record(verifier: str):
    if not re.fullmatch(r"[0-9a-f]{64}", verifier or ""):
        raise ValueError("Invalid verifier")
    salt = current_kdf_salt()
    if salt is None:
        raise ValueError("Vault has no key-derivation salt")
    record = {"version": AUTH_RECORD_VERSION, "verifier": verifier, "salt_fingerprint": salt_fingerprint(salt)}
    atomic_write(AUTH_PATH, (json.dumps(record, sort_keys=True, indent=2) + "\n").encode('utf-8'), mode=0o600)


def token_matches_verifier(token_hex: str) -> bool:
    record = read_auth_record()
    if record is None or not re.fullmatch(r"[0-9a-f]{64}", token_hex or ""):
        return False
    candidate = hashlib.sha256(bytes.fromhex(token_hex)).hexdigest()
    return secrets.compare_digest(candidate, record["verifier"])


def canonical_envelope_bytes(fields) -> bytes:
    """Validate a browser-built key envelope and serialize it exactly like the Python writer."""
    if not isinstance(fields, dict):
        raise ValueError("Invalid key envelope")
    try:
        time_cost, memory_cost, parallelism = int(fields["time_cost"]), int(fields["memory_cost"]), int(fields["parallelism"])
        salt = base64.b64decode(fields["salt"], validate=True)
        wrapped = base64.b64decode(fields["wrapped_dek"], validate=True)
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("Invalid key envelope") from exc
    version = fields.get("version")
    if (fields.get("magic") != KEY_ENVELOPE_MAGIC or type(version) is not int or version not in KEY_ENVELOPE_VERSIONS
            or fields.get("kdf") != "argon2id"):
        raise ValueError("Unsupported key envelope")
    current = current_envelope_version()
    if current is not None and version < current:
        # Going back to version 1 would let older releases open a vault whose large files they cannot handle.
        raise ValueError("This vault stores large files; its key envelope cannot return to version 1")
    if not (1 <= time_cost <= 10 and 8192 <= memory_cost <= 1048576 and 1 <= parallelism <= 16):
        raise ValueError("Unsafe key derivation parameters")
    if (time_cost, memory_cost, parallelism) < (ARGON2_TIME_COST, ARGON2_MEMORY_COST, ARGON2_PARALLELISM):
        raise ValueError("Key derivation parameters are weaker than the CryptHaven minimum")
    if len(salt) != KEK_SALT_SIZE or len(wrapped) != NONCE_SIZE + DEK_SIZE + 16:
        raise ValueError("Invalid key envelope")
    envelope = dict(key_envelope_header(salt, time_cost=time_cost, memory_cost=memory_cost, parallelism=parallelism,
                                        version=version))
    envelope["wrapped_dek"] = base64.b64encode(wrapped).decode('ascii')
    return (json.dumps(envelope, sort_keys=True, indent=2) + "\n").encode('utf-8')


def require_v3_ciphertext(data: bytes, what: str):
    if len(data) < 1 + NONCE_SIZE + 16 or data[:1] != b'\x03':
        raise ValueError(f"{what} must be v3 AES-256-GCM ciphertext")


class InsufficientStorage(Exception):
    """A write would leave too little free space on the vault's drive."""


def ensure_free_space(incoming: int):
    """Refuse a write that would leave less than MIN_FREE_BYTES free, so the index can always be saved."""
    try:
        free = shutil.disk_usage(VAULT_FOLDER).free
    except OSError:
        return
    if free - incoming < MIN_FREE_BYTES:
        raise InsufficientStorage(
            f"Not enough free space on the vault's drive: {free // (1024 * 1024)} MB free, "
            f"and CryptHaven keeps at least {MIN_FREE_BYTES // (1024 * 1024)} MB free.")


def require_part_capability(identifier: str):
    """Part files exist only in vaults whose envelope marks them (older releases cannot open those)."""
    if PART_ID_RE.fullmatch(identifier) and not large_files_enabled():
        raise PermissionError("This vault is not set up for large files yet.")


def index_etag() -> str:
    try:
        with open(INDEX_PATH, 'rb') as handle:
            return '"' + hashlib.sha256(handle.read()).hexdigest() + '"'
    except OSError:
        return '""'


def _payload_marker(path: str) -> int:
    with VAULT_OPERATION_LOCK:
        with open(path, 'rb') as handle:
            first = handle.read(1)
    return first[0] if first else -1


def vault_inventory() -> dict:
    """Structure-only listing of the data folder: names, sizes and format markers."""
    files, unexpected = [], []
    if os.path.isdir(DATA_DIR):
        for entry in os.scandir(DATA_DIR):
            if not entry.is_file(follow_symlinks=False):
                unexpected.append({'name': entry.name, 'type': 'symlink' if entry.is_symlink() else 'directory'})
                continue
            try:
                validate_encrypted_id(entry.name)
            except ValueError:
                unexpected.append({'name': entry.name, 'type': 'invalid filename'})
                continue
            try:
                marker = _payload_marker(entry.path)
                files.append({'id': entry.name, 'size': entry.stat().st_size,
                              'format': 3 if marker == 3 else 2 if marker == 2 else 1})
            except OSError:
                continue
    files.sort(key=lambda item: item['id'])
    return {'files': files, 'unexpected': unexpected}


def _run_header_scan(generation: int):
    try:
        inventory = vault_inventory()
        state = vault_state()
        index_marker = _payload_marker(INDEX_PATH) if os.path.exists(INDEX_PATH) else -1
    except OSError:
        return
    legacy = [item['id'] for item in inventory['files'] if item['format'] != 3]
    result = {'sealed': state == 'v3' and index_marker == 3 and not legacy and not inventory['unexpected'],
              'legacy_ids': legacy, 'files': len(inventory['files']),
              'bytes': sum(item['size'] for item in inventory['files'])}
    with _HEADER_SCAN_LOCK:
        if generation == _HEADER_SCAN["generation"]:
            _HEADER_SCAN["result"] = result


def start_header_scan():
    """Background scan of payload headers (no key needed) for the v3 seal and storage totals."""
    with _HEADER_SCAN_LOCK:
        _HEADER_SCAN["generation"] += 1
        _HEADER_SCAN["result"] = None
        generation = _HEADER_SCAN["generation"]
        if not VAULT_SCAN_IN_BACKGROUND:
            thread = None
        else:
            thread = threading.Thread(target=_run_header_scan, args=(generation,), daemon=True)
            _HEADER_SCAN["thread"] = thread
    if thread is None:
        _run_header_scan(generation)
    else:
        thread.start()


def header_scan_result(wait: float | None = None):
    thread = _HEADER_SCAN.get("thread")
    if wait and thread is not None and thread is not threading.current_thread():
        thread.join(wait)
    with _HEADER_SCAN_LOCK:
        return _HEADER_SCAN["result"]


def create_recovery_bundle(reason: str, extra: dict | None = None) -> str:
    """Copy the encrypted index (and envelope) aside before a client-side repair."""
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    bundle = os.path.join(RECOVERY_DIR, f"{reason}-{stamp}")
    os.makedirs(bundle, exist_ok=False)
    for source in (INDEX_PATH, KEY_ENVELOPE_PATH):
        if os.path.exists(source):
            shutil.copy2(source, os.path.join(bundle, os.path.basename(source)))
    manifest = {"created": stamp, "reason": reason, **(extra or {})}
    atomic_write(os.path.join(bundle, "manifest.json"), (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode('utf-8'))
    return bundle


def rewrite_stage_dir(token: str) -> str:
    return os.path.join(_migration_paths(token)["stage"], "data")


def begin_rewrite() -> str:
    with VAULT_OPERATION_LOCK:
        if os.path.exists(MIGRATION_JOURNAL_PATH):
            raise ValueError("A previous migration still needs recovery; restart CryptHaven first")
        abort_rewrite()
        token = secrets.token_hex(16)
        os.makedirs(rewrite_stage_dir(token), exist_ok=False)
        REWRITE_STATE["token"] = token
        REWRITE_STATE["started"] = REWRITE_STATE["touched"] = time.time()
        return token


def abort_rewrite():
    with VAULT_OPERATION_LOCK:
        token = REWRITE_STATE.get("token")
        REWRITE_STATE["token"] = None
        if token:
            _safe_remove_tree(_migration_paths(token)["stage"])


def data_folder_bytes() -> int:
    """Total size of the files in the data folder (a key rotation stages a full copy)."""
    total = 0
    if os.path.isdir(DATA_DIR):
        for entry in os.scandir(DATA_DIR):
            try:
                if entry.is_file(follow_symlinks=False):
                    total += entry.stat().st_size
            except OSError:
                continue
    return total


def stage_rewrite_blob(token: str, identifier: str, data: bytes) -> str:
    """Stage one re-encrypted payload; returns the SHA-256 of the copy read back from disk."""
    if not token or token != REWRITE_STATE.get("token"):
        raise ValueError("No such rewrite in progress")
    require_v3_ciphertext(data, "Staged payload")
    ensure_free_space(len(data))
    target = safe_child_path(rewrite_stage_dir(token), validate_encrypted_id(identifier))
    atomic_write(target, data)
    REWRITE_STATE["touched"] = time.time()
    with open(target, 'rb') as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def commit_rewrite(token: str, index_bytes: bytes, envelope_fields, verifier: str, *, _fault_at: str | None = None) -> int:
    """Journaled swap of a browser-re-encrypted vault (migration or key rotation).

    The staged files must replace every current payload exactly; otherwise the
    commit is refused and nothing changes. Interruptions roll back on restart.
    """
    global MIGRATION_IN_PROGRESS
    if not token or token != REWRITE_STATE.get("token"):
        raise ValueError("No such rewrite in progress")
    require_v3_ciphertext(index_bytes, "Index")
    envelope_bytes = canonical_envelope_bytes(envelope_fields)
    if not re.fullmatch(r"[0-9a-f]{64}", verifier or ""):
        raise ValueError("Invalid verifier")
    paths = _migration_paths(token)
    stage_data = rewrite_stage_dir(token)
    with VAULT_OPERATION_LOCK:
        try:
            current = vault_inventory()
            if current['unexpected']:
                raise ValueError("Resolve unexpected entries in the data folder first")
            current_ids = {item['id'] for item in current['files']}
            staged_ids = {entry.name for entry in os.scandir(stage_data) if entry.is_file(follow_symlinks=False)}
            if staged_ids != current_ids:
                raise ValueError(f"Staged files do not match the vault ({len(current_ids - staged_ids)} missing, "
                                 f"{len(staged_ids - current_ids)} extra)")
            for identifier in staged_ids:
                with open(os.path.join(stage_data, identifier), 'rb') as handle:
                    if handle.read(1) != b'\x03':
                        raise ValueError("Every staged payload must be v3")
        except Exception:
            # A refused commit leaves the vault untouched and frees it for normal use.
            abort_rewrite()
            raise
        MIGRATION_IN_PROGRESS = True
        journal_written = False
        try:
            shutil.copy2(INDEX_PATH, paths["backup_index"])
            previous_envelope = os.path.exists(KEY_ENVELOPE_PATH)
            if previous_envelope:
                shutil.copy2(KEY_ENVELOPE_PATH, paths["backup_envelope"])
            journal = {"token": token, "source_version": vault_state(), "previous_envelope": previous_envelope,
                       "remove_legacy_keys": True, "new_envelope_sha256": hashlib.sha256(envelope_bytes).hexdigest()}
            atomic_write(MIGRATION_JOURNAL_PATH, (json.dumps(journal, sort_keys=True, indent=2) + "\n").encode('utf-8'))
            journal_written = True
            _retry_sharing_violation(os.replace, DATA_DIR, paths["backup_data"])
            _retry_sharing_violation(os.replace, stage_data, DATA_DIR)
            if _fault_at == "after_data_swap":
                raise RuntimeError("Injected rewrite interruption after data swap")
            atomic_write(INDEX_PATH, index_bytes)
            if _fault_at == "after_index_replace":
                raise RuntimeError("Injected rewrite interruption after index replacement")
            atomic_write(KEY_ENVELOPE_PATH, envelope_bytes)
            REWRITE_STATE["token"] = None
            recover_interrupted_migration()
            write_auth_record(verifier)
            start_header_scan()
            return len(staged_ids)
        except Exception:
            if journal_written:
                recover_interrupted_migration()
            REWRITE_STATE["token"] = None
            _safe_remove_tree(paths["stage"])
            raise
        finally:
            MIGRATION_IN_PROGRESS = False


class VaultGalleryHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = REQUEST_IDLE_TIMEOUT_SECONDS
    server_version = "CryptHaven"
    sys_version = ""

    def version_string(self):
        return "CryptHaven"

    def address_string(self):
        """Override to prevent slow/hanging reverse DNS lookups on client IP addresses."""
        return self.client_address[0]

    def log_error(self, format, *args):
        # An idle keep-alive connection closing after REQUEST_IDLE_TIMEOUT_SECONDS is normal.
        if format.startswith("Request timed out"):
            return
        self.log_message(format, *args)

    def log_message(self, format, *args):
        """Safely handle log_message when sys.stderr is None in PyInstaller --noconsole mode."""
        if sys.stderr is not None and hasattr(sys.stderr, 'write'):
            try:
                sys.stderr.write("%s - - [%s] %s\n" %
                                 (self.address_string(),
                                  self.log_date_time_string(),
                                  format % args))
            except Exception:
                pass

    def send_response(self, code, message=None):
        self._response_started = True
        super().send_response(code, message)

    def inject_security_headers(self):
        """Strict CSP (no inline script or style anywhere) plus isolation headers."""
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('X-XSS-Protection', '0')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy', PAGE_CSP)
        self.send_header('Cross-Origin-Opener-Policy', 'same-origin')
        self.send_header('Cross-Origin-Resource-Policy', 'same-origin')
        self.send_header('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()')
        self.send_header('Strict-Transport-Security', 'max-age=31536000; includeSubDomains')

    def host_is_allowed(self) -> bool:
        raw = self.headers.get('Host')
        if raw is None:
            return True
        host = raw.strip().lower()
        if host.startswith('['):
            host = host[1:host.find(']')] if ']' in host else host
        elif host.count(':') == 1:
            host = host.split(':', 1)[0]
        return host in allowed_request_hosts()

    def request_is_same_origin(self) -> bool:
        """Reject cross-site state changes (including first-run vault creation)."""
        site = self.headers.get('Sec-Fetch-Site')
        if site is not None:
            return site.strip().lower() in {'same-origin', 'none'}
        host = (self.headers.get('Host') or '').strip().lower()
        origin = self.headers.get('Origin')
        if origin is not None:
            return bool(host) and origin.strip().lower() == f'https://{host}'
        referer = self.headers.get('Referer')
        if referer:
            parts = urllib.parse.urlsplit(referer)
            return parts.scheme == 'https' and parts.netloc.lower() == host
        return True

    def _dispatch(self, handler):
        self._response_started = False
        try:
            if self.command == 'GET' and (self.headers.get('Content-Length') or self.headers.get('Transfer-Encoding')):
                self.close_connection = True
            if not self.host_is_allowed():
                self.close_connection = True
                self.send_json({'error': 'Unknown host'}, status=421)
                return
            handler()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError, ssl.SSLError):
            self.close_connection = True
        except Exception as exc:
            self.close_connection = True
            print(f"Request error on {self.command} {urllib.parse.urlsplit(self.path).path}: {type(exc).__name__}")
            if not self._response_started:
                try:
                    self.send_json({'error': 'Internal server error'}, status=500)
                except Exception:
                    pass

    def read_body(self) -> bytes | None:
        """Read the whole (already size-checked) request body before any lock is taken."""
        length = int(self.headers.get('Content-Length') or 0)
        if length <= 0:
            return b''
        data = self.rfile.read(length)
        if len(data) != length:
            self.close_connection = True
            return None
        return data

    def form(self) -> dict:
        return urllib.parse.parse_qs(self.body.decode('utf-8', errors='replace'), max_num_fields=64)

    def json_body(self):
        data = json.loads(self.body.decode('utf-8') or '{}')
        if not isinstance(data, dict):
            raise ValueError('Expected a JSON object')
        return data

    def json_id_list(self, data: dict, key: str = 'enc_ids') -> list:
        values = data.get(key, [])
        if not isinstance(values, list) or len(values) > MAX_BULK_IDS:
            raise ValueError('Invalid identifier list')
        return [validate_encrypted_id(value) for value in values]

    def send_status(self, status: int):
        self.send_response(status)
        self.inject_security_headers()
        self.send_header('Content-Length', '0')
        self.send_header('Cache-Control', 'no-store, no-transform')
        self.end_headers()

    def send_redirect(self, location: str, status: int = 302):
        self.send_response(status)
        self.inject_security_headers()
        self.send_header('Location', location)
        self.send_header('Content-Length', '0')
        self.send_header('Cache-Control', 'no-store, no-transform')
        self.end_headers()

    def send_page(self, path: str):
        body = web_resource(WEB_PAGES[path])
        self.send_response(200)
        self.inject_security_headers()
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store, no-transform')
        self.end_headers()
        self.wfile.write(body)

    def send_asset(self, path: str):
        relative, content_type = WEB_ASSETS[path]
        body = web_resource(relative)
        etag = '"' + hashlib.sha256(body).hexdigest()[:32] + '"'
        if self.headers.get('If-None-Match') == etag:
            self.send_response(304)
            self.send_header('ETag', etag)
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        self.send_response(200)
        self.inject_security_headers()
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-cache, no-transform')
        self.send_header('ETag', etag)
        self.end_headers()
        self.wfile.write(body)

    def validate_request_size(self, path: str) -> bool:
        if self.headers.get('Transfer-Encoding'):
            self.close_connection = True
            self.send_json({'error': 'Transfer-Encoding is not supported'}, status=400)
            return False
        raw_length = self.headers.get('Content-Length')
        if raw_length is None:
            return True
        try:
            length = int(raw_length)
        except (TypeError, ValueError):
            self.close_connection = True
            self.send_json({'error': 'Invalid Content-Length'}, status=400)
            return False
        if length < 0:
            self.close_connection = True
            self.send_json({'error': 'Invalid Content-Length'}, status=400)
            return False
        if path == '/login':
            limit = MAX_LOGIN_BODY_BYTES
        elif path.startswith('/api/vault/blob/') or (path.startswith('/api/vault/rewrite/') and '/blob/' in path):
            limit = MAX_UPLOAD_BYTES + 64
        elif path in {'/api/vault/index', '/api/vault/initialize'} or path.endswith('/commit'):
            limit = MAX_INDEX_BYTES * 2
        else:
            limit = MAX_REQUEST_METADATA_BYTES
        if length > limit:
            self.close_connection = True
            self.send_json({'error': 'Request body too large'}, status=413)
            return False
        return True

    def session_token_from_request(self) -> str:
        cookie_header = self.headers.get('Cookie', '')
        cookies = dict(c.strip().split('=', 1) for c in cookie_header.split(';') if '=' in c)
        return cookies.get('auth_session', '') or self.headers.get('X-Auth-Token', '')

    def validate_csrf(self) -> bool:
        token = getattr(self, 'auth_session_token', '') or self.session_token_from_request()
        session = ACTIVE_SESSIONS.get(token)
        expected = session.get('csrf', '') if session else ''
        provided = self.headers.get('X-CSRF-Token', '')
        return bool(expected and provided and secrets.compare_digest(provided, expected))

    def client_is_loopback(self) -> bool:
        try:
            return ipaddress.ip_address(self.client_address[0]).is_loopback
        except ValueError:
            return False

    def client_ip(self) -> str:
        """The address used for rate limiting."""
        return self.client_address[0]

    def check_rate_limit(self, client_ip):
        now = time.time()
        with FAILED_LOGINS_LOCK:
            if client_ip in FAILED_LOGINS:
                rec = FAILED_LOGINS[client_ip]
                if rec['lockout_until'] > now:
                    return False, int(rec['lockout_until'] - now)
                elif rec['lockout_until'] != 0:
                    FAILED_LOGINS[client_ip] = {'count': 0, 'lockout_until': 0}
        return True, 0

    def record_failed_login(self, client_ip):
        now = time.time()
        with FAILED_LOGINS_LOCK:
            if client_ip not in FAILED_LOGINS:
                FAILED_LOGINS[client_ip] = {'count': 1, 'lockout_until': 0}
            else:
                FAILED_LOGINS[client_ip]['count'] += 1
                if FAILED_LOGINS[client_ip]['count'] >= 5:
                    FAILED_LOGINS[client_ip]['lockout_until'] = now + 900

    def connection_tls_summary(self) -> dict:
        """Describe the TLS parameters negotiated on this connection, as seen by the server."""
        connection = self.request if isinstance(getattr(self, 'request', None), ssl.SSLSocket) else None
        group = None
        if connection is not None and hasattr(connection, 'group'):
            try:
                group = connection.group()
            except (ssl.SSLError, ValueError):
                group = None
        cipher = connection.cipher() if connection is not None else None
        signature = None
        if connection is not None and hasattr(connection, 'server_sigalg'):
            try:
                signature = connection.server_sigalg()
            except (ssl.SSLError, ValueError):
                signature = None
        pq_auth = signature == PQ_SIGNATURE_SCHEME
        return {
            'tls_version': connection.version() if connection is not None else None,
            'cipher': cipher[0] if cipher else None,
            'key_exchange_group': group,
            'hybrid_post_quantum_key_exchange': group == TLS_HYBRID_GROUP,
            'server_signature': signature,
            'server_tls_mode': TLS_POLICY_STATUS.get('mode', TLS_MODE),
            'server_policy': tls_policy_summary(),
            # The certificate this connection was authenticated with.
            'certificate': TLS_POLICY_STATUS.get('pq_certificate') if pq_auth else TLS_POLICY_STATUS.get('certificate'),
            'post_quantum_authentication': pq_auth,
            'server_offers_post_quantum_certificate': bool(TLS_POLICY_STATUS.get('pq_authentication')),
        }

    def is_https_request(self) -> bool:
        """Check if request is over HTTPS."""
        if hasattr(self, 'request') and isinstance(self.request, ssl.SSLSocket):
            return True
        if self.headers.get('X-Forwarded-Proto', '').lower() == 'https':
            return True
        return False

    def check_auth(self):
        global LAST_ACTIVITY_TIME
        now = time.time()
        self.auth_session_token = ''

        if ACTIVE_SESSIONS and now - LAST_ACTIVITY_TIME > INACTIVITY_TIMEOUT_SECONDS:
            with VAULT_OPERATION_LOCK:
                if time.time() - LAST_ACTIVITY_TIME > INACTIVITY_TIMEOUT_SECONDS:
                    lock_vault()
            return False

        session_token = self.session_token_from_request()
        session = ACTIVE_SESSIONS.get(session_token)
        if session:
            created = session.get('created', 0)
            if now - created > SESSION_ABSOLUTE_TIMEOUT_SECONDS:
                ACTIVE_SESSIONS.pop(session_token, None)
                return False
            session['last_seen'] = now
            self.auth_session_token = session_token
            LAST_ACTIVITY_TIME = now
            return True

        return False

    def send_json(self, data, status=200):
        body = json.dumps(data).encode('utf-8')
        self.send_response(status)
        self.inject_security_headers()
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store, no-transform')
        self.end_headers()
        self.wfile.write(body)

    def send_bytes(self, data, mime, status=200, extra_headers=None):
        self.send_response(status)
        self.inject_security_headers()
        self.send_header('Content-Type', mime)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Accept-Ranges', 'bytes')
        self.send_header('Cache-Control', 'private, no-store, no-transform')
        self.send_header('Content-Disposition', 'inline')
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._dispatch(self._do_GET)

    def do_POST(self):
        self._dispatch(self._do_POST_entry)

    def do_PUT(self):
        self._dispatch(self._do_POST_entry)

    def _do_POST_entry(self):
        parsed = urllib.parse.urlparse(self.path)
        if not self.request_is_same_origin():
            self.close_connection = True
            self.send_json({'error': 'Cross-site request blocked'}, status=403)
            return
        if not self.validate_request_size(parsed.path):
            return
        # Read the body before taking the vault lock: a client that stalls
        # mid-body can no longer hold every other request hostage.
        self.body = self.read_body()
        if self.body is None:
            return
        # The active vault and index are process-global. Serialize mutations so
        # concurrent HTTP threads cannot interleave index/file commits.
        with VAULT_OPERATION_LOCK:
            return self._do_POST()

    def b64_field(self, data: dict, key: str) -> bytes:
        value = data.get(key)
        if not isinstance(value, str):
            raise ValueError(f"Missing {key}")
        return base64.b64decode(value, validate=True)

    def route_id(self, prefix: str, path: str) -> str:
        return validate_encrypted_id(urllib.parse.unquote(path[len(prefix):]))

    def session_payload(self) -> dict:
        scan = header_scan_result()
        try:
            _, _, free_disk = shutil.disk_usage(VAULT_FOLDER)
        except OSError:
            free_disk = 0
        return {
            'version': VERSION,
            'state': vault_state(),
            'allow_downloads': ALLOW_DOWNLOADS,
            'enable_remote_shutdown': ENABLE_REMOTE_SHUTDOWN,
            'max_upload_bytes': MAX_UPLOAD_BYTES,
            'idle_timeout_seconds': INACTIVITY_TIMEOUT_SECONDS,
            'sealed': scan['sealed'] if scan else None,
            'data_bytes': scan['bytes'] if scan else None,
            'data_files': scan['files'] if scan else None,
            'free_disk_bytes': free_disk,
            'min_free_bytes': MIN_FREE_BYTES,
            'large_files': large_files_enabled(),
            'envelope_version': current_envelope_version(),
            'kdf': public_kdf_parameters(),
        }

    def _do_POST(self):
        client_ip = self.client_ip()
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        # ── Unauthenticated, loopback-only setup ──────────────────────────
        if path == '/api/vault/initialize':
            if not self.client_is_loopback() or vault_metadata_state(VAULT_FOLDER) != 'empty':
                self.send_json({'success': False, 'error': 'A new vault can only be created on this computer, in an empty folder.'}, status=403)
                return
            try:
                data = self.json_body()
                envelope_bytes = canonical_envelope_bytes(data.get('envelope'))
                index_bytes = self.b64_field(data, 'index')
                require_v3_ciphertext(index_bytes, "Index")
                verifier = str(data.get('verifier', ''))
                if not re.fullmatch(r"[0-9a-f]{64}", verifier):
                    raise ValueError("Invalid verifier")
            except (ValueError, json.JSONDecodeError) as exc:
                self.send_json({'success': False, 'error': str(exc)}, status=400)
                return
            os.makedirs(DATA_DIR, exist_ok=True)
            atomic_write(KEY_ENVELOPE_PATH, envelope_bytes)
            atomic_write(INDEX_PATH, index_bytes)
            write_auth_record(verifier)
            start_header_scan()
            self.send_json({'success': True})
            return

        if path == '/api/vault/bootstrap':
            if not self.client_is_loopback() or read_auth_record() is not None or vault_state() not in {'v1', 'v2', 'v3'}:
                self.send_json({'success': False, 'error': 'Sign-in setup is only available on this computer, once.'}, status=403)
                return
            try:
                write_auth_record(str(self.json_body().get('verifier', '')))
            except (ValueError, json.JSONDecodeError) as exc:
                self.send_json({'success': False, 'error': str(exc)}, status=400)
                return
            self.send_json({'success': True})
            return

        if path == '/login':
            allowed, remaining_sec = self.check_rate_limit(client_ip)
            if not allowed:
                self.send_json({'success': False, 'error': f'Too many failed attempts. Locked out for {remaining_sec} seconds.'}, status=429)
                return
            try:
                token = str(self.json_body().get('token', ''))
            except (ValueError, json.JSONDecodeError):
                token = ''
            if not token_matches_verifier(token):
                self.record_failed_login(client_ip)
                needs_setup = read_auth_record() is None and vault_state() in {'v1', 'v2', 'v3'}
                self.send_json({'success': False, 'error': 'Open CryptHaven on this computer once to finish setup.' if needs_setup else 'Access denied',
                                'needs_bootstrap': needs_setup}, status=401)
                return
            with FAILED_LOGINS_LOCK:
                FAILED_LOGINS.pop(client_ip, None)
            new_session_token = secrets.token_hex(32)
            csrf_token = secrets.token_hex(32)
            prune_sessions()
            ACTIVE_SESSIONS[new_session_token] = {'csrf': csrf_token, 'created': time.time(), 'last_seen': time.time()}
            global LAST_ACTIVITY_TIME
            LAST_ACTIVITY_TIME = time.time()
            body = json.dumps({'success': True}).encode('utf-8')
            self.send_response(200)
            self.inject_security_headers()
            self.send_header('Set-Cookie', f'auth_session={new_session_token}; Path=/; Max-Age={SESSION_ABSOLUTE_TIMEOUT_SECONDS}; HttpOnly; Secure; SameSite=Strict')
            self.send_header('Set-Cookie', f'csrf_token={csrf_token}; Path=/; Max-Age={SESSION_ABSOLUTE_TIMEOUT_SECONDS}; Secure; SameSite=Strict')
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store, no-transform')
            self.end_headers()
            self.wfile.write(body)
            return

        if not self.check_auth():
            self.send_json({'error': 'Unauthorized'}, status=401)
            return
        if not self.validate_csrf():
            self.send_json({'error': 'CSRF token invalid'}, status=403)
            return

        if path in {'/logout', '/api/vault/lock'}:
            # Signs out every device. Keys only ever lived in the browsers.
            lock_vault()
            body = json.dumps({'success': True}).encode('utf-8')
            self.send_response(200)
            self.inject_security_headers()
            self.send_header('Set-Cookie', 'auth_session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict')
            self.send_header('Set-Cookie', 'csrf_token=; Path=/; Max-Age=0; Secure; SameSite=Strict')
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store, no-transform')
            self.end_headers()
            self.wfile.write(body)
            return

        rewriting = REWRITE_STATE.get("token") is not None
        if rewriting and time.time() - REWRITE_STATE.get("touched", 0) > REWRITE_IDLE_TIMEOUT_SECONDS:
            abort_rewrite()  # the browser doing the rewrite went away
            rewriting = False
        if rewriting and not path.startswith('/api/vault/rewrite/'):
            if path in {'/api/vault/index', '/api/vault/delete', '/api/vault/quarantine', '/api/vault/password',
                        '/api/vault/upgrade'} or path.startswith('/api/vault/blob/'):
                self.send_json({'success': False, 'error': 'The vault is being re-encrypted. Try again when it finishes.'}, status=409)
                return

        try:
            if path == '/api/vault/index' and self.command == 'PUT':
                if vault_state() == 'v1':
                    raise PermissionError('Migrate this legacy vault before making changes.')
                expected = self.headers.get('If-Match', '')
                if not expected or not secrets.compare_digest(expected, index_etag()):
                    self.send_json({'success': False, 'error': 'The library changed on another device.', 'conflict': True}, status=409)
                    return
                require_v3_ciphertext(self.body, "Index")
                atomic_write(INDEX_PATH, self.body)
                self.send_json({'success': True, 'etag': index_etag()})
                return

            if path.startswith('/api/vault/blob/') and self.command == 'PUT':
                if vault_state() == 'v1':
                    raise PermissionError('Migrate this legacy vault before making changes.')
                identifier = self.route_id('/api/vault/blob/', path)
                require_v3_ciphertext(self.body, "Payload")
                require_part_capability(identifier)
                target = safe_vault_path(identifier)
                if os.path.exists(target):
                    self.send_json({'success': False, 'error': 'Identifier already exists'}, status=409)
                    return
                ensure_free_space(len(self.body))
                atomic_write(target, self.body)
                # Read the file back so the browser can confirm the stored bytes are exactly what it sent.
                with open(target, 'rb') as handle:
                    stored = hashlib.sha256(handle.read()).hexdigest()
                self.send_json({'success': True, 'id': identifier, 'sha256': stored})
                return

            if path == '/api/vault/delete':
                identifiers = self.json_id_list(self.json_body(), 'ids')
                removed = 0
                for identifier in dict.fromkeys(identifiers):
                    target = safe_vault_path(identifier)
                    if os.path.isfile(target):
                        _retry_sharing_violation(os.remove, target)
                        removed += 1
                self.send_json({'success': True, 'count': removed})
                return

            if path == '/api/vault/snapshot':
                reason = str(self.json_body().get('reason', 'repair'))
                if reason not in {'integrity', 'folder-delete', 'bulk-delete', 'repair'}:
                    raise ValueError('Unknown snapshot reason')
                bundle = create_recovery_bundle(reason)
                self.send_json({'success': True, 'bundle': os.path.basename(bundle)})
                return

            if path == '/api/vault/quarantine':
                identifiers = list(dict.fromkeys(self.json_id_list(self.json_body(), 'ids')))
                if not identifiers:
                    raise ValueError('Nothing to quarantine')
                bundle = create_recovery_bundle('quarantine', {'quarantined': identifiers})
                os.makedirs(os.path.join(bundle, 'data'), exist_ok=True)
                moved = 0
                for identifier in identifiers:
                    source = safe_vault_path(identifier)
                    if os.path.isfile(source):
                        _retry_sharing_violation(os.replace, source, os.path.join(bundle, 'data', identifier))
                        moved += 1
                start_header_scan()
                self.send_json({'success': True, 'count': moved, 'bundle': os.path.basename(bundle)})
                return

            if path == '/api/vault/password':
                allowed, remaining_sec = self.check_rate_limit(client_ip)
                if not allowed:
                    self.send_json({'success': False, 'error': f'Too many failed attempts. Try again in {remaining_sec} seconds.'}, status=429)
                    return
                data = self.json_body()
                if not token_matches_verifier(str(data.get('old_token', ''))):
                    self.record_failed_login(client_ip)
                    self.send_json({'success': False, 'error': 'Current password is incorrect.'}, status=403)
                    return
                if vault_state() == 'v1':
                    raise PermissionError('Migrate this legacy vault before changing its password.')
                envelope_bytes = canonical_envelope_bytes(data.get('envelope'))
                verifier = str(data.get('verifier', ''))
                if not re.fullmatch(r"[0-9a-f]{64}", verifier):
                    raise ValueError('Invalid verifier')
                # The previous envelope stays recoverable with the previous password.
                create_recovery_bundle('password-change')
                atomic_write(KEY_ENVELOPE_PATH, envelope_bytes)
                write_auth_record(verifier)
                for legacy_key_path in (SALT_PATH, DEK_PATH):
                    if os.path.exists(legacy_key_path):
                        _retry_sharing_violation(os.remove, legacy_key_path)
                current = ACTIVE_SESSIONS.get(self.auth_session_token)
                ACTIVE_SESSIONS.clear()
                if current:
                    ACTIVE_SESSIONS[self.auth_session_token] = current
                self.send_json({'success': True})
                return

            if path == '/api/vault/upgrade':
                # One-way: re-wrap the same data key in a version 2 envelope so this vault can
                # store large files as parts. Releases before 0.3.5 can no longer unlock it.
                allowed, remaining_sec = self.check_rate_limit(client_ip)
                if not allowed:
                    self.send_json({'success': False, 'error': f'Too many failed attempts. Try again in {remaining_sec} seconds.'}, status=429)
                    return
                data = self.json_body()
                if data.get('feature') != 'large-files':
                    raise ValueError('Unknown upgrade')
                if not token_matches_verifier(str(data.get('old_token', ''))):
                    self.record_failed_login(client_ip)
                    self.send_json({'success': False, 'error': 'That password is not correct.'}, status=403)
                    return
                if vault_state() != 'v3' or current_envelope_version() is None:
                    raise PermissionError('Only a current (v3) vault can store large files.')
                if large_files_enabled():
                    self.send_json({'success': True, 'already': True})
                    return
                envelope_bytes = canonical_envelope_bytes(data.get('envelope'))
                if json.loads(envelope_bytes)['version'] != LARGE_FILES_ENVELOPE_VERSION:
                    raise ValueError('The upgraded key envelope must be version 2')
                verifier = str(data.get('verifier', ''))
                if not re.fullmatch(r"[0-9a-f]{64}", verifier):
                    raise ValueError('Invalid verifier')
                with VAULT_OPERATION_LOCK:
                    # The previous envelope stays in a recovery bundle.
                    create_recovery_bundle('large-files')
                    atomic_write(KEY_ENVELOPE_PATH, envelope_bytes)
                    write_auth_record(verifier)
                current = ACTIVE_SESSIONS.get(self.auth_session_token)
                ACTIVE_SESSIONS.clear()
                if current:
                    ACTIVE_SESSIONS[self.auth_session_token] = current
                self.send_json({'success': True})
                return

            if path == '/api/vault/rewrite/begin':
                ensure_free_space(data_folder_bytes())
                self.send_json({'success': True, 'token': begin_rewrite()})
                return

            if path.startswith('/api/vault/rewrite/'):
                parts = path[len('/api/vault/rewrite/'):].split('/')
                token = parts[0] if parts else ''
                if len(parts) == 3 and parts[1] == 'blob' and self.command == 'PUT':
                    stored = stage_rewrite_blob(token, validate_encrypted_id(urllib.parse.unquote(parts[2])), self.body)
                    self.send_json({'success': True, 'sha256': stored})
                    return
                if len(parts) == 2 and parts[1] == 'commit':
                    data = self.json_body()
                    count = commit_rewrite(token, self.b64_field(data, 'index'), data.get('envelope'), str(data.get('verifier', '')))
                    current = ACTIVE_SESSIONS.get(self.auth_session_token)
                    ACTIVE_SESSIONS.clear()
                    if current:
                        ACTIVE_SESSIONS[self.auth_session_token] = current
                    self.send_json({'success': True, 'count': count})
                    return
                if len(parts) == 2 and parts[1] == 'abort':
                    abort_rewrite()
                    self.send_json({'success': True})
                    return

            if path == '/api/admin/cloud_backup':
                success, message, backup_path, count, copied_mb = perform_google_drive_backup()
                if success:
                    self.send_json({'success': True, 'message': message, 'path': backup_path, 'synced_count': count, 'copied_mb': copied_mb})
                else:
                    self.send_json({'success': False, 'error': message}, status=400)
                return

            if path == '/shutdown':
                if not ENABLE_REMOTE_SHUTDOWN:
                    self.send_json({'success': False, 'error': 'Remote shutdown is disabled. Set CRYPTHAVEN_ENABLE_SHUTDOWN=true to enable.'}, status=403)
                    return
                system_root = os.environ.get('SystemRoot', r'C:\Windows')
                shutdown_exe = os.path.join(system_root, 'System32', 'shutdown.exe')
                if not os.path.isfile(shutdown_exe):
                    self.send_json({'success': False, 'error': 'Windows shutdown executable not found.'}, status=500)
                    return
                subprocess.Popen([shutdown_exe, '/s', '/t', '5'], shell=False)
                print("--- RECEIVED REMOTE SHUTDOWN COMMAND ---")
                self.send_json({'success': True, 'message': 'PC shutting down in 5 seconds...'})
                return
        except InsufficientStorage as exc:
            self.send_json({'success': False, 'error': str(exc), 'insufficient_storage': True}, status=507)
            return
        except PermissionError as exc:
            self.send_json({'success': False, 'error': str(exc)}, status=403)
            return
        except (ValueError, json.JSONDecodeError) as exc:
            self.send_json({'success': False, 'error': str(exc)}, status=400)
            return

        self.send_json({'success': False, 'error': 'Not found'}, status=404)

    def _do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path in WEB_ASSETS:
            self.send_asset(path)
            return

        if path in {'/', '/login'}:
            # One page hosts both the lock screen and the gallery, so keys
            # derived in the browser never have to survive a page navigation.
            self.send_page('/')
            return

        if path == '/api/tls_status':
            # Pre-login on purpose: lets a phone confirm the negotiated key
            # exchange before a password is typed.
            self.send_json(self.connection_tls_summary())
            return

        if path == '/api/vault/public':
            state = vault_state()
            self.send_json({
                'state': state,
                'kdf': public_kdf_parameters(),
                'auth': 'ready' if read_auth_record() else ('setup' if state in {'v1', 'v2', 'v3'} else 'none'),
                'local': self.client_is_loopback(),
                'min_password_length': MIN_PASSWORD_LENGTH,
            })
            return

        if path == '/api/vault/bootstrap':
            if not self.client_is_loopback() or read_auth_record() is not None:
                self.send_json({'error': 'Not available'}, status=403)
                return
            state = vault_state()
            material = {'state': state}
            if state == 'v3':
                with open(KEY_ENVELOPE_PATH, 'r', encoding='utf-8') as handle:
                    material['envelope'] = json.load(handle)
            elif state == 'v2':
                with open(DEK_PATH, 'rb') as handle:
                    material['wrapped_dek'] = base64.b64encode(handle.read()).decode('ascii')
            elif state == 'v1':
                with open(INDEX_PATH, 'rb') as handle:
                    material['index'] = base64.b64encode(handle.read()).decode('ascii')
            else:
                self.send_json({'error': 'No vault to set up'}, status=404)
                return
            self.send_json(material)
            return

        if not self.check_auth():
            self.send_json({'error': 'Unauthorized'}, status=401)
            return

        if path == '/api/session':
            self.send_json(self.session_payload())
            return

        if path == '/api/vault/keys':
            state = vault_state()
            if state == 'v3':
                with open(KEY_ENVELOPE_PATH, 'r', encoding='utf-8') as handle:
                    self.send_json({'state': state, 'envelope': json.load(handle)})
            elif state == 'v2':
                with open(DEK_PATH, 'rb') as handle:
                    self.send_json({'state': state, 'wrapped_dek': base64.b64encode(handle.read()).decode('ascii')})
            else:
                self.send_json({'state': state})
            return

        if path == '/api/vault/index':
            with open(INDEX_PATH, 'rb') as handle:
                data = handle.read()
            self.send_bytes(data, 'application/octet-stream',
                            extra_headers={'ETag': '"' + hashlib.sha256(data).hexdigest() + '"'})
            return

        if path.startswith('/api/vault/blob/'):
            try:
                identifier = self.route_id('/api/vault/blob/', path)
                with open(safe_vault_path(identifier), 'rb') as handle:
                    data = handle.read()
            except (ValueError, FileNotFoundError):
                self.send_status(404)
                return
            self.send_bytes(data, 'application/octet-stream')
            return

        if path == '/api/vault/inventory':
            inventory = vault_inventory()
            inventory['index_format'] = _payload_marker(INDEX_PATH) if os.path.exists(INDEX_PATH) else None
            inventory['state'] = vault_state()
            self.send_json(inventory)
            return

        if path == '/api/vault/seal':
            scan = header_scan_result(wait=30)
            self.send_json(scan or {'sealed': None})
            return

        self.send_status(404)


class TunnelVaultHandler(VaultGalleryHandler):
    """The listener a local tunnel connector (cloudflared) forwards to.

    It binds to 127.0.0.1 only, but every request on it comes from the internet
    through the tunnel, so it is never treated as "this computer": first-run
    setup stays possible only on the PC itself.
    """

    def client_is_loopback(self) -> bool:
        return False

    def client_ip(self) -> str:
        # cloudflared adds the visitor's address; only local processes can reach this port.
        forwarded = (self.headers.get('CF-Connecting-IP') or '').strip()
        try:
            return str(ipaddress.ip_address(forwarded))
        except ValueError:
            return 'tunnel'

    def address_string(self):
        return f"{self.client_ip()} (tunnel)"

    def connection_tls_summary(self) -> dict:
        summary = super().connection_tls_summary()
        origin = {key: summary[key] for key in ('tls_version', 'cipher', 'key_exchange_group', 'server_signature')}
        summary.update({
            # The browser's TLS ends at Cloudflare's edge. The page reads that
            # leg from Cloudflare's /cdn-cgi/trace; this is the tunnel's leg to this PC.
            'via': 'cloudflare-tunnel',
            'origin_leg': origin,
            'tls_version': None, 'cipher': None, 'key_exchange_group': None,
            'hybrid_post_quantum_key_exchange': False, 'server_signature': None,
            'post_quantum_authentication': False,
            'certificate': "Cloudflare edge certificate (the browser's TLS ends at Cloudflare)",
        })
        return summary


BRAND_STOPS = ((0.0, (94, 208, 250)), (0.42, (29, 143, 230)), (0.78, (59, 91, 219)), (1.0, (76, 63, 209)))


def _brand_colour(t: float) -> tuple:
    for (t0, c0), (t1, c1) in zip(BRAND_STOPS, BRAND_STOPS[1:]):
        if t <= t1:
            k = (t - t0) / (t1 - t0) if t1 > t0 else 0
            return tuple(round(a + (b - a) * k) for a, b in zip(c0, c1))
    return BRAND_STOPS[-1][1]


def draw_brand_mark(size: int, rounded: bool = True) -> Image.Image:
    """Render the CryptHaven mark: gradient tile with a padlock whose body frames a photo."""
    supersample = 4
    canvas = size * supersample
    seed = Image.new('RGB', (64, 64))
    seed.putdata([_brand_colour((x * 0.85 + y * 1.15) / 126) for y in range(64) for x in range(64)])
    background = seed.resize((canvas, canvas), Image.BICUBIC).convert('RGBA')
    tile_mask = Image.new('L', (canvas, canvas), 0)
    if rounded:
        ImageDraw.Draw(tile_mask).rounded_rectangle((0, 0, canvas - 1, canvas - 1), radius=int(canvas * 0.225), fill=255)
    else:
        ImageDraw.Draw(tile_mask).ellipse((0, 0, canvas - 1, canvas - 1), fill=255)
    glyph = Image.new('L', (canvas, canvas), 0)
    draw = ImageDraw.Draw(glyph)
    unit = canvas * 0.66 / 64
    offset = canvas * 0.17

    def p(x, y):
        return (offset + x * unit, offset + y * unit)

    stroke = 5.2 * unit
    outer = 9.5 * unit + stroke / 2
    cx, cy = p(32, 21.5)
    draw.arc((cx - outer, cy - outer, cx + outer, cy + outer), 180, 360, fill=255, width=round(stroke))
    for leg_x in (22.5, 41.5):
        x0, y0 = p(leg_x - 2.6, 21.5)
        x1, y1 = p(leg_x + 2.6, 30)
        draw.rectangle((x0, y0, x1, y1), fill=255)
    draw.rounded_rectangle((*p(13, 26), *p(51, 55)), radius=6 * unit, fill=255)
    draw.polygon([p(18.5, 50.5), p(46, 50.5), p(37.7, 37.5), p(32.1, 44.9), p(27.9, 39.7)], fill=0)
    sx, sy = p(41.6, 33.3)
    draw.ellipse((sx - 2.9 * unit, sy - 2.9 * unit, sx + 2.9 * unit, sy + 2.9 * unit), fill=0)
    white = Image.new('RGBA', (canvas, canvas), (255, 255, 255, 255))
    background.paste(white, mask=glyph)
    background.putalpha(tile_mask)
    return background.resize((size, size), Image.LANCZOS)


def create_tray_icon_image():
    return draw_brand_mark(64)


RESTART_REQUESTED = False


def local_gallery_url() -> str:
    return f"https://127.0.0.1:{HTTPS_PORT if HTTPS_PORT else PORT}"


def lan_gallery_urls() -> list:
    return [f"https://{address}:{HTTPS_PORT}" for address in LAN_IPS] if HTTPS_PORT else []


def open_vault_browser():
    webbrowser.open(local_gallery_url())


# The GUI session (status window) sets this to receive tray actions on its own thread.
TRAY_POST = None
BACKUP_RUNNING = threading.Event()


def tray_notify(message: str, title: str = "CryptHaven"):
    try:
        if TRAY_ICON is not None and TRAY_ICON.HAS_NOTIFICATION:
            TRAY_ICON.notify(message, title)
    except Exception:
        pass


def on_open_browser(icon, item):
    open_vault_browser()


def on_show_status(icon, item):
    if TRAY_POST:
        TRAY_POST("show")


def copy_link_action(url):
    def handler(icon, item):
        try:
            import crypthaven_launcher
            copied = crypthaven_launcher.copy_to_clipboard(url)
        except Exception:
            copied = False
        tray_notify(f"Copied {url}. Open it on a phone or tablet on the same Wi-Fi." if copied else f"Phone link: {url}")
    return handler


def on_cloud_backup_action(icon, item):
    if BACKUP_RUNNING.is_set():
        tray_notify("A Google Drive backup is already running.")
        return

    def run():
        BACKUP_RUNNING.set()
        try:
            tray_notify("Backing up the encrypted vault to Google Drive…")
            success, msg, path, count, copied_mb = perform_google_drive_backup()
            print(f"--- SYSTEM TRAY CLOUD BACKUP {'SUCCESSFUL' if success else 'ERROR'} ---\n{msg}")
            tray_notify(msg, "Backup complete" if success else "Backup failed")
        finally:
            BACKUP_RUNNING.clear()
    threading.Thread(target=run, daemon=True, name="drive-backup").start()


def on_switch_vault(icon, item):
    global RESTART_REQUESTED
    if TRAY_POST:
        TRAY_POST("switch")
        return
    print("--- SWITCHING VAULT FROM SYSTEM TRAY ---")
    RESTART_REQUESTED = True
    stop_servers()
    if TRAY_ICON:
        TRAY_ICON.stop()


def on_exit_server(icon, item):
    global RESTART_REQUESTED
    if TRAY_POST:
        TRAY_POST("quit")
        return
    RESTART_REQUESTED = False
    print("--- EXITING ENCRYPTED VAULT SERVER FROM SYSTEM TRAY ---")
    stop_servers()
    if TRAY_ICON:
        TRAY_ICON.stop()
    sys.exit(0)


def stop_servers():
    global SERVER_HTTPD, SERVER_HTTPS, SERVER_HTTP_LISTENERS, SERVER_HTTPS_LISTENERS
    lock_vault()
    listeners = list(dict.fromkeys(SERVER_HTTP_LISTENERS + SERVER_HTTPS_LISTENERS))
    for server in listeners:
        try:
            server.shutdown()
            server.server_close()
        except Exception:
            pass
    SERVER_HTTP_LISTENERS = []
    SERVER_HTTPS_LISTENERS = []
    SERVER_HTTPD = None
    SERVER_HTTPS = None


class ThreadedHTTPServer(ThreadingHTTPServer):
    """Threaded listener with bounded connections and per-connection TLS handshakes.

    The TLS handshake runs in the connection's worker thread under a timeout, so
    an idle or slow client can never block ``accept()`` for everyone else.
    """
    # SO_REUSEADDR on Windows would let another process bind the same port.
    allow_reuse_address = sys.platform != 'win32'
    daemon_threads = True
    tls_context = None

    def __init__(self, server_address, handler_class, bind_and_activate=True):
        self._connection_slots = threading.BoundedSemaphore(MAX_CONCURRENT_CONNECTIONS)
        super().__init__(server_address, handler_class, bind_and_activate)

    def server_bind(self):
        if sys.platform == 'win32' and hasattr(socket, 'SO_EXCLUSIVEADDRUSE'):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def process_request(self, request, client_address):
        if not self._connection_slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        worker = threading.Thread(target=self._serve_connection, args=(request, client_address), daemon=True)
        worker.start()

    def _serve_connection(self, request, client_address):
        try:
            if self.tls_context is not None:
                request.settimeout(TLS_HANDSHAKE_TIMEOUT_SECONDS)
                request = self.tls_context.wrap_socket(request, server_side=True)
            request.settimeout(REQUEST_IDLE_TIMEOUT_SECONDS)
            self.finish_request(request, client_address)
        except (OSError, ssl.SSLError, ValueError):
            pass
        finally:
            try:
                self.shutdown_request(request)
            finally:
                self._connection_slots.release()


class HTTPRedirectHandler(BaseHTTPRequestHandler):
    """HTTP handler that redirects all requests to HTTPS."""
    timeout = REQUEST_IDLE_TIMEOUT_SECONDS
    server_version = "CryptHaven"
    sys_version = ""

    def version_string(self):
        return "CryptHaven"

    def log_message(self, format, *args):
        if sys.stderr is not None and hasattr(sys.stderr, 'write'):
            try:
                sys.stderr.write("%s - - [%s] %s\n" % (self.client_address[0], self.log_date_time_string(), format % args))
            except Exception:
                pass

    def do_GET(self):
        requested_host = self.headers.get('Host', '').split(':', 1)[0].strip().lower()
        allowed_hosts = {'localhost', '127.0.0.1', *(address.lower() for address in LAN_IPS)}
        host = requested_host if requested_host in allowed_hosts else LOCAL_IP
        path = self.path if self.path.startswith('/') and not self.path.startswith('//') else '/'
        target = f"https://{host}:{HTTPS_PORT}{path}"
        self.send_response(307)
        self.send_header('Location', target)
        self.send_header('Content-Length', '0')
        self.end_headers()

    def do_POST(self):
        self.do_GET()


def bind_http_server(start_port):
    """Bind redirect listeners on loopback and every detected private LAN address."""
    servers = []
    actual_port = None

    for p in range(start_port, start_port + 20):
        try:
            s1 = ThreadedHTTPServer(('127.0.0.1', p), HTTPRedirectHandler)
            servers.append(s1)
            actual_port = p
            for address in LAN_IPS:
                try:
                    server = ThreadedHTTPServer((address, p), HTTPRedirectHandler)
                    servers.append(server)
                except OSError as exc:
                    print(f"LAN Listener Notice for {address}:{p}: {exc}")
            break
        except OSError:
            for server in servers:
                server.server_close()
            servers = []
            actual_port = None
            continue

    return servers, actual_port


def bind_https_server(start_port):
    """Bind HTTPS listeners across loopback and every detected private LAN address."""
    if not generate_self_signed_ssl_certificate():
        return [], None

    # One context, built and self-verified before any socket is bound, wraps
    # every listener. TLSPolicyError propagates so HTTPS never starts weaker
    # than the requested mode.
    try:
        ctx = prepare_https_context()
    except (ssl.SSLError, OSError, ValueError) as exc:
        raise TLSPolicyError(f"Could not build the HTTPS TLS context: {exc}") from exc

    servers = []
    actual_port = None

    for p in range(start_port, start_port + 20):
        try:
            s1 = ThreadedHTTPServer(('127.0.0.1', p), VaultGalleryHandler)
            s1.tls_context = ctx
            servers.append(s1)
            actual_port = p
            for address in LAN_IPS:
                try:
                    server = ThreadedHTTPServer((address, p), VaultGalleryHandler)
                    server.tls_context = ctx
                    servers.append(server)
                except OSError as exc:
                    print(f"HTTPS LAN Listener Notice for {address}:{p}: {exc}")
            if TUNNEL_PORT:
                try:
                    tunnel = ThreadedHTTPServer(('127.0.0.1', TUNNEL_PORT), TunnelVaultHandler)
                    tunnel.tls_context = ctx
                    servers.append(tunnel)
                except OSError as exc:
                    print(f"Tunnel listener notice for 127.0.0.1:{TUNNEL_PORT}: {exc}")
            break
        except (OSError, ssl.SSLError):
            for server in servers:
                server.server_close()
            servers = []
            actual_port = None
            continue

    return servers, actual_port


def start_servers():
    global SERVER_HTTPD, SERVER_HTTPS, SERVER_HTTP_LISTENERS, SERVER_HTTPS_LISTENERS
    global PORT, HTTPS_PORT

    http_servers, actual_http_port = bind_http_server(PORT)
    if not http_servers:
        return False, f"Could not bind HTTP server to any port between {PORT}-{PORT + 20}. Check if another application or CryptHaven instance is already running."

    PORT = actual_http_port
    SERVER_HTTP_LISTENERS = http_servers
    SERVER_HTTPD = http_servers[0]

    try:
        https_servers, actual_https_port = bind_https_server(HTTPS_PORT)
    except TLSPolicyError as exc:
        https_servers, actual_https_port = [], None
        https_error = f"HTTPS was not started: {exc}"
    else:
        https_error = f"Could not bind HTTPS server to any port between {HTTPS_PORT}-{HTTPS_PORT + 20}."
    if not https_servers:
        for server in http_servers:
            server.server_close()
        SERVER_HTTP_LISTENERS = []
        SERVER_HTTPD = None
        return False, https_error
    HTTPS_PORT = actual_https_port
    SERVER_HTTPS_LISTENERS = https_servers
    SERVER_HTTPS = https_servers[0]

    def run_server_instance(srv):
        try:
            srv.serve_forever()
        except Exception:
            pass

    for srv in http_servers:
        threading.Thread(target=run_server_instance, args=(srv,), daemon=True).start()

    for srv in https_servers:
        threading.Thread(target=run_server_instance, args=(srv,), daemon=True).start()

    return True, "Servers started successfully"


def build_tray_menu(gui_session: bool):
    # Imported here, not at module load: a headless Linux server has no tray
    # (and pystray's X11 backend fails to import without a display).
    import pystray
    urls = lan_gallery_urls()
    if len(urls) == 1:
        phone = pystray.MenuItem("Copy phone link", copy_link_action(urls[0]))
    else:
        phone = pystray.MenuItem("Copy phone link", pystray.Menu(*[pystray.MenuItem(url, copy_link_action(url)) for url in urls]),
                                 visible=bool(urls))
    return pystray.Menu(
        pystray.MenuItem("Open gallery", on_open_browser, default=True),
        pystray.MenuItem("Show CryptHaven", on_show_status, visible=gui_session),
        phone,
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Back up to Google Drive", on_cloud_backup_action),
        pystray.MenuItem("Switch vault…", on_switch_vault),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Quit CryptHaven", on_exit_server),
    )


def setup_system_tray(detached=False):
    """Show the notification-area icon. Detached, it runs on its own thread."""
    global TRAY_ICON
    try:
        import pystray
        vault_name = os.path.basename(os.path.normpath(VAULT_FOLDER)) if VAULT_FOLDER else "no vault"
        TRAY_ICON = pystray.Icon("CryptHaven", create_tray_icon_image(), f"CryptHaven · {vault_name}"[:120],
                                 build_tray_menu(gui_session=detached))
        if detached:
            TRAY_ICON.run_detached()
        else:
            TRAY_ICON.run()
    except Exception as e:
        print(f"System Tray Notice: {e}")


AUTO_OPEN_BROWSER = True


def show_startup_error(message: str):
    """Report a fatal startup problem in the GUI (windowed builds have no console)."""
    print(f"Server Startup Error: {message}")
    try:
        import tkinter as tk
        from tkinter import messagebox
        root = tk.Tk()
        root.withdraw()
        messagebox.showerror("CryptHaven Server Error", message)
        root.destroy()
    except Exception:
        pass


def run_tls_self_test() -> dict:
    """Verify every TLS mode in this runtime against a throwaway certificate."""
    results = {}
    with tempfile.TemporaryDirectory(prefix="crypthaven_tls_selftest_") as temp_dir:
        key_pem, certificate_pem = build_self_signed_certificate_pair("127.0.0.1", [])
        cert_path = os.path.join(temp_dir, "cert.pem")
        key_path = os.path.join(temp_dir, "key.pem")
        with open(cert_path, "wb") as cert_file:
            cert_file.write(certificate_pem)
        with open(key_path, "wb") as key_file:
            key_file.write(key_pem)
        for mode in TLS_MODES:
            try:
                ctx = build_server_tls_context(mode, cert_path, key_path)
                results[mode] = verify_tls_policy(ctx, mode, certificate_pem.decode("ascii"))
            except TLSPolicyError as exc:
                results[mode] = {"mode": mode, "verified": False, "error": str(exc)}
        results["certificate"] = describe_certificate(certificate_pem)
    return results


def run_packaged_self_test(report_path=None) -> int:
    """Packaged-build self-test: Tk, AES-GCM tamper detection, and the TLS policy runtime."""
    import tkinter

    report = {"version": VERSION, "python": sys.version, "openssl": ssl.OPENSSL_VERSION,
              "frozen": bool(getattr(sys, "frozen", False)), "checks": {}}
    try:
        root = tkinter.Tk()
        root.withdraw()
        patchlevel = root.tk.eval('info patchlevel')
        root.update_idletasks()
        root.destroy()
        report["checks"]["tk"] = {"ok": patchlevel.startswith(('8.6.', '9.')), "patchlevel": patchlevel}

        # The launcher windows are bundled and can lay out (hidden; nothing is shown).
        import crypthaven_launcher
        launcher_root = tkinter.Tk()
        launcher_root.withdraw()
        ui = crypthaven_launcher.UI(launcher_root, dark=True)
        card = crypthaven_launcher.Card(launcher_root, ui)
        crypthaven_launcher.Button(card.body, ui, "Open vault", None, "primary").pack()
        ui.settle()
        report["checks"]["launcher"] = {"ok": card.winfo_reqheight() > ui.px(36)}
        launcher_root.destroy()

        test_dek = generate_dek()
        test_context = 'packaged-self-test'
        test_payload = vault_encrypt(b'CryptHaven self-test', test_dek, test_context)
        round_trip = vault_decrypt(test_payload, test_dek, context=test_context) == b'CryptHaven self-test'
        tampered_payload = test_payload[:-1] + bytes([test_payload[-1] ^ 1])
        try:
            vault_decrypt(tampered_payload, test_dek, context=test_context)
            tamper_rejected = False
        except Exception:
            tamper_rejected = True
        report["checks"]["aes_gcm"] = {"ok": round_trip and tamper_rejected}

        tls_results = run_tls_self_test()
        report["checks"]["tls"] = {
            "ok": all(tls_results[mode].get("verified") for mode in TLS_MODES),
            "results": tls_results,
        }
    except Exception as exc:
        report["checks"]["exception"] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    report["ok"] = bool(report["checks"]) and all(check["ok"] for check in report["checks"].values())
    if report_path:
        with open(report_path, "w", encoding="utf-8") as report_file:
            json.dump(report, report_file, indent=2)
    print(json.dumps(report, indent=2))
    return 0 if report["ok"] else 1


def run_vault_cycle(selected_vault_dir=None):
    """Run one cycle of vault selection -> server start -> tray icon loop."""
    if not selected_vault_dir:
        selected_vault_dir = launch_vault_selector_ui()

    if not selected_vault_dir:
        print("No vault selected. Exiting CryptHaven.")
        return False

    set_vault_folder(selected_vault_dir)
    add_to_vault_history(selected_vault_dir)

    success, msg = start_servers()
    if not success:
        show_startup_error(msg)
        return False

    print(f"=======================================================================")
    print(f"🔒 CryptHaven — Encrypted Media Vault Server")
    if LAN_IPS:
        for address in LAN_IPS:
            print(f"  LAN Access:   https://{address}:{HTTPS_PORT} (HTTP redirect: {PORT})")
    else:
        print("  LAN Access:   No RFC1918 network interface detected")
    print(f"  Local Access: https://127.0.0.1:{HTTPS_PORT}")
    if TUNNEL_PORT:
        print(f"  Tunnel:       https://127.0.0.1:{TUNNEL_PORT} (for a tunnel connector only; treated as remote)")
    print(f"  TLS Policy:   {tls_policy_summary()}")
    print(f"  Certificate:  {TLS_POLICY_STATUS.get('certificate')}")
    print(f"  Vault Directory: {VAULT_FOLDER}")
    print(f"  Remote Shutdown: {'ENABLED' if ENABLE_REMOTE_SHUTDOWN else 'disabled'}")
    print(f"=======================================================================")

    # Automatically open default browser to the bound HTTP/HTTPS port
    def auto_open_browser():
        time.sleep(0.5)
        open_vault_browser()

    if AUTO_OPEN_BROWSER:
        threading.Thread(target=auto_open_browser, daemon=True).start()

    global RESTART_REQUESTED
    RESTART_REQUESTED = False

    if GUI_MODE:
        return run_gui_session()

    try:
        setup_system_tray()
    except Exception as e:
        print(f"System Tray exception: {e}")

    if not RESTART_REQUESTED and SERVER_HTTPD is not None:
        try:
            while SERVER_HTTPD is not None and not RESTART_REQUESTED:
                time.sleep(1)
        except (KeyboardInterrupt, SystemExit):
            print("Server shutdown gracefully.")
            stop_servers()
            return False

    stop_servers()
    return RESTART_REQUESTED


GUI_MODE = False   # set in __main__: launcher + status window instead of a bare tray icon


def tls_status_line() -> str:
    """One plain sentence for the status window."""
    status = TLS_POLICY_STATUS or {}
    if status.get("hybrid_supported") and status.get("verified"):
        lead = ("requires" if status.get("mode") == TLS_MODE_STRICT else "prefers")
        auth = ("Browsers that support ML-DSA (Edge 158 verified) also get a post-quantum certificate; others get RSA-2048."
                if status.get("pq_authentication") else
                "The certificate is RSA-2048, so server authentication is classical.")
        return f"HTTPS {lead} post-quantum hybrid key exchange (X25519MLKEM768). {auth}"
    return f"HTTPS uses classical key exchange only ({status.get('reason') or 'this runtime has no hybrid support'})."


def run_gui_session() -> bool:
    """Status window on the main thread, tray icon on its own thread. True = switch vault."""
    global TRAY_POST, RESTART_REQUESTED
    import queue
    try:
        import crypthaven_launcher
    except ImportError as exc:
        print(f"Status window not available ({exc}); using the tray icon only.")
        setup_system_tray()
        stop_servers()
        return RESTART_REQUESTED
    actions = queue.Queue()
    TRAY_POST = actions.put
    setup_system_tray(detached=True)
    lan_note = ("Phone access is off: CryptHaven was started with --loopback-only."
                if not LAN_IPS and LOOPBACK_ONLY else
                "Phone access is off: no home network (Wi-Fi or Ethernet) was found on this PC.")
    try:
        result = crypthaven_launcher.run_status_window(
            version=VERSION, vault_path=VAULT_FOLDER, local_url=local_gallery_url(),
            lan_urls=lan_gallery_urls(), lan_note=lan_note, tls_summary=tls_status_line(),
            brand_mark=draw_brand_mark, open_gallery=open_vault_browser,
            notify=tray_notify, actions=actions,
        )
    except Exception as exc:
        print(f"Status window error: {exc}")
        result = "quit"
    finally:
        TRAY_POST = None
        if TRAY_ICON is not None:
            try:
                TRAY_ICON.stop()
            except Exception:
                pass
    stop_servers()
    RESTART_REQUESTED = result == "switch"
    return RESTART_REQUESTED


LOOPBACK_ONLY = False

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description="CryptHaven — Encrypted Media Vault Server")
    parser.add_argument("--vault-dir", type=str, help="Path to vault folder (bypasses launcher UI)")
    parser.add_argument("--headless", action="store_true", help="Run in headless mode without GUI launcher")
    parser.add_argument("--version", action="version", version=VERSION)
    parser.add_argument(
        "--tls-mode", choices=TLS_MODES, default=None,
        help=f"HTTPS key-exchange policy (default {TLS_MODE_HYBRID}; also {TLS_MODE_ENV}). "
             f"{TLS_MODE_STRICT}: require {TLS_HYBRID_GROUP}. {TLS_MODE_COMPAT}: also allow TLS 1.2 legacy clients."
    )
    parser.add_argument("--no-browser", action="store_true", help="Do not open the default browser after start")
    parser.add_argument("--tunnel-port", type=int, default=None,
                        help="Also listen on 127.0.0.1:<port> for a tunnel connector such as cloudflared "
                             "(requests there are never treated as this computer); also CRYPTHAVEN_TUNNEL_PORT")
    parser.add_argument("--loopback-only", action="store_true",
                        help="Listen on 127.0.0.1 only (no LAN listeners), e.g. for local testing")
    parser.add_argument("--self-test", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--self-test-report", type=str, default=None, help=argparse.SUPPRESS)
    args = parser.parse_args()

    if args.self_test:
        raise SystemExit(run_packaged_self_test(args.self_test_report))

    try:
        TLS_MODE = resolve_tls_mode(args.tls_mode, os.environ.get(TLS_MODE_ENV))
    except TLSPolicyError as exc:
        show_startup_error(str(exc))
        raise SystemExit(2)

    if args.no_browser:
        AUTO_OPEN_BROWSER = False
    if args.tunnel_port is not None:
        TUNNEL_PORT = args.tunnel_port
    if args.loopback_only:
        LAN_IPS = []
        LOCAL_IP = '127.0.0.1'
        LOOPBACK_ONLY = True
    GUI_MODE = not args.headless and not args.no_browser

    ensure_single_instance()

    cli_vault = args.vault_dir
    if not cli_vault and args.headless:
        cli_vault = default_vault_dir()

    target_vault = cli_vault
    while True:
        restart = run_vault_cycle(target_vault)
        target_vault = None
        if not restart:
            break

