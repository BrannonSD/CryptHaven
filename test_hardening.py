"""Exploit regression tests for the v0.3.3 hardening pass (loopback listeners, throwaway vaults)."""

import json
import os
import sys
import stat
import secrets
import shutil
import socket
import ssl
import threading
import time
import unittest
from unittest import mock

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from tests_support import PASSWORD, LiveServerCase, VaultCase, cs


class DenialOfServiceTests(LiveServerCase):
    def setUp(self):
        super().setUp()
        self.make_zk_vault()

    def test_idle_tcp_connection_does_not_block_other_clients(self):
        idle = socket.create_connection(("127.0.0.1", self.port))
        try:
            started = time.monotonic()
            status, _, _ = self.request("GET", "/api/tls_status", timeout=5)
            self.assertEqual(status, 200)
            self.assertLess(time.monotonic() - started, 3)
        finally:
            idle.close()

    def test_stalled_request_body_does_not_hold_the_vault_lock(self):
        auth = self.login()
        raw = self.client_ctx.wrap_socket(socket.create_connection(("127.0.0.1", self.port)), server_hostname="127.0.0.1")
        raw.sendall(b"POST /login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
                    b"Content-Length: 1000\r\n\r\n{\"token\": \"")
        try:
            started = time.monotonic()
            status, _, body = self.post_json(auth, "/api/vault/snapshot", {"reason": "repair"})
            self.assertEqual(status, 200, body)
            self.assertLess(time.monotonic() - started, 3)
        finally:
            raw.close()

    def test_stalled_connection_is_closed_by_idle_timeout(self):
        with mock.patch.object(cs.VaultGalleryHandler, "timeout", 1):
            raw = self.client_ctx.wrap_socket(socket.create_connection(("127.0.0.1", self.port)), server_hostname="127.0.0.1")
            raw.settimeout(8)
            raw.sendall(b"POST /login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 50\r\n\r\n{\"t")
            started = time.monotonic()
            try:
                data = raw.recv(1024)
            except (ConnectionError, ssl.SSLError):
                data = b""
            self.assertEqual(data, b"")
            self.assertLess(time.monotonic() - started, 6)
            raw.close()

    def test_excess_connections_are_shed_instead_of_queued(self):
        for server in self.servers:
            server.shutdown()
            server.server_close()
        self.servers, self.threads = [], []
        with mock.patch.object(cs, "MAX_CONCURRENT_CONNECTIONS", 2):
            self.start()
        idle = [socket.create_connection(("127.0.0.1", self.port)) for _ in range(2)]
        time.sleep(0.3)
        with self.assertRaises((ssl.SSLError, ConnectionError, OSError)):
            self.request("GET", "/api/tls_status", timeout=3)
        for sock in idle:
            sock.close()
        deadline = time.monotonic() + 5
        while True:
            try:
                status, _, _ = self.request("GET", "/api/tls_status", timeout=3)
                break
            except (ssl.SSLError, ConnectionError, OSError):
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.2)
        self.assertEqual(status, 200)

    def test_keep_alive_serves_several_requests_on_one_connection(self):
        conn = self.connection()
        try:
            sockets = []
            for path in ("/assets/app.css", "/assets/vault.js", "/api/tls_status"):
                conn.request("GET", path)
                response = conn.getresponse()
                response.read()
                self.assertEqual(response.status, 200)
                sockets.append(conn.sock)
            self.assertIsNotNone(sockets[0])
            self.assertTrue(all(sock is sockets[0] for sock in sockets))
        finally:
            conn.close()


class RequestOriginTests(LiveServerCase):
    def test_cross_site_post_cannot_initialize_an_empty_vault(self):
        for headers in ({"Origin": "https://evil.example"}, {"Sec-Fetch-Site": "cross-site"},
                        {"Referer": "https://evil.example/page"}, {"Origin": "null"}):
            status, _, _ = self.request("POST", "/api/vault/initialize", "{}", dict(headers, **{"Content-Type": "application/json"}))
            self.assertEqual(status, 403, headers)
        self.assertEqual(cs.vault_metadata_state(self.temp_dir), "empty")

    def test_same_origin_browser_post_is_accepted(self):
        token = self.make_zk_vault()
        status, _, _ = self.request("POST", "/login", json.dumps({"token": token}), {
            "Content-Type": "application/json", "Origin": f"https://127.0.0.1:{self.port}", "Sec-Fetch-Site": "same-origin"})
        self.assertEqual(status, 200)

    def test_unknown_host_header_is_rejected(self):
        status, _, _ = self.request("GET", "/", headers={"Host": "rebind.evil.example"})
        self.assertEqual(status, 421)

    def test_public_status_reveals_no_secrets_or_unlock_state(self):
        self.make_zk_vault()
        status, _, body = self.request("GET", "/api/vault/public")
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertEqual(set(data), {"state", "kdf", "auth", "local", "min_password_length"})
        self.assertNotIn("wrapped_dek", json.dumps(data))
        self.assertEqual(data["auth"], "ready")

    def test_pages_and_assets_are_allowlisted(self):
        status, headers, body = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b'id="lock-screen"', body)
        status, headers, body = self.request("GET", "/assets/app.js")
        self.assertEqual(status, 200)
        self.assertIn("javascript", headers["content-type"])
        self.assertNotIn(b"innerHTML", body)
        for path in ("/assets/../crypthaven_server.py", "/web/app.html", "/assets/icons.svg", "/%2e%2e/test_security.py",
                     "/api/vault/blob/../vault_key_envelope.json"):
            status, _, _ = self.request("GET", path)
            self.assertIn(status, (401, 404), path)

    def test_strict_security_headers(self):
        status, headers, body = self.request("GET", "/")
        self.assertEqual(status, 200)
        csp = headers["content-security-policy"]
        self.assertNotIn("unsafe-inline", csp)
        self.assertNotIn("'unsafe-eval'", csp)
        self.assertIn("script-src 'self' 'wasm-unsafe-eval'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertEqual(headers["x-xss-protection"], "0")
        self.assertEqual(headers["cross-origin-opener-policy"], "same-origin")
        self.assertEqual(headers["server"], "CryptHaven")
        self.assertNotIn(b"<script>", body)
        self.assertNotIn(b" style=", body)


class SessionTests(LiveServerCase):
    def setUp(self):
        super().setUp()
        self.make_zk_vault()

    def test_wrong_tokens_are_rate_limited(self):
        statuses = [self.request("POST", "/login", json.dumps({"token": secrets.token_hex(32)}),
                                 {"Content-Type": "application/json"})[0] for _ in range(6)]
        self.assertEqual(statuses[:5], [401] * 5)
        self.assertEqual(statuses[5], 429)

    def test_session_table_is_bounded(self):
        with mock.patch.object(cs, "MAX_ACTIVE_SESSIONS", 3):
            for _ in range(5):
                self.login()
            self.assertLessEqual(len(cs.ACTIVE_SESSIONS), 3)

    def test_lock_signs_out_every_device(self):
        first, second = self.login(), self.login()
        status, _, _ = self.request("POST", "/api/vault/lock", "{}", dict(first, **{"Content-Type": "application/json"}))
        self.assertEqual(status, 200)
        self.assertEqual(cs.ACTIVE_SESSIONS, {})
        self.assertEqual(self.request("GET", "/api/vault/inventory", headers={"Cookie": second["Cookie"]})[0], 401)


class VaultIntegrityTests(VaultCase):
    """Reference-implementation safety properties (used by tools and tests)."""

    def add_item(self, name, data):
        enc_id = f"enc_{secrets.token_hex(16)}.enc"
        cs.atomic_write(cs.safe_vault_path(enc_id), cs.vault_encrypt(data, cs.ACTIVE_DEK, context=f"media:{enc_id}"))
        item = {"enc_id": enc_id, "name": name, "subfolder": "", "rel_path": name, "size": len(data),
                "is_video": False, "is_live_photo": False, "mtime": time.time(), "starred": False, "enc_thumb_id": None}
        cs.DECRYPTED_INDEX.append(item)
        cs.save_index()
        return item

    def test_locked_vault_never_deletes_ciphertext(self):
        self.init_vault()
        item = self.add_item("keep.jpg", b"\xff\xd8 bytes")
        path = cs.safe_vault_path(item["enc_id"])
        cs.lock_vault()
        cs.DECRYPTED_INDEX[:] = [item]
        with self.assertRaises(RuntimeError):
            cs.commit_item_deletions([item])
        self.assertTrue(os.path.exists(path))

    def test_auto_lock_waits_for_a_running_operation(self):
        self.init_vault()
        cs.ACTIVE_SESSIONS["x" * 64] = {"csrf": "y", "created": time.time(), "last_seen": time.time()}
        observed = {}
        handler = cs.VaultGalleryHandler.__new__(cs.VaultGalleryHandler)
        handler.headers = {}

        def long_operation():
            with cs.VAULT_OPERATION_LOCK:
                time.sleep(0.8)
                observed["sessions_during_operation"] = len(cs.ACTIVE_SESSIONS)

        worker = threading.Thread(target=long_operation)
        worker.start()
        time.sleep(0.1)
        with mock.patch.object(cs, "LAST_ACTIVITY_TIME", time.time() - cs.INACTIVITY_TIMEOUT_SECONDS - 5):
            self.assertFalse(handler.check_auth())
        worker.join()
        self.assertEqual(observed["sessions_during_operation"], 1)
        self.assertEqual(cs.ACTIVE_SESSIONS, {})

    def test_sealed_v3_vault_rejects_a_swapped_in_v2_payload(self):
        self.init_vault()
        victim = self.add_item("victim.jpg", b"\xff\xd8 original")
        cs.lock_vault()
        self.assertTrue(cs.load_vault(PASSWORD)[0])
        cs.wait_for_vault_scan(10)
        self.assertTrue(cs.LEGACY_PAYLOADS_REJECTED)
        nonce = secrets.token_bytes(cs.NONCE_SIZE)
        cs.atomic_write(cs.safe_vault_path(victim["enc_id"]), b"\x02" + nonce + AESGCM(cs.ACTIVE_DEK).encrypt(nonce, b"evil", None))
        with self.assertRaises(ValueError):
            cs.read_payload(victim["enc_id"], f"media:{victim['enc_id']}")

    def test_key_rotation_makes_every_older_ciphertext_useless(self):
        self.init_vault()
        first = self.add_item("first.jpg", b"\xff\xd8 first")
        second = self.add_item("second.jpg", b"\xff\xd8 second")
        with open(cs.safe_vault_path(first["enc_id"]), "rb") as handle:
            old_v3 = handle.read()
        old_dek = cs.ACTIVE_DEK
        nonce = secrets.token_bytes(cs.NONCE_SIZE)
        old_v2 = b"\x02" + nonce + AESGCM(old_dek).encrypt(nonce, b"replayed", None)
        self.assertEqual(cs.rotate_data_key(PASSWORD), 2)
        self.assertNotEqual(cs.ACTIVE_DEK, old_dek)
        cs.lock_vault()
        self.assertTrue(cs.load_vault(PASSWORD)[0])
        self.assertEqual(cs.read_payload(second["enc_id"], f"media:{second['enc_id']}"), b"\xff\xd8 second")
        for stale in (old_v3, old_v2):
            cs.atomic_write(cs.safe_vault_path(first["enc_id"]), stale)
            with self.assertRaises((InvalidTag, ValueError)):
                cs.read_payload(first["enc_id"], f"media:{first['enc_id']}")

    def test_backup_comparison_notices_reencrypted_files(self):
        a, b = os.path.join(self.temp_dir, "a.enc"), os.path.join(self.temp_dir, "b.enc")
        for path in (a, b):
            with open(path, "wb") as handle:
                handle.write(b"\x03" + secrets.token_bytes(12) + b"x" * 100)
        self.assertFalse(cs._same_ciphertext_header(a, b))
        shutil.copy2(a, b)
        self.assertTrue(cs._same_ciphertext_header(a, b))


class TLSKeyStoreTests(VaultCase):
    def test_private_key_lives_outside_the_vault_and_is_encrypted(self):
        self.assertTrue(cs.generate_self_signed_ssl_certificate())
        self.assertFalse(os.path.exists(os.path.join(self.temp_dir, "vault_key.pem")))
        with open(cs.KEY_PATH, "rb") as handle:
            key_pem = handle.read()
        self.assertIn(b"ENCRYPTED PRIVATE KEY", key_pem)
        with self.assertRaises(TypeError):
            cs.serialization.load_pem_private_key(key_pem, password=None)
        with open(cs.KEY_SECRET_PATH, "rb") as handle:
            stored = handle.read()
        if sys.platform == "win32":
            # DPAPI: the stored passphrase is bound to this Windows user.
            self.assertNotEqual(stored, cs.tls_key_passphrase())
        else:
            # No DPAPI on Linux: like SSH host keys, the passphrase file is owner-only.
            self.assertEqual(stat.S_IMODE(os.stat(cs.KEY_SECRET_PATH).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.stat(cs.KEY_PATH).st_mode) & 0o077, 0)

    def test_legacy_vault_certificate_is_imported_then_removed(self):
        key_pem, cert_pem = cs.build_self_signed_certificate_pair("127.0.0.1", [])
        cs.atomic_write(cs.LEGACY_KEY_PATH, key_pem)
        cs.atomic_write(cs.LEGACY_CERT_PATH, cert_pem)
        self.assertTrue(cs.generate_self_signed_ssl_certificate())
        self.assertFalse(os.path.exists(cs.LEGACY_KEY_PATH))
        self.assertFalse(os.path.exists(cs.LEGACY_CERT_PATH))
        with open(cs.CERT_PATH, "rb") as handle:
            self.assertEqual(handle.read(), cert_pem)


if __name__ == "__main__":
    unittest.main(verbosity=2)
