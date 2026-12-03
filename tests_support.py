"""Shared fixtures for the server tests: throwaway vaults and loopback HTTPS listeners."""

import base64
import hashlib
import http.client
import json
import os
import shutil
import ssl
import tempfile
import threading
import unittest
from unittest import mock

os.environ.setdefault("CRYPTHAVEN_TLS_DIR", tempfile.mkdtemp(prefix="crypthaven_test_tls_store_"))

import crypthaven_server as cs  # noqa: E402

PASSWORD = "Correct Horse Battery Staple!"


def token_for(password: str, folder_salt: bytes) -> str:
    """What the browser computes: SHA-256(domain || Argon2id(password, salt))."""
    return hashlib.sha256(cs.AUTH_TOKEN_DOMAIN + cs.derive_kek(password, folder_salt)).hexdigest()


def envelope_salt() -> bytes:
    with open(cs.KEY_ENVELOPE_PATH, "r", encoding="utf-8") as handle:
        return base64.b64decode(json.load(handle)["salt"])


class VaultCase(unittest.TestCase):
    def setUp(self):
        cs.lock_vault()
        self.temp_dir = tempfile.mkdtemp(prefix="crypthaven_test_")
        cs.set_vault_folder(self.temp_dir)
        cs.configure_tls_store(os.path.join(self.temp_dir, "tls-store"))
        self.patches = [
            mock.patch.object(cs, "LAN_IPS", []),
            mock.patch.object(cs, "LOCAL_IP", "127.0.0.1"),
            mock.patch.object(cs, "ALLOW_DOWNLOADS", False),
            mock.patch.object(cs, "FAILED_LOGINS", {}),
        ]
        for patch in self.patches:
            patch.start()

    def tearDown(self):
        for patch in reversed(self.patches):
            patch.stop()
        cs.lock_vault()
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def init_vault(self):
        ok, message = cs.load_vault(PASSWORD, allow_initialize=True)
        self.assertTrue(ok, message)
        cs.wait_for_vault_scan(10)

    def make_zk_vault(self):
        """A v3 vault with a sign-in verifier; the server process then forgets every key."""
        self.init_vault()
        self.dek = cs.ACTIVE_DEK
        self.token = token_for(PASSWORD, envelope_salt())
        cs.write_auth_record(hashlib.sha256(bytes.fromhex(self.token)).hexdigest())
        cs.lock_vault()
        return self.token


class LiveServerCase(VaultCase):
    def setUp(self):
        super().setUp()
        self.servers, self.threads = [], []
        self.start()

    def start(self):
        servers, _ = cs.bind_https_server(0)
        for server in servers:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self.servers.append(server)
            self.threads.append(thread)
        self.port = servers[0].server_address[1]
        with open(cs.TRUST_BUNDLE_PATH, encoding="ascii") as cert:  # both certificates: OpenSSL 3.5 clients get the ML-DSA one
            self.client_ctx = ssl.create_default_context(cadata=cert.read())

    def tearDown(self):
        for server in self.servers:
            server.shutdown()
            server.server_close()
        for thread in self.threads:
            thread.join(timeout=5)
        super().tearDown()

    def connection(self, timeout=10):
        return http.client.HTTPSConnection("127.0.0.1", self.port, context=self.client_ctx, timeout=timeout)

    def request(self, method, path, body=None, headers=None, timeout=10):
        conn = self.connection(timeout)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            response = conn.getresponse()
            return response.status, {k.lower(): v for k, v in response.getheaders()}, response.read()
        finally:
            conn.close()

    def login(self, token=None):
        conn = self.connection()
        conn.request("POST", "/login", json.dumps({"token": token or self.token}),
                     {"Content-Type": "application/json", "Accept": "application/json"})
        response = conn.getresponse()
        body = response.read()
        self.assertEqual(response.status, 200, body)
        cookies = dict(v.split(";", 1)[0].split("=", 1) for v in response.msg.get_all("Set-Cookie"))
        conn.close()
        return {"Cookie": f"auth_session={cookies['auth_session']}; csrf_token={cookies['csrf_token']}",
                "X-CSRF-Token": cookies["csrf_token"]}

    def post_json(self, auth, path, payload, method="POST"):
        return self.request(method, path, json.dumps(payload), dict(auth, **{"Content-Type": "application/json"}))

    def put_bytes(self, auth, path, data, extra=None):
        headers = dict(auth, **{"Content-Type": "application/octet-stream"})
        headers.update(extra or {})
        return self.request("PUT", path, data, headers)
