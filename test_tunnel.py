"""The tunnel listener (for cloudflared): reachable only on 127.0.0.1, yet always
treated as remote, so a tunnel can never unlock the "only on this computer"
setup steps. Synthetic vaults only."""

import hashlib
import http.client
import json
import socket
import unittest
from unittest import mock

from tests_support import LiveServerCase, PASSWORD, cs, envelope_salt, token_for


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TunnelListenerTests(LiveServerCase):
    def setUp(self):
        self.tunnel_port = free_port()
        self.tunnel_patch = mock.patch.object(cs, "TUNNEL_PORT", self.tunnel_port)
        self.tunnel_patch.start()
        super().setUp()

    def tearDown(self):
        super().tearDown()
        self.tunnel_patch.stop()

    def via_tunnel(self, method, path, body=None, headers=None):
        conn = http.client.HTTPSConnection("127.0.0.1", self.tunnel_port, context=self.client_ctx, timeout=10)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            response = conn.getresponse()
            return response.status, {k.lower(): v for k, v in response.getheaders()}, response.read()
        finally:
            conn.close()

    def test_tunnel_listener_binds_only_to_loopback(self):
        tunnels = [s for s in self.servers if s.RequestHandlerClass is cs.TunnelVaultHandler]
        self.assertEqual([s.server_address[0] for s in tunnels], ["127.0.0.1"])

    def test_tunnel_is_never_this_computer(self):
        self.assertTrue(json.loads(self.request("GET", "/api/vault/public")[2])["local"])
        self.assertFalse(json.loads(self.via_tunnel("GET", "/api/vault/public")[2])["local"])
        # An empty vault cannot be created through the tunnel...
        status, _, _ = self.via_tunnel("POST", "/api/vault/initialize", json.dumps({}), {"Content-Type": "application/json"})
        self.assertEqual(status, 403)
        # ...and an upgraded vault's sign-in cannot be set up through it.
        self.init_vault()
        cs.lock_vault()
        self.assertEqual(self.via_tunnel("GET", "/api/vault/bootstrap")[0], 403)
        verifier = hashlib.sha256(bytes.fromhex(token_for(PASSWORD, envelope_salt()))).hexdigest()
        status, _, _ = self.via_tunnel("POST", "/api/vault/bootstrap", json.dumps({"verifier": verifier}),
                                       {"Content-Type": "application/json"})
        self.assertEqual(status, 403)
        self.assertIsNone(cs.read_auth_record())

    def test_failed_sign_ins_are_counted_per_visitor_ip(self):
        self.make_zk_vault()
        attacker = {"Content-Type": "application/json", "CF-Connecting-IP": "203.0.113.5"}
        for _ in range(5):
            self.assertEqual(self.via_tunnel("POST", "/login", json.dumps({"token": "0" * 64}), attacker)[0], 401)
        self.assertEqual(self.via_tunnel("POST", "/login", json.dumps({"token": self.token}), attacker)[0], 429)
        owner = {"Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.7"}
        self.assertEqual(self.via_tunnel("POST", "/login", json.dumps({"token": self.token}), owner)[0], 200)

    def test_connection_report_points_at_the_edge(self):
        status, _, body = self.via_tunnel("GET", "/api/tls_status")
        report = json.loads(body)
        self.assertEqual((status, report["via"]), (200, "cloudflare-tunnel"))
        self.assertFalse(report["hybrid_post_quantum_key_exchange"])
        self.assertEqual(report["origin_leg"]["tls_version"], "TLSv1.3")
        self.assertNotIn("via", json.loads(self.request("GET", "/api/tls_status")[2]))

    def test_responses_forbid_proxy_rewriting(self):
        for path in ("/", "/assets/app.js", "/api/vault/public"):
            with self.subTest(path=path):
                self.assertIn("no-transform", self.via_tunnel("GET", path)[1]["cache-control"])

    def test_unknown_public_hostname_is_still_rejected(self):
        self.assertEqual(self.via_tunnel("GET", "/", headers={"Host": "vault.example.net"})[0], 421)
        with mock.patch.dict(cs.os.environ, {"CRYPTHAVEN_ALLOWED_HOSTS": "vault.example.net"}):
            self.assertEqual(self.via_tunnel("GET", "/", headers={"Host": "vault.example.net"})[0], 200)


class TunnelOffByDefaultTests(LiveServerCase):
    def test_no_tunnel_listener_unless_asked(self):
        self.assertFalse(any(s.RequestHandlerClass is cs.TunnelVaultHandler for s in self.servers))


if __name__ == "__main__":
    unittest.main()
