"""TLS key-exchange policy tests for the HTTPS listener.

Every test uses a temporary vault directory and loopback-only listeners. No
repository or user vault data is read. Hybrid tests need a runtime with
SSLContext.set_groups() and OpenSSL 3.5+ (Python 3.15+); elsewhere they are
skipped with the runtime's reason, while fallback behavior is still tested.
"""

import http.client
import json
import shutil
import socket
import ssl
import tempfile
import threading
import os
import unittest
from unittest import mock

os.environ.setdefault("CRYPTHAVEN_TLS_DIR", tempfile.mkdtemp(prefix="crypthaven_test_tls_store_"))

import crypthaven_server as cs  # noqa: E402


HYBRID_SUPPORTED, HYBRID_REASON = cs.tls_runtime_hybrid_support()
HYBRID = cs.TLS_HYBRID_GROUP
PQ_SUPPORTED, PQ_REASON = cs.pq_auth_support()


class TLSModeResolutionTests(unittest.TestCase):
    def test_default_is_hybrid(self):
        self.assertEqual(cs.resolve_tls_mode(None, None), cs.TLS_MODE_HYBRID)
        self.assertEqual(cs.resolve_tls_mode(None, ""), cs.TLS_MODE_HYBRID)
        self.assertEqual(cs.resolve_tls_mode(None, "   "), cs.TLS_MODE_HYBRID)

    def test_single_source_and_normalization(self):
        self.assertEqual(cs.resolve_tls_mode("strict", None), cs.TLS_MODE_STRICT)
        self.assertEqual(cs.resolve_tls_mode(None, "  STRICT "), cs.TLS_MODE_STRICT)
        self.assertEqual(cs.resolve_tls_mode(None, "compat"), cs.TLS_MODE_COMPAT)
        self.assertEqual(cs.resolve_tls_mode("compat", "compat"), cs.TLS_MODE_COMPAT)

    def test_compat_can_never_silently_override_strict(self):
        for cli_value, env_value in (("compat", "strict"), ("strict", "compat"),
                                     ("hybrid", "strict"), ("strict", "hybrid")):
            with self.subTest(cli=cli_value, env=env_value):
                with self.assertRaises(cs.TLSPolicyError):
                    cs.resolve_tls_mode(cli_value, env_value)

    def test_unknown_mode_fails_closed(self):
        for value in ("pq", "tls12", "off", "strict,compat"):
            with self.subTest(value=value):
                with self.assertRaises(cs.TLSPolicyError):
                    cs.resolve_tls_mode(None, value)


class TemporaryVaultTLSTestCase(unittest.TestCase):
    def setUp(self):
        cs.lock_vault()
        self.temp_dir = tempfile.mkdtemp(prefix="crypthaven_tls_policy_test_")
        cs.set_vault_folder(self.temp_dir)
        cs.configure_tls_store(os.path.join(self.temp_dir, "tls-store"))
        self.patches = [
            mock.patch.object(cs, "LAN_IPS", []),
            mock.patch.object(cs, "LOCAL_IP", "127.0.0.1"),
            mock.patch.object(cs, "TLS_POLICY_STATUS", {}),
        ]
        for patch in self.patches:
            patch.start()
        self.servers = []
        self.threads = []

    def tearDown(self):
        for server in self.servers:
            server.shutdown()
            server.server_close()
        for thread in self.threads:
            thread.join(timeout=5)
        for patch in reversed(self.patches):
            patch.stop()
        cs.lock_vault()
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def start_https(self, mode):
        with mock.patch.object(cs, "TLS_MODE", mode):
            servers, _ = cs.bind_https_server(0)
            self.assertEqual(len(servers), 1, "loopback-only test must bind exactly one listener")
            self.servers.extend(servers)
            for server in servers:
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                self.threads.append(thread)
        self.port = servers[0].server_address[1]
        # Both certificates: OpenSSL 3.5 clients are served the ML-DSA-65 one.
        with open(cs.TRUST_BUNDLE_PATH, "r", encoding="ascii") as bundle_file:
            self.certificate_pem = bundle_file.read()
        with open(cs.CERT_PATH, "r", encoding="ascii") as cert_file:
            self.classical_pem = cert_file.read()
        return self.port


class RuntimeFallbackTests(TemporaryVaultTLSTestCase):
    def test_strict_mode_refuses_runtime_without_hybrid_support(self):
        self.assertTrue(cs.generate_self_signed_ssl_certificate())
        with mock.patch.object(cs, "tls_runtime_hybrid_support", return_value=(False, "test runtime")):
            with self.assertRaises(cs.TLSPolicyError):
                cs.build_server_tls_context(cs.TLS_MODE_STRICT, cs.CERT_PATH, cs.KEY_PATH)
            with mock.patch.object(cs, "TLS_MODE", cs.TLS_MODE_STRICT):
                with self.assertRaises(cs.TLSPolicyError):
                    cs.bind_https_server(0)

    def test_start_servers_reports_strict_refusal_and_releases_http(self):
        closed = []

        class DummyServer:
            def server_close(self):
                closed.append(self)

        dummy = DummyServer()
        with mock.patch.object(cs, "tls_runtime_hybrid_support", return_value=(False, "test runtime")), \
             mock.patch.object(cs, "TLS_MODE", cs.TLS_MODE_STRICT), \
             mock.patch.object(cs, "bind_http_server", return_value=([dummy], 18080)), \
             mock.patch.object(cs, "SERVER_HTTP_LISTENERS", []), \
             mock.patch.object(cs, "SERVER_HTTPD", None), \
             mock.patch.object(cs, "PORT", 18080):
            success, message = cs.start_servers()
        self.assertFalse(success)
        self.assertIn("Strict TLS mode requires", message)
        self.assertEqual(closed, [dummy])

    def test_default_mode_on_classical_runtime_is_reported_not_hidden(self):
        with mock.patch.object(cs, "tls_runtime_hybrid_support", return_value=(False, "test runtime")):
            port = self.start_https(cs.TLS_MODE_HYBRID)
        self.assertFalse(cs.TLS_POLICY_STATUS["hybrid_supported"])
        self.assertIn("CLASSICAL key exchange only", cs.tls_policy_summary())
        client = ssl.create_default_context(cadata=self.certificate_pem)
        with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
            with client.wrap_socket(raw, server_hostname="127.0.0.1") as tls:
                self.assertEqual(tls.version(), "TLSv1.3")

    def test_failed_self_check_never_binds_a_listener(self):
        failing_report = {"mode": cs.TLS_MODE_STRICT, "hybrid_supported": True, "verified": False,
                          "failures": ["classical_only_tls13_client: expected rejected"],
                          "probes": {}, "openssl": "test", "python": "test"}
        with mock.patch.object(cs, "verify_tls_policy", return_value=failing_report), \
             mock.patch.object(cs, "TLS_MODE", cs.TLS_MODE_STRICT), \
             mock.patch.object(cs, "ThreadedHTTPServer") as server_class:
            with self.assertRaises(cs.TLSPolicyError):
                cs.bind_https_server(0)
        server_class.assert_not_called()


@unittest.skipUnless(HYBRID_SUPPORTED, f"hybrid TLS unavailable: {HYBRID_REASON}")
class TLSSelfTestTests(unittest.TestCase):
    def test_all_modes_verify_in_this_runtime(self):
        results = cs.run_tls_self_test()
        for mode in cs.TLS_MODES:
            with self.subTest(mode=mode):
                self.assertTrue(results[mode]["verified"], results[mode])
        self.assertEqual(results[cs.TLS_MODE_STRICT]["probes"]["classical_only_tls13_client"]["error"],
                         "NO_SUITABLE_KEY_SHARE")
        self.assertTrue(results["certificate"].startswith("RSA-2048 / SHA-256"))


@unittest.skipUnless(HYBRID_SUPPORTED, f"hybrid TLS unavailable: {HYBRID_REASON}")
class LiveListenerPolicyTests(TemporaryVaultTLSTestCase):
    """Real TCP handshakes against listeners created by bind_https_server()."""

    def client_context(self, groups=None, maximum_version=None, trust_vault_cert=True, sigalgs=None, cadata=None):
        ctx = ssl.create_default_context(cadata=(cadata or self.certificate_pem) if trust_vault_cert else None)
        if sigalgs:
            ctx.set_server_sigalgs(sigalgs)
        if groups:
            ctx.set_groups(groups)
        if maximum_version:
            ctx.maximum_version = maximum_version
        return ctx

    def tls_status(self, ctx):
        connection = http.client.HTTPSConnection("127.0.0.1", self.port, context=ctx, timeout=10)
        try:
            connection.connect()
            client_group, client_version = connection.sock.group(), connection.sock.version()
            connection.request("GET", "/api/tls_status")
            response = connection.getresponse()  # HTTP/1.0 handler: socket closes after this
            body = json.loads(response.read())
            self.assertEqual(response.status, 200)
            return body, client_group, client_version
        finally:
            connection.close()

    def assert_rejected(self, ctx):
        with self.assertRaises(ssl.SSLError) as caught:
            with socket.create_connection(("127.0.0.1", self.port), timeout=10) as raw:
                with ctx.wrap_socket(raw, server_hostname="127.0.0.1"):
                    pass
        return caught.exception

    def assert_hybrid(self, ctx, mode):
        body, client_group, version = self.tls_status(ctx)
        self.assertEqual(client_group, HYBRID)
        self.assertEqual(version, "TLSv1.3")
        self.assertEqual(body["key_exchange_group"], HYBRID)
        self.assertTrue(body["hybrid_post_quantum_key_exchange"])
        self.assertEqual(body["server_tls_mode"], mode)
        if PQ_SUPPORTED:
            # OpenSSL 3.5 clients offer ML-DSA, so they are authenticated post-quantum too.
            self.assertTrue(body["post_quantum_authentication"])
            self.assertEqual(body["server_signature"], "mldsa65")
            self.assertTrue(body["certificate"].startswith("ML-DSA-65"))
        else:
            self.assertFalse(body["post_quantum_authentication"])
            self.assertTrue(body["certificate"].startswith("RSA-2048"))

    def test_hybrid_default_mode(self):
        self.start_https(cs.TLS_MODE_HYBRID)
        self.assert_hybrid(self.client_context(), cs.TLS_MODE_HYBRID)             # OpenSSL 3.5 default client
        self.assert_hybrid(self.client_context(HYBRID), cs.TLS_MODE_HYBRID)
        self.assert_hybrid(self.client_context(f"X25519:{HYBRID}"), cs.TLS_MODE_HYBRID)  # HRR to hybrid
        body, client_group, _ = self.tls_status(self.client_context(cs.TLS_CLASSICAL_PROBE_GROUPS))
        self.assertEqual(client_group, "x25519")
        self.assertFalse(body["hybrid_post_quantum_key_exchange"])
        self.assert_rejected(self.client_context("X25519:secp256r1", ssl.TLSVersion.TLSv1_2))

    def test_strict_mode_rejects_classical_only_handshakes(self):
        self.start_https(cs.TLS_MODE_STRICT)
        self.assert_hybrid(self.client_context(), cs.TLS_MODE_STRICT)
        self.assert_hybrid(self.client_context(f"X25519:{HYBRID}"), cs.TLS_MODE_STRICT)
        for groups in (cs.TLS_CLASSICAL_PROBE_GROUPS, "X25519", "secp256r1", "secp384r1"):
            with self.subTest(groups=groups):
                self.assert_rejected(self.client_context(groups))
        self.assert_rejected(self.client_context("X25519:secp256r1", ssl.TLSVersion.TLSv1_2))
        # The listener keeps serving hybrid clients after rejecting classical ones.
        self.assert_hybrid(self.client_context(HYBRID), cs.TLS_MODE_STRICT)

    def test_compat_mode_admits_tls12_and_still_prefers_hybrid(self):
        self.start_https(cs.TLS_MODE_COMPAT)
        self.assert_hybrid(self.client_context(), cs.TLS_MODE_COMPAT)
        body, client_group, version = self.tls_status(
            self.client_context("X25519:secp256r1", ssl.TLSVersion.TLSv1_2)
        )
        self.assertEqual(version, "TLSv1.2")
        self.assertEqual(client_group, "x25519")
        self.assertTrue(body["cipher"].startswith("ECDHE-"))
        self.assertFalse(body["hybrid_post_quantum_key_exchange"])

    @unittest.skipUnless(PQ_SUPPORTED, f"ML-DSA certificates unavailable: {PQ_REASON}")
    def test_classical_certificate_for_clients_without_ml_dsa(self):
        self.start_https(cs.TLS_MODE_HYBRID)
        # A client that offers no ML-DSA (Safari today) and trusts only the RSA certificate still works.
        ctx = self.client_context(sigalgs=cs.TLS_CLASSICAL_SIGALGS, cadata=self.classical_pem)
        body, client_group, _ = self.tls_status(ctx)
        self.assertEqual(client_group, HYBRID)
        self.assertFalse(body["post_quantum_authentication"])
        self.assertTrue(body["server_signature"].startswith(("rsa_", "ecdsa_")))
        self.assertTrue(body["certificate"].startswith("RSA-2048"))
        self.assertTrue(body["server_offers_post_quantum_certificate"])
        self.assertEqual(self.certificate_pem.count("BEGIN CERTIFICATE"), 2)
        status = cs.TLS_POLICY_STATUS
        self.assertTrue(status["pq_authentication"])
        self.assertEqual(status["probes"]["pq_signature_client"]["server_signature"], "mldsa65")

    @unittest.skipUnless(PQ_SUPPORTED, f"ML-DSA certificates unavailable: {PQ_REASON}")
    def test_post_quantum_certificate_can_be_turned_off(self):
        self.assertTrue(cs.generate_self_signed_ssl_certificate())
        self.assertTrue(os.path.isfile(cs.PQ_CERT_PATH))
        with mock.patch.dict(os.environ, {cs.PQ_CERT_ENV: "off"}):
            self.assertTrue(cs.generate_self_signed_ssl_certificate())
            self.assertFalse(os.path.exists(cs.PQ_CERT_PATH))
            self.assertFalse(os.path.exists(cs.PQ_KEY_PATH))
            self.start_https(cs.TLS_MODE_HYBRID)
            body, _, _ = self.tls_status(self.client_context())
        self.assertFalse(body["post_quantum_authentication"])
        self.assertFalse(body["server_offers_post_quantum_certificate"])
        self.assertEqual(self.certificate_pem.count("BEGIN CERTIFICATE"), 1)

    @unittest.skipUnless(PQ_SUPPORTED, f"ML-DSA certificates unavailable: {PQ_REASON}")
    def test_post_quantum_key_is_encrypted_at_rest(self):
        self.assertTrue(cs.generate_self_signed_ssl_certificate())
        with open(cs.PQ_KEY_PATH, "rb") as key_file:
            pem = key_file.read()
        self.assertIn(b"ENCRYPTED PRIVATE KEY", pem)
        with self.assertRaises(TypeError):
            cs.serialization.load_pem_private_key(pem, password=None)

    def test_certificate_validation_is_preserved(self):
        self.start_https(cs.TLS_MODE_HYBRID)
        untrusted = self.client_context(trust_vault_cert=False)
        error = self.assert_rejected(untrusted)
        self.assertIsInstance(error, ssl.SSLCertVerificationError)
        wrong_name = self.client_context()
        with self.assertRaises(ssl.SSLCertVerificationError):
            with socket.create_connection(("127.0.0.1", self.port), timeout=10) as raw:
                with wrong_name.wrap_socket(raw, server_hostname="crypthaven.invalid"):
                    pass


if __name__ == "__main__":
    unittest.main(verbosity=2)
