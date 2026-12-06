"""Zero-knowledge server API: the HTTP server stores and returns ciphertext only.

Every test plays the browser's part in Python (deriving keys, encrypting) and
checks that the server never needs, receives or keeps a key or plaintext.
"""

import ast
import base64
import hashlib
import inspect
import json
import os
import secrets
import time
import unittest
from unittest import mock

from tests_support import PASSWORD, LiveServerCase, cs, envelope_salt, token_for


def new_envelope(password, dek):
    salt = secrets.token_bytes(32)
    header = cs.key_envelope_header(salt)
    kek = cs.derive_kek(password, salt)
    envelope = dict(header, wrapped_dek=base64.b64encode(cs.wrap_dek(dek, kek, cs.key_envelope_aad(header))).decode())
    token = hashlib.sha256(cs.AUTH_TOKEN_DOMAIN + kek).hexdigest()
    return envelope, token, hashlib.sha256(bytes.fromhex(token)).hexdigest()


class ServerHoldsNoKeysTests(unittest.TestCase):
    KEY_NAMES = {"ACTIVE_DEK", "ACTIVE_FERNET", "DECRYPTED_INDEX", "vault_decrypt", "vault_encrypt", "read_payload",
                 "load_vault", "derive_kek", "derive_key", "unwrap_dek", "read_key_envelope", "media_plaintext",
                 "render_image", "change_vault_password", "migrate_vault_to_v3", "rotate_data_key", "Fernet", "AESGCM"}

    def test_no_request_handler_can_reach_key_material(self):
        tree = ast.parse(inspect.getsource(cs.VaultGalleryHandler))
        used = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)} | \
               {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
        self.assertEqual(used & self.KEY_NAMES, set())
        # Module-level helpers the handler calls must not reach key code either.
        for helper in (cs.commit_rewrite, cs.stage_rewrite_blob, cs.vault_inventory, cs.create_recovery_bundle,
                       cs.token_matches_verifier, cs.canonical_envelope_bytes, cs.public_kdf_parameters, cs.write_auth_record):
            names = {n.id for n in ast.walk(ast.parse(inspect.getsource(helper))) if isinstance(n, ast.Name)}
            self.assertEqual(names & (self.KEY_NAMES - {"DECRYPTED_INDEX"}), set(), helper.__name__)


class SetupTests(LiveServerCase):
    def test_initialize_is_local_only_validated_and_one_shot(self):
        dek = cs.generate_dek()
        envelope, token, verifier = new_envelope(PASSWORD, dek)
        index = cs.vault_encrypt(b"[]", dek, context="index")
        payload = {"envelope": envelope, "index": base64.b64encode(index).decode(), "verifier": verifier}
        with mock.patch.object(cs.VaultGalleryHandler, "client_is_loopback", return_value=False):
            status, _, _ = self.request("POST", "/api/vault/initialize", json.dumps(payload), {"Content-Type": "application/json"})
            self.assertEqual(status, 403)
        weak = dict(envelope, memory_cost=8192)
        for bad in ({**payload, "envelope": weak}, {**payload, "index": base64.b64encode(b"\x02" + index[1:]).decode()},
                    {**payload, "verifier": "nothex"}, {**payload, "envelope": dict(envelope, wrapped_dek="AAAA")}):
            status, _, _ = self.request("POST", "/api/vault/initialize", json.dumps(bad), {"Content-Type": "application/json"})
            self.assertEqual(status, 400)
            self.assertEqual(cs.vault_metadata_state(self.temp_dir), "empty")
        status, _, _ = self.request("POST", "/api/vault/initialize", json.dumps(payload), {"Content-Type": "application/json"})
        self.assertEqual(status, 200)
        with open(cs.KEY_ENVELOPE_PATH, "rb") as handle:
            self.assertEqual(handle.read(), cs.canonical_envelope_bytes(envelope))
        status, _, _ = self.request("POST", "/api/vault/initialize", json.dumps(payload), {"Content-Type": "application/json"})
        self.assertEqual(status, 403)
        self.assertEqual(self.request("POST", "/login", json.dumps({"token": token}), {"Content-Type": "application/json"})[0], 200)
        self.assertIsNone(cs.ACTIVE_DEK)

    def test_v1_fernet_vault_is_refused_and_never_changed(self):
        # The original v1 layout: a PBKDF2 salt file and Fernet tokens. Support was
        # removed in 0.3.5. Such a vault must be refused, never mistaken for a new one.
        salt = secrets.token_bytes(16)
        token = hashlib.sha256(b"known token").hexdigest()
        files = {
            "vault_salt.bin": salt,
            "vault_index.json": b"gAAAAA" + base64.urlsafe_b64encode(secrets.token_bytes(96)),
            os.path.join("data", "enc_" + "ab" * 16 + ".enc"): b"gAAAAA" + base64.urlsafe_b64encode(secrets.token_bytes(96)),
            # A sign-in record that 0.3.3 to 0.3.5 wrote at this vault's first unlock.
            "vault_auth.json": json.dumps({"version": cs.AUTH_RECORD_VERSION, "salt_fingerprint": cs.salt_fingerprint(salt),
                                           "verifier": hashlib.sha256(bytes.fromhex(token)).hexdigest()}).encode(),
        }
        os.makedirs(os.path.join(self.temp_dir, "data"), exist_ok=True)
        for name, data in files.items():
            with open(os.path.join(self.temp_dir, name), "wb") as handle:
                handle.write(data)

        def snapshot():
            found = {}
            for root, _, names in os.walk(self.temp_dir):
                for name in names:
                    path = os.path.join(root, name)
                    if "tls-store" not in os.path.relpath(path, self.temp_dir):
                        with open(path, "rb") as handle:
                            found[os.path.relpath(path, self.temp_dir)] = handle.read()
            return found

        before = snapshot()
        self.assertEqual(cs.vault_metadata_state(self.temp_dir), "legacy")
        self.assertTrue(cs.is_valid_vault(self.temp_dir))
        status, _, body = self.request("GET", "/api/vault/public")
        public = json.loads(body)
        self.assertEqual((status, public["state"], public["kdf"], public["auth"]), (200, "v1", None, "none"))
        self.assertIn("no longer opens", public["unsupported"])
        self.assertEqual(self.request("GET", "/api/vault/bootstrap")[0], 404)
        self.assertEqual(self.request("POST", "/api/vault/bootstrap", json.dumps({"verifier": "b" * 64}), {"Content-Type": "application/json"})[0], 403)
        status, _, body = self.request("POST", "/login", json.dumps({"token": token}), {"Content-Type": "application/json"})
        self.assertEqual((status, json.loads(body)["needs_bootstrap"]), (401, False))
        self.assertEqual(self.request("POST", "/api/vault/initialize", json.dumps({}), {"Content-Type": "application/json"})[0], 403)
        self.assertEqual(cs.load_vault(PASSWORD, allow_initialize=True), (False, cs.V1_UNSUPPORTED_MESSAGE))
        self.assertIsNone(cs.ACTIVE_DEK)
        self.assertEqual(snapshot(), before)

    def test_existing_vault_bootstraps_sign_in_once_from_this_computer(self):
        self.init_vault()
        cs.lock_vault()
        status, _, body = self.request("GET", "/api/vault/public")
        self.assertEqual(json.loads(body)["auth"], "setup")
        with mock.patch.object(cs.VaultGalleryHandler, "client_is_loopback", return_value=False):
            self.assertEqual(self.request("GET", "/api/vault/bootstrap")[0], 403)
            self.assertEqual(self.request("POST", "/api/vault/bootstrap", json.dumps({"verifier": "a" * 64}), {"Content-Type": "application/json"})[0], 403)
        status, _, body = self.request("GET", "/api/vault/bootstrap")
        self.assertEqual(status, 200)
        self.assertIn("wrapped_dek", json.loads(body)["envelope"])
        token = token_for(PASSWORD, envelope_salt())
        status, _, body = self.request("POST", "/login", json.dumps({"token": token}), {"Content-Type": "application/json"})
        self.assertEqual((status, json.loads(body)["needs_bootstrap"]), (401, True))
        verifier = hashlib.sha256(bytes.fromhex(token)).hexdigest()
        self.assertEqual(self.request("POST", "/api/vault/bootstrap", json.dumps({"verifier": verifier}), {"Content-Type": "application/json"})[0], 200)
        self.assertEqual(self.request("POST", "/api/vault/bootstrap", json.dumps({"verifier": verifier}), {"Content-Type": "application/json"})[0], 403)
        self.assertEqual(self.request("GET", "/api/vault/bootstrap")[0], 403)
        self.assertEqual(self.request("POST", "/login", json.dumps({"token": token}), {"Content-Type": "application/json"})[0], 200)
        with open(cs.AUTH_PATH, encoding="utf-8") as handle:
            record = handle.read()
        self.assertNotIn(token, record)


class CiphertextStoreTests(LiveServerCase):
    def setUp(self):
        super().setUp()
        self.make_zk_vault()
        self.auth = self.login()

    def get_index(self):
        status, headers, body = self.request("GET", "/api/vault/index", headers={"Cookie": self.auth["Cookie"]})
        self.assertEqual(status, 200)
        return body, headers["etag"]

    def test_keys_and_ciphertext_require_a_session(self):
        for path in ("/api/vault/keys", "/api/vault/index", "/api/vault/inventory", "/api/session"):
            self.assertEqual(self.request("GET", path)[0], 401, path)
        status, _, body = self.request("GET", "/api/vault/keys", headers={"Cookie": self.auth["Cookie"]})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["envelope"]["magic"], cs.KEY_ENVELOPE_MAGIC)

    def test_index_writes_use_optimistic_concurrency(self):
        body, etag = self.get_index()
        self.assertEqual(json.loads(cs.vault_decrypt(body, self.dek, context="index")), [])
        new_index = cs.vault_encrypt(json.dumps([{"enc_id": "enc_x.enc", "name": "x.jpg"}]).encode(), self.dek, context="index")
        self.assertEqual(self.put_bytes(self.auth, "/api/vault/index", new_index)[0], 409)  # no If-Match
        self.assertEqual(self.put_bytes(self.auth, "/api/vault/index", new_index, {"If-Match": '"stale"'})[0], 409)
        self.assertEqual(self.put_bytes(self.auth, "/api/vault/index", b"\x02" + new_index[1:], {"If-Match": etag})[0], 400)
        status, _, response = self.put_bytes(self.auth, "/api/vault/index", new_index, {"If-Match": etag})
        self.assertEqual(status, 200)
        body, new_etag = self.get_index()
        self.assertEqual(body, new_index)
        self.assertEqual(json.loads(response)["etag"], new_etag)
        self.assertNotEqual(new_etag, etag)
        self.assertEqual(self.put_bytes(self.auth, "/api/vault/index", new_index, {"If-Match": etag})[0], 409)

    def test_blobs_are_create_only_v3_and_confined_to_the_data_folder(self):
        ct = cs.vault_encrypt(b"photo", self.dek, context="media:enc_a.enc")
        self.assertEqual(self.put_bytes(self.auth, "/api/vault/blob/enc_a.enc", ct)[0], 200)
        self.assertEqual(self.put_bytes(self.auth, "/api/vault/blob/enc_a.enc", ct)[0], 409)
        self.assertEqual(self.put_bytes(self.auth, "/api/vault/blob/enc_b.enc", b"plaintext photo bytes that are long")[0], 400)
        for bad in ("..%2Fvault_index.json", "%2E%2E", "a%5Cb.enc", "x" * 200, "enc%00.enc"):
            self.assertIn(self.put_bytes(self.auth, f"/api/vault/blob/{bad}", ct)[0], (400, 404), bad)
        status, _, body = self.request("GET", "/api/vault/blob/enc_a.enc", headers={"Cookie": self.auth["Cookie"]})
        self.assertEqual((status, body), (200, ct))
        self.assertEqual(self.request("GET", "/api/vault/blob/enc_missing.enc", headers={"Cookie": self.auth["Cookie"]})[0], 404)
        status, _, body = self.post_json(self.auth, "/api/vault/delete", {"ids": ["enc_a.enc", "enc_missing.enc"]})
        self.assertEqual((status, json.loads(body)["count"]), (200, 1))
        self.assertEqual(self.post_json(self.auth, "/api/vault/delete", {"ids": ["../vault_index.json"]})[0], 400)
        self.assertTrue(os.path.exists(cs.INDEX_PATH))

    def test_quarantine_and_snapshots_preserve_recovery_material(self):
        ct = cs.vault_encrypt(b"stray", self.dek, context="media:enc_stray.enc")
        self.put_bytes(self.auth, "/api/vault/blob/enc_stray.enc", ct)
        status, _, body = self.post_json(self.auth, "/api/vault/quarantine", {"ids": ["enc_stray.enc"]})
        self.assertEqual(status, 200)
        bundle = os.path.join(cs.RECOVERY_DIR, json.loads(body)["bundle"])
        with open(os.path.join(bundle, "data", "enc_stray.enc"), "rb") as handle:
            self.assertEqual(handle.read(), ct)
        self.assertTrue(os.path.exists(os.path.join(bundle, "vault_index.json")))
        status, _, body = self.post_json(self.auth, "/api/vault/snapshot", {"reason": "integrity"})
        self.assertEqual(status, 200)
        self.assertEqual(self.post_json(self.auth, "/api/vault/snapshot", {"reason": "../../escape"})[0], 400)

    def test_password_change_is_envelope_only_and_revokes_other_sessions(self):
        other = self.login()
        envelope, token, verifier = new_envelope("A brand new strong password!", self.dek)
        status, _, _ = self.post_json(self.auth, "/api/vault/password", {"old_token": secrets.token_hex(32), "envelope": envelope, "verifier": verifier})
        self.assertEqual(status, 403)
        status, _, _ = self.post_json(self.auth, "/api/vault/password", {"old_token": self.token, "envelope": envelope, "verifier": verifier})
        self.assertEqual(status, 200)
        self.assertEqual(self.request("GET", "/api/vault/inventory", headers={"Cookie": other["Cookie"]})[0], 401)
        self.assertEqual(self.request("GET", "/api/vault/inventory", headers={"Cookie": self.auth["Cookie"]})[0], 200)
        self.assertEqual(self.request("POST", "/login", json.dumps({"token": self.token}), {"Content-Type": "application/json"})[0], 401)
        self.assertEqual(self.request("POST", "/login", json.dumps({"token": token}), {"Content-Type": "application/json"})[0], 200)
        bundles = [d for d in os.listdir(cs.RECOVERY_DIR) if d.startswith("password-change-")]
        self.assertEqual(len(bundles), 1)
        self.assertEqual(cs.unwrap_dek(base64.b64decode(json.load(open(cs.KEY_ENVELOPE_PATH))["wrapped_dek"]),
                                       cs.derive_kek("A brand new strong password!", envelope_salt()),
                                       cs.key_envelope_aad(cs.key_envelope_header(envelope_salt()))), self.dek)


class RewriteTests(LiveServerCase):
    """Browser-side migration / key rotation committed through the journaled swap."""

    def setUp(self):
        super().setUp()
        self.make_zk_vault()
        self.auth = self.login()
        self.items = {}
        for name in ("a", "b"):
            enc_id = f"enc_{name}.enc"
            plain = f"photo {name}".encode()
            cs.atomic_write(cs.safe_vault_path(enc_id), cs.vault_encrypt(plain, self.dek, context=f"media:{enc_id}"))
            self.items[enc_id] = plain
        self.index_list = [{"enc_id": i, "name": f"{i}.jpg"} for i in self.items]
        cs.atomic_write(cs.INDEX_PATH, cs.vault_encrypt(json.dumps(self.index_list).encode(), self.dek, context="index"))

    def snapshot_files(self):
        out = {}
        for root, _, files in os.walk(self.temp_dir):
            for name in files:
                if "vault_recovery" in root or "tls-store" in root:
                    continue
                with open(os.path.join(root, name), "rb") as handle:
                    out[os.path.relpath(os.path.join(root, name), self.temp_dir)] = handle.read()
        return out

    def stage_all(self, token, new_dek, skip=None):
        for enc_id, plain in self.items.items():
            if enc_id == skip:
                continue
            ct = cs.vault_encrypt(plain, new_dek, context=f"media:{enc_id}")
            status, _, body = self.put_bytes(self.auth, f"/api/vault/rewrite/{token}/blob/{enc_id}", ct)
            self.assertEqual(status, 200, body)

    def commit_payload(self, new_dek, password="Rotated password for the vault!"):
        envelope, token, verifier = new_envelope(password, new_dek)
        index = cs.vault_encrypt(json.dumps(self.index_list).encode(), new_dek, context="index")
        return {"index": base64.b64encode(index).decode(), "envelope": envelope, "verifier": verifier}, token

    def test_rotation_commits_atomically_and_old_ciphertext_dies(self):
        new_dek = cs.generate_dek()
        token = json.loads(self.post_json(self.auth, "/api/vault/rewrite/begin", {})[2])["token"]
        self.assertEqual(self.put_bytes(self.auth, "/api/vault/index", b"\x03" + b"x" * 40, {"If-Match": "*"})[0], 409)
        self.stage_all(token, new_dek)
        payload, new_token = self.commit_payload(new_dek)
        status, _, body = self.post_json(self.auth, f"/api/vault/rewrite/{token}/commit", payload)
        self.assertEqual((status, json.loads(body)["count"]), (200, 2), body)
        for enc_id, plain in self.items.items():
            with open(cs.safe_vault_path(enc_id), "rb") as handle:
                self.assertEqual(cs.vault_decrypt(handle.read(), new_dek, context=f"media:{enc_id}"), plain)
        self.assertFalse(os.path.exists(cs.MIGRATION_JOURNAL_PATH))
        self.assertFalse(any(name.startswith(".migration-") for name in os.listdir(self.temp_dir)))
        self.assertEqual(self.request("POST", "/login", json.dumps({"token": new_token}), {"Content-Type": "application/json"})[0], 200)

    def test_incomplete_stage_is_refused_and_changes_nothing(self):
        before = self.snapshot_files()
        new_dek = cs.generate_dek()
        token = json.loads(self.post_json(self.auth, "/api/vault/rewrite/begin", {})[2])["token"]
        self.stage_all(token, new_dek, skip="enc_b.enc")
        payload, _ = self.commit_payload(new_dek)
        status, _, body = self.post_json(self.auth, f"/api/vault/rewrite/{token}/commit", payload)
        self.assertEqual(status, 400, body)
        self.assertIn(b"1 missing", body)
        self.assertEqual(self.snapshot_files(), before)

    def test_interrupted_commit_rolls_back_byte_for_byte(self):
        for fault in ("after_data_swap", "after_index_replace"):
            with self.subTest(fault=fault):
                before = self.snapshot_files()
                new_dek = cs.generate_dek()
                token = cs.begin_rewrite()
                for enc_id, plain in self.items.items():
                    cs.stage_rewrite_blob(token, enc_id, cs.vault_encrypt(plain, new_dek, context=f"media:{enc_id}"))
                payload, _ = self.commit_payload(new_dek)
                with self.assertRaises(RuntimeError):
                    cs.commit_rewrite(token, base64.b64decode(payload["index"]), payload["envelope"], payload["verifier"], _fault_at=fault)
                self.assertEqual(self.snapshot_files(), before)
                self.assertFalse(os.path.exists(cs.MIGRATION_JOURNAL_PATH))

    def test_stage_rejects_plaintext_and_unknown_tokens(self):
        token = json.loads(self.post_json(self.auth, "/api/vault/rewrite/begin", {})[2])["token"]
        self.assertEqual(self.put_bytes(self.auth, f"/api/vault/rewrite/{token}/blob/enc_a.enc", b"plain photo bytes, not ciphertext")[0], 400)
        self.assertEqual(self.put_bytes(self.auth, f"/api/vault/rewrite/{'0' * 32}/blob/enc_a.enc", b"\x03" + b"y" * 40)[0], 400)
        self.assertEqual(self.post_json(self.auth, f"/api/vault/rewrite/{token}/abort", {})[0], 200)
        self.assertFalse(any(name.startswith(".migration-stage") for name in os.listdir(self.temp_dir)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
