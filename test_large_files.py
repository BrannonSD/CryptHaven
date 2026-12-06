"""Large media stored as parts, and the one-way key envelope version 2 that gates it.

Every release before 0.3.5 refuses a version 2 envelope, so a vault that holds
part files can never be opened (and so never cleaned up or re-keyed) by a
release that does not understand them.
"""

import base64
import hashlib
import json
import os
import secrets
import unittest
from unittest import mock

from tests_support import PASSWORD, LiveServerCase, VaultCase, cs

ITEM = "enc_" + "ab" * 16 + ".enc"
PART = "enc_" + "ab" * 16 + ".p00000.enc"


def envelope_for(password, dek, version):
    """What the browser builds: a fresh salt, the DEK wrapped under the header as AAD."""
    salt = secrets.token_bytes(32)
    header = cs.key_envelope_header(salt, version=version)
    kek = cs.derive_kek(password, salt)
    envelope = dict(header, wrapped_dek=base64.b64encode(cs.wrap_dek(dek, kek, cs.key_envelope_aad(header))).decode())
    token = hashlib.sha256(cs.AUTH_TOKEN_DOMAIN + kek).hexdigest()
    return envelope, token, hashlib.sha256(bytes.fromhex(token)).hexdigest()


def read(path):
    with open(path, "rb") as handle:
        return handle.read()


class EnvelopeVersionTests(VaultCase):
    def test_version_2_unlocks_and_server_side_rewraps_keep_it(self):
        self.init_vault()
        dek = cs.ACTIVE_DEK
        cs.atomic_write(cs.KEY_ENVELOPE_PATH, cs.create_key_envelope(PASSWORD, dek, version=2))
        cs.lock_vault()
        ok, message = cs.load_vault(PASSWORD)
        self.assertTrue(ok, message)
        self.assertEqual(cs.current_envelope_version(), 2)
        cs.change_vault_password(PASSWORD, PASSWORD + " 2")
        self.assertEqual(cs.current_envelope_version(), 2)
        self.assertEqual(cs.read_key_envelope(PASSWORD + " 2"), dek)
        # The server-side rewrite knows only whole-file payloads, so it refuses.
        with self.assertRaises(ValueError):
            cs.migrate_vault_to_v3(PASSWORD + " 2", rekey=True)
        self.assertEqual(cs.current_envelope_version(), 2)

    def test_browser_envelopes_cannot_downgrade_or_use_unknown_versions(self):
        self.init_vault()
        dek = cs.ACTIVE_DEK
        v1, _, _ = envelope_for(PASSWORD, dek, 1)
        v2, _, _ = envelope_for(PASSWORD, dek, 2)
        self.assertEqual(json.loads(cs.canonical_envelope_bytes(v1))["version"], 1)
        self.assertEqual(json.loads(cs.canonical_envelope_bytes(v2))["version"], 2)
        for bad in (dict(v2, version=3), dict(v2, version=True), dict(v2, version="2"), dict(v2, version=0)):
            with self.assertRaises(ValueError):
                cs.canonical_envelope_bytes(bad)
        cs.atomic_write(cs.KEY_ENVELOPE_PATH, cs.canonical_envelope_bytes(v2))
        with self.assertRaises(ValueError):
            cs.canonical_envelope_bytes(v1)
        self.assertEqual(json.loads(cs.canonical_envelope_bytes(v2))["version"], 2)

    def test_relabelling_a_version_2_envelope_as_version_1_breaks_it(self):
        # The version is part of the wrap's associated data: editing the file to let an
        # older release in only produces an envelope that no password opens.
        self.init_vault()
        v2, _, _ = envelope_for(PASSWORD, cs.ACTIVE_DEK, 2)
        cs.atomic_write(cs.KEY_ENVELOPE_PATH, (json.dumps(dict(v2, version=1), sort_keys=True, indent=2) + "\n").encode())
        with self.assertRaises(Exception):
            cs.read_key_envelope(PASSWORD)


class UpgradeAndPartsTests(LiveServerCase):
    def setUp(self):
        super().setUp()
        self.make_zk_vault()
        self.auth = self.login()

    def session(self):
        status, _, body = self.request("GET", "/api/session", headers={"Cookie": self.auth["Cookie"]})
        self.assertEqual(status, 200)
        return json.loads(body)

    def upgrade(self, **overrides):
        envelope, token, verifier = envelope_for(PASSWORD, self.dek, 2)
        payload = {"feature": "large-files", "old_token": self.token, "envelope": envelope, "verifier": verifier}
        payload.update(overrides)
        return self.post_json(self.auth, "/api/vault/upgrade", payload), token

    def part(self, index=0, count=1):
        return cs.vault_encrypt(secrets.token_bytes(4096), self.dek, context=f"media:{ITEM}#{index}/{count}")

    def test_parts_need_the_upgrade_and_the_upgrade_is_one_way(self):
        ct = self.part()
        self.assertEqual(self.put_bytes(self.auth, f"/api/vault/blob/{PART}", ct)[0], 403)
        self.assertFalse(os.path.exists(cs.safe_vault_path(PART)))
        self.assertFalse(self.session()["large_files"])
        before = read(cs.KEY_ENVELOPE_PATH)

        (status, _, _), _ = self.upgrade(old_token="0" * 64)
        self.assertEqual(status, 403)
        (status, _, _), _ = self.upgrade(feature="something-else")
        self.assertEqual(status, 400)
        v1, _, v1_verifier = envelope_for(PASSWORD, self.dek, 1)
        (status, _, _), _ = self.upgrade(envelope=v1, verifier=v1_verifier)
        self.assertEqual(status, 400)
        self.assertEqual(read(cs.KEY_ENVELOPE_PATH), before)

        (status, _, body), new_token = self.upgrade()
        self.assertEqual(status, 200, body)
        session = self.session()
        self.assertEqual((session["large_files"], session["envelope_version"]), (True, 2))
        bundles = [name for name in os.listdir(cs.RECOVERY_DIR) if name.startswith("large-files-")]
        self.assertEqual(len(bundles), 1)
        self.assertEqual(read(os.path.join(cs.RECOVERY_DIR, bundles[0], "vault_key_envelope.json")), before)
        self.assertEqual(cs.read_key_envelope(PASSWORD), self.dek)   # the same data key, re-wrapped
        self.login(new_token)                                       # sign-in follows the new salt

        status, _, body = self.put_bytes(self.auth, f"/api/vault/blob/{PART}", ct)
        self.assertEqual(status, 200, body)
        self.assertEqual(json.loads(body)["sha256"], hashlib.sha256(ct).hexdigest())

        # No way back through any envelope writer.
        status, _, _ = self.post_json(self.auth, "/api/vault/password", {"old_token": new_token, "envelope": v1, "verifier": v1_verifier})
        self.assertEqual(status, 400)
        self.assertEqual(cs.current_envelope_version(), 2)
        (status, _, body), _ = self.upgrade(old_token=new_token)
        self.assertEqual((status, json.loads(body).get("already")), (200, True))

    def test_key_rotation_includes_parts_and_keeps_version_2(self):
        (status, _, _), token = self.upgrade()
        self.assertEqual(status, 200)
        parts = [f"enc_{'cd' * 16}.p{i:05d}.enc" for i in range(3)]
        item = f"enc_{'cd' * 16}.enc"
        for i, part in enumerate(parts):
            ct = cs.vault_encrypt(f"part {i}".encode() * 100, self.dek, context=f"media:{item}#{i}/3")
            self.assertEqual(self.put_bytes(self.auth, f"/api/vault/blob/{part}", ct)[0], 200)
        new_dek = secrets.token_bytes(32)
        status, _, body = self.post_json(self.auth, "/api/vault/rewrite/begin", {})
        rewrite = json.loads(body)["token"]
        for i, part in enumerate(parts):
            ct = cs.vault_encrypt(f"part {i}".encode() * 100, new_dek, context=f"media:{item}#{i}/3")
            status, _, body = self.put_bytes(self.auth, f"/api/vault/rewrite/{rewrite}/blob/{part}", ct)
            self.assertEqual((status, json.loads(body)["sha256"]), (200, hashlib.sha256(ct).hexdigest()))
        index = base64.b64encode(cs.vault_encrypt(b"[]", new_dek, context="index")).decode()
        v1, _, v1_verifier = envelope_for(PASSWORD, new_dek, 1)
        status, _, _ = self.post_json(self.auth, f"/api/vault/rewrite/{rewrite}/commit", {"index": index, "envelope": v1, "verifier": v1_verifier})
        self.assertEqual(status, 400)   # refused: it would drop the version 2 marker
        self.assertEqual(cs.read_key_envelope(PASSWORD), self.dek)
        status, _, body = self.post_json(self.auth, "/api/vault/rewrite/begin", {})
        rewrite = json.loads(body)["token"]
        for i, part in enumerate(parts):
            ct = cs.vault_encrypt(f"part {i}".encode() * 100, new_dek, context=f"media:{item}#{i}/3")
            self.assertEqual(self.put_bytes(self.auth, f"/api/vault/rewrite/{rewrite}/blob/{part}", ct)[0], 200)
        v2, _, v2_verifier = envelope_for(PASSWORD, new_dek, 2)
        status, _, body = self.post_json(self.auth, f"/api/vault/rewrite/{rewrite}/commit", {"index": index, "envelope": v2, "verifier": v2_verifier})
        self.assertEqual(status, 200, body)
        self.assertEqual(cs.current_envelope_version(), 2)
        for i, part in enumerate(parts):
            self.assertEqual(cs.vault_decrypt(read(cs.safe_vault_path(part)), new_dek, context=f"media:{item}#{i}/3"), f"part {i}".encode() * 100)

    def test_writes_keep_a_free_space_reserve(self):
        ct = cs.vault_encrypt(b"photo", self.dek, context="media:enc_a.enc")
        with mock.patch.object(cs, "MIN_FREE_BYTES", 1 << 62):
            status, _, body = self.put_bytes(self.auth, "/api/vault/blob/enc_a.enc", ct)
            self.assertEqual(status, 507, body)
            self.assertTrue(json.loads(body)["insufficient_storage"])
            self.assertFalse(os.path.exists(cs.safe_vault_path("enc_a.enc")))
            self.assertEqual(self.post_json(self.auth, "/api/vault/rewrite/begin", {})[0], 507)
        status, _, body = self.put_bytes(self.auth, "/api/vault/blob/enc_a.enc", ct)
        self.assertEqual((status, json.loads(body)["sha256"]), (200, hashlib.sha256(ct).hexdigest()))


if __name__ == "__main__":
    unittest.main()
