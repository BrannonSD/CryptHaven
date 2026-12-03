"""Cross-implementation tests: the in-browser engine (web/assets/vault.js) must be
byte-compatible with the Python reference implementation in both directions.

Needs Node.js 20+ (WebCrypto). Set CRYPTHAVEN_NODE or put `node` on PATH;
otherwise the test is skipped with a reason.
"""

import base64
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import unittest

os.environ.setdefault("CRYPTHAVEN_TLS_DIR", tempfile.mkdtemp(prefix="crypthaven_test_tls_store_"))

from cryptography.fernet import Fernet  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

import crypthaven_server as cs  # noqa: E402

NODE = os.environ.get("CRYPTHAVEN_NODE") or shutil.which("node")
ROOT = os.path.dirname(os.path.abspath(__file__))
PASSWORD = "Correct Horse Battery Staple! ü 写真"


@unittest.skipUnless(NODE and os.path.isfile(NODE), "Node.js not found (set CRYPTHAVEN_NODE)")
class BrowserEngineCompatibilityTests(unittest.TestCase):
    def test_python_and_browser_engines_interoperate(self):
        b64 = lambda raw: base64.b64encode(raw).decode("ascii")
        # v3 vectors from the reference implementation
        salt = secrets.token_bytes(32)
        kek = cs.derive_kek(PASSWORD, salt)
        dek = cs.generate_dek()
        header = cs.key_envelope_header(salt)
        envelope = dict(header, wrapped_dek=b64(cs.wrap_dek(dek, kek, cs.key_envelope_aad(header))))
        payloads = []
        for context, plaintext in (("media:enc_a.enc", b"photo bytes \x00\xff"), ("thumb:enc_t_b.enc", secrets.token_bytes(3000))):
            payloads.append({"context": context, "plaintext": b64(plaintext),
                             "ciphertext": b64(cs.vault_encrypt(plaintext, dek, context=context))})
        items = [{"enc_id": "enc_a.enc", "name": "Café 写真.jpg", "subfolder": "Trips/Kyoto", "size": 1,
                  "is_video": False, "is_live_photo": False, "mtime": 1, "starred": True, "enc_thumb_id": "enc_t_b.enc"}]
        index = cs.vault_encrypt(json.dumps(items).encode("utf-8"), dek, context="index")
        # v2 vectors
        salt2 = secrets.token_bytes(32)
        dek2 = cs.generate_dek()
        nonce = secrets.token_bytes(12)
        v2_plain = b"legacy v2 bytes"
        # v1 vectors
        salt1 = secrets.token_bytes(16)
        fernet_key = cs.derive_key(PASSWORD, salt1)
        vectors = {
            "password": PASSWORD,
            "v3": {"kdf": {"kind": "argon2id", "salt": b64(salt), "time_cost": cs.ARGON2_TIME_COST,
                           "memory_cost": cs.ARGON2_MEMORY_COST, "parallelism": cs.ARGON2_PARALLELISM},
                   "kek_hex": kek.hex(), "dek_hex": dek.hex(), "envelope": envelope, "payloads": payloads,
                   "token_hex": hashlib.sha256(cs.AUTH_TOKEN_DOMAIN + kek).hexdigest(),
                   "index": b64(index), "index_count": 1, "first_name": "Café 写真.jpg"},
            "v2": {"kdf": {"kind": "argon2id", "salt": b64(salt2), "time_cost": 3, "memory_cost": 65536, "parallelism": 4},
                   "wrapped_dek": b64(cs.wrap_dek(dek2, cs.derive_kek(PASSWORD, salt2))), "dek_hex": dek2.hex(),
                   "payload": b64(b"\x02" + nonce + AESGCM(dek2).encrypt(nonce, v2_plain, None)), "plaintext": b64(v2_plain)},
            "v1": {"kdf": {"kind": "pbkdf2-sha256", "salt": b64(salt1), "iterations": 100000},
                   "key_hex": base64.urlsafe_b64decode(fernet_key).hex(),
                   "token": Fernet(fernet_key).encrypt(b"legacy v1 bytes").decode("ascii"), "plaintext": "legacy v1 bytes"},
        }
        with tempfile.TemporaryDirectory() as temp:
            vectors_path, out_path = os.path.join(temp, "vectors.json"), os.path.join(temp, "out.json")
            with open(vectors_path, "w", encoding="utf-8") as handle:
                json.dump(vectors, handle)
            run = subprocess.run([NODE, os.path.join(ROOT, "tools", "vault_crosscheck.cjs"), vectors_path, out_path],
                                 capture_output=True, text=True, timeout=300)
            self.assertEqual(run.returncode, 0, run.stderr)
            with open(out_path, encoding="utf-8") as handle:
                result = json.load(handle)

        failed = [name for name, passed in result["checks"].items() if not passed]
        self.assertEqual(failed, [], result["checks"])
        self.assertGreaterEqual(len(result["checks"]), 15)

        # Python reads what the browser wrote.
        self.assertEqual(cs.vault_decrypt(base64.b64decode(result["js_payload"]), dek, context="media:enc_js.enc"), b"made in the browser")
        js_index = json.loads(cs.vault_decrypt(base64.b64decode(result["js_index"]), dek, context="index"))
        self.assertEqual(js_index[0]["name"], "Café 写真.jpg")
        js_envelope = result["js_envelope"]
        canonical = json.loads(cs.canonical_envelope_bytes(js_envelope))
        js_salt = base64.b64decode(js_envelope["salt"])
        js_kek = cs.derive_kek(PASSWORD, js_salt)
        unwrapped = cs.unwrap_dek(base64.b64decode(canonical["wrapped_dek"]), js_kek,
                                  cs.key_envelope_aad(cs.key_envelope_header(js_salt)))
        self.assertEqual(unwrapped, dek)
        self.assertEqual(result["js_token"], hashlib.sha256(cs.AUTH_TOKEN_DOMAIN + js_kek).hexdigest())
        self.assertEqual(result["js_verifier"], hashlib.sha256(bytes.fromhex(result["js_token"])).hexdigest())


if __name__ == "__main__":
    unittest.main(verbosity=2)
