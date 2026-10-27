"""
tests/test_security.py — Encryption & secret-management regressions
====================================================================
Covers the two security fixes:
  1. No hardcoded fallback keys: missing/placeholder/leaked secrets fail
     startup with ImproperlyConfigured (config/secrets.py).
  2. AES-256-GCM at rest: key validation, tamper detection, nonce
     uniqueness, and the ciphertext-persistence regression (uploads must
     never store an empty encrypted_source).
"""

import base64
import os

import pytest
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from django.test import TestCase

from config.secrets import (
    LEAKED_SECRETS, GENERATE_AES_HINT, SECRET_KEY_HINT,
    load_aes_key, require_secret,
)
from security.encryption import AESCipher, HEADER_SIZE, NONCE_SIZE, TAG_SIZE


# ---------------------------------------------------------------------------
# 1. Secret loading — fail safely, never fall back
# ---------------------------------------------------------------------------

class TestRequireSecret(TestCase):

    def test_missing_value_raises(self):
        with self.assertRaises(ImproperlyConfigured) as ctx:
            require_secret("SECRET_KEY", None, SECRET_KEY_HINT)
        self.assertIn("SECRET_KEY", str(ctx.exception))

    def test_empty_value_raises(self):
        with self.assertRaises(ImproperlyConfigured):
            require_secret("SECRET_KEY", "   ", SECRET_KEY_HINT)

    def test_placeholder_values_rejected(self):
        for value in ("change-this", "Your-Secret-Key", "example", "<your-key>"):
            with self.assertRaises(ImproperlyConfigured, msg=value):
                require_secret("SECRET_KEY", value, SECRET_KEY_HINT)

    def test_every_leaked_secret_is_rejected(self):
        for leaked in LEAKED_SECRETS:
            with self.assertRaises(ImproperlyConfigured, msg=leaked[:12]):
                require_secret("SECRET_KEY", leaked, SECRET_KEY_HINT)

    def test_old_hardcoded_django_default_rejected(self):
        """The exact value that used to ship in settings.py."""
        with self.assertRaises(ImproperlyConfigured):
            require_secret(
                "SECRET_KEY",
                "django-insecure-change-this-in-production",
                SECRET_KEY_HINT,
            )

    def test_old_hardcoded_aes_key_rejected(self):
        """The exact AES key that shipped in .env.example (public in git)."""
        with self.assertRaises(ImproperlyConfigured):
            load_aes_key("gV9r02DLBMHdCLyfZNeRqKc7sAMA5hmkkdKYKqCy8R8=")

    def test_valid_value_passes_through(self):
        self.assertEqual(
            require_secret("SECRET_KEY", "s3cr3t-v4lue-abc", SECRET_KEY_HINT),
            "s3cr3t-v4lue-abc",
        )


class TestLoadAesKey(TestCase):

    @staticmethod
    def _b64(n_bytes):
        return base64.b64encode(os.urandom(n_bytes)).decode()

    def test_valid_32_byte_key_accepted(self):
        key = load_aes_key(self._b64(32))
        self.assertEqual(len(key), 32)

    def test_wrong_length_rejected(self):
        for n in (16, 24, 31, 33):
            with self.assertRaises(ImproperlyConfigured, msg=f"{n} bytes"):
                load_aes_key(self._b64(n))

    def test_invalid_base64_rejected(self):
        with self.assertRaises(ImproperlyConfigured):
            load_aes_key("not-valid-base64!!!")

    def test_missing_rejected(self):
        with self.assertRaises(ImproperlyConfigured) as ctx:
            load_aes_key(None)
        self.assertIn("AES_SECRET_KEY", str(ctx.exception))

    def test_error_message_contains_generation_hint(self):
        """Failure must be actionable, not just loud."""
        try:
            load_aes_key(None)
        except ImproperlyConfigured as exc:
            self.assertIn("python", str(exc))


class TestLoadedSettings(TestCase):
    """Sanity checks on what settings.py actually loaded."""

    def test_secret_key_is_not_the_old_default(self):
        self.assertNotEqual(settings.SECRET_KEY, "django-insecure-change-this-in-production")

    def test_aes_key_is_exactly_32_bytes(self):
        self.assertEqual(len(settings.AES_SECRET_KEY_BYTES), 32)

    def test_aes_key_is_not_the_leaked_example(self):
        leaked = base64.b64decode("gV9r02DLBMHdCLyfZNeRqKc7sAMA5hmkkdKYKqCy8R8=")
        self.assertNotEqual(settings.AES_SECRET_KEY_BYTES, leaked)


# ---------------------------------------------------------------------------
# 2. AES-256-GCM behaviour
# ---------------------------------------------------------------------------

class TestAESCipher(TestCase):

    def setUp(self):
        self.key = AESCipher.generate_key()
        self.cipher = AESCipher(self.key)

    def test_round_trip(self):
        blob = self.cipher.encrypt(b"def hello(): pass")
        self.assertEqual(self.cipher.decrypt(blob), b"def hello(): pass")

    def test_nonce_unique_per_encryption(self):
        """Same plaintext twice must never produce the same ciphertext."""
        a = self.cipher.encrypt(b"same input")
        b = self.cipher.encrypt(b"same input")
        self.assertNotEqual(a, b)
        self.assertNotEqual(a[:NONCE_SIZE], b[:NONCE_SIZE])  # different nonces

    def test_wire_format_header(self):
        blob = self.cipher.encrypt(b"x" * 10)
        self.assertEqual(len(blob), NONCE_SIZE + TAG_SIZE + 10)
        self.assertEqual(HEADER_SIZE, 32)

    def test_tampered_ciphertext_rejected(self):
        blob = bytearray(self.cipher.encrypt(b"important payload"))
        blob[HEADER_SIZE] ^= 0xFF  # flip a bit inside the ciphertext
        with self.assertRaises(ValueError):
            self.cipher.decrypt(bytes(blob))

    def test_tampered_tag_rejected(self):
        blob = bytearray(self.cipher.encrypt(b"important payload"))
        blob[NONCE_SIZE] ^= 0xFF  # flip a bit inside the GCM tag
        with self.assertRaises(ValueError):
            self.cipher.decrypt(bytes(blob))

    def test_wrong_key_rejected(self):
        blob = self.cipher.encrypt(b"data")
        other = AESCipher(AESCipher.generate_key())
        with self.assertRaises(ValueError):
            other.decrypt(blob)

    def test_truncated_blob_rejected(self):
        with self.assertRaises(ValueError):
            self.cipher.decrypt(b"\x00" * (HEADER_SIZE - 1))

    def test_wrong_key_size_refused_at_construction(self):
        with self.assertRaises(ValueError):
            AESCipher(b"short")
        with self.assertRaises(ValueError):
            AESCipher(b"x" * 33)


# ---------------------------------------------------------------------------
# 3. Ciphertext persistence — regression for the upload data-loss bug
# ---------------------------------------------------------------------------

class TestEncryptedSourcePersistence(TestCase):
    """
    Regression: upload views used to call set_source() and never save(),
    so encrypted_source was stored as EMPTY BYTES and the /source/
    endpoint 500'd for every uploaded file.
    """

    def test_set_source_persists_ciphertext(self):
        from core.models import CodeFile, Project
        project = Project.objects.create(name="P", owner=None)
        f = CodeFile.objects.create(project=project, filename="a.py", language="python")
        f.set_source("print('hi')\n")          # no explicit save()
        raw = bytes(CodeFile.objects.get(pk=f.pk).encrypted_source)
        self.assertGreater(len(raw), 0)
        self.assertNotIn(b"print", raw)        # ciphertext, not plaintext

    def test_uploaded_file_source_round_trips_via_api(self):
        import io, json
        from django.contrib.auth.models import User
        from django.test import Client
        from core.models import Project

        user = User.objects.create_user("roundtrip", password="Str0ngPass!x9")
        client = Client(); client.force_login(user)
        project = Project.objects.create(owner=user, name="RT")

        source = "import os\ndef f():\n    return os.getcwd()\n"
        buf = io.BytesIO(source.encode()); buf.name = "rt.py"
        resp = client.post(
            f"/api/v1/projects/{project.id}/upload/", {"file": buf},
        )
        self.assertEqual(resp.status_code, 201)
        file_id = json.loads(resp.content)["id"]

        got = client.get(f"/api/v1/files/{file_id}/source/")
        self.assertEqual(got.status_code, 200)
        self.assertEqual(json.loads(got.content)["source"], source)

    def test_get_decrypted_source_after_reopen(self):
        """Decrypt works from a freshly loaded row (not just in-memory state)."""
        from core.models import CodeFile, Project
        project = Project.objects.create(name="P2", owner=None)
        f = CodeFile.objects.create(project=project, filename="b.py", language="python")
        f.set_source("secret source = 1\n")
        reloaded = CodeFile.objects.get(pk=f.pk)
        self.assertEqual(reloaded.get_decrypted_source(), "secret source = 1\n")
