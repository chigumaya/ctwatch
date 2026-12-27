import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ctwatchlib.common import (  # noqa: E402
    atomic_write_bytes,
    validate_domain,
    validate_state,
)
from ctwatchlib.config import Config  # noqa: E402
from ctwatchlib.errors import ConfigError, CtwatchError  # noqa: E402


class DomainTest(unittest.TestCase):
    def test_validate_domain_rejects_invalid_labels(self):
        for domain in (
            "a-.example.com",
            "foo.-bar.com",
            "a" * 64 + ".com",
            "example..com",
            "-example.com",
        ):
            with self.subTest(domain=domain):
                with self.assertRaises(ConfigError):
                    validate_domain(domain)

    def test_validate_domain_accepts_valid(self):
        validate_domain("example.com")
        validate_domain("a-b.example.com")


class ValidateStateTest(unittest.TestCase):
    def test_rejects_invalid_shapes(self):
        for state in (
            {"domains": []},
            {"domains": {"example.com": []}},
            {"domains": {"example.com": {"certs": []}}},
            {"domains": {"example.com": {"certs": {"cert-1": []}}}},
            {"domains": {"example.com": {"fetch_error": "boom"}}},
            {
                "domains": {
                    "example.com": {
                        "fetch_error": {
                            "message": "boom",
                            "since": "2026-01-01T00:00:00Z",
                            "notified": "yes",
                        }
                    }
                }
            },
        ):
            with self.subTest(state=state):
                with self.assertRaises(CtwatchError):
                    validate_state(state)

    def test_accepts_valid_state(self):
        validate_state(
            {
                "domains": {
                    "example.com": {
                        "checked_at": "2026-01-01T00:00:00Z",
                        "certs": {"cert-1": {"id": "cert-1"}},
                    },
                    "error.example.com": {
                        "fetch_error": {
                            "message": "HTTP 500",
                            "since": "2026-01-01T00:00:00Z",
                            "notified": True,
                        }
                    },
                }
            }
        )
        validate_state({"domains": {"example.com": {}}})


class AtomicWriteTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="ctwatch-common-")
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def test_preserves_existing_mode(self):
        path = self.tmp / "state.json"
        path.write_bytes(b"old")
        os.chmod(path, 0o640)

        atomic_write_bytes(path, b"new")

        self.assertEqual(path.read_bytes(), b"new")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o640)

    def test_new_file_uses_umask_mode(self):
        umask = os.umask(0o022)
        os.umask(umask)
        expected = 0o666 & ~umask
        path = self.tmp / "new.json"

        atomic_write_bytes(path, b"data")

        self.assertEqual(stat.S_IMODE(path.stat().st_mode), expected)

    def test_failed_write_cleans_up_temp_file(self):
        path = self.tmp / "state.json"
        path.write_bytes(b"old")
        with mock.patch("ctwatchlib.common.os.replace", side_effect=OSError("boom")):
            with self.assertRaises(CtwatchError):
                atomic_write_bytes(path, b"new")

        self.assertEqual(path.read_bytes(), b"old")
        self.assertEqual(sorted(p.name for p in self.tmp.iterdir()), ["state.json"])


class ConfigTest(unittest.TestCase):
    def test_invalid_bool_env_raises(self):
        with self.assertRaises(ConfigError):
            Config.from_env({"CTWATCH_NOTIFY_BASELINE": "flase"})

    def test_bool_env_variants(self):
        self.assertTrue(
            Config.from_env({"CTWATCH_NOTIFY_BASELINE": "yes"}).notify_baseline
        )
        self.assertFalse(
            Config.from_env({"CTWATCH_NOTIFY_BASELINE": "0"}).notify_baseline
        )

    def test_policy_file_defaults_and_override(self):
        self.assertEqual(Config.from_env({}).policy_file, Path("policy.py"))
        self.assertEqual(
            Config.from_env({"CTWATCH_POLICY_FILE": "custom/policy.py"}).policy_file,
            Path("custom/policy.py"),
        )

    def test_removed_domains_file_env_raises(self):
        with self.assertRaises(ConfigError):
            Config.from_env({"CTWATCH_DOMAINS_FILE": "domains.txt"})

    def test_ctlogs_api_key_defaults_and_overrides(self):
        self.assertEqual(Config.from_env({}).api_key, "")
        self.assertEqual(Config.from_env({"CTWATCH_API_KEY": "secret"}).api_key, "secret")

    def test_certspotter_defaults_and_overrides(self):
        defaults = Config.from_env({})
        self.assertEqual(defaults.certspotter_api_base, "https://api.certspotter.com")
        self.assertEqual(defaults.certspotter_api_key, "")

        overridden = Config.from_env(
            {
                "CTWATCH_CERTSPOTTER_API_BASE": "https://example.test/certspotter/",
                "CTWATCH_CERTSPOTTER_API_KEY": "secret",
            }
        )
        self.assertEqual(overridden.certspotter_api_base, "https://example.test/certspotter")
        self.assertEqual(overridden.certspotter_api_key, "secret")


if __name__ == "__main__":
    unittest.main()
