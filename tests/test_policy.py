import io
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from ctwatchlib.errors import ConfigError  # noqa: E402
from ctwatchlib.policy import (  # noqa: E402
    annotate_certs,
    evaluate_cert,
    format_violation,
    is_configured,
    load_policy,
)
from mock_server import make_cert  # noqa: E402


class PolicyLoadTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="ctwatch-policy-")
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "policy.py"

    def write_policy(self, text):
        self.path.write_text(text, encoding="utf-8")

    def test_loads_and_normalizes_policy(self):
        self.write_policy(
            """
# comment
{
    "version": 1,
    "domains": [
        {
            "domain": " Example.COM. ",
            "issuers": [" Test CA ", "Test CA"],
            "sans": ["Example.COM.", "*.Example.com"],
        },
        {
            "domain": "locked.example",
            "allow_certificates": False,
        },
        {
            "domain": "plain.example",
        },
    ],
}
"""
        )

        policies = load_policy(self.path)

        self.assertEqual(
            policies,
            [
                {
                    "domain": "example.com",
                    "issuers": ("Test CA",),
                    "sans": ("example.com", "*.example.com"),
                    "allow_certificates": True,
                },
                {
                    "domain": "locked.example",
                    "issuers": None,
                    "sans": None,
                    "allow_certificates": False,
                },
                {
                    "domain": "plain.example",
                    "issuers": None,
                    "sans": None,
                    "allow_certificates": True,
                },
            ],
        )
        self.assertTrue(is_configured(policies[0]))
        self.assertTrue(is_configured(policies[1]))
        self.assertFalse(is_configured(policies[2]))

    def test_missing_policy_file_is_an_error(self):
        with self.assertRaises(ConfigError):
            load_policy(self.path)

    def test_rejects_invalid_policy(self):
        invalid = [
            "{not a literal",
            '{"version": 1, "domains": __import__("os").listdir(".")}',
            '"not a mapping"',
            "{}",
            '{"version": 2, "domains": []}',
            '{"version": 1}',
            '{"version": 1, "domains": []}',
            '{"version": 1, "domains": [], "extra": 1}',
            '{2: "x", "version": 1, "domains": []}',
            '{"version": 1, "domains": {}}',
            '{"version": 1, "domains": ["example.com"]}',
            '{"version": 1, "domains": [{}]}',
            '{"version": 1, "domains": [{2: "x", "domain": "example.com"}]}',
            '{"version": True, "domains": []}',
            '{"version": 1.0, "domains": []}',
            '{"version": 1+0j, "domains": []}',
            '{"version": 1, "domains": [{"domain": "-bad.example"}]}',
            '{"version": 1, "domains": [{"domain": "example.com", "issuer": ["Test CA"]}]}',
            '{"version": 1, "domains": [{"domain": "example.com", "issuers": []}]}',
            '{"version": 1, "domains": [{"domain": "example.com", "issuers": "Test CA"}]}',
            '{"version": 1, "domains": [{"domain": "example.com", "issuers": [1]}]}',
            '{"version": 1, "domains": [{"domain": "example.com", "sans": []}]}',
            '{"version": 1, "domains": [{"domain": "example.com", "sans": ["example.net"]}]}',
            '{"version": 1, "domains": [{"domain": "example.com", "sans": ["foo*.example.com"]}]}',
            '{"version": 1, "domains": [{"domain": "example.com", "allow_certificates": "false"}]}',
            '{"version": 1, "domains": [{"domain": "example.com", "allow_certificates": False, "issuers": ["Test CA"]}]}',
            '{"version": 1, "domains": [{"domain": "example.com", "allow_certificates": False, "sans": ["example.com"]}]}',
        ]
        for text in invalid:
            with self.subTest(text=text):
                self.write_policy(text)
                with self.assertRaises(ConfigError):
                    load_policy(self.path)

    def test_duplicate_domain_warns_and_skips(self):
        self.write_policy(
            repr(
                {
                    "version": 1,
                    "domains": [
                        {"domain": "example.com"},
                        {"domain": "EXAMPLE.COM."},
                    ],
                }
            )
        )
        err = io.StringIO()
        with redirect_stderr(err):
            policies = load_policy(self.path)

        self.assertIn("WARNING: duplicate domain", err.getvalue())
        self.assertEqual([p["domain"] for p in policies], ["example.com"])


class PolicyEvaluationTest(unittest.TestCase):
    def make_policy(self, **overrides):
        policy = {
            "domain": "example.com",
            "issuers": None,
            "sans": None,
            "allow_certificates": True,
        }
        policy.update(overrides)
        return policy

    def test_unconfigured_policy_is_not_annotated(self):
        policy = self.make_policy()
        certs = [make_cert("cert-1", "example.com")]

        result = annotate_certs(policy, certs)

        self.assertIs(result, certs)
        self.assertNotIn("policy_violations", result[0])

    def test_issuer_policy(self):
        policy = self.make_policy(issuers=("Test CA",))

        self.assertEqual(
            evaluate_cert(policy, make_cert("cert-1", "example.com")), []
        )
        mismatched = make_cert("cert-2", "example.com")
        mismatched["issuer"] = "Unknown CA"
        self.assertEqual(
            evaluate_cert(policy, mismatched),
            [{"code": "issuer_not_allowed"}],
        )
        missing = make_cert("cert-3", "example.com")
        missing["issuer"] = None
        self.assertEqual(
            evaluate_cert(policy, missing),
            [{"code": "issuer_not_allowed"}],
        )

    def test_san_policy_ignores_unrelated_sans_and_matches_literally(self):
        policy = self.make_policy(sans=("example.com", "*.example.com"))

        allowed = make_cert("cert-1", "example.com")
        allowed["matches"] = [
            "example.com",
            "*.example.com",
            "service.shared-hosting.net",
        ]
        self.assertEqual(evaluate_cert(policy, allowed), [])

        disallowed = make_cert("cert-2", "example.com")
        disallowed["matches"] = ["example.com", "dev.example.com"]
        self.assertEqual(
            evaluate_cert(policy, disallowed),
            [{"code": "san_not_allowed", "san": "dev.example.com"}],
        )

        wildcard_only = self.make_policy(sans=("*.example.com",))
        concrete = make_cert("cert-3", "example.com")
        concrete["matches"] = ["foo.example.com"]
        self.assertEqual(
            evaluate_cert(wildcard_only, concrete),
            [{"code": "san_not_allowed", "san": "foo.example.com"}],
        )

    def test_san_policy_falls_back_to_match_field(self):
        policy = self.make_policy(sans=("example.com",))
        cert = {
            "id": "cert-1",
            "match": "example.com",
            "issuer": "Test CA",
        }

        self.assertEqual(evaluate_cert(policy, cert), [])

    def test_san_policy_without_relevant_san_is_violation(self):
        policy = self.make_policy(sans=("example.com",))
        cert = make_cert("cert-1", "example.com")
        cert["matches"] = ["other.example.net"]

        self.assertEqual(
            evaluate_cert(policy, cert),
            [{"code": "no_domain_san"}],
        )

    def test_issuer_and_san_violations_are_both_reported(self):
        policy = self.make_policy(
            issuers=("Test CA",),
            sans=("example.com",),
        )
        cert = make_cert("cert-1", "example.com")
        cert["issuer"] = "Unknown CA"
        cert["matches"] = ["example.com", "dev.example.com"]

        self.assertEqual(
            evaluate_cert(policy, cert),
            [
                {"code": "issuer_not_allowed"},
                {"code": "san_not_allowed", "san": "dev.example.com"},
            ],
        )

    def test_allow_certificates_false_flags_every_cert(self):
        policy = self.make_policy(allow_certificates=False)
        self.assertEqual(
            evaluate_cert(policy, make_cert("cert-1", "example.com")),
            [{"code": "certificates_not_allowed"}],
        )

    def test_format_violation(self):
        self.assertEqual(
            format_violation({"code": "certificates_not_allowed"}),
            "証明書の発行は許可されていません",
        )
        self.assertEqual(
            format_violation({"code": "issuer_not_allowed"}),
            "issuer が許可されていません",
        )
        self.assertEqual(
            format_violation({"code": "san_not_allowed", "san": "dev.example.com"}),
            "SAN が許可されていません: dev.example.com",
        )
        self.assertEqual(
            format_violation({"code": "no_domain_san"}),
            "監視対象ドメイン配下の SAN がありません",
        )
        self.assertEqual(
            format_violation({"code": "future_code"}),
            "不明な違反: future_code",
        )
        self.assertEqual(format_violation("invalid"), "invalid")
        self.assertEqual(format_violation({}), "不明な違反: {}")
        self.assertEqual(
            format_violation({"code": None}),
            "不明な違反: {'code': None}",
        )
        self.assertEqual(
            format_violation({"code": "san_not_allowed"}),
            "SAN が許可されていません",
        )
        self.assertEqual(
            format_violation({"code": "san_not_allowed", "san": None}),
            "SAN が許可されていません",
        )

    def test_annotation_does_not_mutate_state_cert(self):
        policy = self.make_policy(issuers=("Test CA",))
        cert = make_cert("cert-1", "example.com")

        result = annotate_certs(policy, [cert])

        self.assertEqual(result[0]["policy_violations"], [])
        self.assertNotIn("policy_violations", cert)


if __name__ == "__main__":
    unittest.main()
