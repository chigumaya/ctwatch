import io
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from contextlib import redirect_stderr
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from ctwatchlib.config import Config  # noqa: E402
from ctwatchlib.notifiers import atom_feed  # noqa: E402
from mock_server import make_cert  # noqa: E402

NS = "http://www.w3.org/2005/Atom"
RFC3339_Z = r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$"


def q(tag):
    return f"{{{NS}}}{tag}"


class AtomFeedNotifierTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="ctwatch-atom-")
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.feed_path = self.tmp / "ctwatch.atom"
        self.config = self._config()

    def _config(self, **overrides):
        env = {"CTWATCH_FEED_FILE": str(self.feed_path)}
        for key, value in overrides.items():
            env[key] = str(value)
        return Config.from_env(env)

    def parse_feed(self):
        root = ET.parse(self.feed_path).getroot()
        return root, root.findall(q("entry"))

    def test_defaults_to_atom_feed_in_current_directory(self):
        config = Config.from_env({})

        self.assertEqual(config.notifier, "atom-feed")
        self.assertEqual(config.feed_file, Path("ctwatch.atom"))
        self.assertEqual(config.feed_max_entries, 100)
        self.assertTrue(config.notify_baseline)

    def test_creates_feed_with_one_entry_per_cert(self):
        certs = [
            make_cert("cert-1", "example.com"),
            make_cert(
                "cert-2",
                "api.example.com",
                matches=["example.com", "api.example.com"],
            ),
        ]
        with redirect_stderr(io.StringIO()):
            atom_feed.notify_domain("example.com", certs, self.config)

        text = self.feed_path.read_text(encoding="utf-8")
        self.assertIn('<feed xmlns="http://www.w3.org/2005/Atom">', text)

        root, entries = self.parse_feed()
        self.assertEqual(root.findtext(q("id")), "urn:ctwatch:feed")
        self.assertEqual(root.findtext(q("title")), "ctwatch certificate alerts")
        self.assertIsNotNone(root.find(q("author")))
        self.assertRegex(root.findtext(q("updated")), RFC3339_Z)
        self.assertEqual(len(entries), 2)

        first = entries[0]
        self.assertEqual(first.findtext(q("id")), "urn:ctwatch:cert:example.com:cert-1")
        self.assertEqual(first.findtext(q("title")), "[ctwatch] example.com: cert-1")
        self.assertRegex(first.findtext(q("updated")), RFC3339_Z)
        self.assertEqual(
            first.find(q("link")).get("href"),
            "https://ctlogs.dev/cert/cert-1",
        )
        summary = first.find(q("summary"))
        self.assertEqual(summary.get("type"), "html")
        self.assertIn("ドメイン: <code>example.com</code>", summary.text)
        self.assertIn("issuer: Test CA", summary.text)

        second_summary = entries[1].findtext(q("summary"))
        self.assertIn("SAN: example.com, api.example.com", second_summary)

    def test_prepare_creates_empty_feed_only_when_missing(self):
        atom_feed.prepare(self.config)
        root, entries = self.parse_feed()
        self.assertEqual(root.findtext(q("id")), "urn:ctwatch:feed")
        self.assertEqual(entries, [])

        with redirect_stderr(io.StringIO()):
            atom_feed.notify_domain(
                "example.com", [make_cert("cert-1", "example.com")], self.config
            )
        atom_feed.prepare(self.config)
        _, entries = self.parse_feed()
        self.assertEqual(len(entries), 1)

    def test_appends_newest_first_and_truncates(self):
        config = self._config(CTWATCH_FEED_MAX_ENTRIES=2)
        with redirect_stderr(io.StringIO()):
            atom_feed.notify_domain(
                "example.com", [make_cert("cert-1", "example.com")], config
            )
            atom_feed.notify_domain(
                "example.com", [make_cert("cert-2", "example.com")], config
            )
            atom_feed.notify_domain(
                "example.com", [make_cert("cert-3", "example.com")], config
            )

        _, entries = self.parse_feed()
        self.assertEqual(
            [entry.findtext(q("id")) for entry in entries],
            [
                "urn:ctwatch:cert:example.com:cert-3",
                "urn:ctwatch:cert:example.com:cert-2",
            ],
        )

    def test_deduplicates_same_domain_and_cert(self):
        cert = make_cert("cert-1", "example.com")
        with redirect_stderr(io.StringIO()):
            atom_feed.notify_domain("example.com", [cert], self.config)
            atom_feed.notify_domain("example.com", [cert], self.config)
            atom_feed.notify_domain("other.example", [cert], self.config)

        _, entries = self.parse_feed()
        self.assertEqual(
            [entry.findtext(q("id")) for entry in entries],
            [
                "urn:ctwatch:cert:other.example:cert-1",
                "urn:ctwatch:cert:example.com:cert-1",
            ],
        )

    def test_escapes_untrusted_values(self):
        cert = make_cert(
            "cert-1", "example.com", matches=["<evil>&", "example.com"]
        )
        cert["issuer"] = 'Bad <script>&"CA"'
        with redirect_stderr(io.StringIO()):
            atom_feed.notify_domain("example.com", [cert], self.config)

        text = self.feed_path.read_text(encoding="utf-8")
        self.assertNotIn("<script>", text)
        _, entries = self.parse_feed()
        summary = entries[0].findtext(q("summary"))
        self.assertIn("&lt;evil&gt;&amp;, example.com", summary)
        self.assertIn("Bad &lt;script&gt;&amp;&quot;CA&quot;", summary)

    def test_omits_link_when_url_is_empty(self):
        cert = make_cert("cert-1", "example.com")
        cert["url"] = ""
        with redirect_stderr(io.StringIO()):
            atom_feed.notify_domain("example.com", [cert], self.config)

        _, entries = self.parse_feed()
        self.assertIsNone(entries[0].find(q("link")))

    def test_policy_result_is_rendered_in_entry(self):
        compliant = make_cert("cert-1", "example.com")
        compliant["policy_violations"] = []
        violating = make_cert("cert-2", "example.com")
        violating["policy_violations"] = [
            {"code": "issuer_not_allowed"},
            {"code": "san_not_allowed", "san": "<bad> &"},
        ]
        with redirect_stderr(io.StringIO()):
            atom_feed.notify_domain(
                "example.com", [compliant, violating], self.config
            )

        text = self.feed_path.read_text(encoding="utf-8")
        self.assertNotIn("<bad>", text)
        _, entries = self.parse_feed()
        self.assertEqual(
            [entry.findtext(q("title")) for entry in entries],
            [
                "[ctwatch] example.com: cert-1",
                "[ctwatch] example.com: cert-2（ポリシー違反）",
            ],
        )
        self.assertIn("ポリシー: 適合", entries[0].findtext(q("summary")))
        violating_summary = entries[1].findtext(q("summary"))
        self.assertIn("ポリシー違反", violating_summary)
        self.assertIn(
            "SAN が許可されていません: &lt;bad&gt; &amp;", violating_summary
        )

    def test_failure_and_recovery_entries(self):
        with redirect_stderr(io.StringIO()):
            atom_feed.notify_failure(
                "example.com", "HTTP 500 <bad> & broken", self.config
            )
            atom_feed.notify_recovery("example.com", self.config)

        text = self.feed_path.read_text(encoding="utf-8")
        self.assertNotIn("<bad>", text)
        _, entries = self.parse_feed()
        self.assertEqual(
            [entry.findtext(q("title")) for entry in entries],
            [
                "[ctwatch] example.com: 証明書取得が回復",
                "[ctwatch] example.com: 証明書取得エラー",
            ],
        )
        failure_summary = entries[1].findtext(q("summary"))
        self.assertIn("example.com", failure_summary)
        self.assertIn("HTTP 500 &lt;bad&gt; &amp; broken", failure_summary)

    def test_invalid_existing_feed_is_replaced(self):
        self.feed_path.write_text("<not-a-feed>", encoding="utf-8")
        err = io.StringIO()

        with redirect_stderr(err):
            atom_feed.notify_domain(
                "example.com", [make_cert("cert-1", "example.com")], self.config
            )

        self.assertIn("WARNING", err.getvalue())
        root, entries = self.parse_feed()
        self.assertEqual(root.tag, q("feed"))
        self.assertEqual(len(entries), 1)


if __name__ == "__main__":
    unittest.main()
