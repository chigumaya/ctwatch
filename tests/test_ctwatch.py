import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mock_server import make_cert, start_mock_server  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


class CtwatchTest(unittest.TestCase):
    def setUp(self):
        self.server, self.mock = start_mock_server()
        self.tmp = Path(tempfile.mkdtemp(prefix="ctwatch-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base_env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(self.tmp),
            "PYTHONDONTWRITEBYTECODE": "1",
            "CTWATCH_API_BASE": f"{self.server.base_url}/ctlogs",
            "CTWATCH_GITHUB_API_URL": f"{self.server.base_url}/github",
            "CTWATCH_SLACK_WEBHOOK_URL": f"{self.server.base_url}/slack",
            "CTWATCH_GITHUB_TOKEN": "test-token",
            "CTWATCH_REPO": "owner/repo",
            "CTWATCH_DOMAINS_FILE": str(self.tmp / "domains.txt"),
            "CTWATCH_STATE_FILE": str(self.tmp / "state" / "certs.json"),
            "CTWATCH_MAX_RETRIES": "1",
            "CTWATCH_NOTIFIER": "github-issue",
            "CTWATCH_FEED_FILE": str(self.tmp / "ctwatch.atom"),
            "CTWATCH_NOTIFY_BASELINE": "false",
        }
        self.write_domains(["example.com"])

    def write_domains(self, domains):
        lines = ["# test domains"] + list(domains)
        (self.tmp / "domains.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")

    def run_ctwatch(self, expect=0, **env):
        full_env = dict(self.base_env)
        for key, value in env.items():
            if value is None:
                full_env.pop(key, None)
            else:
                full_env[key] = str(value)
        proc = subprocess.run(
            [sys.executable, str(ROOT / "ctwatch.py")],
            env=full_env,
            capture_output=True,
            text=True,
            cwd=str(self.tmp),
        )
        if expect is not None:
            self.assertEqual(
                proc.returncode,
                expect,
                f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}",
            )
        return proc

    def state_json(self):
        return json.loads(Path(self.base_env["CTWATCH_STATE_FILE"]).read_text(encoding="utf-8"))

    def test_baseline_then_new_cert_creates_issue_and_comment(self):
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]
        self.run_ctwatch()

        state = self.state_json()
        self.assertIn("cert-1", state["domains"]["example.com"]["certs"])
        self.assertEqual(self.mock.issues, [])
        self.assertEqual(self.mock.comments, [])

        self.mock.ctlogs["example.com"] = [
            make_cert("cert-1", "example.com"),
            make_cert("cert-2", "api.example.com", not_before="2026-02-01T00:00:00Z"),
        ]
        self.run_ctwatch()

        self.assertEqual(len(self.mock.issues), 1)
        issue = self.mock.issues[0]
        self.assertEqual(issue["title"], "[ctwatch] example.com")
        self.assertIn("<!-- ctwatch-domain: example.com -->", issue["body"])
        self.assertEqual(issue["labels"], ["ctwatch"])
        self.assertIn("ctwatch", self.mock.labels)
        self.assertEqual(len(self.mock.comments), 1)
        self.assertEqual(self.mock.comments[0]["issue"], issue["number"])
        self.assertIn("cert-2", self.mock.comments[0]["body"])
        self.assertIn("https://ctlogs.dev/cert/cert-2", self.mock.comments[0]["body"])

    def test_new_domain_is_baseline_without_notification(self):
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]
        self.mock.ctlogs["other.example"] = [make_cert("cert-x", "other.example")]
        self.write_domains(["example.com", "other.example"])
        self.run_ctwatch()

        self.assertEqual(self.mock.issues, [])
        self.assertIn("other.example", self.state_json()["domains"])

        self.mock.ctlogs["other.example"].append(make_cert("cert-y", "www.other.example"))
        self.run_ctwatch()

        self.assertEqual(len(self.mock.issues), 1)
        self.assertEqual(self.mock.issues[0]["title"], "[ctwatch] other.example")
        self.assertEqual(len(self.mock.comments), 1)
        self.assertEqual(self.mock.comments[0]["issue"], self.mock.issues[0]["number"])
        self.assertIn("cert-y", self.mock.comments[0]["body"])

    def test_baseline_notifies_by_default(self):
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]
        self.run_ctwatch(CTWATCH_NOTIFY_BASELINE=None)

        self.assertEqual(len(self.mock.issues), 1)
        self.assertEqual(self.mock.issues[0]["title"], "[ctwatch] example.com")
        self.assertEqual(len(self.mock.comments), 1)
        self.assertIn("cert-1", self.mock.comments[0]["body"])
        self.assertIn("cert-1", self.state_json()["domains"]["example.com"]["certs"])

    def test_baseline_without_certs_does_not_notify(self):
        self.mock.ctlogs["example.com"] = []
        self.run_ctwatch(CTWATCH_NOTIFY_BASELINE=None)

        self.assertEqual(self.mock.issues, [])
        self.assertEqual(self.mock.comments, [])

    def test_baseline_notify_failure_is_retried(self):
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]
        self.mock.comments_fail_after = 0

        self.run_ctwatch(expect=1, CTWATCH_NOTIFY_BASELINE=None)
        self.assertNotIn("example.com", self.state_json()["domains"])

        self.mock.comments_fail_after = None
        self.run_ctwatch(CTWATCH_NOTIFY_BASELINE=None)
        self.assertEqual(len(self.mock.comments), 1)
        self.assertIn("cert-1", self.mock.comments[0]["body"])

    def test_slack_baseline_notifies(self):
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]
        self.run_ctwatch(
            CTWATCH_NOTIFY_BASELINE=None,
            CTWATCH_NOTIFIER="slack-webhook",
            CTWATCH_GITHUB_TOKEN=None,
            CTWATCH_REPO=None,
        )

        self.assertEqual(len(self.mock.slack), 1)
        self.assertIn("cert-1", self.mock.slack[0]["text"])

    def test_atom_feed_is_created_when_no_certs(self):
        atom = "{http://www.w3.org/2005/Atom}"
        self.mock.ctlogs["example.com"] = []
        self.run_ctwatch(
            CTWATCH_NOTIFIER=None,
            CTWATCH_GITHUB_TOKEN=None,
            CTWATCH_REPO=None,
            CTWATCH_NOTIFY_BASELINE="false",
        )

        feed = Path(self.base_env["CTWATCH_FEED_FILE"])
        self.assertTrue(feed.exists())
        root = ET.parse(feed).getroot()
        self.assertEqual(root.tag, f"{atom}feed")
        self.assertEqual(root.findall(f"{atom}entry"), [])
        self.assertIsNotNone(root.findtext(f"{atom}updated"))

    def test_no_diff_no_notification(self):
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]
        self.run_ctwatch()
        self.mock.ctlogs["example.com"].append(make_cert("cert-2", "example.com"))
        self.run_ctwatch()
        self.assertEqual(len(self.mock.comments), 1)

        self.run_ctwatch()
        self.assertEqual(len(self.mock.comments), 1)
        self.assertEqual(len(self.mock.issues), 1)

    def test_closed_issue_is_reopened(self):
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]
        self.run_ctwatch()
        self.mock.ctlogs["example.com"].append(make_cert("cert-2", "example.com"))
        self.run_ctwatch()

        issue = self.mock.issues[0]
        issue["state"] = "CLOSED"
        self.mock.ctlogs["example.com"].append(make_cert("cert-3", "example.com"))
        self.run_ctwatch()

        self.assertEqual(issue["state"], "OPEN")
        self.assertEqual(len(self.mock.comments), 2)
        self.assertIn("cert-3", self.mock.comments[1]["body"])

    def test_duplicate_issues_use_lowest_number(self):
        self.mock.add_issue("example.com", number=10)
        self.mock.add_issue("example.com", number=3)
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]
        self.run_ctwatch()
        self.assertEqual(self.mock.comments, [])

        self.mock.ctlogs["example.com"].append(make_cert("cert-2", "example.com"))
        proc = self.run_ctwatch()

        self.assertIn("multiple ctwatch issues", proc.stderr)
        self.assertEqual(len(self.mock.comments), 1)
        self.assertEqual(self.mock.comments[0]["issue"], 3)

    def test_ctlogs_pagination(self):
        self.write_domains(["paged.example.com"])
        self.mock.paged["paged.example.com"] = {
            "": {
                "rows": [make_cert("cert-a", "paged.example.com")],
                "has_next": True,
                "next_cursor": "page2",
            },
            "page2": {
                "rows": [make_cert("cert-b", "paged.example.com")],
                "has_next": False,
                "next_cursor": "",
            },
        }
        self.run_ctwatch()

        certs = self.state_json()["domains"]["paged.example.com"]["certs"]
        self.assertIn("cert-a", certs)
        self.assertIn("cert-b", certs)

    def test_atom_feed_is_default_notifier_without_github(self):
        atom = "{http://www.w3.org/2005/Atom}"
        github_free = {
            "CTWATCH_NOTIFIER": None,
            "CTWATCH_GITHUB_TOKEN": None,
            "CTWATCH_REPO": None,
            "CTWATCH_NOTIFY_BASELINE": None,
        }
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]
        self.run_ctwatch(**github_free)
        feed = Path(self.base_env["CTWATCH_FEED_FILE"])
        self.assertTrue(feed.exists())

        root = ET.parse(feed).getroot()
        entries = root.findall(f"{atom}entry")
        self.assertEqual(len(entries), 1)
        self.assertEqual(
            entries[0].findtext(f"{atom}title"),
            "[ctwatch] example.com: cert-1",
        )

        self.mock.ctlogs["example.com"].append(make_cert("cert-2", "api.example.com"))
        self.run_ctwatch(**github_free)

        self.assertEqual(self.mock.issues, [])
        root = ET.parse(feed).getroot()
        entries = root.findall(f"{atom}entry")
        self.assertEqual(
            [entry.findtext(f"{atom}title") for entry in entries],
            [
                "[ctwatch] example.com: cert-2",
                "[ctwatch] example.com: cert-1",
            ],
        )

    def test_slack_webhook_notifier_without_github(self):
        github_free = {"CTWATCH_GITHUB_TOKEN": None, "CTWATCH_REPO": None}
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]
        self.run_ctwatch(CTWATCH_NOTIFIER="slack-webhook", **github_free)
        self.assertEqual(self.mock.slack, [])

        self.mock.ctlogs["example.com"].append(make_cert("cert-2", "example.com"))
        self.run_ctwatch(CTWATCH_NOTIFIER="slack-webhook", **github_free)

        self.assertEqual(self.mock.issues, [])
        self.assertEqual(len(self.mock.slack), 1)
        text = self.mock.slack[0]["text"]
        self.assertIn("example.com", text)
        self.assertIn("cert-2", text)

    def test_slack_webhook_error_does_not_leak_url(self):
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]
        self.run_ctwatch(CTWATCH_NOTIFIER="slack-webhook")
        self.mock.ctlogs["example.com"].append(make_cert("cert-2", "example.com"))
        self.mock.slack_status = 500

        proc = self.run_ctwatch(expect=1, CTWATCH_NOTIFIER="slack-webhook")

        self.assertIn("failed to post Slack webhook: HTTP 500", proc.stderr)
        self.assertNotIn(self.base_env["CTWATCH_SLACK_WEBHOOK_URL"], proc.stderr)

    def test_test_notify_github_issue_does_not_touch_state(self):
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]
        self.run_ctwatch()
        state_file = Path(self.base_env["CTWATCH_STATE_FILE"])
        before = state_file.read_text(encoding="utf-8")

        self.run_ctwatch(CTWATCH_TEST_NOTIFY="true")

        self.assertEqual(state_file.read_text(encoding="utf-8"), before)
        self.assertEqual(len(self.mock.issues), 1)
        self.assertEqual(
            self.mock.issues[0]["title"], "[ctwatch] ctwatch-notify-test.invalid"
        )
        self.assertEqual(len(self.mock.comments), 1)
        self.assertIn("test-notify-", self.mock.comments[0]["body"])

    def test_test_notify_slack_without_github_or_domains_or_state(self):
        (self.tmp / "domains.txt").unlink()
        self.run_ctwatch(
            CTWATCH_TEST_NOTIFY="true",
            CTWATCH_NOTIFIER="slack-webhook",
            CTWATCH_GITHUB_TOKEN=None,
            CTWATCH_REPO=None,
        )

        self.assertEqual(len(self.mock.slack), 1)
        self.assertIn("ctwatch-notify-test.invalid", self.mock.slack[0]["text"])
        self.assertIn("test-notify-", self.mock.slack[0]["text"])
        self.assertFalse(Path(self.base_env["CTWATCH_STATE_FILE"]).exists())

    def test_github_artifacts_restore(self):
        prev_state = {
            "domains": {
                "example.com": {
                    "checked_at": "2026-01-01T00:00:00Z",
                    "certs": {"cert-1": make_cert("cert-1", "example.com")},
                }
            }
        }
        self.mock.add_artifact(
            {"domains": {"example.com": {"certs": {}}}},
            expired=True,
            created_at="2026-05-01T00:00:00Z",
        )
        self.mock.add_artifact(prev_state, created_at="2026-01-01T00:00:00Z")
        self.mock.ctlogs["example.com"] = [
            make_cert("cert-1", "example.com"),
            make_cert("cert-2", "example.com"),
        ]

        self.run_ctwatch(CTWATCH_STORAGE="github-artifacts")

        self.assertEqual(len(self.mock.issues), 1)
        self.assertIn("cert-2", self.mock.comments[0]["body"])
        certs = self.state_json()["domains"]["example.com"]["certs"]
        self.assertIn("cert-1", certs)
        self.assertIn("cert-2", certs)

    def test_github_artifacts_without_previous_artifact(self):
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]
        self.run_ctwatch(CTWATCH_STORAGE="github-artifacts")

        self.assertEqual(self.mock.issues, [])
        self.assertIn("cert-1", self.state_json()["domains"]["example.com"]["certs"])

    def test_artifact_redirect_does_not_forward_authorization(self):
        prev_state = {
            "domains": {
                "example.com": {
                    "checked_at": "2026-01-01T00:00:00Z",
                    "certs": {},
                }
            }
        }
        self.mock.add_artifact(prev_state)
        self.mock.artifact_redirect = True
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]

        self.run_ctwatch(CTWATCH_STORAGE="github-artifacts")

        self.assertEqual(self.mock.redirect_auth_headers, [None])
        self.assertIn("cert-1", self.state_json()["domains"]["example.com"]["certs"])

    def test_fetch_failure_saves_previous_domains_state(self):
        self.write_domains(["example.com", "fail.example.com"])
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]
        self.mock.ctlogs_fail.add("fail.example.com")

        proc = self.run_ctwatch(expect=1)

        self.assertIn("HTTP 500", proc.stderr)
        state = self.state_json()
        self.assertIn("cert-1", state["domains"]["example.com"]["certs"])
        self.assertNotIn("fail.example.com", state["domains"])

    def test_notify_failure_keeps_unsent_domain_unnotified(self):
        self.write_domains(["a.example.com", "b.example.com"])
        self.mock.ctlogs["a.example.com"] = [make_cert("cert-a1", "a.example.com")]
        self.mock.ctlogs["b.example.com"] = [make_cert("cert-b1", "b.example.com")]
        self.run_ctwatch()

        self.mock.ctlogs["a.example.com"].append(make_cert("cert-a2", "a.example.com"))
        self.mock.ctlogs["b.example.com"].append(make_cert("cert-b2", "b.example.com"))
        self.mock.comments_fail_after = 1

        proc = self.run_ctwatch(expect=1)

        self.assertIn("ERROR", proc.stderr)
        state = self.state_json()
        self.assertIn("cert-a2", state["domains"]["a.example.com"]["certs"])
        self.assertNotIn("cert-b2", state["domains"]["b.example.com"]["certs"])
        self.assertEqual(len(self.mock.comments), 1)
        self.assertEqual(self.mock.comments[0]["issue"], 1)

        self.mock.comments_fail_after = None
        self.run_ctwatch()

        self.assertEqual(len(self.mock.comments), 2)
        self.assertEqual(self.mock.comments[1]["issue"], 2)
        self.assertIn("cert-b2", self.mock.comments[1]["body"])
        self.assertIn("cert-b2", self.state_json()["domains"]["b.example.com"]["certs"])

    def test_invalid_domain_is_rejected(self):
        self.write_domains(["-bad.example"])
        proc = self.run_ctwatch(expect=1)

        self.assertIn("invalid domain", proc.stderr)
        self.assertEqual(self.mock.issues, [])
        self.assertFalse(Path(self.base_env["CTWATCH_STATE_FILE"]).exists())

    def test_unknown_plugin_is_rejected(self):
        proc = self.run_ctwatch(expect=1, CTWATCH_NOTIFIER="does-not-exist")

        self.assertIn("failed to load", proc.stderr)

    def test_run_url_in_comment(self):
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]
        self.run_ctwatch()
        self.mock.ctlogs["example.com"].append(make_cert("cert-2", "example.com"))
        self.run_ctwatch(
            GITHUB_SERVER_URL="https://github.com",
            GITHUB_REPOSITORY="owner/repo",
            GITHUB_RUN_ID="12345",
        )

        self.assertIn(
            "https://github.com/owner/repo/actions/runs/12345",
            self.mock.comments[0]["body"],
        )

    def test_missing_slack_webhook_url(self):
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]
        self.run_ctwatch(CTWATCH_NOTIFIER="slack-webhook")
        self.mock.ctlogs["example.com"].append(make_cert("cert-2", "example.com"))

        proc = self.run_ctwatch(
            expect=1,
            CTWATCH_NOTIFIER="slack-webhook",
            CTWATCH_SLACK_WEBHOOK_URL=None,
        )

        self.assertIn("CTWATCH_SLACK_WEBHOOK_URL", proc.stderr)

    def test_empty_domains_saves_empty_state(self):
        self.write_domains([])
        self.run_ctwatch()

        self.assertEqual(self.state_json(), {"domains": {}})

    def test_domain_line_normalization(self):
        (self.tmp / "domains.txt").write_text(
            "  Example.COM. # comment\n\n", encoding="utf-8"
        )
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]
        self.run_ctwatch()

        self.assertIn("example.com", self.state_json()["domains"])


if __name__ == "__main__":
    unittest.main()
