import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mock_server import make_cert, make_issuance, start_mock_server  # noqa: E402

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
            "CTWATCH_CERTSPOTTER_API_BASE": f"{self.server.base_url}/certspotter",
            "CTWATCH_GITHUB_API_URL": f"{self.server.base_url}/github",
            "CTWATCH_SLACK_WEBHOOK_URL": f"{self.server.base_url}/slack",
            "CTWATCH_GITHUB_TOKEN": "test-token",
            "CTWATCH_REPO": "owner/repo",
            "CTWATCH_POLICY_FILE": str(self.tmp / "policy.py"),
            "CTWATCH_STATE_FILE": str(self.tmp / "state" / "certs.json"),
            "CTWATCH_MAX_RETRIES": "1",
            "CTWATCH_NOTIFIER": "github-issue",
            "CTWATCH_FEED_FILE": str(self.tmp / "ctwatch.atom"),
            "CTWATCH_NOTIFY_BASELINE": "false",
        }
        self.write_policy(["example.com"])

    def write_policy(self, domains):
        entries = []
        for item in domains:
            if isinstance(item, str):
                entries.append({"domain": item})
            else:
                entries.append(item)
        data = {"version": 1, "domains": entries}
        (self.tmp / "policy.py").write_text(
            "# test policy\n" + repr(data) + "\n", encoding="utf-8"
        )

    def run_ctwatch(self, expect=0, args=None, **env):
        full_env = dict(self.base_env)
        for key, value in env.items():
            if value is None:
                full_env.pop(key, None)
            else:
                full_env[key] = str(value)
        command = [sys.executable, str(ROOT / "ctwatch.py"), *(args or [])]
        proc = subprocess.run(
            command,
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
        self.assertIn("policy.py", issue["body"])
        self.assertNotIn(str(self.tmp), issue["body"])

    def test_new_domain_is_baseline_without_notification(self):
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]
        self.mock.ctlogs["other.example"] = [make_cert("cert-x", "other.example")]
        self.write_policy(["example.com", "other.example"])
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
        self.write_policy(["paged.example.com"])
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

    def test_null_notifier_does_nothing(self):
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]

        self.run_ctwatch(CTWATCH_NOTIFIER="null")

        certs = self.state_json()["domains"]["example.com"]["certs"]
        self.assertIn("cert-1", certs)
        self.assertEqual(self.mock.issues, [])
        self.assertEqual(self.mock.comments, [])
        self.assertEqual(self.mock.slack, [])
        self.assertFalse(Path(self.base_env["CTWATCH_FEED_FILE"]).exists())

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

    def test_test_notify_slack_without_github_or_policy_or_state(self):
        (self.tmp / "policy.py").unlink()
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
        self.write_policy(["example.com", "fail.example.com"])
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]
        self.mock.ctlogs_fail.add("fail.example.com")

        proc = self.run_ctwatch(expect=1)

        self.assertIn("HTTP 500", proc.stderr)
        state = self.state_json()
        self.assertIn("cert-1", state["domains"]["example.com"]["certs"])
        failure = state["domains"]["fail.example.com"]["fetch_error"]
        self.assertTrue(failure["notified"])
        self.assertIn("HTTP 500", failure["message"])
        self.assertEqual(len(self.mock.issues), 1)
        self.assertEqual(self.mock.issues[0]["title"], "[ctwatch] fetch errors")
        self.assertEqual(len(self.mock.comments), 1)
        self.assertIn("fail.example.com", self.mock.comments[0]["body"])

    def test_fetch_failure_and_recovery_notify_once(self):
        self.mock.ctlogs_fail.add("example.com")

        first = self.run_ctwatch(expect=1)

        self.assertIn("HTTP 500", first.stderr)
        self.assertEqual(len(self.mock.issues), 1)
        self.assertEqual(self.mock.issues[0]["title"], "[ctwatch] fetch errors")
        self.assertEqual(len(self.mock.comments), 1)
        body = self.mock.comments[0]["body"]
        self.assertIn("example.com", body)
        self.assertIn("HTTP 500", body)
        failure = self.state_json()["domains"]["example.com"]["fetch_error"]
        self.assertTrue(failure["notified"])
        since = failure["since"]

        second = self.run_ctwatch(expect=1)

        self.assertIn("HTTP 500", second.stderr)
        self.assertEqual(len(self.mock.issues), 1)
        self.assertEqual(len(self.mock.comments), 1)
        failure = self.state_json()["domains"]["example.com"]["fetch_error"]
        self.assertTrue(failure["notified"])
        self.assertEqual(failure["since"], since)

        self.mock.ctlogs_fail.remove("example.com")
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]
        third = self.run_ctwatch()

        self.assertEqual(third.stderr, "")
        self.assertEqual(len(self.mock.issues), 1)
        self.assertEqual(len(self.mock.comments), 2)
        self.assertIn("回復", self.mock.comments[1]["body"])
        self.assertIn("example.com", self.mock.comments[1]["body"])
        self.assertNotIn(
            "fetch_error", self.state_json()["domains"]["example.com"]
        )

        fourth = self.run_ctwatch()

        self.assertEqual(fourth.stderr, "")
        self.assertEqual(len(self.mock.comments), 2)

    def test_fetch_failure_notification_retries_when_notifier_fails(self):
        self.mock.ctlogs_fail.add("example.com")
        self.mock.slack_status = 500
        slack_env = {
            "CTWATCH_NOTIFIER": "slack-webhook",
            "CTWATCH_GITHUB_TOKEN": None,
            "CTWATCH_REPO": None,
        }

        first = self.run_ctwatch(expect=1, **slack_env)

        self.assertIn("failed to notify fetch failure for example.com", first.stderr)
        self.assertNotIn(self.base_env["CTWATCH_SLACK_WEBHOOK_URL"], first.stderr)
        self.assertFalse(
            self.state_json()["domains"]["example.com"]["fetch_error"]["notified"]
        )
        self.assertEqual(self.mock.slack, [])

        self.mock.slack_status = 200
        second = self.run_ctwatch(expect=1, **slack_env)

        self.assertEqual(second.stderr.count("failed to notify"), 0)
        self.assertEqual(len(self.mock.slack), 1)
        self.assertIn("example.com", self.mock.slack[0]["text"])
        self.assertIn("HTTP 500", self.mock.slack[0]["text"])
        self.assertTrue(
            self.state_json()["domains"]["example.com"]["fetch_error"]["notified"]
        )

        third = self.run_ctwatch(expect=1, **slack_env)

        self.assertIn("HTTP 500", third.stderr)
        self.assertEqual(len(self.mock.slack), 1)

    def test_notify_failure_keeps_unsent_domain_unnotified(self):
        self.write_policy(["a.example.com", "b.example.com"])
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
        self.write_policy(["-bad.example"])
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

    def test_empty_policy_is_error(self):
        self.write_policy([])
        proc = self.run_ctwatch(expect=1)

        self.assertIn("domains must not be empty", proc.stderr)
        self.assertFalse(Path(self.base_env["CTWATCH_STATE_FILE"]).exists())

    def test_policy_domain_normalization(self):
        self.write_policy(["  Example.COM. "])
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]
        self.run_ctwatch()

        self.assertIn("example.com", self.state_json()["domains"])

    def test_policy_compliant_new_cert_is_notified_with_status(self):
        self.write_policy(
            [
                {
                    "domain": "example.com",
                    "issuers": ["Test CA"],
                    "sans": ["example.com"],
                }
            ]
        )
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]
        self.run_ctwatch()

        self.mock.ctlogs["example.com"].append(make_cert("cert-2", "example.com"))
        self.run_ctwatch()

        self.assertEqual(len(self.mock.comments), 1)
        body = self.mock.comments[0]["body"]
        self.assertNotIn("ポリシー違反", body)
        self.assertIn("ポリシー: 適合", body)
        cert = self.state_json()["domains"]["example.com"]["certs"]["cert-2"]
        self.assertEqual(cert["policy_violations"], [])

    def test_policy_violation_is_reported(self):
        self.write_policy(
            [
                {
                    "domain": "example.com",
                    "issuers": ["Test CA"],
                    "sans": ["example.com", "*.example.com"],
                }
            ]
        )
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]
        self.run_ctwatch()

        violating = make_cert("cert-2", "example.com")
        violating["issuer"] = "Unknown CA"
        violating["matches"] = [
            "example.com",
            "dev.example.com",
            "other.example.net",
        ]
        self.mock.ctlogs["example.com"].append(violating)
        self.run_ctwatch()

        self.assertEqual(len(self.mock.comments), 1)
        body = self.mock.comments[0]["body"]
        self.assertIn("## 新しい証明書を検出（ポリシー違反）", body)
        self.assertIn("issuer が許可されていません", body)
        self.assertIn("SAN が許可されていません: dev.example.com", body)
        self.assertNotIn("SAN が許可されていません: other.example.net", body)

    def test_policy_baseline_notification_has_violations(self):
        self.write_policy(
            [{"domain": "example.com", "issuers": ["Other CA"]}]
        )
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]

        self.run_ctwatch(CTWATCH_NOTIFY_BASELINE=None)

        self.assertEqual(len(self.mock.comments), 1)
        body = self.mock.comments[0]["body"]
        self.assertIn("## 新しい証明書を検出（ポリシー違反）", body)
        self.assertIn("issuer が許可されていません", body)
        cert = self.state_json()["domains"]["example.com"]["certs"]["cert-1"]
        self.assertEqual(cert["policy_violations"], [{"code": "issuer_not_allowed"}])

    def test_null_notifier_stores_policy_violations_in_state(self):
        self.write_policy(
            [
                {
                    "domain": "example.com",
                    "issuers": ["Test CA"],
                    "sans": ["example.com"],
                }
            ]
        )
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]
        env = {
            "CTWATCH_NOTIFIER": "null",
            "CTWATCH_GITHUB_TOKEN": None,
            "CTWATCH_REPO": None,
        }
        self.run_ctwatch(**env)

        violating = make_cert("cert-2", "example.com")
        violating["issuer"] = "Unknown CA"
        violating["matches"] = ["example.com", "dev.example.com"]
        self.mock.ctlogs["example.com"].append(violating)
        self.run_ctwatch(**env)

        certs = self.state_json()["domains"]["example.com"]["certs"]
        self.assertNotIn("policy_violations", certs["cert-1"])
        expected = [
            {"code": "issuer_not_allowed"},
            {"code": "san_not_allowed", "san": "dev.example.com"},
        ]
        self.assertEqual(certs["cert-2"]["policy_violations"], expected)

        self.run_ctwatch(**env)
        certs = self.state_json()["domains"]["example.com"]["certs"]
        self.assertEqual(certs["cert-2"]["policy_violations"], expected)

    def test_policy_results_are_preserved_after_policy_change(self):
        self.write_policy(
            [{"domain": "example.com", "issuers": ["Other CA"]}]
        )
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]
        self.run_ctwatch()

        self.mock.ctlogs["example.com"].append(make_cert("cert-2", "example.com"))
        self.run_ctwatch()
        certs = self.state_json()["domains"]["example.com"]["certs"]
        self.assertEqual(certs["cert-2"]["policy_violations"], [{"code": "issuer_not_allowed"}])

        self.write_policy(["example.com"])
        self.mock.ctlogs["example.com"].append(make_cert("cert-3", "example.com"))
        self.run_ctwatch()

        certs = self.state_json()["domains"]["example.com"]["certs"]
        self.assertEqual(certs["cert-2"]["policy_violations"], [{"code": "issuer_not_allowed"}])
        self.assertNotIn("policy_violations", certs["cert-3"])

    def test_policy_violation_not_persisted_when_notification_fails(self):
        self.write_policy(
            [{"domain": "example.com", "issuers": ["Other CA"]}]
        )
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]
        self.run_ctwatch()

        self.mock.ctlogs["example.com"].append(make_cert("cert-2", "example.com"))
        self.mock.comments_fail_after = 0
        self.run_ctwatch(expect=1)
        certs = self.state_json()["domains"]["example.com"]["certs"]
        self.assertNotIn("cert-2", certs)

        self.mock.comments_fail_after = None
        self.run_ctwatch()
        certs = self.state_json()["domains"]["example.com"]["certs"]
        self.assertEqual(certs["cert-2"]["policy_violations"], [{"code": "issuer_not_allowed"}])

    def test_slack_policy_compliant_message(self):
        self.write_policy(
            [{"domain": "example.com", "issuers": ["Test CA"]}]
        )
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]
        slack_env = {
            "CTWATCH_NOTIFIER": "slack-webhook",
            "CTWATCH_GITHUB_TOKEN": None,
            "CTWATCH_REPO": None,
        }
        self.run_ctwatch(**slack_env)

        self.mock.ctlogs["example.com"].append(make_cert("cert-2", "example.com"))
        self.run_ctwatch(**slack_env)

        self.assertEqual(len(self.mock.slack), 1)
        text = self.mock.slack[0]["text"]
        self.assertNotIn("ポリシー違反", text)
        self.assertIn("ポリシー: 適合", text)

    def test_policy_allow_certificates_false_flags_new_cert(self):
        self.write_policy(
            [{"domain": "example.com", "allow_certificates": False}]
        )
        self.run_ctwatch()
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]
        self.run_ctwatch()

        self.assertEqual(len(self.mock.comments), 1)
        self.assertIn(
            "証明書の発行は許可されていません",
            self.mock.comments[0]["body"],
        )
        cert = self.state_json()["domains"]["example.com"]["certs"]["cert-1"]
        self.assertEqual(
            cert["policy_violations"],
            [{"code": "certificates_not_allowed"}],
        )

    def test_policy_change_does_not_recheck_existing_certs(self):
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]
        self.run_ctwatch()

        self.write_policy(
            [{"domain": "example.com", "issuers": ["Other CA"]}]
        )
        self.run_ctwatch()
        self.assertEqual(self.mock.comments, [])

        self.mock.ctlogs["example.com"].append(make_cert("cert-2", "example.com"))
        self.run_ctwatch()

        self.assertEqual(len(self.mock.comments), 1)
        body = self.mock.comments[0]["body"]
        self.assertIn("cert-2", body)
        self.assertNotIn("cert-1", body)
        self.assertIn("issuer が許可されていません", body)

    def test_slack_policy_violation_message(self):
        self.write_policy(
            [{"domain": "example.com", "issuers": ["Other CA"]}]
        )
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]
        slack_env = {
            "CTWATCH_NOTIFIER": "slack-webhook",
            "CTWATCH_GITHUB_TOKEN": None,
            "CTWATCH_REPO": None,
        }
        self.run_ctwatch(**slack_env)

        self.mock.ctlogs["example.com"].append(make_cert("cert-2", "example.com"))
        self.run_ctwatch(**slack_env)

        self.assertEqual(len(self.mock.slack), 1)
        text = self.mock.slack[0]["text"]
        self.assertIn("新しい証明書を検出（ポリシー違反）", text)
        self.assertIn("ポリシー違反:", text)
        self.assertIn("issuer が許可されていません", text)

    def test_invalid_policy_is_rejected_before_fetch(self):
        (self.tmp / "policy.py").write_text(
            '{"version": 1, "domains": [{"domain": "example.com", "issuer": ["Test CA"]}]}',
            encoding="utf-8",
        )

        proc = self.run_ctwatch(expect=1)

        self.assertIn("ERROR: unknown key", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)
        self.assertEqual(self.mock.ctlogs_requests, [])
        self.assertFalse(Path(self.base_env["CTWATCH_STATE_FILE"]).exists())

    def test_missing_policy_file_is_rejected(self):
        (self.tmp / "policy.py").unlink()

        proc = self.run_ctwatch(expect=1)

        self.assertIn("ERROR: policy file not found", proc.stderr)
        self.assertEqual(self.mock.ctlogs_requests, [])

    def test_transient_empty_response_keeps_known_certs(self):
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]
        self.run_ctwatch()

        self.mock.ctlogs["example.com"] = []
        self.run_ctwatch()
        state = self.state_json()
        self.assertIn("cert-1", state["domains"]["example.com"]["certs"])

        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]
        self.run_ctwatch()
        self.assertEqual(self.mock.comments, [])

    def test_invalid_api_json_is_reported_as_error(self):
        self.mock.ctlogs_bad_json.add("example.com")

        proc = self.run_ctwatch(expect=1)

        self.assertIn("ERROR: invalid JSON response", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)
        self.assertEqual(len(self.mock.issues), 1)
        self.assertEqual(self.mock.issues[0]["title"], "[ctwatch] fetch errors")
        self.assertEqual(len(self.mock.comments), 1)
        self.assertIn("invalid JSON response", self.mock.comments[0]["body"])

    def test_github_artifacts_latest_is_found_across_pages(self):
        prev_state = {
            "domains": {
                "example.com": {
                    "checked_at": "2026-01-01T00:00:00Z",
                    "certs": {"cert-1": make_cert("cert-1", "example.com")},
                }
            }
        }
        latest_state = {
            "domains": {
                "example.com": {
                    "checked_at": "2026-03-01T00:00:00Z",
                    "certs": {
                        "cert-1": make_cert("cert-1", "example.com"),
                        "cert-2": make_cert("cert-2", "example.com"),
                    },
                }
            }
        }
        self.mock.add_artifact(prev_state, created_at="2026-01-01T00:00:00Z")
        for i in range(100):
            self.mock.add_artifact(
                {"domains": {}},
                expired=True,
                created_at=f"2026-01-02T00:00:{i:02d}Z",
            )
        self.mock.add_artifact(latest_state, created_at="2026-03-01T00:00:00Z")
        self.mock.ctlogs["example.com"] = [
            make_cert("cert-1", "example.com"),
            make_cert("cert-2", "example.com"),
        ]

        self.run_ctwatch(CTWATCH_STORAGE="github-artifacts")

        self.assertEqual(self.mock.comments, [])
        self.assertIn("cert-2", self.state_json()["domains"]["example.com"]["certs"])

    def test_corrupt_artifact_does_not_overwrite_state(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("certs.json", "{not json")
        self.mock.add_artifact(zip_bytes=buf.getvalue())
        state_file = Path(self.base_env["CTWATCH_STATE_FILE"])
        state_file.parent.mkdir(parents=True, exist_ok=True)
        original = '{"domains": {"keep.example": {"certs": {}}}}'
        state_file.write_text(original, encoding="utf-8")
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]

        proc = self.run_ctwatch(expect=1, CTWATCH_STORAGE="github-artifacts")

        self.assertIn("invalid certs.json", proc.stderr)
        self.assertEqual(state_file.read_text(encoding="utf-8"), original)
        self.assertEqual(self.mock.issues, [])

    def test_success_logs_are_silent_by_default(self):
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]

        proc = self.run_ctwatch()

        self.assertEqual(proc.stderr, "")

    def test_verbose_flag_shows_progress_logs(self):
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]

        proc = self.run_ctwatch(args=["-v"])

        self.assertIn("Checking example.com", proc.stderr)
        self.assertIn("State saved to", proc.stderr)

    def test_duplicate_domains_are_fetched_once(self):
        self.write_policy(["example.com", "EXAMPLE.COM."])
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]

        proc = self.run_ctwatch()

        self.assertIn("WARNING: duplicate domain", proc.stderr)
        self.assertEqual(self.mock.ctlogs_requests.count("example.com"), 1)

    def test_comment_escapes_untrusted_values(self):
        cert = make_cert("cert-1", "example.com")
        cert["issuer"] = "Bad <script>\n\n- https://evil.example\n@here"
        cert["matches"] = ["exa`mple.com", "<evil>"]
        cert["serial_hex"] = "ab`cd"
        cert["not_before"] = "2026-01-01T00:00:00Z\n@here"
        self.mock.ctlogs["example.com"] = [cert]

        self.run_ctwatch(CTWATCH_NOTIFY_BASELINE=None)

        body = self.mock.comments[0]["body"]
        self.assertIn(
            "issuer: `Bad <script> - https://evil.example @here`", body
        )
        self.assertNotIn("\n- https://evil.example", body)
        self.assertNotIn("\n@here", body)
        self.assertIn("``exa`mple.com, <evil>``", body)
        self.assertIn("``ab`cd``", body)

    def test_invalid_state_shape_is_reported_as_error(self):
        state_file = Path(self.base_env["CTWATCH_STATE_FILE"])
        state_file.parent.mkdir(parents=True, exist_ok=True)
        state_file.write_text(
            json.dumps({"domains": {"example.com": {"certs": ["cert-1"]}}}),
            encoding="utf-8",
        )
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]

        proc = self.run_ctwatch(expect=1)

        self.assertIn("ERROR: invalid certs for domain 'example.com'", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)
        self.assertEqual(self.mock.ctlogs_requests, [])

    def test_invalid_state_shape_artifact_is_rejected(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr(
                "certs.json",
                json.dumps({"domains": {"example.com": {"certs": ["cert-1"]}}}),
            )
        self.mock.add_artifact(zip_bytes=buf.getvalue())
        state_file = Path(self.base_env["CTWATCH_STATE_FILE"])
        state_file.parent.mkdir(parents=True, exist_ok=True)
        original = '{"domains": {}}'
        state_file.write_text(original, encoding="utf-8")
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]

        proc = self.run_ctwatch(expect=1, CTWATCH_STORAGE="github-artifacts")

        self.assertIn("invalid certs for domain 'example.com'", proc.stderr)
        self.assertEqual(state_file.read_text(encoding="utf-8"), original)

    def test_ctlogs_api_key_is_sent(self):
        self.mock.ctlogs["example.com"] = [make_cert("cert-1", "example.com")]

        self.run_ctwatch(CTWATCH_API_KEY="secret-key")

        self.assertEqual(self.mock.ctlogs_auth_headers, ["Bearer secret-key"])
        self.assertIn(
            "cert-1",
            self.state_json()["domains"]["example.com"]["certs"],
        )

    def test_invalid_api_rows_shape_is_reported_as_error(self):
        self.mock.ctlogs_bad_shape.add("example.com")

        proc = self.run_ctwatch(expect=1)

        self.assertIn("ERROR: invalid API response", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    def test_old_absent_cert_is_pruned(self):
        old_cert = make_cert("old", "example.com", not_before="2019-01-01T00:00:00Z")
        old_cert["not_after"] = "2019-06-01T00:00:00Z"
        recent_cert = make_cert("recent", "example.com")
        recent_cert["not_after"] = "2027-01-01T00:00:00Z"
        state_file = Path(self.base_env["CTWATCH_STATE_FILE"])
        state_file.parent.mkdir(parents=True, exist_ok=True)
        state_file.write_text(
            json.dumps(
                {
                    "domains": {
                        "example.com": {
                            "checked_at": "2026-01-01T00:00:00Z",
                            "certs": {"old": old_cert, "recent": recent_cert},
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        self.mock.ctlogs["example.com"] = []

        self.run_ctwatch()

        certs = self.state_json()["domains"]["example.com"]["certs"]
        self.assertNotIn("old", certs)
        self.assertIn("recent", certs)

    def test_certspotter_baseline_then_new_cert(self):
        self.mock.certspotter["example.com"] = [
            make_issuance("cs-1", "example.com", issuer="First CA")
        ]

        self.run_ctwatch(CTWATCH_FETCHER="certspotter")

        cert = self.state_json()["domains"]["example.com"]["certs"]["cs-1"]
        self.assertEqual(cert["match"], "example.com")
        self.assertEqual(cert["matches"], ["example.com"])
        self.assertEqual(cert["issuer"], "First CA")
        self.assertEqual(cert["key_algo"], "ECDSA P-256")
        self.assertEqual(cert["san_count"], 1)
        self.assertEqual(cert["url"], "")
        self.assertEqual(self.mock.issues, [])
        self.assertEqual(self.mock.certspotter_auth_headers, [None, None])

        self.mock.certspotter["example.com"].append(
            make_issuance(
                "cs-2",
                "example.com",
                dns_names=["example.com", "api.example.com"],
                issuer="Second CA",
                pubkey={"type": "rsa", "bit_length": 2048},
            )
        )

        self.run_ctwatch(CTWATCH_FETCHER="certspotter")

        self.assertEqual(len(self.mock.comments), 1)
        body = self.mock.comments[0]["body"]
        self.assertIn("cs-2", body)
        self.assertNotIn("ctlogs.dev/cert/", body)
        certs = self.state_json()["domains"]["example.com"]["certs"]
        self.assertEqual(certs["cs-2"]["key_algo"], "RSA 2048")
        self.assertEqual(certs["cs-2"]["san_count"], 2)

    def test_certspotter_pagination_and_api_key(self):
        self.mock.certspotter["example.com"] = [
            make_issuance("cs-1", "example.com"),
            make_issuance("cs-2", "example.com"),
        ]
        self.mock.certspotter_page_size = 1

        self.run_ctwatch(
            CTWATCH_FETCHER="certspotter",
            CTWATCH_CERTSPOTTER_API_KEY="secret-key",
        )

        certs = self.state_json()["domains"]["example.com"]["certs"]
        self.assertEqual(set(certs), {"cs-1", "cs-2"})
        self.assertEqual(
            self.mock.certspotter_auth_headers,
            ["Bearer secret-key"] * len(self.mock.certspotter_requests),
        )
        self.assertEqual(len(self.mock.certspotter_requests), 3)
        first = self.mock.certspotter_requests[0]
        self.assertEqual(first["domain"], ["example.com"])
        self.assertEqual(first["include_subdomains"], ["true"])
        self.assertEqual(first["match_wildcards"], ["true"])
        self.assertEqual(
            first["expand"],
            ["dns_names", "issuer", "pubkey", "serial_number"],
        )
        self.assertNotIn("after", first)
        self.assertEqual(self.mock.certspotter_requests[1]["after"], ["cs-1"])
        self.assertEqual(self.mock.certspotter_requests[2]["after"], ["cs-2"])

    def test_certspotter_max_pages_truncates(self):
        self.mock.certspotter["example.com"] = [
            make_issuance("cs-1", "example.com"),
            make_issuance("cs-2", "example.com"),
        ]
        self.mock.certspotter_page_size = 1

        proc = self.run_ctwatch(
            CTWATCH_FETCHER="certspotter",
            CTWATCH_MAX_PAGES="1",
        )

        self.assertIn(
            "WARNING: example.com has more than 1 pages; truncating",
            proc.stderr,
        )
        self.assertEqual(
            set(self.state_json()["domains"]["example.com"]["certs"]),
            {"cs-1"},
        )

    def test_certspotter_api_error_is_reported(self):
        self.mock.certspotter_fail.add("example.com")

        proc = self.run_ctwatch(expect=1, CTWATCH_FETCHER="certspotter")

        self.assertIn(
            "ERROR: API error HTTP 403: bad_credentials: invalid API key",
            proc.stderr,
        )
        self.assertNotIn("Traceback", proc.stderr)

    def test_old_cert_returned_by_api_is_kept(self):
        old_cert = make_cert("old", "example.com", not_before="2019-01-01T00:00:00Z")
        old_cert["not_after"] = "2019-06-01T00:00:00Z"
        state_file = Path(self.base_env["CTWATCH_STATE_FILE"])
        state_file.parent.mkdir(parents=True, exist_ok=True)
        state_file.write_text(
            json.dumps(
                {
                    "domains": {
                        "example.com": {
                            "checked_at": "2026-01-01T00:00:00Z",
                            "certs": {"old": old_cert},
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        self.mock.ctlogs["example.com"] = [old_cert]

        self.run_ctwatch()

        self.assertIn("old", self.state_json()["domains"]["example.com"]["certs"])
        self.assertEqual(self.mock.comments, [])


if __name__ == "__main__":
    unittest.main()
