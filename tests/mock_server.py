"""HTTP mock for ctlogs.dev, Cert Spotter API, GitHub API and Slack webhook used by tests."""

import io
import json
import re
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse


def make_cert(cert_id, domain, not_before="2026-01-01T00:00:00Z", matches=None):
    if matches is None:
        matches = [domain]
    return {
        "id": cert_id,
        "match": domain,
        "matches": matches,
        "not_before": not_before,
        "not_after": "2027-01-01T00:00:00Z",
        "serial_hex": cert_id[-6:],
        "issuer": "Test CA",
        "key_algo": "ECDSA P-256",
        "san_count": len(matches),
    }


_UNSET = object()


def make_issuance(
    issuance_id,
    domain,
    dns_names=None,
    not_before="2026-01-01T00:00:00Z",
    not_after="2027-01-01T00:00:00Z",
    issuer="Test CA",
    pubkey=None,
    serial_number=None,
):
    if dns_names is None:
        dns_names = [domain]
    if pubkey is None:
        pubkey = {"type": "ecdsa", "curve": "P-256"}
    return {
        "id": issuance_id,
        "dns_names": dns_names,
        "issuer": {"friendly_name": issuer, "name": issuer},
        "pubkey": pubkey,
        "serial_number": serial_number or issuance_id[-6:],
        "not_before": not_before,
        "not_after": not_after,
        "ca": False,
        "server_auth": True,
        "revoked": False,
    }


def make_state_zip(state_json):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("certs.json", json.dumps(state_json))
    return buf.getvalue()


class MockState:
    def __init__(self):
        self.ctlogs = {}
        self.paged = {}
        self.ctlogs_fail = set()
        self.ctlogs_bad_json = set()
        self.ctlogs_requests = []
        self.ctlogs_auth_headers = []
        self.labels = []
        self.issues = []
        self.comments = []
        self.comments_fail_after = None
        self.slack = []
        self.artifacts = []
        self.artifact_redirect = False
        self.redirect_auth_headers = []
        self.rate_limit_once = set()
        self.slack_status = 200
        self.next_issue_number = 1
        self.next_artifact_id = 1000
        self.ctlogs_bad_shape = set()
        self.certspotter = {}
        self.certspotter_page_size = 100
        self.certspotter_auth_headers = []
        self.certspotter_requests = []
        self.certspotter_fail = set()

    def add_issue(self, domain, number=None, state="OPEN", labels=None):
        if number is None:
            number = self.next_issue_number
        issue = {
            "number": number,
            "state": state,
            "body": f"<!-- ctwatch-domain: {domain} -->\n# ctwatch: {domain}\n",
            "title": f"[ctwatch] {domain}",
            "labels": list(["ctwatch"] if labels is None else labels),
        }
        self.issues.append(issue)
        self.next_issue_number = max(self.next_issue_number, number + 1)
        return issue

    def add_artifact(
        self,
        state_json=_UNSET,
        name="ctwatch-state",
        expired=False,
        created_at="2026-01-01T00:00:00Z",
        zip_bytes=None,
    ):
        if zip_bytes is None:
            if state_json is _UNSET:
                raise ValueError("state_json or zip_bytes is required")
            zip_bytes = make_state_zip(state_json)
        artifact = {
            "id": self.next_artifact_id,
            "name": name,
            "expired": expired,
            "created_at": created_at,
            "zip": zip_bytes,
        }
        self.next_artifact_id += 1
        self.artifacts.append(artifact)
        return artifact


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    @property
    def mock(self):
        return self.server.mock_state

    def _send(self, status, body, content_type="application/json", headers=None):
        self.send_response(status)
        if content_type:
            self.send_header("Content-Type", content_type)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _send_json(self, status, data):
        self._send(status, json.dumps(data).encode("utf-8"))

    def _read_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        if not length:
            return {}
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        if path.startswith("/ctlogs/v1/subdomains/"):
            self._ctlogs_get(path, query)
        elif path.startswith("/certspotter/"):
            self._certspotter_get(path[len("/certspotter"):], query)
        elif path.startswith("/github/"):
            self._github_get(path[len("/github"):], query)
        else:
            self._send_json(404, {"error": "not found"})

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        body = self._read_json()

        if path == "/slack":
            if self.mock.slack_status != 200:
                self._send_json(self.mock.slack_status, {"ok": False})
                return
            self.mock.slack.append(body)
            self._send(200, b"ok", content_type="text/plain")
        elif path.startswith("/github/"):
            self._github_post(path[len("/github"):], body)
        else:
            self._send_json(404, {"message": "Not Found"})

    def do_PATCH(self):
        parsed = urlparse(self.path)
        body = self._read_json()
        path = parsed.path

        if path.startswith("/github/"):
            match = re.match(
                r"^/repos/[^/]+/[^/]+/issues/(\d+)$", path[len("/github"):]
            )
            if match:
                number = int(match.group(1))
                for issue in self.mock.issues:
                    if issue["number"] == number:
                        issue["state"] = str(body.get("state", issue["state"])).upper()
                        self._send_json(200, {"number": number, "state": issue["state"]})
                        return
        self._send_json(404, {"message": "Not Found"})

    def _ctlogs_get(self, path, query):
        domain = unquote(path[len("/ctlogs/v1/subdomains/"):])
        self.mock.ctlogs_requests.append(domain)
        self.mock.ctlogs_auth_headers.append(self.headers.get("Authorization"))
        if domain in self.mock.ctlogs_bad_json:
            self._send(200, b"<html>oops</html>", content_type="text/html")
            return
        if domain in self.mock.ctlogs_bad_shape:
            self._send_json(200, {"rows": {}})
            return
        if domain in self.mock.rate_limit_once:
            self.mock.rate_limit_once.remove(domain)
            self._send(429, b'{"error": "rate limited"}', headers={"Retry-After": "1"})
            return
        if domain in self.mock.ctlogs_fail:
            self._send_json(500, {"error": "mock failure"})
            return

        if domain in self.mock.paged:
            after = query.get("after", [""])[0]
            page = self.mock.paged[domain].get(after)
            if page is None:
                self._send_json(404, {"error": "unknown cursor"})
                return
            body = {
                "rows": page["rows"],
                "has_next": page.get("has_next", False),
                "next_cursor": page.get("next_cursor", ""),
            }
        else:
            body = {
                "rows": self.mock.ctlogs.get(domain, []),
                "has_next": False,
                "next_cursor": "",
            }
        self._send_json(200, body)

    def _certspotter_get(self, rest, query):
        if rest != "/v1/issuances":
            self._send_json(404, {"code": "not_found", "message": "not found"})
            return
        self.mock.certspotter_auth_headers.append(self.headers.get("Authorization"))
        self.mock.certspotter_requests.append(query)
        domain = query.get("domain", [""])[0]
        if domain in self.mock.certspotter_fail:
            self._send_json(
                403, {"code": "bad_credentials", "message": "invalid API key"}
            )
            return
        rows = self.mock.certspotter.get(domain, [])
        after = query.get("after", [""])[0]
        start = 0
        if after:
            for i, row in enumerate(rows):
                if str(row.get("id")) == after:
                    start = i + 1
                    break
            else:
                self._send_json(
                    400, {"code": "bad_query", "message": f"unknown after: {after}"}
                )
                return
        page = rows[start:start + self.mock.certspotter_page_size]
        self._send_json(200, page)

    def _artifact_zip(self, artifact_id, allow_redirect):
        for artifact in self.mock.artifacts:
            if artifact["id"] != artifact_id:
                continue
            if allow_redirect and self.mock.artifact_redirect:
                location = (
                    f"{self.server.base_url}/github/redirected-artifact/{artifact_id}"
                )
                self._send(302, b"", content_type=None, headers={"Location": location})
                return
            self._send(200, artifact["zip"], content_type="application/zip")
            return
        self._send_json(404, {"message": "Not Found"})

    def _github_get(self, rest, query):
        match = re.match(r"^/repos/[^/]+/[^/]+/actions/artifacts/(\d+)/zip$", rest)
        if match:
            self._artifact_zip(int(match.group(1)), allow_redirect=True)
            return

        match = re.match(r"^/redirected-artifact/(\d+)$", rest)
        if match:
            self.mock.redirect_auth_headers.append(self.headers.get("Authorization"))
            self._artifact_zip(int(match.group(1)), allow_redirect=False)
            return

        match = re.match(r"^/repos/[^/]+/[^/]+/actions/artifacts$", rest)
        if match:
            name = query.get("name", [None])[0]
            per_page = int(query.get("per_page", ["30"])[0])
            page = int(query.get("page", ["1"])[0])
            artifacts = [
                {
                    "id": a["id"],
                    "name": a["name"],
                    "expired": a["expired"],
                    "created_at": a["created_at"],
                }
                for a in self.mock.artifacts
                if name is None or a["name"] == name
            ]
            start = (page - 1) * per_page
            self._send_json(
                200,
                {
                    "total_count": len(artifacts),
                    "artifacts": artifacts[start:start + per_page],
                },
            )
            return

        match = re.match(r"^/repos/[^/]+/[^/]+/labels/(.+)$", rest)
        if match:
            label = unquote(match.group(1))
            if label in self.mock.labels:
                self._send_json(200, {"name": label})
            else:
                self._send_json(404, {"message": "Not Found"})
            return

        match = re.match(r"^/repos/[^/]+/[^/]+/issues$", rest)
        if match:
            self._list_issues(query)
            return

        self._send_json(404, {"message": "Not Found"})

    def _list_issues(self, query):
        labels = [x for x in query.get("labels", [""])[0].split(",") if x]
        state_filter = query.get("state", ["open"])[0]
        per_page = int(query.get("per_page", ["30"])[0])
        page = int(query.get("page", ["1"])[0])

        items = []
        for issue in sorted(self.mock.issues, key=lambda i: i["number"]):
            if labels and not all(label in issue["labels"] for label in labels):
                continue
            if state_filter != "all" and issue["state"].lower() != state_filter.lower():
                continue
            items.append(
                {
                    "number": issue["number"],
                    "state": issue["state"],
                    "body": issue["body"],
                    "title": issue["title"],
                    "labels": [{"name": label} for label in issue["labels"]],
                }
            )

        start = (page - 1) * per_page
        self._send_json(200, items[start:start + per_page])

    def _github_post(self, rest, body):
        match = re.match(r"^/repos/[^/]+/[^/]+/labels$", rest)
        if match:
            name = body.get("name")
            if name and name not in self.mock.labels:
                self.mock.labels.append(name)
            self._send_json(201, {"name": name})
            return

        match = re.match(r"^/repos/[^/]+/[^/]+/issues$", rest)
        if match:
            number = self.mock.next_issue_number
            self.mock.next_issue_number += 1
            self.mock.issues.append(
                {
                    "number": number,
                    "state": "OPEN",
                    "body": body.get("body", ""),
                    "title": body.get("title", ""),
                    "labels": list(body.get("labels") or []),
                }
            )
            self._send_json(201, {"number": number, "state": "OPEN"})
            return

        match = re.match(r"^/repos/[^/]+/[^/]+/issues/(\d+)/comments$", rest)
        if match:
            fail_after = self.mock.comments_fail_after
            if fail_after is not None and len(self.mock.comments) >= fail_after:
                self._send_json(500, {"message": "mock comment failure"})
                return
            number = int(match.group(1))
            self.mock.comments.append({"issue": number, "body": body.get("body", "")})
            self._send_json(201, {"id": len(self.mock.comments)})
            return

        self._send_json(404, {"message": "Not Found"})


def start_mock_server(state=None):
    state = state or MockState()
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    server.mock_state = state
    server.base_url = f"http://127.0.0.1:{server.server_address[1]}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, state
