import http.client as http_client
import sys
import unittest
import urllib.error
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from ctwatchlib import http  # noqa: E402
from ctwatchlib.errors import HttpError  # noqa: E402
from mock_server import start_mock_server  # noqa: E402


class HttpRetryTest(unittest.TestCase):
    def setUp(self):
        self.server, self.mock = start_mock_server()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.url = f"{self.server.base_url}/ctlogs/v1/subdomains/example.com"

    def test_retries_429_with_retry_after(self):
        self.mock.rate_limit_once.add("example.com")

        with mock.patch("ctwatchlib.http.time.sleep") as sleep:
            resp = http.request("GET", self.url, max_retries=2, log=lambda _: None)

        self.assertEqual(resp.status, 200)
        sleep.assert_called_once_with(1)

    def test_gives_up_after_max_retries(self):
        self.mock.rate_limit_once.add("example.com")

        with mock.patch("ctwatchlib.http.time.sleep"):
            with self.assertRaises(HttpError) as cm:
                http.request("GET", self.url, max_retries=1, log=lambda _: None)

        self.assertEqual(cm.exception.status, 429)

    def test_retry_wait_caps_large_values(self):
        self.assertEqual(http._retry_wait(1, {"retry-after": "99999"}), http.MAX_RETRY_WAIT)

    def test_retry_wait_supports_http_date(self):
        now = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
        future = format_datetime(now + timedelta(seconds=30), usegmt=True)
        with mock.patch("ctwatchlib.http.datetime") as fake_datetime:
            fake_datetime.now.return_value = now
            wait = http._retry_wait(1, {"retry-after": future})
        self.assertEqual(wait, 30)

    def test_retries_network_error(self):
        class _FakeResponse:
            status = 200
            headers = {}

            def read(self):
                return b"ok"

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        class _FlakyOpener:
            def __init__(self):
                self.calls = 0

            def open(self, req, timeout=None):
                self.calls += 1
                if self.calls == 1:
                    raise ConnectionResetError("reset")
                return _FakeResponse()

        opener = _FlakyOpener()
        with mock.patch(
            "ctwatchlib.http.urllib.request.build_opener", return_value=opener
        ):
            with mock.patch("ctwatchlib.http.time.sleep") as sleep:
                resp = http.request(
                    "GET", self.url, max_retries=2, log=lambda _: None
                )

        self.assertEqual(resp.body, b"ok")
        self.assertEqual(opener.calls, 2)
        sleep.assert_called_once_with(5)

    def test_http_error_body_read_failure_becomes_http_error(self):
        class _BrokenFp:
            def read(self, *args):
                raise http_client.IncompleteRead(b"partial", 10)

            def close(self):
                pass

        err = urllib.error.HTTPError(
            self.url,
            500,
            "Internal Server Error",
            http_client.HTTPMessage(),
            _BrokenFp(),
        )

        class _FailingOpener:
            def open(self, req, timeout=None):
                raise err

        with mock.patch(
            "ctwatchlib.http.urllib.request.build_opener", return_value=_FailingOpener()
        ):
            with self.assertRaises(HttpError) as cm:
                http.request("GET", self.url, max_retries=1, log=lambda _: None)

        self.assertEqual(cm.exception.status, 500)
        self.assertEqual(cm.exception.body, b"")


if __name__ == "__main__":
    unittest.main()
