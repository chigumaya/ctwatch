import sys
import unittest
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


if __name__ == "__main__":
    unittest.main()
