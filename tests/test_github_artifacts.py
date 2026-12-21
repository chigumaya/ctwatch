import io
import sys
import unittest
from contextlib import redirect_stderr
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ctwatchlib.storages import github_artifacts  # noqa: E402


class _Response:
    def __init__(self, body):
        self._body = body

    def json(self):
        return self._body


class _EndlessArtifactClient:
    repo = "owner/repo"

    def __init__(self):
        self.calls = 0

    def get(self, path, *, allow_redirects=True):
        self.calls += 1
        artifacts = [
            {
                "id": self.calls * 1000 + i,
                "name": "ctwatch-state",
                "expired": False,
                "created_at": "2026-01-01T00:00:00Z",
            }
            for i in range(github_artifacts.PER_PAGE)
        ]
        return _Response({"artifacts": artifacts})


class ListArtifactsTest(unittest.TestCase):
    def test_stops_at_page_limit(self):
        client = _EndlessArtifactClient()
        err = io.StringIO()

        with redirect_stderr(err):
            artifacts = github_artifacts._list_artifacts(client)

        self.assertEqual(client.calls, github_artifacts.MAX_PAGES)
        self.assertEqual(
            len(artifacts), github_artifacts.PER_PAGE * github_artifacts.MAX_PAGES
        )
        self.assertIn("WARNING", err.getvalue())


if __name__ == "__main__":
    unittest.main()
