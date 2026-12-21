import subprocess

from . import http
from .errors import ConfigError


class GitHubClient:
    def __init__(self, config):
        self.config = config
        self._token = None

    @property
    def token(self):
        if self._token is None:
            token = self.config.github_token or self._gh_auth_token()
            if not token:
                raise ConfigError(
                    "GitHub token is required (set CTWATCH_GITHUB_TOKEN, GH_TOKEN or "
                    "GITHUB_TOKEN, or run `gh auth login`)"
                )
            self._token = token
        return self._token

    def _gh_auth_token(self):
        try:
            proc = subprocess.run(
                ["gh", "auth", "token"], capture_output=True, text=True, timeout=10
            )
        except (OSError, subprocess.TimeoutExpired):
            return ""
        if proc.returncode != 0:
            return ""
        return proc.stdout.strip()

    @property
    def repo(self):
        if not self.config.repo:
            raise ConfigError("CTWATCH_REPO (or GITHUB_REPOSITORY) is required")
        return self.config.repo

    def request(self, method, path, *, json_body=None, max_retries=1, allow_redirects=True):
        url = self.config.github_api_url + "/" + path.lstrip("/")
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        return http.request(
            method,
            url,
            headers=headers,
            json_body=json_body,
            max_retries=max_retries,
            allow_redirects=allow_redirects,
        )

    def get(self, path, *, allow_redirects=True):
        return self.request(
            "GET",
            path,
            max_retries=self.config.max_retries,
            allow_redirects=allow_redirects,
        )
