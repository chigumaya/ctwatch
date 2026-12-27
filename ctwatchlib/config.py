import os
from dataclasses import dataclass
from pathlib import Path

from .errors import ConfigError

DEFAULT_GITHUB_API_URL = "https://api.github.com"


def _env(env, name, default=""):
    value = env.get(name)
    return default if value is None else value


def _first(env, names, default=""):
    for name in names:
        value = env.get(name)
        if value:
            return value
    return default


def _env_int(env, name, default):
    raw = env.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError:
        raise ConfigError(f"{name} must be an integer: {raw!r}") from None


def _env_bool(env, name, default=False):
    raw = env.get(name)
    if raw is None or raw.strip() == "":
        return default
    value = raw.strip().lower()
    if value in ("1", "true", "yes", "on"):
        return True
    if value in ("0", "false", "no", "off"):
        return False
    raise ConfigError(f"{name} must be a boolean (true/false): {raw!r}")


@dataclass(frozen=True)
class Config:
    fetcher: str
    storage: str
    notifier: str
    policy_file: Path
    state_file: Path
    api_base: str
    api_key: str
    certspotter_api_base: str
    certspotter_api_key: str
    max_pages: int
    max_retries: int
    test_notify: bool
    test_notify_domain: str
    notify_baseline: bool
    repo: str
    issue_label: str
    slack_webhook_url: str
    github_token: str
    github_api_url: str
    feed_file: Path
    feed_max_entries: int

    @classmethod
    def from_env(cls, env=None):
        e = os.environ if env is None else env
        if e.get("CTWATCH_DOMAINS_FILE"):
            raise ConfigError(
                "CTWATCH_DOMAINS_FILE has been removed; use CTWATCH_POLICY_FILE"
            )

        max_pages = _env_int(e, "CTWATCH_MAX_PAGES", 10)
        max_retries = _env_int(e, "CTWATCH_MAX_RETRIES", 4)
        feed_max_entries = _env_int(e, "CTWATCH_FEED_MAX_ENTRIES", 100)
        if max_pages < 1:
            raise ConfigError("CTWATCH_MAX_PAGES must be >= 1")
        if max_retries < 1:
            raise ConfigError("CTWATCH_MAX_RETRIES must be >= 1")
        if feed_max_entries < 1:
            raise ConfigError("CTWATCH_FEED_MAX_ENTRIES must be >= 1")

        return cls(
            fetcher=_env(e, "CTWATCH_FETCHER", "") or "ctlogs-dev",
            storage=_env(e, "CTWATCH_STORAGE", "") or "localfile",
            notifier=_env(e, "CTWATCH_NOTIFIER", "") or "atom-feed",
            policy_file=Path(_env(e, "CTWATCH_POLICY_FILE", "") or "policy.py"),
            state_file=Path(_env(e, "CTWATCH_STATE_FILE", "") or "state/certs.json"),
            api_base=(_env(e, "CTWATCH_API_BASE", "") or "https://api.ctlogs.dev").rstrip("/"),
            api_key=_env(e, "CTWATCH_API_KEY", ""),
            certspotter_api_base=(
                _env(e, "CTWATCH_CERTSPOTTER_API_BASE", "") or "https://api.certspotter.com"
            ).rstrip("/"),
            certspotter_api_key=_env(e, "CTWATCH_CERTSPOTTER_API_KEY", ""),
            max_pages=max_pages,
            max_retries=max_retries,
            test_notify=_env_bool(e, "CTWATCH_TEST_NOTIFY", False),
            test_notify_domain=_env(e, "CTWATCH_TEST_NOTIFY_DOMAIN", "") or "ctwatch-notify-test.invalid",
            notify_baseline=_env_bool(e, "CTWATCH_NOTIFY_BASELINE", True),
            repo=_first(e, ("CTWATCH_REPO", "GITHUB_REPOSITORY")),
            issue_label=_env(e, "CTWATCH_ISSUE_LABEL", "") or "ctwatch",
            slack_webhook_url=_env(e, "CTWATCH_SLACK_WEBHOOK_URL"),
            github_token=_first(e, ("CTWATCH_GITHUB_TOKEN", "GH_TOKEN", "GITHUB_TOKEN")),
            github_api_url=_first(e, ("CTWATCH_GITHUB_API_URL", "GITHUB_API_URL"), DEFAULT_GITHUB_API_URL).rstrip("/"),
            feed_file=Path(_env(e, "CTWATCH_FEED_FILE", "") or "ctwatch.atom"),
            feed_max_entries=feed_max_entries,
        )
