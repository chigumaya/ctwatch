import http.client
import json
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Dict, NamedTuple

from .common import log as _info
from .errors import CtwatchError, HttpError

RETRYABLE_STATUS = {429, 500, 502, 503, 504}
MAX_RETRY_WAIT = 300


class Response(NamedTuple):
    status: int
    body: bytes
    headers: Dict[str, str]

    def json(self):
        try:
            return json.loads(self.body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as e:
            raise CtwatchError(f"invalid JSON response: {e}") from e


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _default_log(message):
    _info(message)


def _retry_wait(attempt, headers):
    retry_after = (headers.get("retry-after") or "").strip()
    if retry_after.isdigit():
        wait = int(retry_after)
        if wait > 0:
            return min(wait, MAX_RETRY_WAIT)
    elif retry_after:
        try:
            parsed = parsedate_to_datetime(retry_after)
        except (TypeError, ValueError):
            parsed = None
        if parsed is not None:
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            wait = int((parsed - datetime.now(timezone.utc)).total_seconds())
            if wait > 0:
                return min(wait, MAX_RETRY_WAIT)
    return min(attempt * 5, MAX_RETRY_WAIT)


def _lower_headers(headers):
    return {k.lower(): v for k, v in headers.items()}


def request(
    method,
    url,
    *,
    headers=None,
    json_body=None,
    max_retries=1,
    timeout=30,
    allow_redirects=True,
    log=_default_log,
):
    hdrs = {"User-Agent": "ctwatch"}
    if headers:
        hdrs.update(headers)
    body = None
    if json_body is not None:
        body = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")

    handlers = [] if allow_redirects else [_NoRedirect]
    opener = urllib.request.build_opener(*handlers)
    attempt = 1
    while True:
        req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
        try:
            with opener.open(req, timeout=timeout) as resp:
                return Response(resp.status, resp.read(), _lower_headers(resp.headers))
        except urllib.error.HTTPError as e:
            try:
                err_body = e.read()
            except (OSError, http.client.HTTPException):
                err_body = b""
            err_headers = _lower_headers(e.headers)
            if e.code in RETRYABLE_STATUS and attempt < max_retries:
                wait = _retry_wait(attempt, err_headers)
                log(f"HTTP {e.code} from API; retrying in {wait}s ({attempt}/{max_retries})")
                time.sleep(wait)
                attempt += 1
                continue
            raise HttpError(
                e.code,
                f"HTTP {e.code} for {method} {url}",
                body=err_body,
                headers=err_headers,
            ) from None
        except (urllib.error.URLError, OSError, http.client.HTTPException) as e:
            if attempt < max_retries:
                wait = attempt * 5
                log(f"API request error; retrying in {wait}s ({attempt}/{max_retries})")
                time.sleep(wait)
                attempt += 1
                continue
            reason = getattr(e, "reason", None) or str(e)
            raise CtwatchError(f"request error for {method} {url}: {reason}") from None
