import json
import sys
import time
import urllib.error
import urllib.request
from typing import Dict, NamedTuple

from .errors import CtwatchError, HttpError

RETRYABLE_STATUS = {429, 500, 502, 503, 504}


class Response(NamedTuple):
    status: int
    body: bytes
    headers: Dict[str, str]

    def json(self):
        return json.loads(self.body.decode("utf-8"))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _default_log(message):
    print(message, file=sys.stderr)


def _retry_wait(attempt, headers):
    retry_after = (headers.get("retry-after") or "").strip()
    if retry_after.isdigit() and int(retry_after) > 0:
        return int(retry_after)
    return attempt * 5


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
            err_body = e.read()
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
        except urllib.error.URLError as e:
            if attempt < max_retries:
                wait = attempt * 5
                log(f"API request error; retrying in {wait}s ({attempt}/{max_retries})")
                time.sleep(wait)
                attempt += 1
                continue
            raise CtwatchError(f"request error for {method} {url}: {e.reason}") from None
