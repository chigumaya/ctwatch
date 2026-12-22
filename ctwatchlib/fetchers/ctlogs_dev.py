import json
import urllib.parse

from .. import http
from ..common import error, log, warn
from ..errors import CtwatchError, HttpError


def _build_cert(row):
    matches = row.get("matches")
    if matches is None:
        matches = [row.get("match")]
    return {
        "id": row.get("id"),
        "match": row.get("match"),
        "matches": matches,
        "not_before": row.get("not_before"),
        "not_after": row.get("not_after"),
        "serial_hex": row.get("serial_hex"),
        "issuer": row.get("issuer"),
        "key_algo": row.get("key_algo"),
        "san_count": row.get("san_count"),
    }


def _error_detail(body):
    try:
        data = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return ""
    if isinstance(data, dict):
        return str(data.get("error") or "")
    return ""


def fetch_domain_certs(domain, config):
    encoded = urllib.parse.quote(domain, safe="")
    base = f"{config.api_base}/v1/subdomains/{encoded}"
    certs = {}
    cursor = ""
    page = 0
    headers = {}
    if config.api_key:
        headers["Authorization"] = f"Bearer {config.api_key}"

    while True:
        page += 1
        url = base
        if cursor:
            url = f"{base}?after={urllib.parse.quote(cursor, safe='')}"

        try:
            resp = http.request(
                "GET",
                url,
                headers=headers or None,
                max_retries=config.max_retries,
                log=log,
            )
        except HttpError as e:
            detail = _error_detail(e.body)
            if detail:
                error(f"API error HTTP {e.status}: {detail} ({url})")
            raise

        body = resp.json()
        if not isinstance(body, dict):
            raise CtwatchError(f"invalid API response for {domain}: expected a JSON object")
        rows = body.get("rows")
        if rows is None:
            rows = []
        if not isinstance(rows, list):
            raise CtwatchError(f"invalid API response for {domain}: rows must be a list")
        for row in rows:
            if not isinstance(row, dict):
                continue
            cert_id = row.get("id")
            if not cert_id:
                continue
            certs[cert_id] = _build_cert(row)

        has_next = body.get("has_next", False)
        if has_next is None:
            has_next = False
        if not isinstance(has_next, bool):
            raise CtwatchError(
                f"invalid API response for {domain}: has_next must be a boolean"
            )
        next_cursor = body.get("next_cursor") or ""
        if not isinstance(next_cursor, str):
            raise CtwatchError(
                f"invalid API response for {domain}: next_cursor must be a string"
            )
        if not has_next or not next_cursor:
            break
        if page >= config.max_pages:
            warn(f"{domain} has more than {config.max_pages} pages; truncating")
            break
        cursor = next_cursor

    return certs
