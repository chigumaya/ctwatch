import json
import urllib.parse

from .. import http
from ..common import log
from ..errors import HttpError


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

    while True:
        page += 1
        url = base
        if cursor:
            url = f"{base}?after={urllib.parse.quote(cursor, safe='')}"

        try:
            resp = http.request("GET", url, max_retries=config.max_retries, log=log)
        except HttpError as e:
            detail = _error_detail(e.body)
            if detail:
                log(f"API error HTTP {e.status}: {detail} ({url})")
            raise

        body = resp.json()
        for row in body.get("rows") or []:
            cert_id = row.get("id")
            if not cert_id:
                continue
            certs[cert_id] = _build_cert(row)

        has_next = body.get("has_next") is True
        next_cursor = body.get("next_cursor") or ""
        if not has_next or not next_cursor:
            break
        if page >= config.max_pages:
            log(f"WARNING: {domain} has more than {config.max_pages} pages; truncating")
            break
        cursor = next_cursor

    return certs
