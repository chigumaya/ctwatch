import json
import urllib.parse

from .. import http
from ..common import error, log, warn
from ..errors import CtwatchError, HttpError


def _key_algo(pubkey):
    if not isinstance(pubkey, dict):
        return ""
    key_type = pubkey.get("type")
    if key_type == "rsa":
        bits = pubkey.get("bit_length")
        return f"RSA {bits}" if bits else "RSA"
    if key_type == "ecdsa":
        curve = pubkey.get("curve")
        return f"ECDSA {curve}" if curve else "ECDSA"
    if key_type:
        return str(key_type).upper()
    return ""


def _build_cert(issuance, domain):
    matches = issuance.get("dns_names")
    if not isinstance(matches, list):
        matches = []
    matches = [str(m) for m in matches]
    issuer = issuance.get("issuer")
    issuer_name = ""
    if isinstance(issuer, dict):
        issuer_name = issuer.get("friendly_name") or issuer.get("name") or ""
    return {
        "id": str(issuance.get("id")),
        "match": domain,
        "matches": matches,
        "not_before": issuance.get("not_before"),
        "not_after": issuance.get("not_after"),
        "serial_hex": issuance.get("serial_number"),
        "issuer": issuer_name,
        "key_algo": _key_algo(issuance.get("pubkey")),
        "san_count": len(matches),
        "url": "",
    }


def _error_detail(body):
    try:
        data = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return ""
    if isinstance(data, dict):
        code = data.get("code")
        message = data.get("message")
        detail = ": ".join(str(x) for x in (code, message) if x)
        return detail
    return ""


def fetch_domain_certs(domain, config):
    base = f"{config.certspotter_api_base}/v1/issuances"
    certs = {}
    after = ""
    page = 0
    headers = {}
    if config.certspotter_api_key:
        headers["Authorization"] = f"Bearer {config.certspotter_api_key}"

    while True:
        page += 1
        params = [
            ("domain", domain),
            ("include_subdomains", "true"),
            ("match_wildcards", "true"),
            ("expand", "dns_names"),
            ("expand", "issuer"),
            ("expand", "pubkey"),
            ("expand", "serial_number"),
        ]
        if after:
            params.append(("after", after))
        url = f"{base}?{urllib.parse.urlencode(params)}"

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
                error(f"API error HTTP {e.status}: {detail} ({base})")
            raise

        body = resp.json()
        if not isinstance(body, list):
            raise CtwatchError(f"invalid API response for {domain}: expected a JSON array")
        if not body:
            break

        last_id = None
        for row in body:
            if not isinstance(row, dict):
                continue
            cert_id = row.get("id")
            if not cert_id:
                continue
            cert_id = str(cert_id)
            certs[cert_id] = _build_cert(row, domain)
            last_id = cert_id
        if last_id is None:
            raise CtwatchError(f"invalid API response for {domain}: issuance has no id")

        if page >= config.max_pages:
            warn(f"{domain} has more than {config.max_pages} pages; truncating")
            break
        after = last_id

    return certs
