import json
from datetime import datetime, timedelta, timezone

from . import plugins
from .common import (
    atomic_write_json,
    log,
    normalize_domain_line,
    utc_now,
    validate_domain,
    validate_state,
    warn,
)
from .errors import ConfigError, CtwatchError

CERT_RETENTION_DAYS = 90

FETCHER_FUNCTIONS = ["fetch_domain_certs"]
STORAGE_FUNCTIONS = ["restore", "save"]
NOTIFIER_FUNCTIONS = ["notify_domain"]


def _read_domains(path):
    if not path.exists():
        raise ConfigError(f"domains file not found: {path}")
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise CtwatchError(f"failed to read domains file: {path}: {e}") from e
    domains = []
    seen = set()
    for raw in text.splitlines():
        domain = normalize_domain_line(raw)
        if not domain:
            continue
        validate_domain(domain, source=str(path))
        if domain in seen:
            warn(f"duplicate domain in {path}: {domain}")
            continue
        seen.add(domain)
        domains.append(domain)
    return domains


def _load_state(path):
    if not path.exists():
        return {"domains": {}}
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise CtwatchError(f"invalid state file: {path}: {e}") from e
    validate_state(state, str(path))
    return state


def _new_certificates(prev_certs, current_certs):
    seen = set(prev_certs or {})
    new = [cert for cert_id, cert in current_certs.items() if cert_id not in seen]
    new.sort(key=lambda c: c.get("not_before") or "", reverse=True)
    return new


def _parse_utc(value):
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc
        )
    except (TypeError, ValueError):
        return None


def _is_old_cert(cert, now):
    not_after = _parse_utc(cert.get("not_after"))
    if not_after is None:
        return False
    return not_after < now - timedelta(days=CERT_RETENTION_DAYS)


def _merge_certs(prev_certs, current_certs, now):
    """Keep previously known certs so an incomplete API response cannot re-notify them.

    Certs that the API no longer returns are pruned once they have been expired
    for CERT_RETENTION_DAYS.
    """
    if prev_certs is not None and not isinstance(prev_certs, dict):
        raise CtwatchError("invalid state: certs must be a mapping")
    merged = {
        cert_id: cert
        for cert_id, cert in (prev_certs or {}).items()
        if cert_id in current_certs or not _is_old_cert(cert, now)
    }
    merged.update(current_certs)
    return merged


def _persist(config, state, storage):
    atomic_write_json(config.state_file, state)
    storage.save(config)


def _test_notify(config, notifier):
    domain = config.test_notify_domain
    validate_domain(domain, source="CTWATCH_TEST_NOTIFY_DOMAIN")
    cert_id = "test-notify-" + utc_now().replace("-", "").replace(":", "")
    cert = {
        "id": cert_id,
        "match": domain,
        "matches": [domain],
        "not_before": "2026-01-01T00:00:00Z",
        "not_after": "2027-01-01T00:00:00Z",
        "serial_hex": "test",
        "issuer": "ctwatch test notification",
        "key_algo": "test",
        "san_count": 1,
    }
    log(f"Test notification for {domain} (state is not modified)")
    notifier.notify_domain(domain, [cert], config)
    log("Test notification completed")


def run(config):
    notifier = plugins.load_plugin("notifiers", config.notifier, NOTIFIER_FUNCTIONS)

    if config.test_notify:
        _test_notify(config, notifier)
        return

    fetcher = plugins.load_plugin("fetchers", config.fetcher, FETCHER_FUNCTIONS)
    storage = plugins.load_plugin("storages", config.storage, STORAGE_FUNCTIONS)

    domains = _read_domains(config.domains_file)
    storage.restore(config)
    state = _load_state(config.state_file)

    prepare = getattr(notifier, "prepare", None)
    if prepare:
        prepare(config)

    for domain in domains:
        log(f"Checking {domain}")
        try:
            certs = fetcher.fetch_domain_certs(domain, config)
        except CtwatchError:
            _persist(config, state, storage)
            raise

        entry = state["domains"].get(domain)
        if entry is not None:
            new_certs = _new_certificates(entry.get("certs"), certs)
            log(f"  {len(new_certs)} new certificate(s)")
            if new_certs:
                try:
                    notifier.notify_domain(domain, new_certs, config)
                except CtwatchError:
                    _persist(config, state, storage)
                    raise
        else:
            baseline_certs = _new_certificates(None, certs) if config.notify_baseline else []
            if baseline_certs:
                log(
                    f"  no previous state; notifying {len(baseline_certs)} baseline certificate(s)"
                )
                try:
                    notifier.notify_domain(domain, baseline_certs, config)
                except CtwatchError:
                    _persist(config, state, storage)
                    raise
            else:
                log("  no previous state; recording baseline")

        prev_certs = entry.get("certs") if entry is not None else None
        now = datetime.now(timezone.utc)
        state["domains"][domain] = {
            "checked_at": utc_now(),
            "certs": _merge_certs(prev_certs, certs, now),
        }
        _persist(config, state, storage)

    _persist(config, state, storage)
    log(f"State saved to {config.state_file}")
