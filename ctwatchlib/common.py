import json
import os
import re
import stat
import sys
import tempfile
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

from .errors import ConfigError, CtwatchError

_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?$")
_verbose = False


def set_verbose(enabled):
    global _verbose
    _verbose = bool(enabled)


def log(*args):
    """Informational log. Suppressed unless verbose mode is enabled."""
    if _verbose:
        print(*args, file=sys.stderr)


def warn(*args):
    print("WARNING:", *args, file=sys.stderr)


def error(*args):
    print("ERROR:", *args, file=sys.stderr)


def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def cert_url(cert):
    if "url" in cert:
        return str(cert.get("url") or "")
    cert_id = cert.get("id") or "?"
    return "https://ctlogs.dev/cert/" + urllib.parse.quote(str(cert_id), safe="")


def normalize_domain_line(line):
    rest = line.split("#", 1)[0]
    return rest.strip().lower().rstrip(".")


def validate_domain(domain, source="domain list"):
    valid = bool(domain) and len(domain) <= 253
    if valid:
        labels = domain.split(".")
        valid = all(len(label) <= 63 and _LABEL_RE.match(label) for label in labels)
    if not valid:
        raise ConfigError(f"invalid domain in {source}: {domain!r}")


def validate_state(state, source="state"):
    if not isinstance(state, dict) or not isinstance(state.get("domains"), dict):
        raise CtwatchError(f"invalid state: {source}")
    for domain, entry in state["domains"].items():
        if not isinstance(entry, dict):
            raise CtwatchError(f"invalid state for domain {domain!r}: {source}")
        fetch_error = entry.get("fetch_error")
        if fetch_error is not None:
            if (
                not isinstance(fetch_error, dict)
                or not isinstance(fetch_error.get("message"), str)
                or not isinstance(fetch_error.get("since"), str)
                or not isinstance(fetch_error.get("notified"), bool)
            ):
                raise CtwatchError(
                    f"invalid fetch_error for domain {domain!r}: {source}"
                )
        certs = entry.get("certs")
        if certs is None:
            continue
        if not isinstance(certs, dict):
            raise CtwatchError(f"invalid certs for domain {domain!r}: {source}")
        for cert_id, cert in certs.items():
            if not isinstance(cert, dict):
                raise CtwatchError(
                    f"invalid cert {cert_id!r} for domain {domain!r}: {source}"
                )


def _target_file_mode(path):
    try:
        return stat.S_IMODE(os.stat(path).st_mode)
    except FileNotFoundError:
        pass
    umask = os.umask(0)
    os.umask(umask)
    return 0o666 & ~umask


def atomic_write_bytes(path, data):
    path = Path(path)
    tmp_name = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        mode = _target_file_mode(path)
        fd, tmp_name = tempfile.mkstemp(
            prefix=path.name + ".", suffix=".tmp", dir=str(path.parent)
        )
        with os.fdopen(fd, "wb") as f:
            os.fchmod(f.fileno(), mode)
            f.write(data)
        os.replace(tmp_name, path)
        tmp_name = None
    except OSError as e:
        raise CtwatchError(f"failed to write {path}: {e}") from e
    finally:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def atomic_write_json(path, data):
    payload = (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    atomic_write_bytes(path, payload)
