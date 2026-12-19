import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from .errors import ConfigError

_DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$")


def log(*args):
    print(*args, file=sys.stderr)


def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_domain_line(line):
    rest = line.split("#", 1)[0]
    return "".join(rest.split()).lower().rstrip(".")


def validate_domain(domain, source="domain list"):
    if not domain or not _DOMAIN_RE.match(domain) or ".." in domain or len(domain) > 253:
        raise ConfigError(f"invalid domain in {source}: {domain!r}")


def atomic_write_bytes(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def atomic_write_json(path, data):
    payload = (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    atomic_write_bytes(path, payload)
