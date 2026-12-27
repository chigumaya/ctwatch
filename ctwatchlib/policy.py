import ast
from pathlib import Path

from .common import validate_domain, warn
from .errors import ConfigError, CtwatchError

POLICY_VERSION = 1
VIOLATION_CERTIFICATES_NOT_ALLOWED = "certificates_not_allowed"
VIOLATION_ISSUER_NOT_ALLOWED = "issuer_not_allowed"
VIOLATION_SAN_NOT_ALLOWED = "san_not_allowed"
VIOLATION_NO_DOMAIN_SAN = "no_domain_san"
_TOP_LEVEL_KEYS = {"version", "domains"}
_DOMAIN_KEYS = {"domain", "issuers", "sans", "allow_certificates"}


def _normalize_domain(value, source):
    if not isinstance(value, str):
        raise ConfigError(f"invalid domain in {source}: {value!r}")
    domain = value.strip().lower().rstrip(".")
    validate_domain(domain, source=source)
    return domain


def _normalize_san(value):
    if not isinstance(value, str):
        return None
    san = value.strip().lower().rstrip(".")
    if not san:
        return None
    name = san[2:] if san.startswith("*.") else san
    if "*" in name:
        return None
    try:
        validate_domain(name, source="SAN")
    except ConfigError:
        return None
    return san


def _is_within_domain(san, domain):
    return san == domain or san.endswith("." + domain)


def _parse_string_list(raw, key, source):
    if not isinstance(raw, list) or not raw:
        raise ConfigError(f"{key} must be a non-empty list in {source}")
    values = []
    seen = set()
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise ConfigError(f"invalid {key} entry in {source}: {item!r}")
        value = item.strip()
        if value in seen:
            continue
        seen.add(value)
        values.append(value)
    return tuple(values)


def _parse_sans(raw, domain, source):
    values = _parse_string_list(raw, "sans", source)
    normalized = []
    seen = set()
    for value in values:
        san = _normalize_san(value)
        if san is None:
            raise ConfigError(f"invalid SAN in {source}: {value!r}")
        if not _is_within_domain(san, domain):
            raise ConfigError(
                f"SAN {value!r} is outside monitored domain {domain!r} in {source}"
            )
        if san in seen:
            continue
        seen.add(san)
        normalized.append(san)
    return tuple(normalized)


def _validate_keys(mapping, allowed, source):
    non_string = [key for key in mapping if not isinstance(key, str)]
    if non_string:
        names = ", ".join(repr(key) for key in non_string)
        raise ConfigError(f"non-string key(s) in {source}: {names}")
    unknown = set(mapping) - allowed
    if unknown:
        names = ", ".join(sorted(unknown))
        raise ConfigError(f"unknown key(s) in {source}: {names}")


def _parse_domain_entry(raw, path, index):
    source = f"domain entry #{index} in {path}"
    if not isinstance(raw, dict):
        raise ConfigError(f"{source} must be a mapping")
    _validate_keys(raw, _DOMAIN_KEYS, source)
    if "domain" not in raw:
        raise ConfigError(f"missing domain in {source}")
    domain = _normalize_domain(raw["domain"], source)

    allow_certificates = raw.get("allow_certificates", True)
    if not isinstance(allow_certificates, bool):
        raise ConfigError(
            f"allow_certificates must be a boolean in {source}: {allow_certificates!r}"
        )

    issuers = None
    if "issuers" in raw:
        issuers = _parse_string_list(raw["issuers"], "issuers", source)
    sans = None
    if "sans" in raw:
        sans = _parse_sans(raw["sans"], domain, source)

    if not allow_certificates and (issuers is not None or sans is not None):
        raise ConfigError(
            f"allow_certificates=false cannot be combined with issuers/sans in {source}"
        )

    return {
        "domain": domain,
        "issuers": issuers,
        "sans": sans,
        "allow_certificates": allow_certificates,
    }


def load_policy(path):
    path = Path(path)
    if not path.exists():
        raise ConfigError(f"policy file not found: {path}")
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise CtwatchError(f"failed to read policy file: {path}: {e}") from e
    try:
        tree = ast.parse(text, filename=str(path), mode="eval")
        data = ast.literal_eval(tree)
    except (SyntaxError, ValueError, TypeError) as e:
        raise ConfigError(f"invalid policy file {path}: {e}") from None

    if not isinstance(data, dict):
        raise ConfigError(f"policy file {path} must contain a mapping")
    _validate_keys(data, _TOP_LEVEL_KEYS, f"policy file {path}")
    version = data.get("version")
    if type(version) is not int or version != POLICY_VERSION:
        raise ConfigError(
            f"policy file {path} has unsupported version: {version!r}"
        )
    raw_domains = data.get("domains")
    if not isinstance(raw_domains, list):
        raise ConfigError(f"domains must be a list in policy file {path}")
    if not raw_domains:
        raise ConfigError(f"domains must not be empty in policy file {path}")

    policies = []
    seen = set()
    for index, raw in enumerate(raw_domains, 1):
        policy = _parse_domain_entry(raw, path, index)
        if policy["domain"] in seen:
            warn(f"duplicate domain in {path}: {policy['domain']}")
            continue
        seen.add(policy["domain"])
        policies.append(policy)
    return policies


def is_configured(policy):
    return (
        not policy["allow_certificates"]
        or policy["issuers"] is not None
        or policy["sans"] is not None
    )


def evaluate_cert(policy, cert):
    violations = []
    if not policy["allow_certificates"]:
        violations.append({"code": VIOLATION_CERTIFICATES_NOT_ALLOWED})
        return violations

    if policy["issuers"] is not None:
        issuer = cert.get("issuer")
        if not isinstance(issuer, str) or issuer not in policy["issuers"]:
            violations.append({"code": VIOLATION_ISSUER_NOT_ALLOWED})

    if policy["sans"] is not None:
        raw_matches = cert.get("matches")
        if raw_matches is None:
            raw_matches = [cert.get("match")]
        if not isinstance(raw_matches, list):
            raw_matches = []
        relevant = []
        for raw in raw_matches:
            san = _normalize_san(raw)
            if (
                san is not None
                and _is_within_domain(san, policy["domain"])
                and san not in relevant
            ):
                relevant.append(san)
        if not relevant:
            violations.append({"code": VIOLATION_NO_DOMAIN_SAN})
        else:
            allowed = set(policy["sans"])
            for san in relevant:
                if san not in allowed:
                    violations.append(
                        {"code": VIOLATION_SAN_NOT_ALLOWED, "san": san}
                    )
    return violations


def format_violation(violation):
    if not isinstance(violation, dict):
        return str(violation)
    code = violation.get("code")
    if code == VIOLATION_CERTIFICATES_NOT_ALLOWED:
        return "証明書の発行は許可されていません"
    if code == VIOLATION_ISSUER_NOT_ALLOWED:
        return "issuer が許可されていません"
    if code == VIOLATION_SAN_NOT_ALLOWED:
        san = violation.get("san")
        if san:
            return f"SAN が許可されていません: {san}"
        return "SAN が許可されていません"
    if code == VIOLATION_NO_DOMAIN_SAN:
        return "監視対象ドメイン配下の SAN がありません"
    if not code:
        return f"不明な違反: {violation!r}"
    return f"不明な違反: {code}"


def annotate_certs(policy, certs):
    if not is_configured(policy):
        return certs
    annotated = []
    for cert in certs:
        item = dict(cert)
        item["policy_violations"] = evaluate_cert(policy, cert)
        annotated.append(item)
    return annotated
