from .. import http
from ..common import cert_url, log, utc_now
from ..errors import ConfigError, CtwatchError, HttpError
from ..policy import format_violation


def _escape(text):
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _policy_lines(cert):
    violations = cert.get("policy_violations")
    if violations is None:
        return []
    if not violations:
        return ["  ポリシー: 適合"]
    lines = ["  ポリシー違反:"]
    lines.extend(
        f"    - {_escape(format_violation(violation))}"
        for violation in violations
    )
    return lines


def format_message(domain, new_certs):
    has_violations = any(cert.get("policy_violations") for cert in new_certs)
    title = (
        "*[ctwatch] 新しい証明書を検出（ポリシー違反）*"
        if has_violations
        else "*[ctwatch] 新しい証明書を検出*"
    )
    lines = [
        title,
        f"ドメイン: `{_escape(domain)}`",
        f"検出時刻: {utc_now()}",
        "",
    ]
    for cert in new_certs:
        cert_id = cert.get("id") or "?"
        matches = cert.get("matches") or [cert.get("match") or ""]
        san = ", ".join(_escape(m) for m in matches)
        lines.extend(
            [
                f"• `{_escape(cert_id)}`",
                f"  SAN: {san}",
                f"  issuer: {_escape(cert.get('issuer') or 'unknown')}",
                f"  serial: `{_escape(cert.get('serial_hex') or '?')}`",
                f"  有効期間: {_escape(cert.get('not_before') or '?')}"
                f" -> {_escape(cert.get('not_after') or '?')}",
            ]
        )
        url = cert_url(cert)
        if url:
            lines.append(f"  {_escape(url)}")
        lines.extend(_policy_lines(cert))
    return "\n".join(lines)


def format_failure_message(domain, error):
    return "\n".join(
        [
            "*[ctwatch] 証明書の取得に失敗*",
            f"ドメイン: `{_escape(domain)}`",
            f"時刻: {utc_now()}",
            f"エラー: {_escape(error)}",
        ]
    )


def format_recovery_message(domain):
    return "\n".join(
        [
            "*[ctwatch] 証明書の取得が回復*",
            f"ドメイン: `{_escape(domain)}`",
            f"時刻: {utc_now()}",
        ]
    )


def _post_text(text, config):
    if not config.slack_webhook_url:
        raise ConfigError("CTWATCH_SLACK_WEBHOOK_URL is required for slack-webhook notifier")
    payload = {"text": text}
    try:
        http.request("POST", config.slack_webhook_url, json_body=payload, log=log)
    except HttpError as e:
        raise CtwatchError(f"failed to post Slack webhook: HTTP {e.status}") from None
    except CtwatchError:
        raise CtwatchError("failed to post Slack webhook: request error") from None


def notify_domain(domain, new_certs, config):
    _post_text(format_message(domain, new_certs), config)
    log(f"  notified slack webhook for {domain}")


def notify_failure(domain, error, config):
    _post_text(format_failure_message(domain, error), config)
    log(f"  notified slack webhook fetch failure for {domain}")


def notify_recovery(domain, config):
    _post_text(format_recovery_message(domain), config)
    log(f"  notified slack webhook recovery for {domain}")
