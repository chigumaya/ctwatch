import os
import re
import urllib.parse

from ..common import cert_url, log, utc_now, warn
from ..errors import CtwatchError, HttpError
from ..github import GitHubClient
from ..policy import format_violation

DOMAIN_MARKER_RE = re.compile(r"<!--\s*ctwatch-domain:\s*([^\s]+)\s*-->")
ERROR_MARKER = "<!-- ctwatch-fetch-errors -->"
ERROR_TITLE = "[ctwatch] fetch errors"
PER_PAGE = 100
MAX_PAGES = 10
_MD_ESCAPE_RE = re.compile(r"([\\`*_\[\]<>#|])")


def _quote(value):
    return urllib.parse.quote(value, safe="")


def _single_line(value):
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(value))


def _md(value):
    return _MD_ESCAPE_RE.sub(r"\\\1", _single_line(value))


def _code(value):
    text = _single_line(value)
    if not text:
        return "`?`"
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def _ensure_label(client, label):
    path = f"/repos/{client.repo}/labels/{_quote(label)}"
    try:
        client.get(path)
    except HttpError as e:
        if e.status != 404:
            raise
        client.request(
            "POST",
            f"/repos/{client.repo}/labels",
            json_body={
                "name": label,
                "color": "0E8A16",
                "description": "ctwatch certificate alerts",
            },
        )


def _load_issues(client, label):
    issues = []
    for page in range(1, MAX_PAGES + 1):
        path = (
            f"/repos/{client.repo}/issues?labels={_quote(label)}"
            f"&state=all&per_page={PER_PAGE}&page={page}"
        )
        batch = client.get(path).json()
        if not isinstance(batch, list):
            raise CtwatchError("invalid issue list response from GitHub API")
        if not batch:
            break
        issues.extend(batch)
        if len(batch) < PER_PAGE:
            break
    return issues


def _load_issue_index(client, label):
    issues = _load_issues(client, label)

    grouped = {}
    for issue in issues:
        if issue.get("pull_request"):
            continue
        m = DOMAIN_MARKER_RE.search(issue.get("body") or "")
        if m:
            grouped.setdefault(m.group(1), []).append(issue)

    duplicates = {
        domain: sorted(i["number"] for i in items)
        for domain, items in grouped.items()
        if len(items) > 1
    }
    if duplicates:
        lines = [
            "multiple ctwatch issues found for the same domain (using the lowest number):"
        ]
        for domain in sorted(duplicates):
            numbers = ", ".join(str(n) for n in duplicates[domain])
            lines.append(f"  {domain}: {numbers}")
        warn("\n".join(lines))

    index = {}
    for domain, items in grouped.items():
        best = min(items, key=lambda i: i["number"])
        index[domain] = {
            "number": best["number"],
            "state": (best.get("state") or "open").lower(),
        }
    return index


def _issue_body(domain, policy_file_name):
    return (
        f"<!-- ctwatch-domain: {domain} -->\n"
        f"# ctwatch: {domain}\n"
        "\n"
        "このissueは ctwatch による証明書監視の通知履歴です。"
        "新しい証明書が検出されたときだけ自動でコメントされます。\n"
        "\n"
        f"- 監視対象: `{domain}`（サブドメインを含む）\n"
        f"- 設定ファイル: {_code(policy_file_name)}\n"
    )


def _run_url():
    server = os.environ.get("GITHUB_SERVER_URL", "")
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    if server and repo and run_id:
        return f"{server}/{repo}/actions/runs/{run_id}"
    return ""


def _comment_body(domain, certs, run_url):
    has_violations = any(cert.get("policy_violations") for cert in certs)
    title = (
        "## 新しい証明書を検出（ポリシー違反）"
        if has_violations
        else "## 新しい証明書を検出"
    )
    lines = [
        f"{title} ({utc_now()})",
        "",
        f"ドメイン: `{domain}`",
        "",
    ]
    if run_url:
        lines.extend([f"実行: {run_url}", ""])
    for cert in certs:
        cert_id = cert.get("id") or "?"
        matches = cert.get("matches") or [cert.get("match") or ""]
        san = ", ".join(str(m) for m in matches)
        url = cert_url(cert)
        cert_heading = f"- [{_code(cert_id)}]({url})" if url else f"- {_code(cert_id)}"
        lines.extend(
            [
                cert_heading,
                f"  - SAN: {_code(san)}",
                f"  - issuer: {_code(cert.get('issuer') or 'unknown')}",
                f"  - serial: {_code(cert.get('serial_hex') or '?')}",
                f"  - 有効期間: {_code((cert.get('not_before') or '?') + ' -> ' + (cert.get('not_after') or '?'))}",
            ]
        )
        violations = cert.get("policy_violations")
        if violations is not None:
            if not violations:
                lines.append("  - ポリシー: 適合")
            else:
                lines.append("  - ポリシー違反:")
                lines.extend(
                    f"    - {_md(format_violation(violation))}"
                    for violation in violations
                )
    return "\n".join(lines) + "\n"


def _create_issue(client, domain, label, policy_file_name):
    resp = client.request(
        "POST",
        f"/repos/{client.repo}/issues",
        json_body={
            "title": f"[ctwatch] {domain}",
            "body": _issue_body(domain, policy_file_name),
            "labels": [label],
        },
    )
    body = resp.json()
    number = body.get("number") if isinstance(body, dict) else None
    if not number:
        raise CtwatchError(f"failed to create issue for {domain}")
    return number


def _error_issue_body():
    return (
        f"{ERROR_MARKER}\n"
        f"# {ERROR_TITLE}\n"
        "\n"
        "このissueは ctwatch が証明書取得の失敗と回復を通知する履歴です。\n"
    )


def _load_error_issue(client, label):
    issues = _load_issues(client, label)
    matches = [
        issue
        for issue in issues
        if not issue.get("pull_request")
        and ERROR_MARKER in (issue.get("body") or "")
    ]
    if not matches:
        return None
    if len(matches) > 1:
        numbers = ", ".join(
            str(issue["number"])
            for issue in sorted(matches, key=lambda issue: issue["number"])
        )
        warn(
            "multiple ctwatch error issues found (using the lowest number): "
            f"{numbers}"
        )
    best = min(matches, key=lambda issue: issue["number"])
    return {
        "number": best["number"],
        "state": (best.get("state") or "open").lower(),
    }


def _ensure_error_issue(client, config):
    label = config.issue_label
    entry = _load_error_issue(client, label)
    if entry is None:
        _ensure_label(client, label)
        resp = client.request(
            "POST",
            f"/repos/{client.repo}/issues",
            json_body={
                "title": ERROR_TITLE,
                "body": _error_issue_body(),
                "labels": [label],
            },
        )
        body = resp.json()
        number = body.get("number") if isinstance(body, dict) else None
        if not number:
            raise CtwatchError("failed to create fetch error issue")
        return number

    number = entry["number"]
    if entry["state"] == "closed":
        log(f"  reopening closed error issue #{number}")
        client.request(
            "PATCH",
            f"/repos/{client.repo}/issues/{number}",
            json_body={"state": "open"},
        )
    return number


def _failure_comment_body(domain, error, run_url):
    lines = [
        f"## 証明書の取得に失敗 ({utc_now()})",
        "",
        f"ドメイン: `{domain}`",
        f"エラー: {_code(error)}",
    ]
    if run_url:
        lines.extend(["", f"実行: {run_url}"])
    return "\n".join(lines) + "\n"


def _recovery_comment_body(domain, run_url):
    lines = [
        f"## 証明書の取得が回復 ({utc_now()})",
        "",
        f"ドメイン: `{domain}`",
    ]
    if run_url:
        lines.extend(["", f"実行: {run_url}"])
    return "\n".join(lines) + "\n"


def notify_domain(domain, new_certs, config):
    client = GitHubClient(config)
    label = config.issue_label
    index = _load_issue_index(client, label)

    entry = index.get(domain)
    if entry is None:
        _ensure_label(client, label)
        number = _create_issue(client, domain, label, config.policy_file.name)
    else:
        number = entry["number"]
        if entry["state"] == "closed":
            log(f"  reopening closed issue #{number}")
            client.request(
                "PATCH",
                f"/repos/{client.repo}/issues/{number}",
                json_body={"state": "open"},
            )

    client.request(
        "POST",
        f"/repos/{client.repo}/issues/{number}/comments",
        json_body={"body": _comment_body(domain, new_certs, _run_url())},
    )
    log(f"  notified issue #{number}")


def notify_failure(domain, error, config):
    client = GitHubClient(config)
    number = _ensure_error_issue(client, config)
    client.request(
        "POST",
        f"/repos/{client.repo}/issues/{number}/comments",
        json_body={"body": _failure_comment_body(domain, error, _run_url())},
    )
    log(f"  notified fetch failure on issue #{number}")


def notify_recovery(domain, config):
    client = GitHubClient(config)
    number = _ensure_error_issue(client, config)
    client.request(
        "POST",
        f"/repos/{client.repo}/issues/{number}/comments",
        json_body={"body": _recovery_comment_body(domain, _run_url())},
    )
    log(f"  notified fetch recovery on issue #{number}")
