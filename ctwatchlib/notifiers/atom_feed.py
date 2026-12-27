import html
import xml.etree.ElementTree as ET

from ..common import atomic_write_bytes, cert_url, log, utc_now, warn
from ..policy import format_violation

ATOM_NS = "http://www.w3.org/2005/Atom"
FEED_ID = "urn:ctwatch:feed"
FEED_TITLE = "ctwatch certificate alerts"

ET.register_namespace("", ATOM_NS)


def _q(tag):
    return f"{{{ATOM_NS}}}{tag}"


def _escape(value):
    return html.escape(str(value))


def _summary_html(domain, cert):
    matches = cert.get("matches") or [cert.get("match") or ""]
    san = ", ".join(str(m) for m in matches)
    items = [
        ("SAN", _escape(san)),
        ("issuer", _escape(cert.get("issuer") or "unknown")),
        ("serial", f"<code>{_escape(cert.get('serial_hex') or '?')}</code>"),
        (
            "有効期間",
            f"{_escape(cert.get('not_before') or '?')} -> {_escape(cert.get('not_after') or '?')}",
        ),
    ]
    lines = [f"<p>ドメイン: <code>{_escape(domain)}</code></p>", "<ul>"]
    lines.extend(f"<li>{label}: {value}</li>" for label, value in items)
    lines.append("</ul>")
    violations = cert.get("policy_violations")
    if violations is not None:
        if not violations:
            lines.append("<p>ポリシー: 適合</p>")
        else:
            lines.append("<p>ポリシー違反:</p>")
            lines.append("<ul>")
            lines.extend(
                f"<li>{_escape(format_violation(violation))}</li>"
                for violation in violations
            )
            lines.append("</ul>")
    return "\n".join(lines)


def _new_entry(domain, cert, now):
    cert_id = str(cert.get("id") or "unknown")
    entry_id = f"urn:ctwatch:cert:{domain}:{cert_id}"
    entry = ET.Element(_q("entry"))
    ET.SubElement(entry, _q("id")).text = entry_id
    title = f"[ctwatch] {domain}: {cert_id}"
    if cert.get("policy_violations"):
        title += "（ポリシー違反）"
    ET.SubElement(entry, _q("title")).text = title
    ET.SubElement(entry, _q("updated")).text = now
    url = cert_url(cert)
    if url:
        ET.SubElement(
            entry,
            _q("link"),
            {
                "rel": "alternate",
                "type": "text/html",
                "href": url,
            },
        )
    ET.SubElement(entry, _q("summary"), {"type": "html"}).text = _summary_html(domain, cert)
    return entry, entry_id


def _new_feed(now):
    root = ET.Element(_q("feed"))
    ET.SubElement(root, _q("id")).text = FEED_ID
    ET.SubElement(root, _q("title")).text = FEED_TITLE
    ET.SubElement(root, _q("updated")).text = now
    author = ET.SubElement(root, _q("author"))
    ET.SubElement(author, _q("name")).text = "ctwatch"
    return ET.ElementTree(root)


def _load_feed(path):
    if not path.exists():
        return None
    try:
        tree = ET.parse(path)
    except (ET.ParseError, OSError) as e:
        warn(f"invalid existing feed {path}; starting a new feed: {e}")
        return None
    if tree.getroot().tag != _q("feed"):
        warn(f"invalid existing feed {path}; starting a new feed")
        return None
    return tree


def _entries(root):
    return [child for child in list(root) if child.tag == _q("entry")]


def _entry_ids(entries):
    ids = set()
    for entry in entries:
        value = entry.findtext(_q("id"))
        if value:
            ids.add(value)
    return ids


def _insert_entries(root, new_entries):
    children = list(root)
    index = len(children)
    for i, child in enumerate(children):
        if child.tag == _q("entry"):
            index = i
            break
    for offset, entry in enumerate(new_entries):
        root.insert(index + offset, entry)


def _write_feed(path, tree):
    ET.indent(tree, space="  ")
    data = ET.tostring(tree.getroot(), encoding="utf-8", xml_declaration=True) + b"\n"
    atomic_write_bytes(path, data)


def prepare(config):
    """Create an empty feed when missing so the URL exists from the first run."""
    path = config.feed_file
    if path.exists():
        return
    _write_feed(path, _new_feed(utc_now()))
    log(f"  created empty atom feed at {path}")


def _write_new_entries(config, tree, new_entries, now):
    root = tree.getroot()
    updated = root.find(_q("updated"))
    if updated is None:
        updated = ET.SubElement(root, _q("updated"))
    updated.text = now

    _insert_entries(root, new_entries)
    for old in _entries(root)[config.feed_max_entries:]:
        root.remove(old)

    _write_feed(config.feed_file, tree)


def _event_entry(entry_id, title, summary_html, now):
    entry = ET.Element(_q("entry"))
    ET.SubElement(entry, _q("id")).text = entry_id
    ET.SubElement(entry, _q("title")).text = title
    ET.SubElement(entry, _q("updated")).text = now
    ET.SubElement(entry, _q("summary"), {"type": "html"}).text = summary_html
    return entry


def notify_domain(domain, new_certs, config):
    path = config.feed_file
    now = utc_now()
    tree = _load_feed(path)
    if tree is None:
        tree = _new_feed(now)
    root = tree.getroot()

    existing = _entries(root)
    seen = _entry_ids(existing)
    new_entries = []
    for cert in new_certs:
        entry, entry_id = _new_entry(domain, cert, now)
        if entry_id in seen:
            continue
        seen.add(entry_id)
        new_entries.append(entry)

    if not new_entries:
        log(f"  atom feed already has these entries ({path})")
        return

    _write_new_entries(config, tree, new_entries, now)
    log(f"  wrote {len(new_entries)} atom entry(ies) to {path}")


def notify_failure(domain, error, config):
    path = config.feed_file
    now = utc_now()
    tree = _load_feed(path)
    if tree is None:
        tree = _new_feed(now)
    root = tree.getroot()

    entry_id = f"urn:ctwatch:fetch-error:{domain}:{now}"
    if entry_id in _entry_ids(_entries(root)):
        log(f"  atom feed already has this entry ({path})")
        return
    summary = (
        f"<p>ドメイン: <code>{_escape(domain)}</code></p>"
        f"<p>証明書の取得に失敗しました:</p><pre>{_escape(error)}</pre>"
    )
    entry = _event_entry(
        entry_id, f"[ctwatch] {domain}: 証明書取得エラー", summary, now
    )
    _write_new_entries(config, tree, [entry], now)
    log(f"  wrote fetch failure atom entry to {path}")


def notify_recovery(domain, config):
    path = config.feed_file
    now = utc_now()
    tree = _load_feed(path)
    if tree is None:
        tree = _new_feed(now)
    root = tree.getroot()

    entry_id = f"urn:ctwatch:fetch-recovery:{domain}:{now}"
    if entry_id in _entry_ids(_entries(root)):
        log(f"  atom feed already has this entry ({path})")
        return
    summary = (
        f"<p>ドメイン: <code>{_escape(domain)}</code></p>"
        "<p>証明書の取得が回復しました。</p>"
    )
    entry = _event_entry(
        entry_id, f"[ctwatch] {domain}: 証明書取得が回復", summary, now
    )
    _write_new_entries(config, tree, [entry], now)
    log(f"  wrote fetch recovery atom entry to {path}")
