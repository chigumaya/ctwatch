import io
import json
import zipfile

from .. import http
from ..common import atomic_write_bytes, log, validate_state
from ..errors import CtwatchError, HttpError
from ..github import GitHubClient

ARTIFACT_NAME = "ctwatch-state"
PER_PAGE = 100
MAX_PAGES = 100


def _list_artifacts(client):
    artifacts = []
    page = 1
    while True:
        resp = client.get(
            f"/repos/{client.repo}/actions/artifacts"
            f"?name={ARTIFACT_NAME}&per_page={PER_PAGE}&page={page}"
        )
        body = resp.json()
        if not isinstance(body, dict):
            raise CtwatchError("invalid artifact list response")
        batch = body.get("artifacts") or []
        if not isinstance(batch, list):
            raise CtwatchError("invalid artifact list response")
        artifacts.extend(batch)
        total = body.get("total_count")
        if len(batch) < PER_PAGE:
            break
        if isinstance(total, int) and len(artifacts) >= total:
            break
        if page >= MAX_PAGES:
            log(f"WARNING: artifact list exceeds {MAX_PAGES} pages; truncating")
            break
        page += 1
    return artifacts


def _latest_artifact(client):
    artifacts = _list_artifacts(client)
    active = [
        a
        for a in artifacts
        if isinstance(a, dict) and not a.get("expired") and a.get("name") == ARTIFACT_NAME
    ]
    if not active:
        return None
    active.sort(key=lambda a: a.get("created_at") or "")
    return active[-1]


def restore(config):
    client = GitHubClient(config)
    artifact = _latest_artifact(client)
    if artifact is None:
        log("No previous artifact found; starting baseline")
        return

    artifact_id = artifact.get("id")
    log(f"Restoring artifact {artifact_id}")
    path = f"/repos/{client.repo}/actions/artifacts/{artifact_id}/zip"
    try:
        resp = client.get(path, allow_redirects=False)
        data = resp.body
    except HttpError as e:
        if e.status not in (301, 302, 303, 307, 308):
            raise
        location = e.headers.get("location")
        if not location:
            raise
        data = http.request(
            "GET", location, max_retries=config.max_retries, log=log
        ).body

    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            member = None
            for name in zf.namelist():
                if name == "certs.json" or name.endswith("/certs.json"):
                    member = name
                    break
            if member is None:
                raise CtwatchError(f"artifact {artifact_id} does not contain certs.json")
            content = zf.read(member)
    except zipfile.BadZipFile as e:
        raise CtwatchError(f"invalid artifact zip {artifact_id}: {e}") from e

    try:
        state = json.loads(content.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise CtwatchError(f"artifact {artifact_id} contains invalid certs.json: {e}") from e
    validate_state(state, f"artifact {artifact_id}")

    atomic_write_bytes(config.state_file, content)


def save(config):
    """State is uploaded by the workflow's actions/upload-artifact step."""
