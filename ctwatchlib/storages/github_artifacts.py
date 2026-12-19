import io
import zipfile

from .. import http
from ..common import log
from ..errors import CtwatchError, HttpError
from ..github import GitHubClient

ARTIFACT_NAME = "ctwatch-state"


def _latest_artifact(client):
    resp = client.request(
        "GET",
        f"/repos/{client.repo}/actions/artifacts?name={ARTIFACT_NAME}&per_page=100",
    )
    artifacts = resp.json().get("artifacts") or []
    active = [
        a for a in artifacts if not a.get("expired") and a.get("name") == ARTIFACT_NAME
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
        resp = client.request("GET", path, allow_redirects=False)
        data = resp.body
    except HttpError as e:
        if e.status not in (301, 302, 303, 307, 308):
            raise
        location = e.headers.get("location")
        if not location:
            raise
        data = http.request("GET", location, log=log).body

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

    config.state_file.parent.mkdir(parents=True, exist_ok=True)
    config.state_file.write_bytes(content)


def save(config):
    """State is uploaded by the workflow's actions/upload-artifact step."""
