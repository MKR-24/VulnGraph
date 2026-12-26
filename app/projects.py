"""
projects.py - What VulnGraph can scan: its own folder, another local folder or a public GitHub repository

Every File, Vulnerability, Secret, Decision and Scanner node carries the id of its project, so
projects never share findings, explanations or decisions. A project is stored after its first
successful scan. Nodes from before projects existed have no id and belong to VulnGraph itself.
"""
import hashlib
import os
import re
import shutil
import stat
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Optional

from repo_clone import clone_repo, validate_repo_url

BASE_DIR = Path(__file__).parent.parent.resolve()
CLONES_DIR = BASE_DIR / "data" / "repos"
OWN_ID = "vulngraph"
OWN = {"id": OWN_ID, "name": "VulnGraph", "path": str(BASE_DIR), "url": None}

_scan_lock = threading.Lock()


def _make(name: str, path: Optional[str] = None, url: Optional[str] = None) -> dict:
    # GitHub ignores case in names, and so does Windows in paths
    address = url.lower() if url else os.path.normcase(path)
    return {"id": hashlib.sha256(address.encode()).hexdigest()[:16], "name": name, "path": path, "url": url}


def parse(text: str) -> dict:
    """The project for a folder path or a GitHub link. Raises ValueError with a message for the user."""
    # "Copy as path" on Windows adds quotes
    text = text.strip().strip("\"'").strip()
    if not text:
        raise ValueError("Enter a folder or a GitHub link.")
    if text.lower().startswith("github.com/"):
        text = f"https://{text}"
    if "://" in text:
        try:
            url = validate_repo_url(text)
        except ValueError:
            raise ValueError("Only public GitHub repositories work, with a link like https://github.com/owner/repo.") from None
        return _make(url.removeprefix("https://github.com/"), url=url)

    folder = Path(text).expanduser()
    if not folder.is_absolute():
        raise ValueError("Enter the full path of the folder, not a relative one.")
    folder = folder.resolve()
    if not folder.is_dir():
        raise ValueError(f"There is no folder {folder} on this computer.")
    if folder == BASE_DIR:
        return OWN
    if Path.home().resolve().is_relative_to(folder):
        raise ValueError("That folder holds your whole home directory. Choose the folder of one project.")
    if folder == Path(folder.anchor):
        raise ValueError("That is a whole drive. Choose the folder of one project.")
    return _make(folder.name, path=str(folder))


def root(project: dict) -> Path:
    """The folder with the project's code. File access has to stay inside it."""
    if project["url"]:
        if not re.fullmatch(r"[0-9a-f]{16}", project["id"]):
            raise ValueError("Invalid project id")
        return CLONES_DIR / project["id"]
    return Path(project["path"])


def _delete_folder(folder: Path):
    if not folder.exists():
        return
    # Git marks its files read-only, which stops Windows from deleting them
    for parent, _, files in os.walk(folder):
        for name in files:
            file = os.path.join(parent, name)
            if not os.path.islink(file):
                os.chmod(file, stat.S_IWRITE | stat.S_IREAD)
    shutil.rmtree(folder)


@contextmanager
def checkout(project: dict) -> Iterator[Path]:
    """
    The folder to scan. A repository is cloned again each time, and the new copy replaces
    the previous one only if the block succeeds, so stored findings always match the code.
    """
    if not _scan_lock.acquire(blocking=False):
        raise RuntimeError("Another scan is running. Try again when it has finished.")
    try:
        folder = root(project)
        if not project["url"]:
            if not folder.is_dir():
                raise RuntimeError(f"The folder {folder} no longer exists")
            yield folder
            return
        if not shutil.which("git"):
            raise RuntimeError("Git is not installed, and it is needed to download a repository")
        fresh = folder.with_name(f"{folder.name}-new")
        _delete_folder(fresh)
        fresh.mkdir(parents=True)
        try:
            clone_repo(project["url"], str(fresh))
            _delete_folder(fresh / ".git")
            yield fresh
            _delete_folder(folder)
            fresh.rename(folder)
        finally:
            _delete_folder(fresh)
    finally:
        _scan_lock.release()


# Storage in Neo4j

def adopt_old_nodes(tx):
    """Call before writing: a MERGE that names the project would duplicate nodes that have none."""
    tx.run("MATCH (n) WHERE (n:File OR n:Vulnerability OR n:Secret OR n:Decision OR n:Scanner) AND n.project IS NULL "
           "SET n.project = $own", own=OWN_ID).consume()


def save(tx, project: dict):
    if project["id"] != OWN_ID:
        tx.run("MERGE (p:Project {id: $id}) SET p.name = $name, p.path = $path, p.url = $url", **project).consume()


def load(session) -> list[dict]:
    """Every scanned project, the most recently scanned first."""
    found = [dict(r) for r in session.run("""
        MATCH (p:Project)
        OPTIONAL MATCH (s:Scanner {project: p.id})
        RETURN p.id AS id, p.name AS name, p.path AS path, p.url AS url, max(s.finished_at) AS scanned_at
    """)]
    own = session.run("""
        OPTIONAL MATCH (f:File) WHERE coalesce(f.project, $own) = $own WITH count(f) AS files
        OPTIONAL MATCH (s:Scanner) WHERE coalesce(s.project, $own) = $own
        RETURN files, max(s.finished_at) AS scanned_at
    """, own=OWN_ID).single()
    if own["files"]:
        found.append({**OWN, "scanned_at": own["scanned_at"]})
    return sorted(found, key=lambda p: p["scanned_at"] or "", reverse=True)


def remove(session, project: dict):
    """Delete a project's results, decisions and downloaded copy. A local folder itself is never touched."""
    if project["id"] == OWN_ID:
        raise ValueError("VulnGraph's own results can't be removed")
    session.run("MATCH (n) WHERE n.project = $id OR (n:Project AND n.id = $id) DETACH DELETE n", id=project["id"]).consume()
    if project["url"]:
        _delete_folder(root(project))
