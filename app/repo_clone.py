"""
repo_clone.py - Clone an untrusted public GitHub repository within size and time limits
"""
import os
import re
import subprocess
import time
from pathlib import Path

MAX_CLONE_MB = int(os.getenv("VULNGRAPH_MAX_CLONE_MB", "200"))
CLONE_TIMEOUT_SEC = 120

_GITHUB_URL = re.compile(r"https://github\.com/([A-Za-z0-9][A-Za-z0-9-]{0,38})/([A-Za-z0-9._-]{1,100}?)(?:\.git)?/?")

def validate_repo_url(url: str) -> str:
    """Return a clean https://github.com/owner/repo URL, or raise ValueError."""
    match = _GITHUB_URL.fullmatch(url)
    if not match or match[2] in (".", ".."):
        raise ValueError("repo_url must look like https://github.com/owner/repo")
    return f"https://github.com/{match[1]}/{match[2]}"

def _size_mb(path: str) -> float:
    total = 0
    for root, _, files in os.walk(path):
        for name in files:
            try:
                total += os.lstat(os.path.join(root, name)).st_size
            except OSError:
                pass  # git renames temporary files while it works
    return total / 1024 / 1024

def clone_repo(url: str, dest: str) -> None:
    """Clone into the empty directory dest. Raises RuntimeError on failure or when over a limit."""
    log = Path(f"{dest}.log")
    cmd = [
        "git",
        "-c", "protocol.allow=never", "-c", "protocol.https.allow=always",
        # A symlink in the repository could otherwise point the scanners at files on this server
        "-c", "core.symlinks=false",
        "clone", "--depth", "1", "--single-branch", "--no-tags", "--", validate_repo_url(url), dest
    ]
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"}
    deadline = time.monotonic() + CLONE_TIMEOUT_SEC
    try:
        with open(log, "w", encoding="utf-8") as err:
            proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=err, env=env)
            try:
                while proc.poll() is None:
                    if time.monotonic() > deadline:
                        raise RuntimeError(f"Clone took longer than {CLONE_TIMEOUT_SEC} seconds")
                    if _size_mb(dest) > MAX_CLONE_MB:
                        raise RuntimeError(f"Repository is larger than {MAX_CLONE_MB} MB")
                    time.sleep(0.2)
            finally:
                if proc.poll() is None:
                    proc.kill()
                proc.wait()
        if proc.returncode != 0:
            raise RuntimeError(f"Clone failed: {log.read_text(encoding='utf-8', errors='replace').strip()[-300:]}")
        if _size_mb(dest) > MAX_CLONE_MB:
            raise RuntimeError(f"Repository is larger than {MAX_CLONE_MB} MB")
    finally:
        log.unlink(missing_ok=True)
