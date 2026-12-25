"""
access.py - Who may do what on the API

Full access means live data and actions (scan, explain, patch, SBOM). It is granted to:
- requests with the right X-API-Key header, when VULNGRAPH_API_KEY is set
- requests made from the same machine, when no key is set
Everyone else gets the read-only sample data. A public deployment without a key is
therefore locked, not open.
"""
import hmac
import os
import threading
import time
from collections import deque
from typing import Optional
from urllib.parse import urlsplit

from dotenv import load_dotenv
from fastapi import HTTPException, Request, Security
from fastapi.security import APIKeyHeader

load_dotenv()

API_KEY = os.getenv("VULNGRAPH_API_KEY", "").strip()
ALLOWED_ORIGINS = [o.strip().rstrip("/") for o in os.getenv(
    "VULNGRAPH_ALLOWED_ORIGINS",
    "http://localhost:8501,http://127.0.0.1:8501,https://mkr-24-vulngraph.hf.space"
).split(",") if o.strip()]
SCANS_PER_HOUR = int(os.getenv("VULNGRAPH_SCANS_PER_HOUR", "6"))

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
PROXY_HEADERS = ("x-forwarded-for", "x-forwarded-host", "x-real-ip", "forwarded", "via")

_key_header = APIKeyHeader(name="X-API-Key", auto_error=False, description="Needed for live data and actions")

def _hostname(netloc: str) -> Optional[str]:
    try:
        return urlsplit(f"//{netloc}").hostname
    except ValueError:
        return None

def is_local(request: Request) -> bool:
    """
    True only for a direct request from this machine. A hosting platform's proxy may also
    connect from 127.0.0.1, and a website open in a local browser can send requests here,
    so the Host, proxy and Origin headers have to agree.
    """
    if os.getenv("RENDER") or os.getenv("SPACE_ID"):
        return False
    if not request.client or request.client.host not in LOCAL_HOSTS:
        return False
    if any(h in request.headers for h in PROXY_HEADERS):
        return False
    if _hostname(request.headers.get("host", "")) not in LOCAL_HOSTS:
        return False
    origin = request.headers.get("origin")
    return origin is None or urlsplit(origin).netloc == request.headers["host"] or origin in ALLOWED_ORIGINS

def has_full_access(request: Request, key: Optional[str] = Security(_key_header)) -> bool:
    """For read endpoints: False means answer with sample data. A wrong key is an error."""
    if key is not None:
        if API_KEY and hmac.compare_digest(key.encode(), API_KEY.encode()):
            return True
        raise HTTPException(status_code=401, detail="Invalid API key")
    return not API_KEY and is_local(request)

def require_full_access(allowed: bool = Security(has_full_access)) -> None:
    """For actions."""
    if allowed:
        return
    if not API_KEY:
        raise HTTPException(status_code=403, detail="This is a read-only demo. Actions are disabled on this server.")
    raise HTTPException(status_code=401, detail="This is a read-only demo. Actions need the X-API-Key header.")

class ScanLimiter:
    """One scan at a time, and a limited number per hour. State is per process."""
    def __init__(self, per_hour: int):
        self.per_hour = per_hour
        self._lock = threading.Lock()
        self._running = False
        self._started = deque()

    def acquire(self) -> None:
        with self._lock:
            now = time.monotonic()
            while self._started and now - self._started[0] >= 3600:
                self._started.popleft()
            if self._running:
                raise HTTPException(status_code=409, detail="A scan is already running")
            if len(self._started) >= self.per_hour:
                wait = int(3600 - (now - self._started[0])) + 1
                raise HTTPException(status_code=429, detail=f"Limit of {self.per_hour} scans per hour reached",
                                    headers={"Retry-After": str(wait)})
            self._running = True
            self._started.append(now)

    def release(self) -> None:
        with self._lock:
            self._running = False

scan_limiter = ScanLimiter(SCANS_PER_HOUR)
