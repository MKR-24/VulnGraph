"""
same_machine.py - Does a request come from the computer VulnGraph runs on?
"""
import os
from typing import Mapping, Optional
from urllib.parse import urlsplit

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
PROXY_HEADERS = ("x-forwarded-for", "x-forwarded-host", "x-real-ip", "forwarded", "via")

def _hostname(netloc: str) -> Optional[str]:
    try:
        return urlsplit(f"//{netloc}").hostname
    except ValueError:
        return None

def is_same_machine(client_host: Optional[str], headers: Mapping[str, str]) -> bool:
    """
    A hosting platform's proxy may also connect from 127.0.0.1, and a website open in a local
    browser can send requests here, so the Host and proxy headers have to agree with the address.
    """
    if os.getenv("RENDER") or os.getenv("SPACE_ID"):
        return False
    if client_host not in LOCAL_HOSTS:
        return False
    if any(headers.get(h) is not None for h in PROXY_HEADERS):
        return False
    return _hostname(headers.get("host") or "") in LOCAL_HOSTS
