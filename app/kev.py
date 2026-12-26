"""
kev.py - CISA's Known Exploited Vulnerabilities (KEV), CVEs that were used in real attacks

The dashboard only reads the saved copy. update() downloads the list, and when that fails the
previous copy stays in use. The list is not complete: a CVE that is missing may still be exploited.
"""
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

CACHE_PATH = Path(__file__).parent.parent.resolve() / "data" / "kev.json"
# The second address is CISA's own copy on GitHub, for networks that cisa.gov turns away
URLS = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
]
CATALOG_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext="
EMPTY = {"released": None, "checked_at": None, "failed": False, "cves": {}}


def parse(raw: dict) -> dict:
    """Keep only what the dashboard shows. Raises if this is not the KEV list."""
    cves = {v["cveID"]: {"added": v["dateAdded"], "ransomware": v.get("knownRansomwareCampaignUse") == "Known"}
            for v in raw["vulnerabilities"] if re.fullmatch(r"CVE-\d{4}-\d+", v["cveID"])}
    if not cves:
        raise ValueError("the list is empty")
    for entry in cves.values():
        datetime.fromisoformat(entry["added"])
    return {"released": datetime.fromisoformat(raw["dateReleased"].replace("Z", "+00:00")).isoformat(timespec="seconds"),
            "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "failed": False, "cves": cves}


def download() -> dict:
    import requests
    errors = []
    for url in URLS:
        try:
            response = requests.get(url, timeout=15)
            response.raise_for_status()
            return parse(response.json())
        except (requests.RequestException, ValueError, KeyError, TypeError, AttributeError) as e:
            errors.append(f"{url}: {e}")
    raise RuntimeError("; ".join(errors))


def load() -> dict:
    try:
        return {**EMPTY, **json.loads(CACHE_PATH.read_text(encoding="utf-8"))}
    except (OSError, ValueError):
        return dict(EMPTY)


def update(max_age: timedelta = timedelta(0)) -> dict:
    """Download the list if the saved copy is older than max_age. Never raises, a scan must not depend on it."""
    saved = load()
    now = datetime.now(timezone.utc)
    if saved["checked_at"] and not saved["failed"] and now - datetime.fromisoformat(saved["checked_at"]) < max_age:
        return saved
    try:
        saved = download()
    except RuntimeError as e:
        print(f"[kev] Could not download CISA's list: {e}")
        saved["failed"] = True
    try:
        CACHE_PATH.parent.mkdir(exist_ok=True)
        partial = CACHE_PATH.with_suffix(".tmp")
        partial.write_text(json.dumps(saved), encoding="utf-8")
        partial.replace(CACHE_PATH)
    except OSError as e:
        print(f"[kev] Could not save CISA's list: {e}")
    return saved


def mark(rows: list[dict], catalog: dict) -> list[dict]:
    """Add the list's entry to each finding, or None."""
    return [{**r, "exploited": catalog["cves"].get(r["id"])} for r in rows]
