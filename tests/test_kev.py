"""CISA's list of exploited vulnerabilities. Run with: pytest tests/test_kev.py (no network needed)"""
import json
import sys
from datetime import timedelta
from pathlib import Path

import pytest
import requests

sys.path.insert(0, str(Path(__file__).parent.parent / "app"))

import fixes
import kev
import triage
import ui

FEED = {"dateReleased": "2026-12-23T17:48:01.4745Z", "vulnerabilities": [
    {"cveID": "CVE-2020-11023", "dateAdded": "2025-01-23", "knownRansomwareCampaignUse": "Known"}]}


class Reply:
    def __init__(self, body):
        self.body = body
    def raise_for_status(self):
        pass
    def json(self):
        return self.body

@pytest.fixture
def cisa(monkeypatch, tmp_path):
    """Answers per URL: a body, or an exception to raise."""
    monkeypatch.setattr(kev, "CACHE_PATH", tmp_path / "data" / "kev.json")
    answers, asked = dict.fromkeys(kev.URLS, FEED), []
    def get(url, timeout):
        asked.append(url)
        if isinstance(answers[url], Exception):
            raise answers[url]
        return Reply(answers[url])
    monkeypatch.setattr(requests, "get", get)
    answers["asked"] = asked
    return answers

def cve(id, severity="MEDIUM", exploited=None, package="jquery"):
    return {"id": id, "file": "package.json", "source": "trivy", "severity": severity, "lines": [], "type": "Vulnerability",
            "pkg_name": package, "fixed_version": "3.5.0", "installed_version": "3.4.0", "exploited": exploited}


def test_download_is_saved(cisa):
    kev.update()
    saved = kev.load()
    assert saved["cves"] == {"CVE-2020-11023": {"added": "2025-01-23", "ransomware": True}} and not saved["failed"]
    kev.update(max_age=timedelta(hours=1))
    assert len(cisa["asked"]) == 1

def test_second_address_is_used_when_the_first_refuses(cisa):
    cisa[kev.URLS[0]] = requests.HTTPError("403")
    assert kev.update()["cves"] and cisa["asked"] == kev.URLS

@pytest.mark.parametrize("answer", [requests.ConnectionError("down"), {"vulnerabilities": []}, {"error": "x"}, [], None])
def test_a_failed_download_keeps_the_saved_copy(cisa, answer):
    before = kev.update()
    cisa.update(dict.fromkeys(kev.URLS, answer))
    after = kev.update()
    assert after == {**before, "failed": True} == kev.load()
    cisa.update(dict.fromkeys(kev.URLS, FEED))
    assert not kev.update(max_age=timedelta(hours=1))["failed"]

def test_nothing_is_marked_without_a_list(cisa):
    cisa.update(dict.fromkeys(kev.URLS, requests.ConnectionError("down")))
    kev.update()
    rows = kev.mark([cve("CVE-2020-11023")], kev.load())
    assert rows[0]["exploited"] is None
    assert "has not been downloaded" in ui.exploited_note(rows, kev.load())

def test_exploited_comes_after_secrets_and_before_severity():
    secret = {**cve("key", "SECRET"), "type": "Secret", "pkg_name": None}
    listed = {"added": "2025-01-23", "ransomware": False}
    items = fixes.as_fixes([cve("CVE-1", "CRITICAL", package="a"), cve("CVE-2", "MEDIUM", listed, "b"), secret])
    assert [i["kind"] + i["rows"][0]["id"] for i in items] == ["secretkey", "packageCVE-2", "packageCVE-1"]
    assert ui.headline(items) == "3 things to fix, 3 urgent"

def test_note_is_never_an_all_clear():
    catalog = kev.parse(FEED)
    none = ui.exploited_note([cve("CVE-1"), cve("CVE-2")], catalog)
    assert none.startswith("None of the 2 CVEs is on") and "23 December 2026" in none and "may still be exploited" in none
    assert ui.exploited_note(kev.mark([cve("CVE-2020-11023"), cve("CVE-2")], catalog), catalog).startswith("1 of 2 CVEs is on")

def test_dismissed_cve_opens_again_when_cisa_lists_it():
    row, listed = cve("CVE-1"), cve("CVE-1", exploited={"added": "2025-01-23", "ransomware": False})
    known_before = triage.decide([row], "Accepted risk", "not reachable")
    assert triage.split([listed], known_before) == ([listed], [])
    assert triage.split([listed], triage.decide([listed], "Accepted risk", "not reachable"))[0] == []

def test_demo_marks_only_what_cisa_listed():
    data = json.loads((Path(kev.__file__).parent / "demo_data.json").read_text(encoding="utf-8"))
    assert data["kev"]["released"] and set(data["kev"]["cves"]) <= {f["id"] for f in data["findings"]}
