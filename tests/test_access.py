"""Run with: pytest tests/test_access.py (no Neo4j, Ollama or scanner binaries needed)"""
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).parent.parent / "app"))

import access
import api
import repo_clone
import sample_data

KEY = "test-key-for-pytest"
ACTIONS = [
    ("POST", "/scan", None),
    ("GET", "/scan/status", None),
    ("POST", "/scan/repo", {"repo_url": "https://github.com/owner/repo"}),
    ("POST", "/explain", None),
    ("POST", "/agent/fix", {"finding_id": "B404"}),
    ("GET", "/sbom", None),
]
READS = ["/stats", "/findings", "/findings/B602", "/graph"]


@pytest.fixture(autouse=True)
def isolated(monkeypatch):
    for name in ("RENDER", "SPACE_ID"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(access, "API_KEY", "")
    monkeypatch.setattr(api, "scan_limiter", access.ScanLimiter(2))
    # Nothing in these tests may start real work
    monkeypatch.setattr(api, "run_scan_task", lambda: api.scan_limiter.release())
    monkeypatch.setattr(api, "clone_and_scan", lambda url: api.scan_limiter.release())
    monkeypatch.setattr(api, "run_explain_task", lambda: None)

    def no_database():
        raise RuntimeError("live data requested")
    monkeypatch.setattr(api, "get_driver", no_database)


def visitor():
    return TestClient(api.app, base_url="https://vulngraph-api.onrender.com", client=("203.0.113.9", 1234))


def local(**headers):
    return TestClient(api.app, base_url="http://localhost:8000", client=("127.0.0.1", 1234), headers=headers)


# --- visitors ------------------------------------------------------------------
@pytest.mark.parametrize("key,expected", [("", 403), (KEY, 401)])
@pytest.mark.parametrize("method,path,body", ACTIONS)
def test_visitor_cannot_run_actions(monkeypatch, method, path, body, key, expected):
    monkeypatch.setattr(access, "API_KEY", key)
    assert visitor().request(method, path, json=body).status_code == expected


@pytest.mark.parametrize("path", READS)
def test_visitor_reads_sample_data(path):
    response = visitor().get(path)
    assert response.status_code == 200
    assert response.headers["X-VulnGraph-Data"] == "sample"


def test_every_route_is_known():
    """A new endpoint must be added to one of the lists above, so it cannot be left open by accident."""
    known = {p.replace("B602", "{finding_id}") for p in READS} | {p for _, p, _ in ACTIONS} | {"/health"}
    assert {r.path for r in api.app.routes if getattr(r, "dependant", None)} == known


def test_wrong_key_is_rejected_everywhere(monkeypatch):
    monkeypatch.setattr(access, "API_KEY", KEY)
    for path in READS + ["/sbom"]:
        assert visitor().get(path, headers={"X-API-Key": "nope"}).status_code == 401


def test_key_unlocks_actions_and_live_data(monkeypatch):
    monkeypatch.setattr(access, "API_KEY", KEY)
    client = visitor()
    client.headers["X-API-Key"] = KEY
    assert client.post("/scan").status_code == 202
    assert "live data requested" in client.get("/stats").text


def test_configured_key_is_also_required_locally(monkeypatch):
    monkeypatch.setattr(access, "API_KEY", KEY)
    assert local().post("/scan").status_code == 401


# --- local use -----------------------------------------------------------------
def test_local_use_needs_no_key():
    assert local().post("/scan").status_code == 202
    assert "live data requested" in local().get("/stats").text


@pytest.mark.parametrize("headers", [
    {"X-Forwarded-For": "203.0.113.9"},
    {"Host": "vulngraph-api.onrender.com"},
    {"Origin": "https://evil.example"},
    {"Origin": "null"},
])
def test_proxied_or_cross_site_request_is_not_local(headers):
    assert local(**headers).post("/scan").status_code == 403


def test_render_is_never_local(monkeypatch):
    monkeypatch.setenv("RENDER", "true")
    assert local().post("/scan").status_code == 403


# --- limits -------------------------------------------------------------------------
def test_scans_are_limited_per_hour():
    client = local()
    assert [client.post("/scan").status_code for _ in range(3)] == [202, 202, 429]


def test_only_one_scan_at_a_time():
    limiter = access.ScanLimiter(5)
    limiter.acquire()
    with pytest.raises(access.HTTPException) as e:
        limiter.acquire()
    assert e.value.status_code == 409
    limiter.release()
    limiter.acquire()


# --- /scan/repo -------------------------------------------------------------------
@pytest.mark.parametrize("url", [
    "http://github.com/a/b", "https://github.com.evil.example/a/b", "https://github.com@evil.example/a/b",
    "https://127.0.0.1/a/b", "file:///etc", "--upload-pack=x", "https://github.com/a", "https://github.com/a/..",
    "https://github.com/a/b/tree/main", "https://github.com/a/b\n", "ext::sh -c id",
])
def test_rejects_other_urls(url):
    with pytest.raises(ValueError):
        repo_clone.validate_repo_url(url)
    assert local().post("/scan/repo", json={"repo_url": url}).status_code == 422


def test_accepts_github_urls():
    for url in ("https://github.com/anxolerd/dvpwa", "https://github.com/anxolerd/dvpwa.git", "https://github.com/anxolerd/dvpwa/"):
        assert repo_clone.validate_repo_url(url) == "https://github.com/anxolerd/dvpwa"


@pytest.mark.parametrize("limit,value,message", [("MAX_CLONE_MB", 1, "larger than"), ("CLONE_TIMEOUT_SEC", 1, "longer than")])
def test_clone_is_stopped_at_limits(tmp_path, monkeypatch, limit, value, message):
    dest = tmp_path / "repo"
    dest.mkdir()
    script = f"import time; f=open({str(dest / 'x')!r},'wb'); " + ("f.write(b'0'*3000000); f.flush(); " if limit == "MAX_CLONE_MB" else "") + "time.sleep(30)"
    real_popen = subprocess.Popen
    started = []

    def fake_popen(cmd, **kwargs):
        started.append(real_popen([sys.executable, "-c", script], **kwargs))
        return started[0]
    monkeypatch.setattr(repo_clone.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(repo_clone, limit, value)
    with pytest.raises(RuntimeError, match=message):
        repo_clone.clone_repo("https://github.com/a/b", str(dest))
    assert started[0].poll() is not None


# --- CORS ------------------------------------------------------------------------------
def test_cors_allows_only_the_dashboard():
    def allowed(origin):
        return visitor().get("/stats", headers={"Origin": origin}).headers.get("access-control-allow-origin")
    assert allowed("https://mkr-24-vulngraph.hf.space") == "https://mkr-24-vulngraph.hf.space"
    assert allowed("https://evil.example") is None


# --- sample data ----------------------------------------------------------------------
def test_sample_data_is_consistent_and_holds_no_tokens():
    text = sample_data.DEMO_DATA_PATH.read_text(encoding="utf-8")
    assert not re.search(r"ghp_|AKIA|hf_[A-Za-z0-9]{20}|/home/|/tmp/|\\\\Users", text)
    files = set(json.loads(text)["files"])
    assert {f["file"] for f in sample_data.get_findings()} <= files
    stats = visitor().get("/stats").json()
    graph = visitor().get("/graph").json()
    assert stats["total_findings"] == sum(n["label"] != "File" for n in graph["nodes"])


def test_sample_filters():
    rows = visitor().get("/findings", params={"severity": "high", "source": "bandit"}).json()
    assert {r["id"] for r in rows} == {"B324", "B602"}
