"""Run with: pytest tests/test_regressions.py (no Neo4j, Ollama or scanner binaries needed)"""
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "app"))

import agent
import scanner
import tools
from schemas import NormalizedFinding


@pytest.fixture
def project(tmp_path, monkeypatch):
    base = tmp_path / "project"
    base.mkdir()
    (tmp_path / "outside.txt").write_text("CANARY")
    monkeypatch.setattr(tools, "BASE_DIR", base)
    monkeypatch.setattr(agent, "BASE_DIR", base)
    return base


# --- file access ---------------------------------------------------------------
def test_reads_file_inside_project(project):
    (project / "a.py").write_text("one\ntwo\nthree\n")
    result = tools.get_file_context("a.py", 2)
    assert result.status == "success"
    assert ">>>   2 | two" in result.data


@pytest.mark.parametrize("path", ["../outside.txt", "link.txt", ".env", ".ENV.local", ".git/config", "server.key"])
def test_refuses_outside_and_credential_files(project, path):
    (project / "link.txt").symlink_to(project.parent / "outside.txt")
    (project / ".git").mkdir()
    for name in (".env", ".ENV.local", ".git/config", "server.key"):
        (project / name).write_text("CANARY")
    result = tools.get_file_context(path, 1)
    assert result.status == "error"
    assert "CANARY" not in result.data + result.error


def test_refuses_absolute_path(project):
    result = tools.get_file_context(str(project.parent / "outside.txt"), 1)
    assert result.status == "error"


# --- paths -----------------------------------------------------------------------
@pytest.mark.parametrize("raw,expected", [
    ("./app/a.py", "app/a.py"),
    (".env", ".env"),
    (".github/workflows/scan.yml", ".github/workflows/scan.yml"),
    (str(scanner.BASE_DIR / "app" / "a.py"), "app/a.py"),
])
def test_scanner_path_reaches_project_relative_form(raw, expected):
    finding = NormalizedFinding(finding_id="B1", severity="LOW", source="bandit", file_path=raw)
    assert scanner.normalize_path(finding.file_path) == expected


def test_exclusion_matches_directories_not_substrings():
    assert scanner.is_excluded("tools/x.py")
    assert not scanner.is_excluded("app/tools.py")
    assert not scanner.is_excluded("database/x.py")
    assert not scanner.is_excluded(".github/workflows/scan.yml")


# --- gitleaks config ------------------------------------------------------------
def test_gitleaks_default_rules_enabled():
    config = tomllib.loads((ROOT / "gitleaks.toml").read_text(encoding="utf-8"))
    assert config["extend"]["useDefault"] is True


# --- scanner failures -----------------------------------------------------------
def test_failed_scanner_is_reported_not_empty(monkeypatch):
    def broken(path):
        raise scanner.ScannerError("boom")
    monkeypatch.setattr(scanner, "run_trivy_fs", broken)
    monkeypatch.setattr(scanner, "run_gitleaks", lambda path: [])
    monkeypatch.setattr(scanner, "run_bandit", lambda path: [])
    findings, errors = scanner.run_scanners()
    assert findings == {"gitleaks": [], "bandit": []}
    assert errors == {"trivy": "boom"}
    with pytest.raises(scanner.ScannerError):
        scanner.scan_all()


def test_gitleaks_fatal_error_does_not_reuse_old_report(tmp_path, monkeypatch):
    exe = tmp_path / "gitleaks.exe"
    exe.touch()
    (tmp_path / "tmp").mkdir()
    (tmp_path / "tmp" / "gitleaks-report.json").write_text("[]")
    monkeypatch.setattr(scanner, "GITLEAKS_EXE", exe)
    monkeypatch.setattr(scanner, "BASE_DIR", tmp_path)
    monkeypatch.setattr(scanner.subprocess, "run",
                        lambda *a, **k: subprocess.CompletedProcess(a, 1, "", "bad config"))
    with pytest.raises(scanner.ScannerError, match="bad config"):
        scanner.run_gitleaks(str(tmp_path))


# --- agent location ---------------------------------------------------------------
def test_agent_uses_reported_line(project):
    (project / "a.py").write_text("x\n" * 50)
    (project / "b.py").write_text("x\n" * 50)
    locations = [{"file_path": "a.py", "lines": [38, 40], "pkg_name": None},
                 {"file_path": "b.py", "lines": [7], "pkg_name": None}]
    assert agent.Agent(verbose=False)._locate(None, locations) == ("a.py", 38)
    assert agent.Agent(verbose=False)._locate("b.py", locations) == ("b.py", 7)
    assert agent.Agent(verbose=False)._locate("c.py", locations) == (None, None)


def test_agent_finds_dependency_line_in_utf16_requirements(project):
    (project / "requirements.txt").write_text("a-flask==1\nflask-cors==1\nFlask==1.0\n", encoding="utf-16")
    locations = [{"file_path": "requirements.txt", "lines": [], "pkg_name": "flask"}]
    assert agent.Agent(verbose=False)._locate(None, locations) == ("requirements.txt", 3)


def test_agent_does_not_guess_unknown_line(project):
    (project / "a.py").write_text("x\n")
    locations = [{"file_path": "a.py", "lines": [], "pkg_name": None}]
    assert agent.Agent(verbose=False)._locate(None, locations) == (None, None)
