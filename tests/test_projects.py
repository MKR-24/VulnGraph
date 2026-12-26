"""Run with: pytest tests/test_projects.py (no Neo4j, Ollama or scanner binaries needed)"""
import json
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "app"))

import agent
import projects
import same_machine
import scanner
import tools


# --- choosing a project ---------------------------------------------------------
def test_folder_and_repository(tmp_path):
    folder = projects.parse(f' "{tmp_path}" ')
    assert folder["name"] == tmp_path.name and projects.root(folder) == tmp_path.resolve()
    repo = projects.parse("github.com/Owner/Repo.git")
    assert (repo["name"], repo["url"]) == ("Owner/Repo", "https://github.com/Owner/Repo")
    assert repo["id"] == projects.parse("https://github.com/owner/repo")["id"] != folder["id"]
    assert projects.root(repo).parent == projects.CLONES_DIR

def test_own_folder_is_not_a_second_project():
    assert projects.parse(str(projects.BASE_DIR)) is projects.OWN

@pytest.mark.parametrize("text", ["", "some/folder", "/no/such/folder", "/", "~", str(Path.home().parent),
                                  "http://github.com/a/b", "https://example.com/a/b", "file:///etc", "https://github.com/a"])
def test_refused(text):
    with pytest.raises(ValueError):
        projects.parse(text)

def test_repository_folder_needs_a_valid_id():
    with pytest.raises(ValueError):
        projects.root({"id": "../../x", "url": "https://github.com/a/b"})


# --- downloads ------------------------------------------------------------------
@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.setattr(projects, "CLONES_DIR", tmp_path / "repos")
    versions = iter(["one", "two", "three"])

    def clone(url, dest):
        (Path(dest) / ".git").mkdir()
        locked = Path(dest) / ".git" / "object"
        locked.write_text("x")
        locked.chmod(0o444)
        (Path(dest) / "a.py").write_text(next(versions))
    monkeypatch.setattr(projects, "clone_repo", clone)
    monkeypatch.setattr(projects.shutil, "which", lambda name: name)
    return projects.parse("https://github.com/a/b")

def test_rescan_replaces_the_copy_only_on_success(repo):
    for expected in ("one", "two"):
        with projects.checkout(repo) as folder:
            assert not (folder / ".git").exists()
        assert (projects.root(repo) / "a.py").read_text() == expected
    with pytest.raises(RuntimeError, match="scan failed"):
        with projects.checkout(repo):
            raise RuntimeError("scan failed")
    assert (projects.root(repo) / "a.py").read_text() == "two"
    assert [p.name for p in projects.CLONES_DIR.iterdir()] == [repo["id"]]

def test_one_scan_at_a_time(repo, tmp_path):
    with projects.checkout(projects.parse(str(tmp_path))):
        with pytest.raises(RuntimeError, match="Another scan"):
            with projects.checkout(repo):
                pass


# --- scanning code that is not ours -----------------------------------------------
def test_ordinary_directories_of_another_project_are_scanned(tmp_path):
    assert scanner.is_excluded("tools/a.py") and not scanner.is_excluded("tools/a.py", tmp_path)
    assert scanner.is_excluded("web/node_modules/a.js", tmp_path)
    assert scanner.normalize_path(str(tmp_path / "data" / "a.py"), tmp_path) == "data/a.py"

@pytest.mark.parametrize("run, output", [(scanner.run_gitleaks, "[]"), (scanner.run_trivy_fs, "{}"), (scanner.run_bandit, "{}")])
def test_scanners_do_not_run_inside_another_project(tmp_path, monkeypatch, run, output):
    calls = []

    def fake(cmd, cwd, **_):
        calls.append((cmd, Path(cwd)))
        if "--report-path" in cmd:
            Path(cmd[cmd.index("--report-path") + 1]).write_text(output)
        return subprocess.CompletedProcess(cmd, 0, output, "")
    monkeypatch.setattr(scanner.subprocess, "run", fake)
    monkeypatch.setattr(scanner, "GITLEAKS_EXE", tmp_path)
    monkeypatch.setattr(scanner, "TRIVY_EXE", tmp_path)
    run(str(tmp_path))
    cmd, cwd = calls[0]
    assert not cwd.is_relative_to(tmp_path)
    if cmd[0] == "bandit":
        assert "--ini" in cmd


# --- reading code -----------------------------------------------------------------
def test_agent_reads_the_scanned_project(tmp_path, monkeypatch):
    project = tmp_path / "shop"
    project.mkdir()
    (tmp_path / "outside.txt").write_text("CANARY")
    (project / "requirements.txt").write_text("a==1\nflask==1.0\n")
    asked = []

    def tool(name, parameters):
        asked.append((name, parameters))
        if name == "query_attack_graph":
            return tools.ToolResult(name, "success", "x", metadata={"locations": [
                {"file_path": "../outside.txt", "lines": [1], "pkg_name": None},
                {"file_path": "requirements.txt", "lines": [], "pkg_name": "flask"}]})
        if name == "get_file_context":
            return tools.get_file_context(**parameters)
        return tools.ToolResult(name, "empty")
    monkeypatch.setattr(agent, "execute_tool", tool)

    agent.run_agent_for_finding("CVE-1", "requirements.txt", "abc", project)
    calls = dict(asked)
    assert calls["query_attack_graph"]["project"] == calls["get_finding_explanation"]["project"] == "abc"
    assert ">>>   2 | flask==1.0" in calls["generate_patch"]["code_context"]

    asked.clear()
    answer = agent.run_agent_for_finding("CVE-1", "../outside.txt", "abc", project)
    assert "generate_patch" not in dict(asked) and "CANARY" not in json.dumps(answer)


# --- who may choose ---------------------------------------------------------------
@pytest.mark.parametrize("address, headers, expected", [
    ("127.0.0.1", {"host": "localhost:8501"}, True),
    ("192.168.1.7", {"host": "192.168.1.5:8501"}, False),
    ("127.0.0.1", {"host": "attacker.example:8501"}, False),
    ("127.0.0.1", {"host": "localhost:8501", "x-forwarded-for": "203.0.113.9"}, False),
    ("127.0.0.1", {}, False),
])
def test_same_machine(monkeypatch, address, headers, expected):
    for name in ("RENDER", "SPACE_ID"):
        monkeypatch.delenv(name, raising=False)
    assert same_machine.is_same_machine(address, headers) is expected
