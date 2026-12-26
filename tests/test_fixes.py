"""Grouping, upgrade versions, hiding secrets and triage. Run with: pytest tests/test_fixes.py"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "app"))

import fixes
import schemas
import triage


def row(id, file="a.py", source="bandit", severity="LOW", lines=(), type="Vulnerability", **extra):
    return {"id": id, "file": file, "source": source, "severity": severity, "lines": list(lines), "type": type, **extra}

def cve(id, fixed, installed="1.0", **extra):
    return row(id, "requirements.txt", "trivy", pkg_name="lib", installed_version=installed, fixed_version=fixed, **extra)


@pytest.mark.parametrize("installed, fixed, target", [
    ("2.11.2", ["2.11.3", "3.1.6", "3.1.5"], "3.1.6"),
    ("1.9", ["1.10", "1.9.5"], "1.10"),                        # numbers, not text
    ("3.1", ["3.2.5, 4.0.1"], "3.2.5"),                        # stay on the lower branch
    ("3.1", ["3.2.5, 4.0.1", "4.0.0"], "4.0.1"),               # 4.0.0 lacks the first fix
    ("4.0.0", ["3.2.5, 4.0.1"], "4.0.1"),                      # never a downgrade
    ("1.0", ["", "1.2"], "1.2"),
    ("1.0", ["2.0rc1", "2.0"], "2.0"),
    ("1.0", ["", None], None),
])
def test_upgrade_target(installed, fixed, target):
    assert fixes.upgrade_target([cve(f"CVE-{i}", f, installed) for i, f in enumerate(fixed)]) == target

def test_one_upgrade_covers_all_cves_of_a_package():
    items = fixes.as_fixes([cve("CVE-1", "1.1"), cve("CVE-2", "1.2", severity="CRITICAL"), cve("CVE-3", "")])
    assert [(i["title"], i["findings"], i["severity"]) for i in items] == [("Upgrade lib to 1.2", 3, "CRITICAL")]
    assert fixes.as_fixes([cve("CVE-3", "")])[0]["title"] == "lib has no fixed release yet"

def test_same_upgrade_in_two_files_can_be_told_apart():
    items = fixes.as_fixes([cve("CVE-1", "1.1"), {**cve("CVE-1", "1.1"), "file": "app/requirements.txt"}])
    assert {i["title"] for i in items} == {"Upgrade lib to 1.1 in requirements.txt", "Upgrade lib to 1.1 in app/requirements.txt"}

def test_secrets_come_first_and_absorb_the_same_hardcoded_password():
    items = fixes.as_fixes([
        row("B602", severity="CRITICAL", lines=[9]), row("B105", lines=[3]), row("B105", "b.py", lines=[3]),
        row("api-key", source="gitleaks", severity="SECRET", type="Secret", lines=[3])])
    assert [i["id"] for i in items] == ["secret:a.py", "code:bandit:B602", "code:bandit:B105"]
    assert items[0]["findings"] == 2 and items[2]["files"] == ["b.py"]

def test_unexpected_severity_is_kept():
    assert fixes.as_findings([row("X", severity="UNDEFINED")])[0]["severity"] == "UNKNOWN"

def test_search_needs_every_word():
    item = fixes.as_fixes([cve("CVE-2024-1", "1.1")])[0]
    assert fixes.matches(item, "cve-2024 LIB") and fixes.matches(item, "") and not fixes.matches(item, "lib other")

def test_code_never_shows_a_secret():
    code = ["import os", "KEY = 'abc'", "run(cmd)", "password = 'x'"]
    rows = [row("key", source="gitleaks", type="Secret", severity="SECRET", lines=[2]), row("B105", lines=[4]), row("B602", lines=[3])]
    shown = " ".join(text for _, text, _ in fixes.excerpt(code, 3, fixes.hidden_lines("a.py", rows)))
    assert "run(cmd)" in shown and "abc" not in shown and "password" not in shown
    # A secret without a line could be anywhere in the file
    assert fixes.hidden_lines("a.py", [row("key", type="Secret")]) is None
    assert fixes.excerpt(code, 99, set()) == []

def test_password_is_not_repeated_in_the_title():
    assert "hunter2" not in fixes.plain_title(row("B105", text="hardcoded_password_string — Possible hardcoded password: 'hunter2'"))

def test_a_decision_covers_only_what_was_known():
    old = row("B404", lines=[2])
    decisions = triage.decide([old], "False positive", " tests only ")
    assert triage.split([old], decisions)[1][0]["decision"]["reason"] == "tests only"
    moved, more, elsewhere = row("B404", lines=[5]), row("B404", lines=[2, 8]), row("B404", "b.py", lines=[2])
    still_open, dismissed = triage.split([moved, more, elsewhere], decisions)
    assert still_open == [more, elsewhere] and len(dismissed) == 1
    with pytest.raises(ValueError):
        triage.decide([old], "False positive", "  ")

def test_trivy_keeps_versions_and_tells_secrets_apart():
    found, _ = schemas.parse_trivy_results([{"Target": "x", "Secrets": [{"RuleID": "github-pat", "StartLine": 4}],
        "Vulnerabilities": [{"VulnerabilityID": "GHSA-1", "PkgName": "lib", "InstalledVersion": "1.0", "FixedVersion": "1.1"}]}])
    assert [(f.finding_id, f.is_secret, f.line_number, f.installed_version) for f in found] == [
        ("GHSA-1", False, None, "1.0"), ("github-pat", True, 4, None)]

def test_excerpt_says_when_a_line_is_cut():
    line = "x" * (fixes.MAX_LINE + 1)
    assert fixes.excerpt([line, "y"], 1, set())[0][1].endswith("x …")
    assert fixes.excerpt([line, "y"], 1, {1})[0][1] == "(hidden, contains a secret)"
