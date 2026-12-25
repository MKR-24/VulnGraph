"""Dashboard in demo mode: no Neo4j, no Ollama. Run with: pytest tests/test_dashboard.py"""
import sys
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

APP = Path(__file__).parent.parent / "app"
sys.path.insert(0, str(APP))

import graph_view
import sample_data
import ui


@pytest.fixture
def demo(monkeypatch):
    monkeypatch.setattr(sample_data, "DEMO_MODE", True)
    # AppTest can't mount custom components
    monkeypatch.setattr(graph_view, "_component", lambda **kwargs: None)
    return AppTest.from_file(str(APP / "main.py"), default_timeout=30).run()

def html_of(app):
    return " ".join(e.proto.body for e in app.get("html"))

def test_demo_is_labelled_and_offers_no_actions(demo):
    assert not demo.exception
    assert "Read-only demo" in html_of(demo) and "made-up" in html_of(demo)
    assert not demo.button

def test_headline_matches_the_sample_data(demo):
    stats = sample_data.get_stats()
    assert demo.title[0].value == f"{stats['high_critical']} critical or high vulnerabilities, {stats['secrets']} secret alerts"

def test_sample_explanations_are_not_presented_as_llm_output(demo):
    assert "Hand-written example" in html_of(demo)

def test_filter_moves_the_selection_to_a_visible_finding(demo):
    demo.session_state["severities"] = ["SECRET"]
    demo.run()
    assert not demo.exception
    chosen = next(f for f in sample_data.get_findings() if f["node_id"] == demo.session_state["selected"])
    assert chosen["severity"] == "SECRET"

def test_saved_patch_is_shown_with_its_source(demo):
    finding = sample_data.get_patches()[0]
    demo.session_state["selected"] = finding["node_id"]
    demo.run()
    assert not demo.exception
    assert demo.code[0].value == finding["patch"]["patched_code"]
    assert sample_data.source_label(finding["patch"]["made_by"]) in demo.caption[-1].value

@pytest.mark.parametrize("finding, title", [
    ({"id": "B602", "text": "subprocess_popen — call with shell=True."}, "Call with shell=True"),
    ({"id": "CVE-1", "text": "PyYAML: code execution"}, "PyYAML: code execution"),
    ({"id": "aws-access-key-id", "text": ""}, "AWS access key ID"),
])
def test_plain_title(finding, title):
    assert ui.plain_title(finding) == title

def test_headline_singular_and_empty():
    assert ui.headline({"vulns": 3, "high_critical": 1, "secrets": 1}) == "1 critical or high vulnerability, 1 secret alert"
    assert ui.headline({"vulns": 2, "high_critical": 0, "secrets": 0}) == "No critical or high vulnerabilities, no secrets"
    assert ui.headline({"vulns": 0, "high_critical": 0, "secrets": 0}) == "No vulnerabilities or secrets found"
