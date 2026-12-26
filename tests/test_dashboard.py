"""Dashboard in demo mode: no Neo4j, no Ollama. Run with: pytest tests/test_dashboard.py"""
import sys
from pathlib import Path

import pytest
import streamlit as st
from streamlit.util import calc_md5
from streamlit.testing.v1 import AppTest

APP = Path(__file__).parent.parent / "app"
sys.path.insert(0, str(APP))

import fixes
import graph_view
import projects
import same_machine
import sample_data
import triage


@pytest.fixture
def stubbed(monkeypatch):
    monkeypatch.setattr(sample_data, "DEMO_MODE", True)
    # AppTest can't mount custom components
    monkeypatch.setattr(graph_view, "_component", lambda **kwargs: None)
    # AppTest can't rerun a page with a single-choice segmented control. The app reads its value from the session.
    monkeypatch.setattr(st, "segmented_control", lambda *args, **kwargs: None)

@pytest.fixture
def demo(stubbed):
    return open_findings(AppTest.from_file(str(APP / "main.py"), default_timeout=30))

def open_findings(app):
    # AppTest.switch_page() only knows pages that are files
    app._page_hash = calc_md5("findings")
    return app.run()

def html_of(app):
    return " ".join(e.proto.body for e in app.get("html"))

def test_demo_is_labelled_and_offers_no_actions(demo):
    assert not demo.exception
    assert "Read-only demo" in html_of(demo) and "made-up" in html_of(demo)
    assert not {b.label for b in demo.button} & {"Run full scan", "Explain findings", "Draft a patch"}

def test_first_visit_starts_with_what_the_tool_does(stubbed):
    app = AppTest.from_file(str(APP / "main.py"), default_timeout=30).run()
    assert not app.exception and app.title[0].value == "Know what to fix first"
    assert "read-only" in html_of(app) and "Sample" in html_of(app)
    assert [b.label for b in app.button] == ["Open the sample results"]
    app.button[0].click().run()
    assert not app.exception and app.title[0].value.startswith("10 things to fix")

def test_picking_a_sample_opens_it(stubbed):
    app = AppTest.from_file(str(APP / "main.py"), default_timeout=30).run()
    app.session_state["preview_pick"] = "code:bandit:B602"
    app.run()
    assert not app.exception and "Command run through a shell" in html_of(app)

class Neo4j:
    """main.py is executed anew by AppTest, so a database is faked at the driver."""
    def __init__(self, files, stored=()):
        self.files, self.stored = files, stored
    def session(self):
        return self
    def __enter__(self):
        return self
    def __exit__(self, *_):
        pass
    def run(self, query, **_):
        stats = {"files": self.files, "vulns": 0, "secrets": 0, "high_critical": 0, "scanned_at": "2026-01-01T00:00:00+00:00"}
        rows = [dict(p) for p in self.stored] if "MATCH (p:Project)" in query else []
        return type("Result", (list,), {"single": lambda _: stats, "consume": lambda _: None})(rows)

def local_app(monkeypatch, files, stored=(), same_computer=True):
    import neo4j
    # AppTest has no browser, so there is no address to check
    monkeypatch.setattr(same_machine, "is_same_machine", lambda *_: same_computer)
    monkeypatch.setattr(sample_data, "DEMO_MODE", False)
    monkeypatch.setattr(neo4j.GraphDatabase, "driver", lambda *args, **kwargs: Neo4j(files, stored))
    st.cache_resource.clear()
    st.cache_data.clear()
    return AppTest.from_file(str(APP / "main.py"), default_timeout=30).run()

def test_local_start_without_a_scan_shows_what_is_needed(stubbed, monkeypatch):
    app = local_app(monkeypatch, files=0)
    assert not app.exception and app.title[0].value == "Scan your first project"
    assert "What a scan needs" in html_of(app) and "Sample" not in html_of(app)
    assert [b.label for b in app.button] == ["Scan", "Or try it on VulnGraph itself"]

def test_local_start_with_results_goes_to_the_findings(stubbed, monkeypatch):
    app = local_app(monkeypatch, files=3)
    assert not app.exception and "Scan again" in [b.label for b in app.button]

def test_start_opens_after_coming_to_the_findings_directly(stubbed, monkeypatch):
    app = open_findings(local_app(monkeypatch, files=3))
    app.session_state["seen_start"] = False
    app.run()
    app._page_hash = ""
    app.run()
    assert not app.exception and app.title[0].value == "Scan another project"

SHOP = {"id": "a" * 16, "name": "shop", "path": "/home/me/shop", "url": None, "scanned_at": "2026-02-01T00:00:00+00:00"}

def test_opens_the_project_scanned_last_and_can_change(stubbed, monkeypatch):
    app = local_app(monkeypatch, files=3, stored=[SHOP])
    assert not app.exception and app.selectbox[0].value == SHOP["id"] and "/home/me/shop" in html_of(app)
    app.selectbox[0].select(projects.OWN_ID).run()
    assert not app.exception and app.session_state["project_id"] == projects.OWN_ID

def test_other_devices_see_no_projects_and_cannot_add_one(stubbed, monkeypatch):
    app = local_app(monkeypatch, files=3, stored=[SHOP], same_computer=False)
    assert not app.exception and not app.selectbox and "/home/me/shop" not in html_of(app)
    assert "Scan another project" not in [b.label for b in app.button]
    # Not through the address either
    app.query_params["project"] = SHOP["id"]
    app.run()
    assert "/home/me/shop" not in html_of(app)
    app = local_app(monkeypatch, files=0, same_computer=False)
    assert not app.text_input and "only be added on the computer" in app.info[0].value

def test_a_wrong_folder_is_explained(stubbed, monkeypatch, tmp_path):
    import scanner
    monkeypatch.setattr(scanner, "TRIVY_EXE", APP / "main.py")  # any file that exists
    app = local_app(monkeypatch, files=0)
    app.text_input[0].input(str(tmp_path / "missing"))
    app.button[0].click().run()
    assert not app.exception and "There is no folder" in app.error[0].value

def test_headline_counts_fixes(demo):
    items = fixes.as_fixes(sample_data.get_findings())
    urgent = sum(i["severity"] in ("SECRET", "CRITICAL", "HIGH") for i in items)
    assert demo.title[0].value == f"{len(items)} things to fix, {urgent} urgent"

def test_sample_explanations_are_not_presented_as_llm_output(demo):
    assert "Hand-written example" in html_of(demo)

def show(demo, **state):
    for key, value in state.items():
        demo.session_state[key] = value
    demo.run()
    assert not demo.exception
    return demo

def test_filter_moves_the_selection_to_a_visible_item(demo):
    assert show(demo, severities=["MEDIUM"]).session_state["selected"] == "package:requirements.txt:Jinja2"

def test_changing_the_view_keeps_the_subject(demo):
    show(demo, selected="code:bandit:B324")
    assert show(demo, view="findings").session_state["selected"] == "finding:bandit:B324"
    assert show(demo, view="table").session_state["selected"] == "finding:bandit:B324"

def test_search_without_a_match_says_so(demo):
    assert "Nothing matches" in show(demo, search="no-such-package").info[0].value

def test_shared_link_opens_its_item(demo):
    app = AppTest.from_file(str(APP / "main.py"), default_timeout=30)
    app.query_params["item"] = "finding:trivy:CVE-2018-18074"
    app.run()
    assert not app.exception
    assert app.session_state["view"] == "findings" and "Redirect from HTTPS" in html_of(app)

def test_dismissing_and_reopening(demo):
    show(demo, selected="code:bandit:B404")
    submit = next(b for b in demo.button if b.label == "Dismiss")
    submit.click().run()
    assert demo.error[0].value == "Write a reason first." and demo.title[0].value.startswith("10 ")
    demo.text_area[0].input("Only used in the build")
    next(b for b in demo.button if b.label == "Dismiss").click().run()
    assert not demo.exception and demo.title[0].value.startswith("9 ")
    demo.toggle[0].set_value(True).run()
    assert "Only used in the build" in html_of(demo)
    next(b for b in demo.button if b.label == "Reopen").click().run()
    assert not demo.exception and demo.title[0].value.startswith("10 ")

def test_saved_patch_is_shown_with_its_source(demo):
    finding = sample_data.get_patches()[0]
    show(demo, selected=f"code:{finding['source']}:{finding['id']}")
    assert demo.code[0].value == finding["patch"]["patched_code"]
    assert any(sample_data.source_label(finding["patch"]["made_by"]) in c.value for c in demo.caption)

@pytest.mark.parametrize("finding, title", [
    ({"id": "B602", "text": "subprocess_popen — call with shell=True."}, "Call with shell=True"),
    ({"id": "CVE-1", "text": "PyYAML: code execution"}, "PyYAML: code execution"),
    ({"id": "aws-access-key-id", "text": ""}, "AWS access key ID"),
])
def test_plain_title(finding, title):
    assert fixes.plain_title(finding) == title
