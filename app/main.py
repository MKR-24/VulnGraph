import csv
import io
import shutil
from datetime import datetime, timedelta, timezone
import streamlit as st
from neo4j import GraphDatabase
import os
from dotenv import load_dotenv
from pathlib import Path

load_dotenv()

BASE_DIR = Path(__file__).parent.parent.resolve()
NEO4J_URI = os.getenv("NEO4J_URI", "bolt://localhost:7687")
NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD", "vulngraph123")

from schemas import(
    parse_bandit_findings,
    parse_trivy_results,
    parse_gitleaks_findings
)
import fixes
import kev
import sample_data
import triage
import ui
from graph_view import attack_graph, by_file
from sample_data import DEMO_MODE

def is_neo4j_available() -> bool:
    """Check if Neo4j is reachable. Never the case in demo mode, so every view falls back to sample data."""
    if DEMO_MODE:
        return False
    try:
        with get_driver().session() as session:
            session.run("RETURN 1")
        return True
    except Exception:
        return False

#Connect to Neo4j
@st.cache_resource
def get_driver():
    return GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))

def normalize_path(raw_path: str) -> str:
    path_str = str(raw_path).replace("\\", "/").strip()
    base_str = str(BASE_DIR).replace("\\", "/") + "/"
    if path_str.startswith(base_str):
        path_str = path_str[len(base_str):]
    path_str = path_str.removeprefix("./")
    return path_str if path_str else ""

# Loading Data

def clear_and_load_data():
    """
    Scan, then replace the graph contents for every scanner that succeeded.
    Findings of a failed scanner are left as they were. Returns (findings, errors).
    """
    from scanner import run_scanners, ScannerError
    findings, errors = run_scanners()
    if not findings:
        raise ScannerError("All scanners failed, existing data kept. " +
                           "; ".join(f"{k}: {v}" for k, v in errors.items()))
    # One transaction: if loading fails halfway, the previous graph is restored
    with get_driver().session() as session:
        session.execute_write(_load_findings, findings)
        session.execute_write(_record_scan, list(findings), errors)
    kev.update()
    return findings, errors

def _record_scan(tx, succeeded, errors):
    """Remember per scanner when it last worked, because a failed one leaves older findings in place."""
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    tx.run("UNWIND $names AS name MERGE (s:Scanner {name: name}) SET s.finished_at = $now, s.error = null",
           names=succeeded, now=now).consume()
    tx.run("UNWIND $names AS name MERGE (s:Scanner {name: name}) SET s.error = 'failed'", names=list(errors)).consume()

def _load_findings(tx, findings):
    from scanner import is_excluded
    sources = list(findings)
    # Drop old edges but keep the nodes for now, so findings that are still present keep their explanation
    tx.run("MATCH (:File)-[r]->(n) WHERE n.source IN $sources DELETE r", sources=sources).consume()

    paths = []
    for root, dirs, files in os.walk(BASE_DIR):
        rel_root = normalize_path(root + "/")
        dirs[:] = [d for d in dirs if not is_excluded(f"{rel_root}{d}/")]
        paths += [rel_root + file for file in files]
    tx.run("UNWIND $paths AS path MERGE (:File {path: path})", paths=paths).consume()

    #Gitleaks
    git_valid, git_failed= parse_gitleaks_findings(findings.get("gitleaks", []))
    for finding in git_valid:
        file_path=normalize_path(finding.file_path)
        if not file_path or is_excluded(file_path):
            continue
        tx.run("""
            MERGE (f:File {path: $file_path})
            MERGE (s:Secret {rule: $rule, source: 'gitleaks'})
            SET s.line = $line
            MERGE (f)-[r:CONTAINS]->(s)
            SET r.lines = coalesce(r.lines, []) + $line
        """, file_path=file_path, rule=finding.finding_id, line=finding.line_number or 0).consume()

    #BANDIT
    bandit_valid,bandit_failed=parse_bandit_findings(findings.get("bandit", []))
    for finding in bandit_valid:
        file_path = normalize_path(finding.file_path)
        if not file_path or ".." in file_path or is_excluded(file_path):
            continue
        # Nodes are shared per rule, so the line numbers belong on the edge to each file
        tx.run("""
            MERGE (f:File {path: $file_path})
            MERGE (v:Vulnerability {id: $issue_id,  source: 'bandit'})
            SET v.severity = $severity, v.text = $text, v.confidence = $confidence,v.cwe=$cwe
            MERGE (f)-[r:HAS_VULNERABILITY]->(v)
            SET r.lines = coalesce(r.lines, []) + $line
        """,
            file_path=file_path,
            issue_id= finding.finding_id,
            severity=finding.severity.value,
            text=finding.text,
            confidence=finding.confidence or "UNDEFINED",
            cwe=finding.cwe or "",
            line=finding.line_number or 0
        ).consume()

    #TRIVY
    trivy_valid,trivy_failed=parse_trivy_results(findings.get("trivy", []))
    for finding in (f for f in trivy_valid if not f.is_secret):
        target_path = normalize_path(finding.file_path)
        if not target_path or is_excluded(target_path):
            continue
        tx.run("""
            MERGE (f:File {path: $file_path})
            MERGE (v:Vulnerability {id: $vuln_id, source: 'trivy'})
            SET v.severity = $severity, v.title = $title,v.pkg_name=$pkg_name,v.fixed_version=$fixed_version
            MERGE (f)-[r:HAS_VULNERABILITY]->(v)
            SET r.pkg_name = $pkg_name, r.fixed_version = $fixed_version, r.installed_version = $installed_version
        """,
            file_path=target_path,
            vuln_id=finding.finding_id,
            severity=finding.severity.value,
            title=finding.title or "",
            pkg_name=finding.pkg_name or "",
            fixed_version=finding.fixed_version or "",
            installed_version=finding.installed_version or ""
        ).consume()
    trivy_secrets = [f for f in trivy_valid if f.is_secret]
    for finding in trivy_secrets:
        target_path=normalize_path(finding.file_path)
        if not target_path or is_excluded(target_path):
            continue
        tx.run("""
            MERGE (f: File {path: $path})
            MERGE (s:Secret {rule: $rule_id, source: 'trivy'})
            SET s.match= $match
            MERGE (f)-[r:CONTAINS]->(s)
            SET r.lines = coalesce(r.lines, []) + $lines
        """, path=target_path,rule_id=finding.finding_id,match=finding.text[:100],
            lines=[finding.line_number] if finding.line_number else []).consume()

    # Whatever was not re-linked above is gone from the codebase
    tx.run("""
        MATCH (n) WHERE (n:Vulnerability OR n:Secret) AND n.source IN $sources AND NOT (n)--()
        DELETE n
    """, sources=sources).consume()
    tx.run("MATCH (f:File) WHERE NOT f.path IN $paths AND NOT (f)--() DELETE f", paths=paths).consume()

#Statistics
def get_stats():
    if not is_neo4j_available():
        return sample_data.get_stats()
    try:
        with get_driver().session() as session:
            row = session.run("""
                MATCH (f:File) WITH count(f) AS files
                OPTIONAL MATCH (v:Vulnerability) WITH files, count(v) AS vulns
                OPTIONAL MATCH (s:Secret) WITH files, vulns, count(s) AS secrets
                OPTIONAL MATCH (v2:Vulnerability) WHERE toUpper(v2.severity) IN ['CRITICAL', 'HIGH']
                RETURN files, vulns, secrets, count(v2) AS high_critical
            """).single()
            if row:
                return dict(row)
    except Exception:
        pass
    return {"files": 0, "vulns": 0, "secrets": 0, "high_critical": 0}

def get_findings() -> list[dict]:
    """
    One row per file and finding. A finding in several files has several rows with the same node_id.
    Raises if the graph can't be read, so that a failed query is never shown as a clean result.
    """
    if not is_neo4j_available():
        return sample_data.get_findings()
    with get_driver().session() as session:
        return [dict(r) for r in session.run("""
            MATCH (f:File)-[r]->(n)
            WHERE n:Vulnerability OR n:Secret
            RETURN elementId(n) AS node_id,
                f.path AS file,
                labels(n)[0] AS type,
                CASE WHEN n:Vulnerability THEN n.id ELSE n.rule END AS id,
                CASE WHEN n:Vulnerability THEN toUpper(coalesce(n.severity, 'UNKNOWN')) ELSE 'SECRET' END AS severity,
                coalesce(n.source, 'unknown') AS source,
                coalesce(r.lines, []) AS lines,
                coalesce(n.text, n.title, '') AS text,
                n.cwe AS cwe,
                n.confidence AS confidence,
                coalesce(r.pkg_name, n.pkg_name) AS pkg_name,
                r.installed_version AS installed_version,
                coalesce(r.fixed_version, n.fixed_version) AS fixed_version,
                n.explanation AS explanation,
                n.why_dangerous AS why_dangerous,
                n.fix AS fix,
                n.llm_model AS llm_model
        """)]

def get_decisions(live: bool) -> dict[str, dict]:
    """Findings someone decided not to fix. Without a database they last as long as the browser tab."""
    if live:
        with get_driver().session() as session:
            return triage.load(session)
    return st.session_state.setdefault("decisions", {})

def get_scanners(live: bool) -> list[dict]:
    """When each scanner last finished, and whether its latest run failed."""
    if not live:
        return [{"name": name, "finished_at": sample_data.scanned_at(), "failed": False} for name in ui.SCANNERS]
    with get_driver().session() as session:
        return [dict(r) for r in session.run(
            "MATCH (s:Scanner) RETURN s.name AS name, s.finished_at AS finished_at, s.error IS NOT NULL AS failed ORDER BY name")]

@st.cache_data(ttl=10)
def ollama_status():
    from llm import check_ollama_health
    return check_ollama_health()

# Actions, only offered on a local installation

def scan_button(label: str = "Run full scan", disabled: bool = False):
    if st.button(label, disabled=disabled, type="primary", icon=":material/radar:"):
        try:
            with st.spinner("Running Gitleaks, Trivy and Bandit"):
                findings, errors = clear_and_load_data()
            st.session_state["scan_result"] = ({k: len(v) for k, v in findings.items()}, errors)
            st.switch_page(PAGES["findings"])
        except Exception as e:
            st.session_state["scan_error"] = str(e)

def show_scan_result():
    # Kept in session state because st.rerun() clears anything drawn before it
    if "scan_error" in st.session_state:
        st.error(f"Scan failed: {st.session_state.pop('scan_error')}")
    if "scan_result" in st.session_state:
        counts, errors = st.session_state.pop("scan_result")
        summary = ", ".join(f"{ui.SCANNERS.get(k, k)} {n}" for k, n in counts.items())
        if errors:
            kept = ", ".join(ui.SCANNERS.get(k, k) for k in errors)
            st.warning(f"The scan is incomplete. Results: {summary}. Earlier findings were kept for {kept}.")
            for name, err in errors.items():
                st.error(f"{ui.SCANNERS.get(name, name)}: {err}")
        else:
            st.success(f"Scan finished. Results: {summary}.")

def explain_button():
    if not st.button("Explain findings", icon=":material/lightbulb:"):
        return
    from llm import explain_all_findings
    progress = st.progress(0.0, "Starting")
    results = explain_all_findings(lambda current, total, message: progress.progress(current / total, f"{message} ({current}/{total})"))
    progress.empty()
    st.session_state["explain_result"] = results
    st.rerun()

def show_explain_result():
    if "explain_result" not in st.session_state:
        return
    results = st.session_state.pop("explain_result")
    if results.get("error"):
        st.error(results["error"])
    elif results["failed"]:
        st.warning(f"{ui.count(results['success'], 'finding')} explained, {results['failed']} failed.")
    else:
        st.success(f"{ui.count(results['success'], 'finding')} explained.")

def patch_action(finding: dict):
    """Let the agent draft a patch for the selected finding and keep the answer while it stays selected."""
    patches = st.session_state.setdefault("patches", {})
    if st.button("Draft a patch", icon=":material/build:"):
        from agent import run_agent_for_finding
        with st.spinner("Reading the code and drafting a patch"):
            try:
                patches[finding["node_id"]] = run_agent_for_finding(finding["id"], finding["file"])["final_answer"]
            except Exception as e:
                st.error(f"The patch agent failed: {e}")
    if finding["node_id"] in patches:
        st.text_area("Patch agent's answer", patches[finding["node_id"]], height=360)

#Findings page

MAX_ITEMS = 60
VIEWS = {"fixes": ":material/build: Fixes", "findings": ":material/hub: Findings", "table": ":material/table: Table"}

def select(item_id: str):
    # In the address too, so that a link to one item can be shared
    st.session_state["selected"] = item_id
    st.query_params["item"] = item_id

def pick_in_graph(key: str):
    select(st.session_state[key].picked)

def pick_in_table():
    chosen = st.session_state["table"].selection.rows
    if chosen:
        select(st.session_state["table_ids"][chosen[0]])

def keep_view():
    # Clicking the active segment clears it
    if st.session_state["view"]:
        st.session_state["last_view"] = st.session_state["view"]
    else:
        st.session_state["view"] = st.session_state.get("last_view", "fixes")

def toolbar(dismissed: int, any_exploited: bool) -> tuple[str, str, list[str], bool]:
    """Returns (view, search, severities, whether to show dismissed findings)."""
    if "view" not in st.session_state:
        # A shared link opens the view its item belongs to
        shared = st.query_params.get("item", "")
        st.session_state["view"] = "findings" if shared.startswith("finding:") else "fixes"
        st.session_state["last_view"] = st.session_state["view"]
        st.session_state["selected"] = shared
    marks = {"SECRET": ":violet[◆]", "CRITICAL": ":red[●]", "HIGH": ":orange[●]",
             "MEDIUM": ":yellow[●]", "LOW": ":green[●]", "UNKNOWN": ":gray[●]"}
    with st.container(horizontal=True, vertical_alignment="center", key="toolbar"):
        st.segmented_control("View", list(VIEWS), key="view", format_func=VIEWS.get, on_change=keep_view,
                             label_visibility="collapsed")
        search = st.text_input("Search", key="search", icon=":material/search:", width=300, label_visibility="collapsed",
                               placeholder="CVE, file, package or CWE")
        severities = st.pills("Severity", (["EXPLOITED"] if any_exploited else []) + fixes.PRIORITY[:5], key="severities", selection_mode="multi",
                              format_func=lambda s: "Exploited" if s == "EXPLOITED" else f"{marks[s]} {ui.SEVERITY_LABELS[s]}", label_visibility="collapsed")
        show_dismissed = dismissed and st.toggle(
            f"Dismissed ({dismissed})", key="show_dismissed")
    return st.session_state["view"], search, severities, bool(show_dismissed)

def resolve_selection(items: list[dict]) -> dict:
    """The selected item, or after a change of view the one that covers the same finding."""
    selected = next((i for i in items if i["id"] == st.session_state.get("selected")), None)
    if not selected:
        before = st.session_state.get("selected_rows", set())
        selected = next((i for i in items if before & {fixes.row_key(r) for r in i["rows"]}), items[0])
        st.session_state["selected"] = selected["id"]
    st.session_state["selected_rows"] = {fixes.row_key(r) for r in selected["rows"]}
    return selected

def as_csv(items: list[dict]) -> bytes:
    def cell(value):
        # Spreadsheets run cells that start like a formula, and file names come from the scanned code
        text = str(value or "")
        return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["Severity", "Finding", "Rule", "File", "Lines", "Scanner", "Package", "Installed", "Fixed in",
                     "On CISA list since", "Weakness", "Confidence", "Status", "Reason"])
    for item in items:
        for r in item["rows"]:
            decision = r.get("decision") or {}
            writer.writerow(map(cell, [
                ui.SEVERITY_LABELS[item["severity"]], item["title"], r["id"], r["file"],
                " ".join(str(n) for n in r["lines"] if n), ui.SCANNERS.get(r["source"], r["source"]), r["pkg_name"],
                r["installed_version"], r["fixed_version"],
                (r["exploited"] or {}).get("added"), r["cwe"], r["confidence"],
                decision.get("status", "Open"), decision.get("reason")]))
    return out.getvalue().encode("utf-8-sig")

def findings_table(items: list[dict]):
    rows = [(item, r) for item in items for r in item["rows"]]
    st.session_state["table_ids"] = [item["id"] for item, _ in rows]
    st.dataframe([{
        "Severity": ui.SEVERITY_LABELS[item["severity"]] + (", exploited" if r["exploited"] else ""),
        "Finding": item["title"],
        "File": r["file"],
        "Line": min((n for n in r["lines"] if n), default=None),
        "Rule": r["id"],
        "Fixed in": r["fixed_version"] or "",
    } for item, r in rows], key="table", on_select=pick_in_table, selection_mode="single-row", hide_index=True,
        height=min(38 + 35 * len(rows), 640), column_config={
            "Finding": st.column_config.TextColumn(width="medium"), "Line": st.column_config.NumberColumn(width=60)})
    st.download_button("Download CSV", as_csv(items), "vulngraph-findings.csv", "text/csv", icon=":material/download:",
                       on_click="ignore")

def code_for(item: dict, findings: list[dict], live: bool) -> str:
    """The flagged code as HTML. Empty for secrets, and when the file can't be read."""
    row = item["rows"][0]
    if item["severity"] == "SECRET":
        return ""
    hidden = fixes.hidden_lines(row["file"], findings)
    if hidden is None:
        return ""
    from tools import BASE_DIR as project, package_line, read_lines, resolve_project_file
    try:
        code = read_lines(resolve_project_file(row["file"], project)) if live else sample_data.get_code(row["file"])
    except OSError:
        return ""
    lines = [n for n in row["lines"] if n]
    line = package_line(code, row["pkg_name"]) if row["pkg_name"] else min(lines, default=None)
    return ui.code_excerpt(row["file"], fixes.excerpt(code, line, hidden)) if line else ""

def reopen(rows: list[dict], live: bool, is_last: bool):
    if live:
        with get_driver().session() as session:
            triage.remove(session, rows)
    else:
        for r in rows:
            st.session_state["decisions"].pop(fixes.row_key(r), None)
    if is_last:
        st.session_state["show_dismissed"] = False

def dismiss(item: dict, live: bool):
    status, reason = (st.session_state[f"{field}_{item['id']}"] for field in ("status", "reason"))
    if not reason.strip():
        st.session_state["reason_missing"] = True
        return
    decided = triage.decide(item["rows"], status, reason)
    if live:
        with get_driver().session() as session:
            triage.save(session, decided)
    else:
        st.session_state["decisions"].update(decided)

def triage_actions(item: dict, live: bool, is_last: bool):
    if item["rows"][0].get("decision"):
        st.button("Reopen", icon=":material/undo:", on_click=reopen, args=(item["rows"], live, is_last))
        return
    with st.popover("Dismiss", icon=":material/do_not_disturb_on:"):
        # The keys tie what was typed to this item
        with st.form(f"dismiss_{item['id']}", border=False):
            st.radio("Why is this not getting fixed?", triage.STATUSES, key=f"status_{item['id']}")
            st.text_area("Reason", height=80, placeholder="For whoever reads this next", key=f"reason_{item['id']}")
            st.caption("It opens again if a later scan finds it in more places, or CISA lists it as used in attacks."
                       + ("" if live else " In this demo, decisions last until you close the tab."))
            st.form_submit_button("Dismiss", type="primary", on_click=dismiss, args=(item, live))
            if st.session_state.pop("reason_missing", False):
                st.error("Write a reason first.")

def render_detail(item: dict, items: list[dict], findings: list[dict], live: bool):
    row = item["rows"][0]
    with st.container(border=True, key="finding_detail"):
        ui.item_detail(item, code_for(item, findings, live))
        if item["kind"] in ("code", "finding"):
            if not row["explanation"]:
                st.caption("No explanation yet. Use Explain findings to write one." if live
                           else "The demo has no explanation for this finding.")
            if live and item["severity"] != "SECRET":
                patch_action(row)
            elif row.get("patch"):
                ui.saved_patch(row["patch"])
        with st.container(horizontal=True):
            triage_actions(item, live, is_last=len(items) == 1)
            position = items.index(item) + 1
            if position < len(items):
                st.button("Next", icon=":material/arrow_downward:", on_click=select, args=(items[position]["id"],))

def last_scan(scanners: list[dict]) -> str:
    finished = [s["finished_at"] for s in scanners if s["finished_at"]]
    return f" Last scan: {ui.when(max(finished))}." if finished else ""

def failed_scanners(scanners: list[dict]):
    for s in scanners:
        if s["failed"]:
            name = ui.SCANNERS.get(s["name"], s["name"])
            since = f"Its findings are from {ui.when(s['finished_at'])}." if s["finished_at"] else "It has never finished a scan."
            st.warning(f"{name} failed in the last scan. {since}")

def render_findings(live: bool):
    try:
        catalog = kev.load() if live else sample_data.get_kev()
        stats, findings = get_stats(), kev.mark(get_findings(), catalog)
        still_open, dismissed = triage.split(findings, get_decisions(live))
        scanners = get_scanners(live)
    except Exception as e:
        st.error(f"The findings could not be read from Neo4j: {e}")
        return

    if not live:
        label = "Read-only demo" if DEMO_MODE else "Neo4j is not reachable"
        hint = "" if DEMO_MODE else " Start it with <code>docker compose up -d</code> to see your own scans."
        st.html(f'<p class="vg-notice"><b>{label}</b><span>A small made-up web shop, scanned with the real tools.{hint}</span></p>')

    to_fix = fixes.as_fixes(still_open)
    st.title(ui.headline(to_fix) if findings or stats["files"] else "No scan yet", anchor=False)
    if to_fix:
        found = len(fixes.as_findings(still_open))
        st.html(f'<p class="vg-lede">These cover {ui.count(found, "scanner finding")} in {ui.count(stats["files"], "scanned file")}. '
                f"Leaked secrets come first because anyone with the code can use them now, then CVEs known to be used in attacks. The rest follow the scanners' severity.{last_scan(scanners)}</p>")
        if note := ui.exploited_note(still_open, catalog):
            st.html(f'<p class="vg-lede">{note}</p>')

    if live:
        with st.container(horizontal=True, vertical_alignment="center"):
            scan_button()
            if ollama_status():
                explain_button()
            # New CVEs join CISA's list without anything changing in the code
            if st.button("Refresh", icon=":material/refresh:"):
                with st.spinner("Checking CISA's list of exploited vulnerabilities"):
                    kev.update(max_age=timedelta(hours=1))
                st.rerun()
            if not ollama_status():
                st.caption("Ollama is not running, so findings can't be explained. Start it with `ollama serve`.")
        show_scan_result()
        show_explain_result()
    failed_scanners(scanners)
    if catalog["failed"]:
        st.warning("CISA's list of exploited vulnerabilities could not be downloaded. "
                   + ("The last saved copy is in use." if catalog["cves"] else "Use Refresh to try again."))

    if not findings:
        st.info("Nothing to show yet. Run a full scan to fill the graph." if not stats["files"]
                else "The last scan found nothing in these files.")
        return

    view, search, severities, show_dismissed = toolbar(
        len(fixes.as_findings(dismissed)), any(r["exploited"] for r in findings))
    rows = dismissed if show_dismissed else still_open
    every = fixes.as_fixes(rows) if view == "fixes" else fixes.as_findings(rows)
    items = [i for i in every if fixes.matches(i, search) and (
        not severities or i["severity"] in severities or ("EXPLOITED" in severities and i["exploited"]))]
    if not items:
        st.info("Nothing matches the search and severity filter." if every else
                "Everything is dismissed. Turn on Dismissed to see it.")
        return
    if view != "table" and len(items) > MAX_ITEMS and not st.toggle(f"Show all {len(items)}, not only the {MAX_ITEMS} most urgent"):
        items = items[:MAX_ITEMS]
    if view == "findings":
        items = by_file(items)

    item = resolve_selection(items)
    list_col, detail_col = st.columns([10, 7], gap="medium")
    with list_col:
        if len(items) < len(every):
            st.caption(f"Showing {len(items)} of {len(every)}")
        if view == "table":
            findings_table(items)
        else:
            attack_graph(items, item["id"], key=f"graph_{view}", on_pick=lambda: pick_in_graph(f"graph_{view}"),
                         by_urgency=view == "fixes")
    with detail_col:
        render_detail(item, items, findings, live)

def findings_page():
    render_findings(is_neo4j_available())

#Start page

PAGES = {}
PREVIEW_ITEMS = 5
SETUP_GUIDE = "https://github.com/MKR-24/Vulngraph#local-setup"

def open_findings(item: str = ""):
    st.switch_page(PAGES["findings"], query_params={"item": item} if item else None)

def pick_in_preview():
    st.session_state["preview_pick"] = st.session_state["preview"].picked

def scan_requirements(live: bool) -> list[tuple[bool, str, str]]:
    """What a scan needs on this computer: (is it there, name, what to do if not)."""
    from scanner import GITLEAKS_EXE, TRIVY_EXE
    def download(exe: Path, url: str) -> str:
        return f'Not found. <a href="{url}" target="_blank" rel="noopener">Download it</a> and save it as <code>tools/{exe.name}</code>.'
    return [
        (live, "Neo4j", "Not reachable. Start it with <code>docker compose up -d</code>, then reload this page."),
        (GITLEAKS_EXE.exists(), "Gitleaks", download(GITLEAKS_EXE, "https://github.com/gitleaks/gitleaks/releases")),
        (TRIVY_EXE.exists(), "Trivy", download(TRIVY_EXE, "https://github.com/aquasecurity/trivy/releases")),
        (shutil.which("bandit") is not None, "Bandit", "Not found. Install it with <code>pip install -r requirements.txt</code>."),
        (ollama_status(), "Ollama",
         "Not running. It writes the explanations and patches. Start it with <code>ollama serve</code>."),
    ]

def render_sample_preview():
    rows = kev.mark(sample_data.get_findings(), sample_data.get_kev())
    items = fixes.as_fixes(rows)
    st.html(f'<p class="vg-preview"><b>Sample</b> {len(fixes.as_findings(rows))} scanner findings became '
            f"{ui.count(len(items), 'fix', 'fixes')}. These come first:</p>")
    attack_graph(items[:PREVIEW_ITEMS], None, key="preview", on_pick=pick_in_preview)

def start_page():
    live = is_neo4j_available()
    has_results = live and get_stats()["files"] > 0
    is_first_look = not st.session_state.get("seen_start")
    st.session_state["seen_start"] = True
    # Links to an item point at this address, and someone with results wants to see those
    if is_first_look and ("item" in st.query_params or has_results):
        open_findings(st.query_params.get("item", ""))
    if picked := st.session_state.pop("preview_pick", None):
        open_findings(picked)

    can_set_up = not DEMO_MODE and not has_results
    text_col, side_col = st.columns([9, 10], gap="large")
    with text_col:
        st.title("Run your first scan" if can_set_up else "Know what to fix first", anchor=False)
        st.html('<p class="vg-intro">VulnGraph runs Gitleaks, Bandit and Trivy on your code and turns their alerts '
                "into a short list of fixes, the most urgent first.</p>")
        if can_set_up:
            needs = scan_requirements(live)
            scan_button("Run your first scan", disabled=not live or not any(ok for ok, _, _ in needs[1:4]))
            # Only this folder can be scanned so far, so say which one it is
            st.html(f'<p class="vg-lede">This scans the folder <code>{ui.esc(BASE_DIR)}</code> on this computer. '
                    "The results stay in your own database.</p>")
            show_scan_result()
        else:
            with st.container(horizontal=True, vertical_alignment="center"):
                if st.button("Open the sample results" if DEMO_MODE else "Open your findings", type="primary",
                             icon=":material/arrow_forward:"):
                    open_findings()
                if DEMO_MODE:
                    st.link_button("Set it up for your own code", SETUP_GUIDE)
            st.html('<p class="vg-lede">This public version is read-only. It shows a small made-up web shop, '
                    "scanned with the real tools.</p>" if DEMO_MODE
                    else f'<p class="vg-lede">{last_scan(get_scanners(live)).strip()}</p>')
    with side_col:
        if can_set_up:
            ui.checklist("What a scan needs", needs, optional="Ollama")
        elif DEMO_MODE:
            render_sample_preview()

    st.space("medium")
    st.header("How it works", anchor=False)
    st.html("""
    <ol class="vg-steps">
      <li><h3>Scan</h3><p>Gitleaks looks for leaked secrets, Bandit checks the Python code and Trivy checks the dependencies.</p></li>
      <li><h3>Prioritize</h3><p>Alerts with the same fix are grouped. Leaked secrets and CVEs used in real attacks come first.</p></li>
      <li><h3>Explain</h3><p>A Llama 3.2 model running locally explains each finding, using CWE, OWASP and Bandit references.</p></li>
      <li><h3>Patch</h3><p>An agent reads the code around the flagged line and drafts a fix for a person to review.</p></li>
    </ol>""")

#Main Fn
def main():
    st.set_page_config(page_title="VulnGraph", page_icon=":material/hub:", layout="wide")
    st.logo(str(BASE_DIR / "app" / "assets" / "logo.svg"), size="large")
    ui.apply_styles()
    PAGES["start"] = st.Page(start_page, title="Start", icon=":material/home:", default=True)
    PAGES["findings"] = st.Page(findings_page, title="Findings", icon=":material/hub:", url_path="findings")
    PAGES["quality"] = st.Page("app_pages/dashboard.py", title="Explanation quality", icon=":material/fact_check:",
                               url_path="dashboard")
    st.navigation(list(PAGES.values()), position="top").run()

main()
