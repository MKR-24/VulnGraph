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
import browser
import fixes
import kev
import projects
import sample_data
import triage
import ui
from repo_clone import MAX_CLONE_MB
from same_machine import is_same_machine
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

# Loading Data

def clear_and_load_data(project: dict = projects.OWN):
    """
    Scan a project, then replace its part of the graph for every scanner that succeeded.
    Findings of a failed scanner are left as they were. Returns (findings, errors).
    """
    from scanner import run_scanners, ScannerError
    with projects.checkout(project) as folder:
        findings, errors = run_scanners(str(folder))
        if not findings:
            raise ScannerError("All scanners failed, existing data kept. " +
                               "; ".join(f"{k}: {v}" for k, v in errors.items()))
        with get_driver().session() as session:
            # Without these, every MERGE reads all files of all projects
            for label, name in (("File", "path"), ("Vulnerability", "id"), ("Secret", "rule")):
                session.run(f"CREATE INDEX IF NOT EXISTS FOR (n:{label}) ON (n.project, n.{name})").consume()
            session.execute_write(_store_scan, project, folder, findings, errors)
    kev.update()
    return findings, errors

def _store_scan(tx, project, folder, findings, errors):
    """One transaction: if loading fails halfway, the previous graph is restored."""
    projects.adopt_old_nodes(tx)
    projects.save(tx, project)
    _load_findings(tx, findings, project["id"], folder)
    _record_scan(tx, project["id"], list(findings), errors)

def _record_scan(tx, project, succeeded, errors):
    """Remember per scanner when it last worked, because a failed one leaves older findings in place."""
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    tx.run("UNWIND $names AS name MERGE (s:Scanner {name: name, project: $project}) SET s.finished_at = $now, s.error = null",
           names=succeeded, now=now, project=project).consume()
    tx.run("UNWIND $names AS name MERGE (s:Scanner {name: name, project: $project}) SET s.error = 'failed'", names=list(errors), project=project).consume()

def _load_findings(tx, findings, project, folder):
    from scanner import is_excluded, normalize_path
    sources = list(findings)
    # Drop old edges but keep the nodes for now, so findings that are still present keep their explanation
    tx.run("MATCH (:File {project: $project})-[r]->(n) WHERE n.source IN $sources DELETE r", sources=sources, project=project).consume()

    paths = []
    for root, dirs, files in os.walk(folder):
        rel_root = normalize_path(root + "/", folder)
        dirs[:] = [d for d in dirs if not is_excluded(f"{rel_root}{d}/", folder)]
        paths += [rel_root + file for file in files]
    tx.run("UNWIND $paths AS path MERGE (:File {path: path, project: $project})", paths=paths, project=project).consume()

    #Gitleaks
    git_valid, git_failed= parse_gitleaks_findings(findings.get("gitleaks", []))
    for finding in git_valid:
        file_path=normalize_path(finding.file_path, folder)
        if not file_path or is_excluded(file_path, folder):
            continue
        tx.run("""
            MERGE (f:File {path: $file_path, project: $project})
            MERGE (s:Secret {rule: $rule, source: 'gitleaks', project: $project})
            SET s.line = $line
            MERGE (f)-[r:CONTAINS]->(s)
            SET r.lines = coalesce(r.lines, []) + $line
        """, project=project, file_path=file_path, rule=finding.finding_id, line=finding.line_number or 0).consume()

    #BANDIT
    bandit_valid,bandit_failed=parse_bandit_findings(findings.get("bandit", []))
    for finding in bandit_valid:
        file_path = normalize_path(finding.file_path, folder)
        if not file_path or ".." in file_path or is_excluded(file_path, folder):
            continue
        # Nodes are shared per rule, so the line numbers belong on the edge to each file
        tx.run("""
            MERGE (f:File {path: $file_path, project: $project})
            MERGE (v:Vulnerability {id: $issue_id,  source: 'bandit', project: $project})
            SET v.severity = $severity, v.text = $text, v.confidence = $confidence,v.cwe=$cwe
            MERGE (f)-[r:HAS_VULNERABILITY]->(v)
            SET r.lines = coalesce(r.lines, []) + $line
        """,
            project=project,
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
        target_path = normalize_path(finding.file_path, folder)
        if not target_path or is_excluded(target_path, folder):
            continue
        tx.run("""
            MERGE (f:File {path: $file_path, project: $project})
            MERGE (v:Vulnerability {id: $vuln_id, source: 'trivy', project: $project})
            SET v.severity = $severity, v.title = $title,v.pkg_name=$pkg_name,v.fixed_version=$fixed_version
            MERGE (f)-[r:HAS_VULNERABILITY]->(v)
            SET r.pkg_name = $pkg_name, r.fixed_version = $fixed_version, r.installed_version = $installed_version
        """,
            project=project,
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
        target_path=normalize_path(finding.file_path, folder)
        if not target_path or is_excluded(target_path, folder):
            continue
        tx.run("""
            MERGE (f:File {path: $path, project: $project})
            MERGE (s:Secret {rule: $rule_id, source: 'trivy', project: $project})
            SET s.match= $match
            MERGE (f)-[r:CONTAINS]->(s)
            SET r.lines = coalesce(r.lines, []) + $lines
        """, project=project, path=target_path,rule_id=finding.finding_id,match=finding.text[:100],
            lines=[finding.line_number] if finding.line_number else []).consume()

    # Whatever was not re-linked above is gone from the codebase
    tx.run("""
        MATCH (n {project: $project}) WHERE (n:Vulnerability OR n:Secret) AND n.source IN $sources AND NOT (n)--()
        DELETE n
    """, sources=sources, project=project).consume()
    stored = {r["path"] for r in tx.run("MATCH (f:File {project: $project}) RETURN f.path AS path", project=project)}
    tx.run("UNWIND $gone AS path MATCH (f:File {path: path, project: $project}) WHERE NOT (f)--() DELETE f",
           gone=list(stored - set(paths)), project=project).consume()

#Statistics
def get_stats(project: str = projects.OWN_ID):
    if not is_neo4j_available():
        return sample_data.get_stats()
    try:
        with get_driver().session() as session:
            row = session.run("""
                OPTIONAL MATCH (f:File) WHERE coalesce(f.project, $own) = $project WITH count(f) AS files
                OPTIONAL MATCH (v:Vulnerability) WHERE coalesce(v.project, $own) = $project WITH files, count(v) AS vulns
                OPTIONAL MATCH (s:Secret) WHERE coalesce(s.project, $own) = $project WITH files, vulns, count(s) AS secrets
                OPTIONAL MATCH (v2:Vulnerability) WHERE toUpper(v2.severity) IN ['CRITICAL', 'HIGH'] AND coalesce(v2.project, $own) = $project
                RETURN files, vulns, secrets, count(v2) AS high_critical
            """, project=project, own=projects.OWN_ID).single()
            if row:
                return dict(row)
    except Exception:
        pass
    return {"files": 0, "vulns": 0, "secrets": 0, "high_critical": 0}

def get_findings(project: str = projects.OWN_ID) -> list[dict]:
    """
    One row per file and finding. A finding in several files has several rows with the same node_id.
    Raises if the graph can't be read, so that a failed query is never shown as a clean result.
    """
    if not is_neo4j_available():
        return sample_data.get_findings()
    with get_driver().session() as session:
        return [dict(r) for r in session.run("""
            MATCH (f:File)-[r]->(n)
            WHERE (n:Vulnerability OR n:Secret) AND coalesce(n.project, $own) = $project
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
        """, project=project, own=projects.OWN_ID)]

def get_decisions(project: dict | None) -> dict[str, dict]:
    """Findings someone decided not to fix. Without a database they last as long as the browser tab."""
    if project:
        with get_driver().session() as session:
            return triage.load(session, project["id"])
    return st.session_state.setdefault("decisions", {})

def get_scanners(project: dict | None) -> list[dict]:
    """When each scanner last finished, and whether its latest run failed."""
    if not project:
        return [{"name": name, "finished_at": sample_data.scanned_at(), "failed": False} for name in ui.SCANNERS]
    with get_driver().session() as session:
        return [dict(r) for r in session.run(
            "MATCH (s:Scanner) WHERE coalesce(s.project, $own) = $project "
            "RETURN s.name AS name, s.finished_at AS finished_at, s.error IS NOT NULL AS failed ORDER BY name",
            project=project["id"], own=projects.OWN_ID)]

# Which project is shown

def from_this_computer() -> bool:
    """
    Streamlit also answers other devices in the network. They must not be able to pick a folder
    of this computer, nor read the projects its owner scanned.
    """
    # Streamlit reports a request from the same computer as having no address
    return is_same_machine(st.context.ip_address or "127.0.0.1", st.context.headers)

def scanned_projects() -> list[dict]:
    with get_driver().session() as session:
        found = projects.load(session)
    return found if from_this_computer() else [p for p in found if p["id"] == projects.OWN_ID]

def current_project(scanned: list[dict]) -> dict | None:
    return next((p for p in scanned if p["id"] == st.session_state.get("project_id")), scanned[0] if scanned else None)

def show_project(project_id: str):
    if st.session_state.get("project_id") != project_id:
        for key in ("selected", "selected_rows", "picked", "undo"):
            st.session_state.pop(key, None)
    st.session_state["project_id"] = project_id

def choose_project(project_id: str):
    show_project(project_id)
    # From now on in the address, so that a reload stays on it
    st.session_state["project_chosen"] = True

def pick_project():
    choose_project(st.session_state["project_pick"])

def project_label(project: dict, scanned: list[dict]) -> str:
    same_name = sum(p["name"] == project["name"] for p in scanned) > 1
    return f"{project['name']} ({project['url'] or project['path']})" if same_name else project["name"]

@st.cache_data(ttl=10)
def ollama_status():
    from llm import check_ollama_health
    return check_ollama_health()

# Actions, only offered on a local installation

def scan(project: dict):
    try:
        with st.spinner(f"{'Downloading the repository, then running' if project['url'] else 'Running'} Gitleaks, Trivy and Bandit"):
            findings, errors = clear_and_load_data(project)
    except Exception as e:
        st.session_state["scan_error"] = str(e)
        return
    st.session_state["scan_result"] = (list(findings), errors)
    show_project(project["id"])
    open_findings()

def show_scan_error():
    # Kept in session state because st.rerun() clears anything drawn before it
    if "scan_error" in st.session_state:
        st.error(f"Scan failed: {st.session_state.pop('scan_error')}")

def show_scan_result(findings: list[dict]):
    """findings: what is stored now, so that these numbers match the rest of the page."""
    show_scan_error()
    if "scan_result" not in st.session_state:
        return
    succeeded, errors = st.session_state.pop("scan_result")
    found = {name: [r for r in findings if r["source"] == name] for name in succeeded}
    summary = ", ".join(f"{ui.SCANNERS.get(name, name)} {len(fixes.as_findings(rows))}" for name, rows in found.items())
    if errors:
        kept = ", ".join(ui.SCANNERS.get(k, k) for k in errors)
        st.warning(f"The scan is incomplete. Findings: {summary}. Earlier findings were kept for {kept}.")
        for name, err in errors.items():
            st.error(f"{ui.SCANNERS.get(name, name)}: {err}")
    else:
        st.success(f"Scan finished. Findings: {summary}.")

def explain_button(project: dict):
    if not st.button("Explain findings", icon=":material/lightbulb:"):
        return
    from llm import explain_all_findings
    progress = st.progress(0.0, "Starting")
    results = explain_all_findings(lambda current, total, message: progress.progress(current / total, f"{message} ({current}/{total})"), project=project["id"])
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

def patch_action(finding: dict, project: dict, name_file: bool):
    """Let the agent draft a patch for the finding in one file. The answer stays there for this session."""
    patches = st.session_state.setdefault("patches", {})
    key = (project["id"], fixes.row_key(finding))
    if st.button(f"Draft a patch for {finding['file']}" if name_file else "Draft a patch", icon=":material/build:"):
        from agent import run_agent_for_finding
        with st.spinner("Reading the code and drafting a patch"):
            try:
                patches[key] = run_agent_for_finding(
                    finding["id"], finding["file"], project["id"], projects.root(project))["final_answer"]
            except Exception as e:
                st.error(f"The patch agent failed: {e}")
    if key in patches:
        st.text_area("Patch agent's answer", patches[key], height=360)

#Findings page

MAX_ITEMS = 60
SEVERITY_FILTERS = ["EXPLOITED"] + fixes.PRIORITY[:5]
VIEWS = {"fixes": ":material/build: Fixes", "findings": ":material/hub: Findings", "table": ":material/table: Table"}

def select(item_id: str):
    st.session_state["selected"] = item_id
    st.session_state["picked"] = True
    st.session_state.pop("undo", None)

# The address follows what is shown, so that links, a reload and the Back button work

def read_address():
    """Take over the address when the page opens, and after Back or Forward."""
    state = st.session_state
    moved = state.pop("moved_to", None)
    if moved is None and "address" in state:
        return
    address = dict(st.query_params) if moved is None else moved
    if moved is not None:
        for key in ("project_id", "selected", "selected_rows", "undo"):
            state.pop(key, None)
        state.update(project_chosen="project" in address, picked=False, view="fixes", search="", severities=[])
    state["address"] = address
    if "project" in address:
        show_project(address["project"])
    if "item" in address:
        select(address["item"])
    # A link opens the view its item belongs to
    view = address.get("view") or ("findings" if address.get("item", "").startswith("finding:") else None)
    if view in VIEWS:
        state["view"] = view
    if "search" in address:
        state["search"] = address["search"]
    if "severity" in address:
        state["severities"] = [s for s in address["severity"].split(",") if s in SEVERITY_FILTERS]

def write_address(project: dict | None):
    state = st.session_state
    address = {
        "view": state["view"] if state.get("view", "fixes") != "fixes" else "",
        "item": state["selected"] if state.get("picked") else "",
        "search": state.get("search", ""),
        "severity": ",".join(state.get("severities") or []),
    }
    address = {k: v for k, v in address.items() if v}
    if project and (address or state.get("project_chosen")):
        address["project"] = project["id"]
    # Every write is a step for the Back button. Compared with our own copy, because Streamlit's is old after Back.
    if address != state["address"]:
        state["address"] = address
        st.query_params.from_dict(address)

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

def is_in(item: dict, severity: str) -> bool:
    return item["exploited"] if severity == "EXPLOITED" else item["severity"] == severity

def clear_filters():
    st.session_state.update(search="", severities=[])

def toolbar(dismissed: list[dict], still_open: list[dict]) -> tuple[list[dict], list[dict]]:
    """Returns (items that match the filters, all items of this view)."""
    state = st.session_state
    # Streamlit forgets the value of a control whose labels change, unless it is set again
    for key, default in (("view", "fixes"), ("search", ""), ("severities", [])):
        state[key] = state.get(key) or default
    state["last_view"] = state["view"]
    group = fixes.as_fixes if state["view"] == "fixes" else fixes.as_findings
    every = group(dismissed if dismissed and state.get("show_dismissed") else still_open)
    found = [i for i in every if fixes.matches(i, state["search"])]

    marks = {"SECRET": ":violet[◆]", "CRITICAL": ":red[●]", "HIGH": ":orange[●]", "MEDIUM": ":yellow[●]", "LOW": ":green[●]"}
    def severity_label(severity: str) -> str:
        name = "Exploited" if severity == "EXPLOITED" else f"{marks[severity]} {ui.SEVERITY_LABELS[severity]}"
        return f"{name} {sum(is_in(i, severity) for i in found)}"

    any_exploited = any(r["exploited"] for r in still_open + dismissed)
    with st.container(horizontal=True, vertical_alignment="center", key="toolbar"):
        st.segmented_control("View", list(VIEWS), key="view", format_func=VIEWS.get, on_change=keep_view,
                             label_visibility="collapsed")
        st.text_input("Search findings", key="search", icon=":material/search:", width=300, label_visibility="collapsed",
                      placeholder="CVE, file, package or CWE")
        st.pills("Severity", SEVERITY_FILTERS if any_exploited else SEVERITY_FILTERS[1:], key="severities",
                 selection_mode="multi", format_func=severity_label, label_visibility="collapsed")
        if state["search"] or state["severities"]:
            st.button("Clear filters", icon=":material/close:", type="tertiary", on_click=clear_filters)
        if dismissed:
            st.toggle(f"Dismissed ({len(fixes.as_findings(dismissed))})", key="show_dismissed")
    severities = state["severities"]
    return [i for i in found if not severities or any(is_in(i, s) for s in severities)], every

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

def findings_table(items: list[dict], selected: str):
    rows = [(item, r) for item in items for r in item["rows"]]
    st.session_state["table_ids"] = [item["id"] for item, _ in rows]
    def line_of(row: dict) -> str:
        # Text, because a number column writes "None" for a package. Padded, so that it still sorts by number.
        return f"{lines[0]:>6}" if (lines := fixes.lines_of(row)) else ""
    st.dataframe([{
        "Open": "▶" if item["id"] == selected else "",
        "Severity": ui.SEVERITY_LABELS[item["severity"]] + (", exploited" if r["exploited"] else ""),
        "Finding": item["title"],
        "File": r["file"],
        "Line": line_of(r),
        "Rule": r["id"],
        "Fixed in": r["fixed_version"] or "",
    } for item, r in rows], key="table", on_select=pick_in_table, selection_mode="single-row", hide_index=True,
        height=min(38 + 35 * len(rows), 640), column_config={
            "Open": st.column_config.TextColumn(width=50, help="The row shown in the details"),
            "Finding": st.column_config.TextColumn(width="medium"), "Line": st.column_config.TextColumn(width=60)})
    st.download_button("Download CSV", as_csv(items), "vulngraph-findings.csv", "text/csv", icon=":material/download:",
                       on_click="ignore")

def places_of(item: dict) -> list[tuple[dict, int | None]]:
    """Every (row, line) of a finding. The line is None where the scanner names only the file."""
    return [(r, line) for r in item["rows"] for line in fixes.lines_of(r) or [None]]

def pick_place(item: dict) -> tuple[dict, int | None]:
    """The place whose code and patch are shown. Offers a choice when a finding is in several."""
    places = places_of(item)
    if item["kind"] not in ("code", "finding") or len(places) == 1:
        return places[0]
    def name(i: int) -> str:
        row, line = places[i]
        return f"{row['file']}, line {line}" if line else row["file"]
    return places[st.selectbox(f"Show one of {len(places)} places", range(len(places)), format_func=name, key=f"place_{item['id']}")]

def code_for(item: dict, row: dict, line: int | None, findings: list[dict], project: dict | None) -> str:
    """The flagged code as HTML. Empty for secrets, and when the file can't be read."""
    if item["severity"] == "SECRET":
        return ""
    hidden = fixes.hidden_lines(row["file"], findings)
    if hidden is None:
        return ""
    from tools import package_line, read_lines, resolve_project_file
    try:
        code = read_lines(resolve_project_file(row["file"], projects.root(project))) if project else sample_data.get_code(row["file"])
    except OSError:
        return ""
    if row["pkg_name"]:
        line = package_line(code, row["pkg_name"])
    return ui.code_excerpt(row["file"], fixes.excerpt(code, line, hidden)) if line else ""

def select_neighbour(neighbour: str | None):
    """Go on with the item next to one that leaves the list."""
    if neighbour:
        select(neighbour)
    else:
        st.session_state["show_dismissed"] = False

def reopen(item: dict, project: dict | None, neighbour: str | None):
    if project:
        with get_driver().session() as session:
            triage.remove(session, item["rows"], project["id"])
    else:
        for r in item["rows"]:
            st.session_state["decisions"].pop(fixes.row_key(r), None)
    select_neighbour(neighbour)
    browser.announce(f"Reopened: {item['title']}")

def undo_dismiss(item: dict, project: dict | None):
    reopen(item, project, item["id"])

def dismiss(item: dict, project: dict | None, neighbour: str | None):
    status, reason = (st.session_state[f"{field}_{item['id']}"] for field in ("status", "reason"))
    if not reason.strip():
        st.session_state["reason_missing"] = True
        return
    decided = triage.decide(item["rows"], status, reason)
    if project:
        with get_driver().session() as session:
            triage.save(session, decided, project["id"])
    else:
        st.session_state["decisions"].update(decided)
    select_neighbour(neighbour)
    st.session_state["undo"] = item
    browser.announce(f"Dismissed: {item['title']}")

def undo_notice(project: dict | None):
    if item := st.session_state.get("undo"):
        with st.container(horizontal=True, vertical_alignment="center", key="undo_notice"):
            ui.dismissed_notice(item)
            st.button("Undo", icon=":material/undo:", on_click=undo_dismiss, args=(item, project))

def triage_actions(item: dict, project: dict | None, neighbour: str | None):
    if item["rows"][0].get("decision"):
        st.button("Reopen", icon=":material/undo:", on_click=reopen, args=(item, project, neighbour))
        return
    with st.popover("Dismiss", icon=":material/do_not_disturb_on:"):
        # The keys tie what was typed to this item
        with st.form(f"dismiss_{item['id']}", border=False):
            st.radio("Why is this not getting fixed?", triage.STATUSES, key=f"status_{item['id']}")
            st.text_area("Reason", height=80, placeholder="For whoever reads this next", key=f"reason_{item['id']}")
            st.caption("It opens again if a later scan finds it in more places, or CISA lists it as used in attacks."
                       + ("" if project else " In this demo, decisions last until you close the tab."))
            st.form_submit_button("Dismiss", type="primary", on_click=dismiss, args=(item, project, neighbour))
            if st.session_state.pop("reason_missing", False):
                st.error("Write a reason first.")

def render_detail(item: dict, items: list[dict], findings: list[dict], project: dict | None):
    position = items.index(item)
    following = items[position + 1]["id"] if position + 1 < len(items) else None
    neighbour = following or (items[position - 1]["id"] if position else None)
    with st.container(border=True, key="finding_detail"):
        ui.back_to_list()
        undo_notice(project)
        ui.item_facts(item)
        row, line = pick_place(item)
        ui.item_body(item, row, code_for(item, row, line, findings, project))
        if item["kind"] in ("code", "finding"):
            if not row["explanation"]:
                st.caption("No explanation yet. Use Explain findings to write one." if project
                           else "The demo has no explanation for this finding.")
            if project and item["severity"] != "SECRET":
                patch_action(row, project, name_file=len(item["files"]) > 1)
            elif row.get("patch"):
                ui.saved_patch(row["patch"])
        with st.container(horizontal=True):
            triage_actions(item, project, neighbour)
            if following:
                st.button("Next", icon=":material/arrow_downward:", on_click=select, args=(following,))

def last_scan(scanners: list[dict]) -> str:
    finished = [s["finished_at"] for s in scanners if s["finished_at"]]
    return f"Last scan: {ui.when(max(finished))}." if finished else ""

def failed_scanners(scanners: list[dict]):
    for s in scanners:
        if s["failed"]:
            name = ui.SCANNERS.get(s["name"], s["name"])
            since = f"Its findings are from {ui.when(s['finished_at'])}." if s["finished_at"] else "It has never finished a scan."
            st.warning(f"{name} failed in the last scan. {since}")

def project_bar(project: dict, scanned: list[dict]):
    with st.container(horizontal=True, vertical_alignment="center", key="project_bar"):
        if len(scanned) > 1:
            by_id = {p["id"]: p for p in scanned}
            st.session_state["project_pick"] = project["id"]
            st.selectbox("Project", list(by_id), key="project_pick", on_change=pick_project, width=360,
                         format_func=lambda i: project_label(by_id[i], scanned), label_visibility="collapsed")
        ui.project_source(project, with_name=len(scanned) == 1)

def no_scan_yet():
    st.title("No scan yet", anchor=False)
    st.html('<p class="vg-lede">Findings appear here after the first scan.</p>')
    if st.button("Choose what to scan", type="primary", icon=":material/arrow_forward:"):
        st.switch_page(PAGES["start"])

def render_findings(live: bool):
    """live: the database is there. Otherwise the sample is shown, and project is None."""
    project = None
    try:
        if live:
            scanned = scanned_projects()
            project = current_project(scanned)
            if not project:
                no_scan_yet()
                return
            show_project(project["id"])
        project_id = project["id"] if project else projects.OWN_ID
        catalog = kev.load() if live else sample_data.get_kev()
        stats, findings = get_stats(project_id), kev.mark(get_findings(project_id), catalog)
        still_open, dismissed = triage.split(findings, get_decisions(project))
        scanners = get_scanners(project)
    except Exception as e:
        st.error(f"The findings could not be read from Neo4j: {e}")
        return

    if not live:
        label = "Read-only demo" if DEMO_MODE else "Neo4j is not reachable"
        hint = "" if DEMO_MODE else " Start it with <code>docker compose up -d</code> to see your own scans."
        st.html(f'<p class="vg-notice"><b>{label}</b><span>A small made-up web shop, scanned with the real tools.{hint}</span></p>')

    if project:
        project_bar(project, scanned)
    to_fix = fixes.as_fixes(still_open)
    st.title(ui.headline(to_fix), anchor=False)
    if to_fix:
        found = len(fixes.as_findings(still_open))
        places = sum(len(places_of(i)) for i in fixes.as_findings(still_open))
        ui.list_intro(f"{ui.count(found, 'scanner finding')} in {ui.count(places, 'place')}, "
                      f"from {ui.count(stats['files'], 'scanned file')}. {last_scan(scanners)}",
                      ui.exploited_note(still_open, catalog))

    if live:
        with st.container(horizontal=True, vertical_alignment="center"):
            scan_again = st.button("Scan again", type="primary", icon=":material/radar:")
            if ollama_status():
                explain_button(project)
            # New CVEs join CISA's list without anything changing in the code
            if st.button("Refresh", icon=":material/refresh:"):
                with st.spinner("Checking CISA's list of exploited vulnerabilities"):
                    kev.update(max_age=timedelta(hours=1))
                st.rerun()
            if from_this_computer() and st.button("Scan another project", icon=":material/add:"):
                st.switch_page(PAGES["start"])
            if not ollama_status():
                st.caption("Ollama is not running, so findings can't be explained. Start it with `ollama serve`.")
        if scan_again:
            scan(project)
        show_scan_result(findings)
        show_explain_result()
    failed_scanners(scanners)
    if catalog["failed"]:
        st.warning("CISA's list of exploited vulnerabilities could not be downloaded. "
                   + ("The last saved copy is in use." if catalog["cves"] else "Use Refresh to try again."))

    if not findings:
        st.info("The last scan found nothing in these files.")
        return

    items, every = toolbar(dismissed, still_open)
    view = st.session_state["view"]
    if not items:
        undo_notice(project)
        st.info("Nothing matches the search and severity filter." if every else
                "Everything is dismissed. Turn on Dismissed to see it.")
        browser.announce("Nothing matches")
        write_address(project)
        return
    if view != "table" and len(items) > MAX_ITEMS and not st.toggle(f"Show all {len(items)}, not only the {MAX_ITEMS} most urgent"):
        items = items[:MAX_ITEMS]
    if view == "findings":
        items = by_file(items)

    item = resolve_selection(items)
    write_address(project)
    shown = f"Showing {len(items)} of {len(every)}" if len(items) < len(every) else ""
    if shown and "announce" not in st.session_state:
        browser.announce(shown)
    list_col, detail_col = st.columns([10, 7], gap="medium")
    with list_col, st.container(key="finding_list"):
        if shown:
            st.caption(shown)
        if view == "table":
            findings_table(items, item["id"])
        else:
            attack_graph(items, item["id"], key=f"graph_{view}", on_pick=lambda: pick_in_graph(f"graph_{view}"),
                         by_urgency=view == "fixes")
    with detail_col:
        render_detail(item, items, findings, project)

def findings_page():
    # Someone who came here directly and then picks Start in the menu wants to see it
    st.session_state["seen_start"] = True
    read_address()
    render_findings(is_neo4j_available())

#Start page

PAGES = {}
PREVIEW_ITEMS = 5
SETUP_GUIDE = "https://github.com/MKR-24/Vulngraph#local-setup"

def open_findings(**query):
    st.switch_page(PAGES["findings"], query_params={k: v for k, v in query.items() if v} or None)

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

def scan_form(needs: list[tuple[bool, str, str]], offer_own: bool):
    """Choose what to scan. Only for someone at this computer, because a scan reads its files."""
    if not from_this_computer():
        st.info("New projects can only be added on the computer VulnGraph runs on, at http://localhost:8501.")
        return
    ready = all(ok for ok, name, _ in needs if name == "Neo4j") and any(ok for ok, name, _ in needs if name in ui.SCANNERS.values())
    chosen = None
    with st.form("scan", border=False):
        text = st.text_input("Folder or GitHub repository", key="scan_target", disabled=not ready,
                             placeholder="C:\\Projects\\shop or https://github.com/owner/repo" if os.name == "nt"
                             else "/home/me/shop or https://github.com/owner/repo")
        submitted = st.form_submit_button("Scan", type="primary", icon=":material/radar:", disabled=not ready)
    if offer_own and st.button("Or try it on VulnGraph itself", type="tertiary", disabled=not ready):
        chosen = projects.OWN
    elif submitted:
        try:
            chosen = projects.parse(text)
        except ValueError as e:
            st.error(str(e))
    st.html('<p class="vg-lede">A folder is read where it is and never changed. Public GitHub repositories are downloaded first, '
            f"up to {MAX_CLONE_MB} MB. The results stay in your own database.</p>")
    if chosen:
        scan(chosen)
    show_scan_error()

def remove_project(project: dict):
    try:
        with get_driver().session() as session:
            projects.remove(session, project)
    except Exception as e:
        st.session_state["remove_error"] = f"{project['name']} could not be removed completely: {e}"

def project_list(scanned: list[dict]):
    st.header("Your projects", anchor=False)
    if error := st.session_state.pop("remove_error", None):
        st.error(error)
    for project in scanned:
        with st.container(border=True, horizontal=True, vertical_alignment="center", key=f"project_{project['id']}"):
            ui.project_entry(project)
            if st.button("Open", key=f"open_{project['id']}"):
                choose_project(project["id"])
                open_findings()
            if project["id"] != projects.OWN_ID:
                with st.popover("Remove"):
                    st.write("This deletes its findings, explanations and dismissals from VulnGraph"
                             + (", and the downloaded copy." if project["url"] else ". The folder itself stays as it is."))
                    st.button("Remove project", key=f"remove_{project['id']}", type="primary", on_click=remove_project, args=(project,))

def start_page():
    live = is_neo4j_available()
    scanned = scanned_projects() if live else []
    is_first_look = not st.session_state.get("seen_start")
    st.session_state["seen_start"] = True
    # Links to an item point at this address, and someone with results wants to see those
    if is_first_look and ("item" in st.query_params or scanned):
        open_findings(item=st.query_params.get("item"), project=st.query_params.get("project"))
    if picked := st.session_state.pop("preview_pick", None):
        open_findings(item=picked)

    text_col, side_col = st.columns([9, 10], gap="large")
    needs = [] if DEMO_MODE else scan_requirements(live)
    with text_col:
        st.title("Know what to fix first" if DEMO_MODE else "Scan another project" if scanned else "Scan your first project", anchor=False)
        st.html('<p class="vg-intro">VulnGraph runs Gitleaks, Bandit and Trivy on your code and turns their alerts '
                "into a short list of fixes, the most urgent first.</p>")
        if DEMO_MODE:
            with st.container(horizontal=True, vertical_alignment="center"):
                if st.button("Open the sample results", type="primary", icon=":material/arrow_forward:"):
                    open_findings()
                st.link_button("Set it up for your own code", SETUP_GUIDE)
            st.html('<p class="vg-lede">This public version is read-only. It shows a small made-up web shop, '
                    "scanned with the real tools.</p>")
        else:
            scan_form(needs, offer_own=all(p["id"] != projects.OWN_ID for p in scanned))
    with side_col:
        if DEMO_MODE:
            render_sample_preview()
        elif scanned:
            project_list(scanned)
        else:
            ui.checklist("What a scan needs", needs, optional="Ollama")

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
    page = st.navigation(list(PAGES.values()), position="top")
    if page != PAGES["findings"]:
        # Findings reads the address again when it opens
        for key in ("address", "moved_to"):
            st.session_state.pop(key, None)
    page.run()
    browser.connect()

main()
