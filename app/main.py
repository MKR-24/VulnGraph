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
import sample_data
import ui
from graph_view import attack_graph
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
    return findings, errors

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
    for finding in trivy_valid:
        target_path = normalize_path(finding.file_path)
        if not target_path or is_excluded(target_path):
            continue
        tx.run("""
            MERGE (f:File {path: $file_path})
            MERGE (v:Vulnerability {id: $vuln_id, source: 'trivy'})
            SET v.severity = $severity, v.title = $title,v.pkg_name=$pkg_name,v.fixed_version=$fixed_version
            MERGE (f)-[:HAS_VULNERABILITY]->(v)
        """,
            file_path=target_path,
            vuln_id=finding.finding_id,
            severity=finding.severity.value,
            title=finding.title or "",
            pkg_name=finding.pkg_name or "",
            fixed_version=finding.fixed_version or ""
        ).consume()
    trivy_secrets = [f for f in trivy_valid if not f.finding_id.startswith("CVE-")]
    for finding in trivy_secrets:
        target_path=normalize_path(finding.file_path)
        if not target_path or is_excluded(target_path):
            continue
        tx.run("""
            MERGE (f: File {path: $path})
            MERGE (s:Secret {rule: $rule_id, source: 'trivy'})
            SET s.match= $match
            MERGE (f)-[:CONTAINS]->(s)
        """, path=target_path,rule_id=finding.finding_id,match=finding.text[:100]).consume()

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
                n.explanation AS explanation,
                n.why_dangerous AS why_dangerous,
                n.fix AS fix,
                n.llm_model AS llm_model
        """)]

@st.cache_data(ttl=10)
def ollama_status():
    from llm import check_ollama_health
    return check_ollama_health()

# Actions, only offered on a local installation

def scan_button():
    if st.button("Run full scan", type="primary", icon=":material/radar:"):
        try:
            with st.spinner("Running Gitleaks, Trivy and Bandit"):
                findings, errors = clear_and_load_data()
            st.session_state["scan_result"] = ({k: len(v) for k, v in findings.items()}, errors)
            st.rerun()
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

MAX_GRAPH_FINDINGS = 60

def pick_finding():
    st.session_state["selected"] = st.session_state["graph"].picked

def severity_filter(findings: list[dict]) -> list[dict]:
    nodes = {f["node_id"]: f["severity"] for f in findings}
    present = [s for s in ui.SEVERITIES if s in nodes.values()]
    marks = {"CRITICAL": ":red[●]", "HIGH": ":orange[●]", "SECRET": ":violet[◆]", "MEDIUM": ":yellow[●]", "LOW": ":green[●]"}
    chosen = st.pills(
        "Show only", present, selection_mode="multi", key="severities",
        format_func=lambda s: f"{marks[s]} {ui.SEVERITY_LABELS[s]} {list(nodes.values()).count(s)}")
    return [f for f in findings if f["severity"] in chosen] if chosen else findings

def most_urgent(findings: list[dict], limit: int) -> list[dict]:
    keep = list(dict.fromkeys(f["node_id"] for f in sorted(findings, key=ui.severity_rank)))[:limit]
    return [f for f in findings if f["node_id"] in keep]

def render_findings(live: bool):
    try:
        stats, findings = get_stats(), get_findings()
    except Exception as e:
        st.error(f"The findings could not be read from Neo4j: {e}")
        return

    if not live:
        label = "Read-only demo" if DEMO_MODE else "Neo4j is not reachable"
        hint = "" if DEMO_MODE else " Start it with <code>docker compose up -d</code> to see your own scans."
        st.html(f'<p class="vg-notice"><b>{label}</b><span>A small made-up web shop, scanned with the real tools.{hint}</span></p>')

    st.title(ui.headline(stats), anchor=False)
    st.html(f'<p class="vg-lede">{ui.count(stats["files"], "file")} scanned with Gitleaks, Bandit and Trivy. '
            "Each line links a file to a problem found in it. Pick a finding to see what it means and how to fix it.</p>")

    if live:
        with st.container(horizontal=True, vertical_alignment="center"):
            scan_button()
            if ollama_status():
                explain_button()
            if st.button("Refresh", icon=":material/refresh:"):
                st.rerun()
            if not ollama_status():
                st.caption("Ollama is not running, so findings can't be explained. Start it with `ollama serve`.")
        show_scan_result()
        show_explain_result()

    if not findings:
        st.info("Nothing to show yet. Run a full scan to fill the graph." if not stats["files"]
                else "The last scan found nothing in these files.")
        return

    shown = severity_filter(findings)
    total = len({f["node_id"] for f in shown})
    if total > MAX_GRAPH_FINDINGS and not st.toggle(f"Show all {total} findings, not only the {MAX_GRAPH_FINDINGS} most severe"):
        shown = most_urgent(shown, MAX_GRAPH_FINDINGS)

    ids = [f["node_id"] for f in sorted(shown, key=lambda f: (ui.severity_rank(f), not f["explanation"]))]
    if st.session_state.get("selected") not in ids:
        st.session_state["selected"] = ids[0]
    selected = st.session_state["selected"]
    rows = [f for f in findings if f["node_id"] == selected]

    detail_col, graph_col = st.columns([5, 10], gap="medium")
    with detail_col, st.container(border=True, key="finding_detail"):
        ui.finding_detail(rows)
        if not rows[0]["explanation"]:
            st.caption("No explanation yet. Use Explain findings to write one." if live
                       else "The demo has no explanation for this finding.")
        if live:
            patch_action(rows[0])
        elif rows[0].get("patch"):
            ui.saved_patch(rows[0]["patch"])
    with graph_col:
        attack_graph(shown, selected, key="graph", on_pick=pick_finding)

def render_how_it_works():
    st.header("How VulnGraph works", anchor=False)
    st.html("""
    <ol class="vg-steps">
      <li><h3>Scan</h3><p>Gitleaks looks for secrets, Bandit checks the Python code and Trivy checks the dependencies.</p></li>
      <li><h3>Connect</h3><p>Findings are stored in a Neo4j graph and linked to the files they were found in.</p></li>
      <li><h3>Explain</h3><p>A Llama 3.2 model running locally explains each finding, using CWE, OWASP and Bandit references.</p></li>
      <li><h3>Patch</h3><p>An agent reads the code around the flagged line and drafts a fix for a person to review.</p></li>
    </ol>""")
    st.markdown("Scans, explanations and patches run only on a local installation. "
                "[Read the setup guide on GitHub](https://github.com/MKR-24/Vulngraph)")

def findings_page():
    live = is_neo4j_available()
    render_findings(live)
    if not live:
        st.space("medium")
        render_how_it_works()

#Main Fn
def main():
    st.set_page_config(page_title="VulnGraph", page_icon=":material/hub:", layout="wide")
    st.logo(str(BASE_DIR / "app" / "assets" / "logo.svg"), size="large")
    ui.apply_styles()
    st.navigation([
        st.Page(findings_page, title="Findings", icon=":material/hub:", default=True),
        st.Page("app_pages/dashboard.py", title="Explanation quality", icon=":material/fact_check:", url_path="dashboard"),
    ], position="top").run()

main()
