"""
ui.py - Shared look and wording for the dashboard pages

Colors and fonts for native widgets are set in .streamlit/config.toml.
"""
import html
import re
from datetime import datetime

import streamlit as st

from fixes import as_findings, is_major_upgrade, is_urgent, lines_of, plain_title
from kev import CATALOG_URL
from sample_data import source_label

SEVERITY_LABELS = {"CRITICAL": "Critical", "HIGH": "High", "SECRET": "Secret", "MEDIUM": "Medium", "LOW": "Low",
                   "UNKNOWN": "Unknown"}
SEVERITY_COLORS = {
    "CRITICAL": "#ff6b61", "HIGH": "#f59a4a", "SECRET": "#c98bf2",
    "MEDIUM": "#f0d06a", "LOW": "#58b6a6", "UNKNOWN": "#a3bac1",
}
SCANNERS = {"gitleaks": "Gitleaks", "bandit": "Bandit", "trivy": "Trivy"}

_CSS = """
<style>
[data-testid="stMainBlockContainer"] { padding-top: 4.75rem; padding-bottom: 4rem; }
[data-testid="stMain"] a { color: #7fd0e6; }

.vg-intro { max-width: 46ch; margin: 0; font-size: 1.1875rem; line-height: 1.5; text-wrap: pretty; }
.vg-lede code { overflow-wrap: anywhere; }
.vg-preview { margin: 0; color: #a3bac1; }
.vg-preview b { margin-right: 8px; padding: 2px 10px; border-radius: 4px; background: #e6f0f1; color: #10262e; font-weight: 600; }
.vg-needs { padding: 20px 24px; border: 1px solid #2c4c58; border-radius: 8px; }
.vg-needs h2 { font-size: 1.1875rem; padding: 0; margin: 0 0 8px; }
.vg-needs ul { list-style: none; margin: 0; padding: 0 !important; }
.vg-needs li { display: grid; grid-template-columns: 1.5rem auto 1fr; column-gap: 0; margin: 0; padding: 10px 0; line-height: 1.5; }
.vg-needs li + li { border-top: 1px solid #2c4c58; }
.vg-needs span { grid-column: 2 / 4; color: #a3bac1; }
.vg-needs i { font-style: normal; }
.vg-needs .ok i { color: #58b6a6; }
.vg-needs .missing i { color: #f0d06a; }
.vg-lede { max-width: 125ch; color: #a3bac1; margin: 0; }
.vg-project { overflow-wrap: anywhere; color: #a3bac1; }
.vg-project b { color: #e6f0f1; }
.vg-notice { display: flex; flex-wrap: wrap; align-items: baseline; gap: 4px 12px; margin: 0; color: #a3bac1; }
.vg-notice b { padding: 2px 10px; border-radius: 4px; background: #e6f0f1; color: #10262e; font-weight: 600; }

.st-key-finding_detail { scroll-margin-top: 4.5rem; }
.vg-detail { overflow-wrap: anywhere; }
.vg-detail h2 { font-size: 1.375rem; line-height: 1.3; padding: 0; margin: 10px 0 12px; text-wrap: balance; }
.vg-detail h3 { font-size: 1rem; line-height: 1.4; padding: 0; margin: 18px 0 4px; }
.vg-detail p { margin: 0; line-height: 1.55; }
.vg-detail dl { display: grid; grid-template-columns: auto 1fr; gap: 4px 16px; margin: 0; padding: 0 !important; }  /* Streamlit indents lists */
.vg-detail dt { color: #a3bac1; font-weight: 400; }
.vg-detail dd { margin: 0; }
.vg-detail .vg-source { margin-top: 18px; font-size: 0.875rem; color: #a3bac1; }
.vg-severity { display: inline-flex; align-items: center; gap: 8px; font-weight: 600; }
.vg-severity i { width: 12px; height: 12px; border-radius: 50%; }
.vg-severity i.secret { border-radius: 1px; transform: rotate(45deg) scale(0.85); }
.vg-fix { margin-top: 18px; padding: 12px 14px; border-radius: 6px; background: #1d3b46; }
.vg-detail .vg-fix h3 { margin-top: 0; }
.vg-fix ol { margin: 0; padding-left: 1.25rem; }
.vg-fix li { margin: 0 0 4px; line-height: 1.5; }
.vg-covered { list-style: none; margin: 0; padding: 0 !important; }
.vg-covered > li { margin: 0; padding: 8px 0; border-top: 1px solid #2c4c58; }
.vg-covered .t i { display: inline-block; width: 10px; height: 10px; margin-right: 8px; border-radius: 50%; }
.vg-covered .t i.secret { border-radius: 1px; transform: rotate(45deg) scale(0.85); }
.vg-lede p { margin: 0; }
.vg-order p { margin: 6px 0 0; }
.vg-order summary, .vg-detail dd summary { color: #7fd0e6; }
:is(.vg-covered, .vg-order, .vg-detail dd) summary { width: fit-content; cursor: pointer; }
.vg-undo { margin: 0; }
.st-key-undo_notice { padding: 8px 14px; border-radius: 6px; background: #1d3b46; }
[data-testid="stLayoutWrapper"]:has(> .st-key-back_to_list) { display: none; }
.st-key-browser_bridge { position: absolute; height: 0; }
.vg-back { display: block; padding: 10px 0; }
:is(.vg-covered, .vg-order, .vg-detail dd) summary:focus-visible, .vg-back:focus-visible, [data-testid="stTopNavLink"]:focus-visible { outline: 2px solid #7fd0e6; outline-offset: 2px; }
.vg-detail .vg-covered .vg-source { margin-top: 2px; }
.vg-detail .vg-exploited { margin-top: 8px; }
.vg-exploited b { margin-right: 4px; padding: 1px 7px; border-radius: 4px; background: #e6f0f1; color: #10262e; font-size: 0.8125rem; font-weight: 600; }
.vg-code { margin: 0; padding: 8px 0; border-radius: 6px; background: #0b1c22; font: 0.8125rem/1.6 "Red Hat Mono", monospace; overflow-wrap: normal; }
/* Long lines wrap below their own text, because the part that matters is often at the end */
.vg-code span { display: block; padding: 0 12px 0 3.5rem; text-indent: -3.5rem; white-space: pre-wrap; overflow-wrap: anywhere; }
.vg-code .on { background: #2b4a57; box-shadow: inset 3px 0 #7fd0e6; }
.vg-code b { display: inline-block; width: 2.75rem; margin-right: 0.75rem; text-align: right; text-indent: 0; font-weight: 400; color: #a3bac1; user-select: none; }
/* The theme's blue is too dark for text */
:is([data-testid="stBaseButton-segmented_controlActive"], [data-testid="stBaseButton-pillsActive"]) { color: #e6f0f1; background: #234552; }

/* The outline of a control needs a contrast of 3 to be seen */
[data-testid="stTextInputRootElement"], [data-testid="stMain"] [data-baseweb="select"] > div { border-color: #64879a; }
[data-testid="stExpandSidebarButton"]::after { content: "Menu"; margin-left: 4px; color: #e6f0f1; font-size: 1rem; }

.vg-steps { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 24px 32px; margin: 0; padding: 0 !important; list-style: none; counter-reset: step; }
.vg-steps li { counter-increment: step; margin: 0; }
.vg-steps h3 { font-size: 1.0625rem; padding: 0; margin: 0 0 4px; }
.vg-steps h3::before { content: counter(step) ". "; }
.vg-steps p { margin: 0; color: #a3bac1; line-height: 1.55; }

.vg-weights { display: grid; grid-template-columns: 5fr 3fr 2fr; gap: 2px; }
.vg-weights > div { padding-right: 20px; }
.vg-weights .bar { height: 12px; margin-right: -20px; }
.vg-weights > div:first-child .bar { border-radius: 4px 0 0 4px; }
.vg-weights > div:last-child .bar { border-radius: 0 4px 4px 0; margin-right: 0; }
.vg-weights h3 { font-size: 1.0625rem; padding: 0; margin: 14px 0 4px; }
.vg-weights p { margin: 0; color: #a3bac1; line-height: 1.55; }

/* The details stay in view while the list scrolls */
@media (min-width: 641px) {
  [data-testid="stColumn"]:has(.st-key-finding_detail) { position: sticky; top: 4.5rem; align-self: flex-start; }
  .st-key-finding_detail { max-height: calc(100vh - 6rem); overflow-y: auto; }
}
@media (pointer: coarse) {
  .st-key-toolbar button, .st-key-finding_detail button, [data-testid="stExpandSidebarButton"] { min-height: 44px; }
  :is(.vg-covered, .vg-order, .vg-detail dd) summary { padding: 8px 0; }
}
@media (max-width: 640px) {
  [data-testid="stHeading"] h1 { font-size: 1.5rem; padding: 0; }
  [data-testid="stMainBlockContainer"] { padding-top: 4rem; }
  [data-testid="stLayoutWrapper"]:has(> .st-key-back_to_list) { display: flex; position: sticky; top: 3.75rem; z-index: 2; background: #10262e; }
  /* The severities scroll sideways instead of filling three rows */
  .st-key-severities [role="group"] { flex-wrap: nowrap; overflow-x: auto; }
  .st-key-severities [role="group"] > * { flex: none; }
  .vg-weights { grid-template-columns: 1fr; gap: 20px; }
  .vg-weights > div { padding-right: 0; }
  .vg-weights .bar, .vg-weights > div .bar { margin-right: 0; border-radius: 4px !important; }
  .vg-weights > div:nth-child(2) .bar { width: 60%; }
  .vg-weights > div:nth-child(3) .bar { width: 40%; }
}
</style>
"""


def apply_styles():
    st.html(_CSS)


def count(n: int, noun: str, plural: str = "") -> str:
    return f"{n} {noun}" if n == 1 else f"{n} {plural or noun + 's'}"


def headline(fixes: list[dict]) -> str:
    if not fixes:
        return "Nothing open to fix"
    urgent = sum(map(is_urgent, fixes))
    return f"{count(len(fixes), 'thing')} to fix, {urgent or 'none'} urgent"


def when(timestamp: str) -> str:
    """A stored UTC time in the time zone of the machine that runs the dashboard."""
    at = datetime.fromisoformat(timestamp).astimezone()
    return f"{at.day} {at:%B %Y, %H:%M} {at.tzname()}"


def day(timestamp: str) -> str:
    at = datetime.fromisoformat(timestamp)
    return f"{at.day} {at:%B %Y}"


def exploited_note(rows: list[dict], catalog: dict) -> str:
    """One sentence on what CISA's list says about these findings. Never reads as an all-clear."""
    cves = {r["id"]: r["exploited"] for r in rows if r["id"].startswith("CVE-")}
    if not cves:
        return ""
    if not catalog["cves"] and not catalog["released"]:
        return "CISA's list of exploited vulnerabilities has not been downloaded, so no CVE is marked as exploited."
    listed = sum(map(bool, cves.values()))
    found = (f"{listed} of {count(len(cves), 'CVE')} {'is' if listed == 1 else 'are'}" if listed
             else "The one CVE found is not" if len(cves) == 1 else f"None of the {len(cves)} CVEs is")
    return (f"{found} on CISA's list of exploited vulnerabilities ({day(catalog['released'])}). "
            "A CVE missing from the list may still be exploited.")


def _exploited(row: dict) -> str:
    entry = row.get("exploited")
    if not entry:
        return ""
    ransomware = " Ransomware groups have used it." if entry["ransomware"] else ""
    return (f'<p class="vg-exploited"><b>Exploited</b> Used in real attacks. On <a href="{CATALOG_URL}{esc(row["id"])}" '
            f'target="_blank" rel="noopener">CISA\'s list</a> since {day(entry["added"])}.{ransomware}</p>')


def esc(value) -> str:
    return html.escape(str(value))


def scanner_name(row: dict) -> str:
    return esc(SCANNERS.get(row["source"], row["source"]))


def rule_link(row: dict) -> str:
    """The finding's id, linked to its public description where there is one."""
    finding_id = esc(row["id"])
    for pattern, url in (("CVE-", "https://nvd.nist.gov/vuln/detail/"), ("GHSA-", "https://github.com/advisories/")):
        if row["id"].startswith(pattern):
            return f'<a href="{url}{finding_id}" target="_blank" rel="noopener">{finding_id}</a>'
    return f"<code>{finding_id}</code>"


def checklist(title: str, entries: list[tuple[bool, str, str]], optional: str = ""):
    """entries: (is it there, name, HTML with what to do if not). The optional one is no problem when missing."""
    rows = "".join(
        f'<li class="{"ok" if ok else "" if name == optional else "missing"}"><i aria-hidden="true">'
        f'{"✓" if ok else "–" if name == optional else "!"}</i><b>{esc(name)}</b>{"&nbsp;(optional)" if name == optional else ""}'
        f"<span>{'Ready' if ok else hint}</span></li>" for ok, name, hint in entries)
    st.html(f'<div class="vg-needs"><h2>{esc(title)}</h2><ul>{rows}</ul></div>')


def _source(project: dict) -> str:
    if project["url"]:
        return f'<a href="{esc(project["url"])}" target="_blank" rel="noopener">{esc(project["url"].removeprefix("https://"))}</a>'
    return f"<code>{esc(project['path'])}</code>"


def project_source(project: dict, with_name: bool):
    name = f"<b>{esc(project['name'])}</b> " if with_name else ""
    st.html(f'<p class="vg-lede vg-project">{name}{_source(project)}</p>')


def project_entry(project: dict):
    scanned = f"Scanned {when(project['scanned_at'])}" if project["scanned_at"] else "Scanned"
    st.html(f'<div class="vg-project"><b>{esc(project["name"])}</b><br>{_source(project)}<br><small>{scanned}</small></div>')


def severity_mark(severity: str) -> str:
    shape = ' class="secret"' if severity == "SECRET" else ""
    return f'<i{shape} style="background:{SEVERITY_COLORS[severity]}"></i>'


def _short(entries: list[str], limit: int, separator: str, more: str) -> str:
    """The first entries, and the rest behind a control that says how many there are."""
    rest = entries[limit:]
    if len(rest) < 2:
        return separator.join(entries)
    return (separator.join(entries[:limit])
            + f"<details><summary>{len(rest)} more {more}</summary>{separator.join(rest)}</details>")


def _places(rows: list[dict]) -> str:
    places = []
    for file in dict.fromkeys(r["file"] for r in rows):
        lines = sorted({n for r in rows if r["file"] == file for n in lines_of(r)})
        where = f", line{'s' if len(lines) > 1 else ''} {_short(list(map(str, lines)), 6, ', ', 'lines')}" if lines else ""
        places.append(f"<div>{esc(file)}{where}</div>")
    return _short(places, 5, "", "files")


def _explanation(row: dict) -> str:
    if not row.get("explanation"):
        return ""
    body = f"<h3>What is wrong</h3><p>{esc(row['explanation'])}</p>"
    if row.get("why_dangerous"):
        body += f"<h3>What an attacker can do</h3><p>{esc(row['why_dangerous'])}</p>"
    if row.get("fix"):
        body += f'<div class="vg-fix"><h3>How to fix it</h3><p>{esc(row["fix"])}</p></div>'
    # Live findings without a recorded model were still explained by an LLM
    source = source_label(row["llm_model"]) if row.get("llm_model") else "Generated by a local LLM"
    return f'{body}<p class="vg-source">{esc(source)}.</p>'


def _steps(item: dict) -> str:
    """What to do for work that covers several findings. General advice, not written by an LLM."""
    if item["kind"] == "secret":
        steps = ["Revoke each one at the service that issued it. Deleting the line is not enough, "
                 "because the value stays in the Git history.",
                 "Check that service's access log for use you don't recognize.",
                 "Create a new one and load it from an environment variable or a secrets manager."]
    elif item["target"]:
        steps = [f"Upgrade {esc(item['package'])}"
                 + (f" from {esc(item['installed'])}" if item["installed"] else "") + f" to {esc(item['target'])} or later."]
        if is_major_upgrade(item["installed"], item["target"]):
            steps.append("This is a new major version, so read its release notes and run your tests.")
        unfixed = len({r["id"] for r in item["rows"] if not r.get("fixed_version")})
        if unfixed:
            steps.append(f"{count(unfixed, 'finding')} below {'has' if unfixed == 1 else 'have'} no fixed release yet "
                         "and will stay open.")
    else:
        steps = ["Trivy lists no fixed release. Check whether you use the affected part, or replace the package."]
    text = f"<p>{steps[0]}</p>" if len(steps) == 1 else f"<ol>{''.join(f'<li>{s}</li>' for s in steps)}</ol>"
    return f'<div class="vg-fix"><h3>What to do</h3>{text}</div>'


def _covered(item: dict) -> str:
    """The findings behind a fix, each opening to its explanation."""
    entries = []
    for f in as_findings(item["rows"]):
        row = f["rows"][0]
        facts = [scanner_name(row), rule_link(row)]
        lines = sorted({n for r in f["rows"] for n in lines_of(r)})
        if lines:
            facts.append(f"line{'s' if len(lines) > 1 else ''} {', '.join(map(str, lines))}")
        if row.get("pkg_name"):
            facts.append(f"fixed in {esc(row['fixed_version'])}" if row.get("fixed_version") else "no fix yet")
        head = f'<span class="t">{severity_mark(f["severity"])}{esc(f["title"])}</span>'
        meta = f'<p class="vg-source">{SEVERITY_LABELS[f["severity"]]}, {", ".join(facts)}</p>'
        meta += _exploited(row)
        text = _explanation(row)
        entries.append(f"<li><details><summary>{head}</summary>{text}</details>{meta}</li>" if text
                       else f"<li>{head}{meta}</li>")
    return f'<h3>Covers {count(len(entries), "finding")}</h3><ul class="vg-covered">{"".join(entries)}</ul>'


def back_to_list():
    """Only visible where the details sit below the list. browser.py handles the click."""
    with st.container(key="back_to_list"):
        st.html('<a class="vg-back" href="#">↑ Back to the list</a>')


def dismissed_notice(item: dict):
    st.html(f'<p class="vg-undo">Dismissed “{esc(item["title"])}”.</p>')


def list_intro(numbers: str, exploited: str):
    st.html(f"""
    <div class="vg-lede"><p>{numbers}</p>
      <details class="vg-order"><summary>How this list is ordered</summary>
        <p>Leaked secrets come first because anyone with the code can use them now, then CVEs known to be used in attacks.
        The rest follow the scanners' severity.</p>
        {f"<p>{exploited}</p>" if exploited else ""}
      </details></div>""")


def item_facts(item: dict):
    """What the selected fix or finding is, and where."""
    rows, row = item["rows"], item["rows"][0]
    grouped = item["kind"] in ("secret", "package")
    facts = [("Where", _places(rows))]
    if not grouped:
        facts.append(("Found by", f"{scanner_name(row)}, rule {rule_link(row)}"))
        if item["title"] != plain_title(row):
            facts.append(("Message", esc(plain_title(row))))
        cwe = re.fullmatch(r"CWE-(\d+)", row.get("cwe") or "")
        if cwe:
            facts.append(("Weakness", f'<a href="https://cwe.mitre.org/data/definitions/{cwe[1]}.html" '
                                      f'target="_blank" rel="noopener">{cwe[0]}</a>'))
        if row.get("confidence") in ("HIGH", "MEDIUM", "LOW"):
            facts.append(("Confidence", f"{row['confidence'].capitalize()}, according to {scanner_name(row)}"))
    if row.get("pkg_name"):
        facts.append(("Installed", f"{esc(row['pkg_name'])} {esc(row.get('installed_version') or '')}"))
        if not grouped:
            facts.append(("Fixed in", esc(row.get("fixed_version") or "No release yet")))
    if row.get("decision"):
        d = row["decision"]
        facts.append((esc(d["status"]), f"{esc(d['reason'])}<br><small>{when(d['at'])}</small>"))

    st.html(f"""
    <div class="vg-detail">
      <span class="vg-severity">{severity_mark(item["severity"])}{SEVERITY_LABELS[item["severity"]]}</span>
      <h2>{esc(item["title"])}</h2>
      <dl>{''.join(f'<dt>{k}</dt><dd>{v}</dd>' for k, v in facts)}</dl>
    </div>""")


def item_body(item: dict, row: dict, code: str):
    """What to do about it. row: the place that is shown. code: HTML from code_excerpt()."""
    if item["kind"] in ("secret", "package"):
        body = _steps(item) + _covered(item) + code
    else:
        body = _exploited(row) + code + _explanation(row)
    if body:
        st.html(f'<div class="vg-detail">{body}</div>')


def code_excerpt(file: str, lines: list[tuple[int, str, bool]]) -> str:
    if not lines:
        return ""
    body = "".join(f'<span{" class=on" if on else ""}><b>{n}</b>{esc(text) or " "}</span>' for n, text, on in lines)
    return f'<h3>Code in {esc(file)}</h3><pre class="vg-code">{body}</pre>'


def saved_patch(patch: dict):
    """A patch stored with the sample data."""
    st.subheader("Suggested patch", anchor=False)
    st.text(patch["patch_description"])
    st.code(patch["patched_code"], language="python", wrap_lines=True)
    st.text(patch["explanation"])
    st.caption(f"{source_label(patch['made_by'])}.")
