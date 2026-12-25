"""
ui.py - Shared look and wording for the dashboard pages

Colors and fonts for native widgets are set in .streamlit/config.toml.
"""
import html
import re

import streamlit as st

from sample_data import source_label

# Most urgent first
SEVERITIES = ["CRITICAL", "HIGH", "SECRET", "MEDIUM", "LOW"]
SEVERITY_LABELS = {"CRITICAL": "Critical", "HIGH": "High", "SECRET": "Secret", "MEDIUM": "Medium", "LOW": "Low"}
SEVERITY_COLORS = {
    "CRITICAL": "#ff6b61", "HIGH": "#f59a4a", "SECRET": "#c98bf2",
    "MEDIUM": "#f0d06a", "LOW": "#58b6a6", "UNKNOWN": "#a3bac1",
}
SCANNERS = {"gitleaks": "Gitleaks", "bandit": "Bandit", "trivy": "Trivy"}

_CSS = """
<style>
[data-testid="stMainBlockContainer"] { padding-top: 5.5rem; padding-bottom: 4rem; }
[data-testid="stMain"] a { color: #7fd0e6; }

.vg-lede { max-width: 68ch; color: #a3bac1; margin: 0; }
.vg-notice { display: flex; flex-wrap: wrap; align-items: baseline; gap: 4px 12px; margin: 0; color: #a3bac1; }
.vg-notice b { padding: 2px 10px; border-radius: 4px; background: #e6f0f1; color: #10262e; font-weight: 600; }

.st-key-finding_detail { scroll-margin-top: 4.5rem; }
.vg-detail { overflow-wrap: anywhere; }
.vg-detail h2 { font-size: 1.375rem; line-height: 1.3; padding: 0; margin: 10px 0 12px; text-wrap: balance; }
.vg-detail h3 { font-size: 1rem; line-height: 1.4; padding: 0; margin: 18px 0 4px; }
.vg-detail p { margin: 0; line-height: 1.55; }
.vg-detail dl { display: grid; grid-template-columns: auto 1fr; gap: 4px 16px; margin: 0; }
.vg-detail dt { color: #a3bac1; font-weight: 400; }
.vg-detail dd { margin: 0; }
.vg-detail .vg-source { margin-top: 18px; font-size: 0.875rem; color: #a3bac1; }
.vg-severity { display: inline-flex; align-items: center; gap: 8px; font-weight: 600; }
.vg-severity i { width: 12px; height: 12px; border-radius: 50%; }
.vg-severity i.secret { border-radius: 1px; transform: rotate(45deg) scale(0.85); }
.vg-fix { margin-top: 18px; padding: 12px 14px; border-radius: 6px; background: #1d3b46; }
.vg-fix h3 { margin-top: 0; }

.vg-steps { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 24px 32px; margin: 0; padding: 0; list-style: none; counter-reset: step; }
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

/* The details stay in view while the graph scrolls */
@media (min-width: 641px) {
  [data-testid="stColumn"]:has(.st-key-finding_detail) { position: sticky; top: 4.5rem; align-self: flex-start; }
}
@media (max-width: 640px) {
  [data-testid="stHeading"] h1 { font-size: 1.75rem; }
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


def severity_rank(finding: dict) -> int:
    severity = finding["severity"]
    return SEVERITIES.index(severity) if severity in SEVERITIES else len(SEVERITIES)


def plain_title(finding: dict) -> str:
    """The scanner's own message without Bandit's internal test name, or the rule name for secrets."""
    text = (finding.get("text") or "").strip().rstrip(".")
    message = re.sub(r"^\w+ — ", "", text)
    if message != text:
        return message[:1].upper() + message[1:]
    if text:
        return text
    words = (finding.get("id") or "Unnamed finding").replace("-", " ").replace("_", " ")
    for name in ("AWS", "API", "GitHub", "PAT", "ID", "SSH", "JWT"):
        words = re.sub(rf"\b{name}\b", name, words, flags=re.IGNORECASE)
    return words[:1].upper() + words[1:]


def headline(stats: dict) -> str:
    urgent, secrets = stats["high_critical"], stats["secrets"]
    if not stats["vulns"] and not secrets:
        return "No vulnerabilities or secrets found"
    vulns = count(urgent, "critical or high vulnerability", "critical or high vulnerabilities") if urgent \
        else "No critical or high vulnerabilities"
    return f"{vulns}, {count(secrets, 'secret alert') if secrets else 'no secrets'}"


def finding_detail(rows: list[dict]):
    """rows: the selected finding, once per file it was found in."""
    f = rows[0]
    esc = lambda value: html.escape(str(value))
    severity = f["severity"]
    color = SEVERITY_COLORS.get(severity, SEVERITY_COLORS["UNKNOWN"])
    shape = ' class="secret"' if f["type"] == "Secret" else ""

    places = []
    for row in rows[:5]:
        lines = sorted({n for n in row.get("lines") or [] if n})
        where = f", line{'s' if len(lines) > 1 else ''} {', '.join(map(str, lines[:6]))}" if lines else ""
        places.append(f"{esc(row['file'])}{where}{' and more' if len(lines) > 6 else ''}")
    if len(rows) > 5:
        places.append(f"and {count(len(rows) - 5, 'more file')}")

    facts = [("Found in", "<br>".join(places)),
             ("Found by", f"{esc(SCANNERS.get(f['source'], f['source']))}, rule <code>{esc(f['id'])}</code>")]
    if f["id"].startswith("CVE-"):
        facts[1] = ("Found by", f"{esc(SCANNERS.get(f['source'], f['source']))}, "
                    f'<a href="https://nvd.nist.gov/vuln/detail/{esc(f["id"])}" target="_blank" rel="noopener">{esc(f["id"])}</a>')
    cwe = re.fullmatch(r"CWE-(\d+)", f.get("cwe") or "")
    if cwe:
        facts.append(("Weakness", f'<a href="https://cwe.mitre.org/data/definitions/{cwe[1]}.html" '
                                  f'target="_blank" rel="noopener">{cwe[0]}</a>'))

    body = ""
    if f.get("explanation"):
        body = f"<h3>What is wrong</h3><p>{esc(f['explanation'])}</p>"
        if f.get("why_dangerous"):
            body += f"<h3>What an attacker can do</h3><p>{esc(f['why_dangerous'])}</p>"
        if f.get("fix"):
            body += f'<div class="vg-fix"><h3>How to fix it</h3><p>{esc(f["fix"])}</p></div>'
        # Live findings without a recorded model were still explained by an LLM
        source = source_label(f["llm_model"]) if f.get("llm_model") else "Generated by a local LLM"
        body += f'<p class="vg-source">{esc(source)}.</p>'

    st.html(f"""
    <div class="vg-detail">
      <span class="vg-severity"><i{shape} style="background:{color}"></i>{SEVERITY_LABELS.get(severity, 'Unknown severity')}</span>
      <h2>{esc(plain_title(f))}</h2>
      <dl>{''.join(f'<dt>{k}</dt><dd>{v}</dd>' for k, v in facts)}</dl>
      {body}
    </div>""")


def saved_patch(patch: dict):
    """A patch stored with the sample data."""
    st.subheader("Suggested patch", anchor=False)
    st.text(patch["patch_description"])
    st.code(patch["patched_code"], language="python", wrap_lines=True)
    st.text(patch["explanation"])
    st.caption(f"{source_label(patch['made_by'])}.")
