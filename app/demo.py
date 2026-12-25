"""
demo.py - Regenerate demo_data.json, the sample data shown to visitors of the public demo

Writes a small, deliberately vulnerable project to a temporary folder, scans it with the
real Gitleaks, Trivy and Bandit, and saves the findings. No data comes from Neo4j or from
this repository, so nothing private can end up in the public demo.

The explanations are hand-written and labelled as such; they are not LLM output.

Run with: python app/demo.py
"""
import json
import random
import re
import string
import tempfile
from pathlib import Path

from scanner import run_scanners
from schemas import parse_bandit_findings, parse_gitleaks_findings, parse_trivy_results

OUTPUT = Path(__file__).parent / "demo_data.json"
EXPLAINED_BY = "hand-written sample"

def _fake(length: int, alphabet: str) -> str:
    # Built at runtime so that no token-shaped string is ever committed
    return "".join(random.Random(length).choice(alphabet) for _ in range(length))  # nosec B311

SAMPLE_PROJECT = {
    "shop/orders.py": '''import sqlite3


def find_orders(db_path, customer):
    conn = sqlite3.connect(db_path)
    query = "SELECT * FROM orders WHERE customer = '%s'" % customer
    return conn.execute(query).fetchall()
''',
    "shop/accounts.py": '''import hashlib


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()
''',
    "shop/reports.py": '''import pickle
import subprocess


def archive(folder):
    subprocess.call("tar czf report.tgz " + folder, shell=True)


def load_report(path):
    with open(path, "rb") as f:
        return pickle.load(f)
''',
    "shop/config.py": f'''GITHUB_TOKEN = "ghp_{_fake(36, string.ascii_letters + string.digits)}"
AWS_ACCESS_KEY = "AKIA{_fake(16, string.ascii_uppercase + "234567")}"
''',
    "requirements.txt": "PyYAML==5.3\nJinja2==2.11.2\nrequests==2.19.1\n",
}

# finding id -> (explanation, why_dangerous, fix)
EXPLANATIONS = {
    "B608": ("The SQL query is built by inserting the customer name into the string.",
             "A crafted name can change the query, letting an attacker read or alter any row.",
             "Use a parameterized query: conn.execute('SELECT * FROM orders WHERE customer = ?', (customer,))"),
    "B324": ("Passwords are hashed with MD5, which is fast and has no salt.",
             "If the database leaks, most passwords can be recovered quickly.",
             "Use a password hashing function such as argon2 or bcrypt."),
    "B602": ("A shell command is built from the folder argument and run with shell=True.",
             "A folder name containing shell characters such as ';' runs extra commands on the server.",
             "Pass a list and drop the shell: subprocess.run(['tar', 'czf', 'report.tgz', '--', folder])"),
    "B301": ("A report file is loaded with pickle.",
             "Loading a pickle can run code, so anyone who can supply the file controls the process.",
             "Store reports in a data-only format such as JSON."),
    "github-pat": ("A GitHub personal access token is written directly in the source code.",
                   "Anyone who can read the code can act on GitHub with the token's permissions.",
                   "Revoke the token, then load a new one from an environment variable or secrets manager."),
    "aws-access-key": ("An AWS access key ID is written directly in the source code.",
                       "Together with its secret key it gives access to the AWS account.",
                       "Deactivate the key and use an IAM role or environment variables instead."),
    "CVE-2020-14343": ("This PyYAML version can run code when it parses YAML with the full loader.",
                       "An attacker who supplies a YAML file can take over the process.",
                       "Upgrade to PyYAML 5.4 or later and parse with yaml.safe_load."),
}

def build() -> dict:
    with tempfile.TemporaryDirectory(prefix="sample-shop-") as tmp:
        root = Path(tmp).resolve()
        for name, content in SAMPLE_PROJECT.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        raw, errors = run_scanners(target_dir=str(root))
    if errors:
        raise SystemExit(f"Not writing demo data, scanners failed: {errors}")

    prefix = root.as_posix() + "/"
    parsed = (parse_gitleaks_findings(raw["gitleaks"])[0]
              + parse_bandit_findings(raw["bandit"])[0]
              + parse_trivy_results(raw["trivy"])[0])
    findings = {}
    for f in parsed:
        file = f.file_path.removeprefix(prefix)
        is_secret = f.source.value == "gitleaks" or (f.source.value == "trivy" and not f.pkg_name)
        # Like the graph: one entry per file and rule, with every line it was seen on
        entry = findings.setdefault((file, f.source.value, f.finding_id), {
            "file": file,
            "type": "Secret" if is_secret else "Vulnerability",
            "id": f.finding_id,
            "severity": "SECRET" if is_secret else f.severity.value,
            "source": f.source.value,
            "lines": [],
            # Matched text is left out for secrets, and Bandit quotes hardcoded passwords in its message
            "text": "" if is_secret else re.sub(r"(password: )'.*'", r"\1'***'", f.title or f.text),
            "cwe": f.cwe or ("CWE-798" if is_secret else None),
            "explanation": None, "why_dangerous": None, "fix": None, "llm_model": None,
        })
        if f.line_number:
            entry["lines"].append(f.line_number)
        if f.finding_id in EXPLANATIONS:
            entry.update(zip(("explanation", "why_dangerous", "fix"), EXPLANATIONS[f.finding_id]), llm_model=EXPLAINED_BY)

    order = ["SECRET", "CRITICAL", "HIGH", "MEDIUM", "LOW"]
    ranked = sorted(findings.values(), key=lambda x: (
        x["explanation"] is None, order.index(x["severity"]) if x["severity"] in order else 9, x["file"], x["id"]))
    return {"source": "static_demo", "project": "sample-shop", "files": sorted(SAMPLE_PROJECT), "findings": ranked}

if __name__ == "__main__":
    data = build()
    OUTPUT.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(data['findings'])} findings to {OUTPUT}")
