"""
demo.py - Regenerate demo_data.json, the sample data shown to visitors of the public demo

Writes a small, deliberately vulnerable project to a temporary folder, scans it with the
real Gitleaks, Trivy and Bandit, and saves the findings. No data comes from Neo4j or from
this repository, so nothing private can end up in the public demo.

The explanations and patches start out hand-written and are labelled as such. With --llm they
are replaced by the output of your local Ollama model and labelled with the model name.

    python app/demo.py          scan the sample project again (hand-written texts)
    python app/demo.py --llm    keep the findings, generate the texts with Ollama
"""
import argparse
import json
import random
import re
import string
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import kev
from fixes import hidden_lines
from sample_data import DEMO_DATA_PATH as OUTPUT, HAND_WRITTEN
from scanner import run_scanners
from schemas import parse_bandit_findings, parse_gitleaks_findings, parse_trivy_results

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

# finding id -> (patch_description, patched_code, explanation)
PATCHES = {
    "B608": ("Pass the customer name as a query parameter.",
             '''def find_orders(db_path, customer):
    conn = sqlite3.connect(db_path)
    query = "SELECT * FROM orders WHERE customer = ?"
    return conn.execute(query, (customer,)).fetchall()''',
             "The database driver treats the value as data, so it can no longer change the query."),
    "B324": ("Hash passwords with scrypt and a random salt.",
             '''import hashlib
import os


def hash_password(password):
    salt = os.urandom(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=5)
    return salt.hex() + ":" + digest.hex()''',
             "Scrypt is slow by design and the salt makes every hash unique. Existing hashes must be migrated."),
    "B602": ("Run tar directly, without a shell.",
             '''def archive(folder):
    subprocess.run(["tar", "czf", "report.tgz", "--", folder], check=True)''',
             "Without a shell, special characters in the folder name are never interpreted."),
    "B301": ("Store reports as JSON.",
             '''def load_report(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)''',
             "JSON holds only data, so loading a file cannot run code. Existing reports must be converted."),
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
        is_secret = f.is_secret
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
            "confidence": f.confidence, "pkg_name": f.pkg_name,
            "installed_version": f.installed_version, "fixed_version": f.fixed_version,
            "explanation": None, "why_dangerous": None, "fix": None, "llm_model": None, "patch": None,
        })
        if f.line_number:
            entry["lines"].append(f.line_number)
        if f.finding_id in EXPLANATIONS:
            entry.update(zip(("explanation", "why_dangerous", "fix"), EXPLANATIONS[f.finding_id]), llm_model=HAND_WRITTEN)
        if f.finding_id in PATCHES:
            entry["patch"] = dict(zip(("patch_description", "patched_code", "explanation"), PATCHES[f.finding_id]), made_by=HAND_WRITTEN)

    order = ["SECRET", "CRITICAL", "HIGH", "MEDIUM", "LOW"]
    ranked = sorted(findings.values(), key=lambda x: (
        x["explanation"] is None, order.index(x["severity"]) if x["severity"] in order else 9, x["file"], x["id"]))
    catalog = kev.download()
    ids = {f["id"] for f in ranked}
    catalog["cves"] = {cve: entry for cve, entry in catalog["cves"].items() if cve in ids}

    # The code is shown next to the findings, without the lines that hold a secret
    code = {}
    for name, content in SAMPLE_PROJECT.items():
        hidden = hidden_lines(name, ranked)
        if hidden is not None:
            code[name] = ["" if n in hidden else text for n, text in enumerate(content.splitlines(), 1)]
    return {"source": "static_demo", "project": "sample-shop",
            "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "files": sorted(SAMPLE_PROJECT), "code": code, "kev": catalog, "findings": ranked}

def add_llm_output(data: dict) -> None:
    """
    Replace explanations and patches with output from the local Ollama model.
    A text is relabelled only when the model really produced it; on failure the old one stays.
    """
    import llm
    from tools import generate_patch
    if not llm.check_ollama_health():
        raise SystemExit(f"Start Ollama first and run: ollama pull {llm.OLLAMA_MODEL}")

    findings, failed = data["findings"], []
    for i, f in enumerate(findings, 1):
        print(f"[{i}/{len(findings)}] {f['id']}", flush=True)
        line = f["lines"][0] if f["lines"] else 0
        node = {**f, "rule": f["id"], "line": line}
        answer = llm.call_ollama(llm.build_prompt(node, f["type"]))
        texts = {k: llm._to_str((answer or {}).get(k)).strip() for k in ("explanation", "why_dangerous", "fix")}
        if all(texts.values()):
            f.update(texts, llm_model=llm.OLLAMA_MODEL)
        else:
            failed.append(f"{f['id']} explanation")

        # Same scope as the hand-written patches: code findings, not secrets or dependency versions
        if f["id"] not in PATCHES:
            continue
        code = SAMPLE_PROJECT[f["file"]].splitlines()
        snippet = "\n".join(f"{'>>>' if n == line else '   '}{n:4d} | {text}" for n, text in enumerate(code, 1))
        result = generate_patch(f["file"], line, f["id"], snippet, f["text"])
        patch = {k: llm._to_str(result.metadata.get("patch", {}).get(k)).strip()
                 for k in ("patch_description", "patched_code", "explanation")}
        if all(patch.values()):
            f["patch"] = {**patch, "made_by": llm.OLLAMA_MODEL}
        else:
            failed.append(f"{f['id']} patch")
    if failed:
        print(f"Kept the previous text for: {', '.join(failed)}. Run the command again to retry.")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Regenerate the public demo data")
    parser.add_argument("--llm", action="store_true", help="generate explanations and patches with Ollama")
    if parser.parse_args().llm:
        data = json.loads(OUTPUT.read_text(encoding="utf-8"))
        add_llm_output(data)
        print("Read the generated texts before publishing them. Small models make mistakes.")
    else:
        data = build()
    OUTPUT.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(data['findings'])} findings to {OUTPUT}")
