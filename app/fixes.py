"""
fixes.py - Turn scanner findings into a list of things to fix, most urgent first

Scanners report one finding per CVE and per rule, but one package upgrade closes many CVEs,
and two scanners often report the same leaked key. Nothing here reads the graph or draws.

A row is one finding in one file, as returned by main.get_findings().
An item is what a list shows and what can be selected: {id, kind, title, severity, rows, ...}.
"""
import re
from typing import Optional

# Leaked credentials work for anyone who has the code, no exploit needed, so they come first
PRIORITY = ["SECRET", "CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
URGENT = PRIORITY[:3]
# Bandit's hardcoded password checks. Their message and their line of code contain the password.
PASSWORD_RULES = {"B105", "B106", "B107"}
# Bandit's messages for these are too long for a list. The details still show the message.
SHORT_TITLES = {
    "B301": "Data loaded with pickle", "B303": "Weak hash function", "B324": "Weak hash function",
    "B311": "Random numbers that can be predicted", "B403": "Import of pickle or a similar module",
    "B404": "Import of subprocess", "B506": "YAML loaded without a safe loader",
    "B602": "Command run through a shell", "B603": "Command run without a shell",
    "B607": "Command started without its full path", "B608": "Possible SQL injection",
}


def severity_of(row: dict) -> str:
    return row["severity"] if row["severity"] in PRIORITY else "UNKNOWN"


def row_key(row: dict) -> str:
    """Identifies a finding in a file across scans."""
    return f"{row['source']}|{row['id']}|{row['file']}"


def lines_of(row: dict) -> list[int]:
    """The flagged lines, once each. Empty if the scanner names only the file."""
    return sorted({n for n in row.get("lines") or [] if n})


def short_title(row: dict) -> str:
    return SHORT_TITLES.get(row["id"]) or plain_title(row)


def plain_title(row: dict) -> str:
    """The scanner's own message without Bandit's internal test name, or the rule name for secrets."""
    text = (row.get("text") or "").strip().rstrip(".")
    if row.get("id") in PASSWORD_RULES:
        text = re.sub(r"(password: ).*", r"\1***", text)
    message = re.sub(r"^\w+ — ", "", text)
    if message != text:
        return message[:1].upper() + message[1:]
    if text:
        return text
    words = (row.get("id") or "Unnamed finding").replace("-", " ").replace("_", " ")
    for name in ("AWS", "API", "GitHub", "PAT", "ID", "SSH", "JWT"):
        words = re.sub(rf"\b{name}\b", name, words, flags=re.IGNORECASE)
    return words[:1].upper() + words[1:]


# Versions

def _version(text: str) -> tuple:
    """(numbers, -1 for a pre-release else 0), for comparison. Empty if there is no number."""
    release = re.match(r"\D*(\d+(?:\.\d+)*)", text)
    if not release:
        return ()
    numbers = [int(n) for n in release[1].split(".")]
    while len(numbers) > 1 and numbers[-1] == 0:
        numbers.pop()
    is_pre = re.match(r"[-._]?(a|b|c|rc|alpha|beta|dev|pre)", text[release.end():], re.IGNORECASE)
    return tuple(numbers), -1 if is_pre else 0


def _branch(version: tuple) -> tuple:
    return (version[0] + (0,))[:2]


def upgrade_target(rows: list[dict]) -> Optional[str]:
    """
    Lowest listed version that fixes every finding that has a fix. None if there is no fix at all.
    A finding can list one fixed version per release branch, such as "3.2.5, 4.0.1".
    """
    fixed = [[v.strip() for v in (r.get("fixed_version") or "").split(",") if _version(v)] for r in rows]
    fixed = [versions for versions in fixed if versions]
    if not fixed:
        return None
    installed = max((_version(r.get("installed_version") or "") for r in rows), default=())

    def is_fixed_in(candidate, versions):
        reached = [_version(v) for v in versions if _version(v) <= candidate]
        # 4.0.0 is above 3.2.5 but only 4.0.1 has the fix on that branch
        return len(reached) == len(versions) or any(_branch(v) == _branch(candidate) for v in reached)

    candidates = sorted({v for versions in fixed for v in versions}, key=_version)
    return next((c for c in candidates if _version(c) > installed
                 and all(is_fixed_in(_version(c), versions) for versions in fixed)), candidates[-1])


def is_major_upgrade(installed: Optional[str], target: Optional[str]) -> bool:
    old, new = _version(installed or ""), _version(target or "")
    return bool(old and new) and old[0][0] != new[0][0]


# Items

def _item(item_id: str, kind: str, title: str, rows: list[dict], **extra) -> dict:
    severities = [severity_of(r) for r in rows]
    return {"id": item_id, "kind": kind, "title": title, "rows": rows,
            "severity": min(severities, key=PRIORITY.index),
            "exploited": any(r.get("exploited") for r in rows),
            "files": list(dict.fromkeys(r["file"] for r in rows)),
            "findings": len({(r["source"], r["id"]) for r in rows}), **extra}


def rank(item: dict) -> tuple:
    """Secrets, then CVEs known to be used in attacks whatever their severity, then the scanners' severity."""
    return item["severity"] != "SECRET", not item["exploited"], PRIORITY.index(item["severity"])


def is_urgent(item: dict) -> bool:
    return item["exploited"] or item["severity"] in URGENT


def _urgency(item: dict) -> tuple:
    return rank(item), -item["findings"], item["title"]


def as_findings(rows: list[dict]) -> list[dict]:
    """One item per finding, with all files it is in."""
    groups = {}
    for r in rows:
        groups.setdefault((r["source"], r["type"], r["id"]), []).append(r)
    return sorted((_item(f"finding:{source}:{finding_id}", "finding", short_title(found[0]), found)
                   for (source, _, finding_id), found in groups.items()), key=_urgency)


def as_fixes(rows: list[dict]) -> list[dict]:
    """One item per piece of work: the secrets of a file, a package upgrade, or a code problem."""
    secret_lines = {(r["file"], line) for r in rows if r["type"] == "Secret" for line in r.get("lines") or [] if line}
    secrets, packages, code = {}, {}, {}
    for r in rows:
        lines = [n for n in r.get("lines") or [] if n]
        same_secret = r["id"] in PASSWORD_RULES and lines and all((r["file"], n) in secret_lines for n in lines)
        if r["type"] == "Secret" or same_secret:
            secrets.setdefault(r["file"], []).append(r)
        elif r.get("pkg_name"):
            packages.setdefault((r["file"], r["pkg_name"]), []).append(r)
        else:
            code.setdefault((r["source"], r["id"]), []).append(r)

    items = []
    for file, found in secrets.items():
        items.append(_item(f"secret:{file}", "secret",
                           f"Revoke the secret{'s' if len(found) > 1 else ''} in {file}", found))
    for (file, package), found in packages.items():
        installed = next((r["installed_version"] for r in found if r.get("installed_version")), None)
        target = upgrade_target(found)
        title = f"Upgrade {package} to {target}" if target else f"{package} has no fixed release yet"
        if sum(name == package for _, name in packages) > 1:
            title += f" in {file}"
        items.append(_item(f"package:{file}:{package}", "package", title, found,
                           package=package, installed=installed, target=target))
    for (source, finding_id), found in code.items():
        items.append(_item(f"code:{source}:{finding_id}", "code", short_title(found[0]), found))
    return sorted(items, key=_urgency)


def matches(item: dict, search: str) -> bool:
    """Every word of the search must appear somewhere in the item."""
    text = " ".join([item["title"], *(str(r.get(k) or "") for r in item["rows"]
                                      for k in ("id", "file", "source", "cwe", "pkg_name", "text"))]).lower()
    return all(word in text for word in search.lower().split())


# Code

MAX_LINE = 1000  # characters, for minified files


def hidden_lines(file: str, rows: list[dict]) -> Optional[set[int]]:
    """Lines of a file that hold a secret. None if a secret's line is unknown, so no line is safe to show."""
    hidden = set()
    for r in rows:
        if r["file"] == file and (r["type"] == "Secret" or r["id"] in PASSWORD_RULES):
            lines = {n for n in r.get("lines") or [] if n}
            if not lines:
                return None
            hidden |= lines
    return hidden


def excerpt(code: list[str], line: int, hidden: set[int], around: int = 3) -> list[tuple[int, str, bool]]:
    """(line number, text, is the flagged line) around a line, with lines that hold a secret blanked."""
    if not 1 <= line <= len(code):
        return []
    def shown(n):
        text = code[n - 1]
        return "(hidden, contains a secret)" if n in hidden else text[:MAX_LINE] + " …" * (len(text) > MAX_LINE)
    first, last = max(1, line - around), min(len(code), line + around)
    return [(n, shown(n), n == line) for n in range(first, last + 1)]
