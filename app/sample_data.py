"""
sample_data.py - Read-only access to demo_data.json

Used by the API for visitors without a key and by the dashboard in demo mode.
Counts are derived here with the same rules as the graph: one node per rule and scanner.
"""
import json
from functools import lru_cache
from pathlib import Path
from typing import Optional

DEMO_DATA_PATH = Path(__file__).parent / "demo_data.json"

@lru_cache(maxsize=1)
def _load() -> dict:
    return json.loads(DEMO_DATA_PATH.read_text(encoding="utf-8"))

def _node_id(finding: dict) -> str:
    return f"sample:{finding['source']}:{finding['id']}"

def get_findings(severity: Optional[str] = None, source: Optional[str] = None, limit: Optional[int] = None) -> list[dict]:
    rows = [dict(f, node_id=_node_id(f)) for f in _load()["findings"]
            if (not severity or f["severity"] == severity.upper())
            and (not source or f["source"] == source)]
    return rows[:limit]

def get_finding(finding_id: str) -> Optional[dict]:
    return next((f for f in get_findings() if f["id"] == finding_id), None)

def _nodes() -> dict:
    """Distinct vulnerability and secret nodes by node id."""
    return {f["node_id"]: f for f in get_findings()}

def get_stats() -> dict:
    nodes = _nodes().values()
    return {
        "files": len(_load()["files"]),
        "vulns": sum(n["type"] == "Vulnerability" for n in nodes),
        "secrets": sum(n["type"] == "Secret" for n in nodes),
        "high_critical": sum(n["severity"] in ("HIGH", "CRITICAL") for n in nodes),
        "explained": sum(bool(n["explanation"]) for n in nodes),
    }

def get_severity_breakdown() -> list[tuple[str, int]]:
    counts = {}
    for n in _nodes().values():
        if n["type"] == "Vulnerability":
            counts[n["severity"]] = counts.get(n["severity"], 0) + 1
    return sorted(counts.items(), key=lambda kv: -kv[1])

def get_graph(limit: Optional[int] = None) -> tuple[list[dict], list[dict]]:
    """Returns (nodes, edges): {id, label, properties} and {source, target, relationship}."""
    nodes, edges = {}, []
    for f in get_findings(limit=limit):
        file_id = f"sample:file:{f['file']}"
        nodes[file_id] = {"id": file_id, "label": "File", "properties": {"path": f["file"]}}
        is_secret = f["type"] == "Secret"
        props = {"rule" if is_secret else "id": f["id"], "source": f["source"], "cwe": f["cwe"], "explanation": f["explanation"]}
        if is_secret:
            props["line"] = f["lines"][0] if f["lines"] else 0
        else:
            props.update(severity=f["severity"], text=f["text"])
        nodes[f["node_id"]] = {"id": f["node_id"], "label": f["type"], "properties": {k: v for k, v in props.items() if v is not None}}
        edges.append({"source": file_id, "target": f["node_id"],
                      "relationship": "CONTAINS" if is_secret else "HAS_VULNERABILITY"})
    return list(nodes.values()), edges
