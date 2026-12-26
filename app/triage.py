"""
triage.py - Findings that someone decided not to fix, with the reason

A decision is stored per finding and file, apart from the scan results, so it survives a rescan.
It covers only what was known at the time: the same rule in another file, or on more lines
of the same file, is open again. So is a CVE that CISA has since listed as used in attacks.
"""
from datetime import datetime, timezone

from fixes import row_key
from projects import OWN_ID, adopt_old_nodes

STATUSES = ["Accepted risk", "False positive"]


def decide(rows: list[dict], status: str, reason: str) -> dict[str, dict]:
    if status not in STATUSES or not reason.strip():
        raise ValueError("A decision needs a status and a reason")
    at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    return {row_key(r): {"status": status, "reason": reason.strip(), "at": at, "hits": len(r.get("lines") or []),
                         "exploited": bool(r.get("exploited"))}
            for r in rows}


def split(rows: list[dict], decisions: dict[str, dict]) -> tuple[list[dict], list[dict]]:
    """Returns (open rows, dismissed rows). Dismissed rows carry their decision."""
    still_open, dismissed = [], []
    for r in rows:
        decision = decisions.get(row_key(r))
        is_news = r.get("exploited") and not (decision or {}).get("exploited")
        if decision and not is_news and len(r.get("lines") or []) <= decision["hits"]:
            dismissed.append({**r, "decision": decision})
        else:
            still_open.append(r)
    return still_open, dismissed


# Storage in Neo4j. The nodes have no links, so the graph views and counts never include them.

def load(session, project: str) -> dict[str, dict]:
    return {r["key"]: {k: r[k] for k in ("status", "reason", "at", "hits", "exploited")} for r in session.run(
        "MATCH (d:Decision) WHERE coalesce(d.project, $own) = $project RETURN d.key AS key, d.status AS status, d.reason AS reason, d.at AS at, "
        "d.hits AS hits, d.exploited AS exploited", project=project, own=OWN_ID)}


def save(session, decisions: dict[str, dict], project: str):
    adopt_old_nodes(session)
    session.run("UNWIND $rows AS row MERGE (d:Decision {key: row.key, project: $project}) SET d += row", project=project,
                rows=[{"key": k, **d} for k, d in decisions.items()]).consume()


def remove(session, rows: list[dict], project: str):
    session.run("MATCH (d:Decision) WHERE d.key IN $keys AND coalesce(d.project, $own) = $project DELETE d",
                project=project, own=OWN_ID, keys=[row_key(r) for r in rows]).consume()
