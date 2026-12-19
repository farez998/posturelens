"""Log source and SIEM health analyzer.

Input: ``logsources.csv`` with source, type, host, last_seen (ISO timestamp, blank if never),
expected_interval_minutes.

Checks that every critical telemetry type is onboarded (firewall, EDR, DNS, identity, cloud
audit) and that feeds are not stale. A feed is stale when it has been silent for more than
three expected intervals (minimum one hour). Silence of 24 hours or more on a critical source
is rated high, because detections that depend on it are blind for that whole window.
"""

from __future__ import annotations

import csv
from datetime import datetime
from pathlib import Path

from ..frameworks import controls
from ..model import AnalyzerResult, Context, Finding

CRITICAL_TYPES = {
    "firewall": "Network firewall traffic",
    "edr": "Endpoint detection and response",
    "dns": "DNS query logs",
    "identity": "Identity provider / domain controller authentication",
    "cloud_audit": "Cloud control-plane audit (CloudTrail / Azure Activity)",
}
ASSESSED = {
    "NIST CSF": {"DE.CM", "ID.AM"},
    "PCI DSS": {"10"},
    "CIS": {"8"},
}
LOGGING = controls(["DE.CM"], ["10"], ["8"])


def _parse(ts: str) -> datetime | None:
    ts = (ts or "").strip()
    if not ts:
        return None
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).replace(tzinfo=None)


def analyze_inventory(rows: list[dict], ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    n = 0

    def nid() -> str:
        nonlocal n
        n += 1
        return f"LOG-{n:03d}"

    now = ctx.as_of.replace(tzinfo=None)
    present = {r.get("type", "").strip().lower() for r in rows}
    for ltype, desc in CRITICAL_TYPES.items():
        if ltype not in present:
            findings.append(Finding(
                nid(), "logsources", f"Critical log source not onboarded: {desc}", 4, 4,
                f"No '{ltype}' source in the SIEM inventory of {len(rows)} sources.",
                f"Onboard {desc.lower()} to the SIEM, set retention to at least 12 months (PCI DSS 10.5.1) and "
                "add a feed-health alert.",
                controls(["DE.CM", "ID.AM"], ["10"], ["8"]), [ltype], "medium"))
    for r in rows:
        ltype = r.get("type", "").strip().lower()
        last = _parse(r.get("last_seen", ""))
        interval = int(r.get("expected_interval_minutes") or 60)
        threshold = max(60, 3 * interval)
        silent = None if last is None else (now - last).total_seconds() / 60
        if last is not None and silent <= threshold:
            continue
        label = f"{r.get('source')} ({r.get('host', '')})".strip()
        when = "has never sent events" if last is None else f"silent for {silent / 60:.1f} hours"
        critical = ltype in CRITICAL_TYPES
        long_gap = last is None or silent >= 24 * 60
        likelihood, impact = (3, 4) if critical and long_gap else ((3, 3) if critical else (2, 3))
        findings.append(Finding(
            nid(), "logsources", f"Stale log feed: {r.get('source')}", likelihood, impact,
            f"{label} [{ltype}] {when}; expected every {interval} min (stale after {threshold} min).",
            "Restore the forwarder or connector, backfill if possible, and add a SIEM health alert for "
            "silent sources.",
            LOGGING, [label], "low"))
    return findings


def analyze(evidence: Path, ctx: Context) -> AnalyzerResult | None:
    path = evidence / "logsources.csv"
    if not path.exists():
        return None
    with path.open(newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    findings = analyze_inventory(rows, ctx)
    return AnalyzerResult("logsources", findings, ASSESSED, {"sources": len(rows)})
