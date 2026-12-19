"""Risk register and 30/60/90-day remediation roadmap.

Wave rules (documented in the README):
- 30 days: risk >= 15, or risk >= 8 with low effort
- 60 days: risk >= 8, or low effort
- 90 days: everything else

A finding is a *quick win* when effort is low and risk is at least 6.
Within a wave, items are ordered by risk (highest first), then effort (lowest first).
"""

from __future__ import annotations

from .model import Finding

EFFORT_ORDER = {"low": 0, "medium": 1, "high": 2}
OWNER_BY_ANALYZER = {
    "firewall": "Network Security",
    "identity": "Identity & Access Management",
    "detection": "Security Operations (Detection Engineering)",
    "logsources": "Security Operations (SIEM Engineering)",
}


def wave(f: Finding) -> int:
    if f.risk >= 15 or (f.risk >= 8 and f.effort == "low"):
        return 30
    if f.risk >= 8 or f.effort == "low":
        return 60
    return 90


def quick_win(f: Finding) -> bool:
    return f.effort == "low" and f.risk >= 6


def register(findings: list[Finding]) -> list[dict]:
    """Risk register rows sorted by inherent risk."""
    rows = []
    for f in sorted(findings, key=lambda x: (-x.risk, EFFORT_ORDER[x.effort], x.id)):
        rows.append({
            "risk_id": f"R-{f.id}",
            "finding_id": f.id,
            "title": f.title,
            "likelihood": f.likelihood,
            "impact": f.impact,
            "inherent_risk": f.risk,
            "rating": f.severity,
            "owner": OWNER_BY_ANALYZER.get(f.analyzer, "TBD"),
            "treatment": "Mitigate",
            "remediation": f.remediation,
            "nist_csf": "; ".join(f.controls.get("NIST CSF", [])),
            "pci_dss": "; ".join(f.controls.get("PCI DSS", [])),
            "cis": "; ".join(f.controls.get("CIS", [])),
        })
    return rows


def roadmap(findings: list[Finding]) -> list[dict]:
    rows = []
    for f in sorted(findings, key=lambda x: (wave(x), -x.risk, EFFORT_ORDER[x.effort], x.id)):
        rows.append({
            "wave": f"{wave(f)} days",
            "finding_id": f.id,
            "title": f.title,
            "risk": f.risk,
            "rating": f.severity,
            "effort": f.effort,
            "quick_win": quick_win(f),
            "owner": OWNER_BY_ANALYZER.get(f.analyzer, "TBD"),
            "action": f.remediation,
        })
    return rows
