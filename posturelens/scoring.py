"""Posture scoring.

Methodology (documented in the README):

1. A control is *assessed* only if an analyzer reviewed evidence for it.
   Controls with no evidence are reported as "not assessed", never as passing.
2. Each finding subtracts a severity penalty from every control it maps to:
   critical 2.0, high 1.0, medium 0.5, low 0.25.
3. Scores decay with a half-life instead of dropping linearly, so one
   critical issue hurts but ten of them do not all clamp to zero and the
   score still separates "bad" from "very bad":
       NIST CSF category score = 5 x 0.5 ** (penalty / 6)      (0-5 scale)
   i.e. every 6 penalty points (three criticals or six highs) halve the score.
   Function score = mean of its assessed categories. Maturity labels:
   0-1 Initial, 1-2 Developing, 2-3 Defined, 3-4 Managed, 4-5 Optimized.
   (These are maturity bands, not the official CSF Implementation Tiers.)
4. PCI DSS and CIS control scores = 100 x 0.5 ** (penalty / 6), as a percentage.
5. Overall posture score (0-100) = mean of assessed CSF function scores x 20.
"""

from __future__ import annotations

from collections import defaultdict

from .frameworks import CIS_CONTROLS, CSF_CATEGORIES, CSF_FUNCTIONS, PCI_REQUIREMENTS
from .model import AnalyzerResult, Finding

PENALTY = {"critical": 2.0, "high": 1.0, "medium": 0.5, "low": 0.25}
HALF_LIFE = 6.0
TIERS = [(1, "Initial"), (2, "Developing"), (3, "Defined"), (4, "Managed"), (5.01, "Optimized")]


def decay(penalty: float, full: float) -> float:
    """Score after applying the half-life decay to a penalty total."""
    return full * 0.5 ** (penalty / HALF_LIFE)


def tier(score: float) -> str:
    for upper, name in TIERS:
        if score < upper:
            return name
    return "Optimized"


def penalties(findings: list[Finding], framework: str) -> dict[str, float]:
    out: dict[str, float] = defaultdict(float)
    for f in findings:
        for cid in f.controls.get(framework, []):
            out[cid] += PENALTY[f.severity]
    return out


def assessed_controls(results: list[AnalyzerResult], framework: str) -> set[str]:
    out: set[str] = set()
    for r in results:
        out |= set(r.assessed.get(framework, set()))
    return out


def score(results: list[AnalyzerResult]) -> dict:
    findings = [f for r in results for f in r.findings]
    assessed_csf = assessed_controls(results, "NIST CSF")
    # A category with findings counts as assessed even if not declared.
    for f in findings:
        assessed_csf |= set(f.controls.get("NIST CSF", []))
    pen = penalties(findings, "NIST CSF")

    categories = {}
    for cid, name in CSF_CATEGORIES.items():
        if cid in assessed_csf:
            s = decay(pen.get(cid, 0.0), 5.0)
            categories[cid] = {"name": name, "score": round(s, 2), "tier": tier(s),
                               "penalty": round(pen.get(cid, 0.0), 2), "assessed": True}
        else:
            categories[cid] = {"name": name, "score": None, "tier": "Not assessed",
                               "penalty": 0.0, "assessed": False}

    functions = {}
    for fid, fname in CSF_FUNCTIONS.items():
        cats = [c for cid, c in categories.items() if cid.startswith(fid + ".") and c["assessed"]]
        if cats:
            s = sum(c["score"] for c in cats) / len(cats)
            functions[fid] = {"name": fname, "score": round(s, 2), "tier": tier(s), "assessed_categories": len(cats)}
        else:
            functions[fid] = {"name": fname, "score": None, "tier": "Not assessed", "assessed_categories": 0}

    def pct_scores(framework: str, catalog: dict[str, str]) -> dict:
        assessed = assessed_controls(results, framework) | {
            c for f in findings for c in f.controls.get(framework, [])}
        p = penalties(findings, framework)
        return {cid: ({"name": name, "score": round(decay(p.get(cid, 0.0), 100.0), 1), "assessed": True}
                      if cid in assessed else {"name": name, "score": None, "assessed": False})
                for cid, name in catalog.items()}

    scored = [f["score"] for f in functions.values() if f["score"] is not None]
    overall = round(sum(scored) / len(scored) * 20, 1) if scored else None
    return {
        "overall": overall,
        "overall_tier": tier(overall / 20) if overall is not None else "Not assessed",
        "functions": functions,
        "categories": categories,
        "pci": pct_scores("PCI DSS", PCI_REQUIREMENTS),
        "cis": pct_scores("CIS", CIS_CONTROLS),
    }
