"""Run every analyzer over an evidence folder and assemble the assessment."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, risk, scoring
from .analyzers import ANALYZERS
from .model import Context, Finding


def load_context(evidence: Path, profile: str | None = None) -> Context:
    """Read engagement.json (client name, as-of date) if present."""
    meta_path = evidence / "engagement.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
    as_of = meta.get("as_of")
    when = (datetime.fromisoformat(as_of.replace("Z", "+00:00")) if as_of
            else datetime.now(timezone.utc)).replace(tzinfo=None)
    return Context(
        client=meta.get("client", evidence.name),
        as_of=when,
        profile=profile or meta.get("threat_profile", "ransomware"),
        stale_days=int(meta.get("stale_account_days", 90)),
    )


def assess(evidence: str | Path, profile: str | None = None) -> dict:
    evidence = Path(evidence)
    if not evidence.is_dir():
        raise FileNotFoundError(f"evidence folder not found: {evidence}")
    ctx = load_context(evidence, profile)
    results = []
    skipped = []
    for module in ANALYZERS:
        result = module.analyze(evidence, ctx)
        name = module.__name__.rsplit(".", 1)[-1]
        if result is None:
            skipped.append(name)
        else:
            results.append(result)
    findings: list[Finding] = sorted((f for r in results for f in r.findings),
                                     key=lambda f: (-f.risk, f.id))
    meta_path = evidence / "engagement.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
    return {
        "tool": f"PostureLens {__version__}",
        "client": ctx.client,
        "as_of": ctx.as_of.strftime("%Y-%m-%d"),
        "scope": meta.get("scope", ""),
        "assessor": meta.get("assessor", ""),
        "profile": ctx.profile,
        "analyzers": {r.name: r.stats for r in results},
        "not_assessed": skipped,
        "findings": findings,
        "scores": scoring.score(results),
        "risk_register": risk.register(findings),
        "roadmap": risk.roadmap(findings),
        "counts": {s: sum(1 for f in findings if f.severity == s)
                   for s in ("critical", "high", "medium", "low")},
    }
