"""Command-line interface.

    posturelens assess --evidence samples/northwind --out out/northwind [--profile ransomware]
                       [--fail-on high] [--format summary|full]
"""

from __future__ import annotations

import argparse
import sys

from . import engine, report
from .attack import PROFILES
from .model import SEVERITIES


def _summary(a: dict) -> str:
    s = a["scores"]
    lines = [f"{a['client']}: posture {s['overall']}/100 ({s['overall_tier']}), "
             + ", ".join(f"{n} {sev}" for sev, n in a["counts"].items())]
    for fid, f in s["functions"].items():
        score = "n/a" if f["score"] is None else f"{f['score']:.2f}"
        lines.append(f"  {fid} {f['name']:<9} {score:>5}  {f['tier']}")
    lines.append("Top risks:")
    for r in a["risk_register"][:10]:
        lines.append(f"  [{r['rating'].upper():8}] {r['inherent_risk']:>2}  {r['finding_id']:<8} {r['title']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="posturelens",
                                     description="Automated security posture assessment (NIST CSF 2.0, PCI DSS v4.0, CIS v8)")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("assess", help="assess an evidence folder and write the deliverables")
    run.add_argument("--evidence", required=True, help="folder with firewall/, identity/, detections/, logsources.csv")
    run.add_argument("--out", required=True, help="folder for report.html, report.md, findings.json and CSVs")
    run.add_argument("--profile", choices=sorted(PROFILES), help="threat profile for detection gap analysis")
    run.add_argument("--fail-on", choices=SEVERITIES, help="exit 1 if any finding is at or above this severity")
    run.add_argument("--format", choices=["summary", "full"], default="summary", help="console output")
    args = parser.parse_args(argv)

    try:
        assessment = engine.assess(args.evidence, args.profile)
    except (FileNotFoundError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    paths = report.write_all(assessment, args.out)
    print(_summary(assessment))
    if args.format == "full":
        print("\nAll findings:")
        for f in assessment["findings"]:
            print(f"  {f.id:<8} {f.severity:<8} {f.risk:>2}  {f.title}")
    print("\nDeliverables: " + ", ".join(str(p) for p in paths))
    if args.fail_on:
        threshold = SEVERITIES.index(args.fail_on)
        if any(SEVERITIES.index(f.severity) <= threshold for f in assessment["findings"]):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
