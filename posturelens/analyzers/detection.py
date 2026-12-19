"""Detection-engineering coverage analyzer.

Inputs:
- ``detections/sigma/*.yml``: Sigma rules (ATT&CK ids in ``tags`` as ``attack.t1059.001``)
- ``detections/*.conf``: Splunk savedsearches.conf stanzas; ATT&CK ids are read from
  ``action.correlationsearch.annotations`` (Enterprise Security) or a ``mitre_attack`` key, and
  ``disabled = 1`` rules are counted as not deployed

Computes ATT&CK coverage per tactic over the bundled matrix, then checks the
techniques in the selected threat profile (ransomware by default) for blind
spots. Each uncovered profile technique becomes a finding, because that is
the gap an adversary playing that profile would walk through unseen.
"""

from __future__ import annotations

from pathlib import Path

from ..attack import PROFILES, TACTICS, TECHNIQUE_RE, TECHNIQUES, covered_techniques, tactic_name
from ..frameworks import controls
from ..model import AnalyzerResult, Context, Finding
from ..yamlish import YamlError, loads_all

ASSESSED = {
    "NIST CSF": {"DE.CM", "DE.AE"},
    "PCI DSS": {"10", "11"},
    "CIS": {"8", "13"},
}
DETECT = controls(["DE.CM", "DE.AE"], ["10", "11"], ["8", "13"])
LOW_TACTIC_COVERAGE = 1 / 3


def parse_sigma(path: Path) -> list[dict]:
    """Return one record per Sigma document: title, techniques, enabled."""
    records = []
    for doc in loads_all(path.read_text(encoding="utf-8")):
        if not isinstance(doc, dict) or "title" not in doc:
            continue
        tags = [str(t) for t in (doc.get("tags") or [])]
        techniques = {t.split("attack.", 1)[1].upper() for t in tags
                      if t.lower().startswith("attack.t") and TECHNIQUE_RE.fullmatch(t.split("attack.", 1)[1])}
        status = str(doc.get("status", "stable")).lower()
        records.append({"title": str(doc["title"]), "source": f"sigma:{path.name}",
                        "techniques": techniques, "enabled": status not in ("deprecated", "unsupported")})
    return records


def parse_savedsearches(path: Path) -> list[dict]:
    """Parse savedsearches.conf (INI-like, with backslash line continuation)."""
    stanzas: dict[str, dict[str, str]] = {}
    current = None
    pending_key, pending_val = None, ""
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.rstrip()
        if pending_key is not None:
            pending_val += "\n" + line.rstrip("\\")
            if not line.endswith("\\"):
                stanzas[current][pending_key] = pending_val
                pending_key = None
            continue
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1]
            stanzas[current] = {}
        elif current is not None and "=" in line:
            key, _, value = line.partition("=")
            key, value = key.strip(), value.strip()
            if value.endswith("\\"):
                pending_key, pending_val = key, value.rstrip("\\")
            else:
                stanzas[current][key] = value
    records = []
    for name, kv in stanzas.items():
        if name == "default":
            continue
        meta = " ".join(v for k, v in kv.items() if "annotations" in k or "mitre" in k.lower())
        records.append({"title": name, "source": f"splunk:{path.name}",
                        "techniques": {t.upper() for t in TECHNIQUE_RE.findall(meta)},
                        "enabled": kv.get("disabled", "0").strip() not in ("1", "true")})
    return records


def coverage(records: list[dict]) -> dict:
    """Coverage of the bundled matrix by enabled rules, per tactic and overall."""
    enabled_tags = set().union(*(r["techniques"] for r in records if r["enabled"])) if records else set()
    covered = covered_techniques(enabled_tags)
    per_tactic = {}
    for tid, _ in TACTICS:
        techs = [t for t, (_, tac) in TECHNIQUES.items() if tac == tid]
        hit = [t for t in techs if t in covered]
        per_tactic[tid] = {"total": len(techs), "covered": len(hit), "ratio": len(hit) / len(techs)}
    return {"covered": covered, "per_tactic": per_tactic,
            "ratio": len(covered) / len(TECHNIQUES)}


def analyze(evidence: Path, ctx: Context) -> AnalyzerResult | None:
    folder = evidence / "detections"
    if not folder.is_dir():
        return None
    records: list[dict] = []
    parse_errors: list[str] = []
    for path in sorted(folder.rglob("*.y*ml")):
        try:
            records += parse_sigma(path)
        except YamlError as exc:
            parse_errors.append(f"{path.name}: {exc}")
    for path in sorted(folder.rglob("*.conf")):
        records += parse_savedsearches(path)
    if not records and not parse_errors:
        return None

    cov = coverage(records)
    profile = PROFILES.get(ctx.profile, PROFILES["ransomware"])
    findings: list[Finding] = []
    n = 0

    def nid() -> str:
        nonlocal n
        n += 1
        return f"DET-{n:03d}"

    disabled_by_tech: dict[str, list[str]] = {}
    for r in records:
        if not r["enabled"]:
            for t in r["techniques"]:
                disabled_by_tech.setdefault(t, []).append(r["title"])

    for tid in profile["techniques"]:
        if tid in cov["covered"]:
            continue
        name, tactic = TECHNIQUES[tid]
        note = ""
        if any(t == tid or t.split(".")[0] == tid.split(".")[0] for t in disabled_by_tech):
            note = " A matching rule exists but is disabled."
        findings.append(Finding(
            nid(), "detection", f"Detection blind spot: {tid} {name}", 3, 4,
            f"No enabled detection maps to {tid} ({name}, {tactic_name(tactic)}), a core technique in the "
            f"'{profile['name']}' threat profile.{note}",
            f"Build and test a detection for {tid}: deploy a Sigma or SIEM rule, validate it with an atomic test, "
            "and add it to the detection backlog with an owner.",
            DETECT, [f"{tid} {name}"], "medium"))

    weak = [(tac_id, st) for tac_id, st in cov["per_tactic"].items() if st["ratio"] < LOW_TACTIC_COVERAGE]
    if weak:
        findings.append(Finding(
            nid(), "detection", f"Low detection coverage in {len(weak)} of {len(TACTICS)} ATT&CK tactics", 3, 3,
            "Tactics below one-third coverage: " + "; ".join(
                f"{tactic_name(t)} {st['covered']}/{st['total']} ({st['ratio']:.0%})" for t, st in weak),
            "Build a detection engineering roadmap that raises every tactic above one-third coverage, starting with "
            "the tactics used by the threat profile.",
            DETECT, [tactic_name(t) for t, _ in weak], "high"))

    disabled = [r for r in records if not r["enabled"]]
    if disabled:
        findings.append(Finding(
            nid(), "detection", "Detection rules deployed but disabled", 2, 3,
            f"{len(disabled)} disabled rule(s): " + "; ".join(f"{r['title']} ({r['source']})" for r in disabled),
            "Review each disabled rule: tune and re-enable it or formally retire it with a documented reason.",
            DETECT, [r["title"] for r in disabled], "low"))
    untagged = [r for r in records if r["enabled"] and not r["techniques"]]
    if untagged:
        findings.append(Finding(
            nid(), "detection", "Detections without ATT&CK mapping", 2, 2,
            f"{len(untagged)} enabled rule(s) have no ATT&CK technique tag: " + "; ".join(r["title"] for r in untagged),
            "Tag every detection with ATT&CK technique ids so coverage can be measured and reported.",
            DETECT, [r["title"] for r in untagged], "low"))
    if parse_errors:
        findings.append(Finding(
            nid(), "detection", "Detection rule files that could not be parsed", 2, 2,
            "; ".join(parse_errors),
            "Fix the rule syntax; rules that cannot be parsed are not running.",
            DETECT, [e.split(":")[0] for e in parse_errors], "low"))

    stats = {
        "rules": len(records),
        "enabled_rules": sum(r["enabled"] for r in records),
        "coverage_ratio": cov["ratio"],
        "covered": sorted(cov["covered"]),
        "per_tactic": cov["per_tactic"],
        "profile": ctx.profile if ctx.profile in PROFILES else "ransomware",
        "profile_name": profile["name"],
        "profile_techniques": profile["techniques"],
        "disabled_techniques": sorted(disabled_by_tech),
    }
    return AnalyzerResult("detection", findings, ASSESSED, stats)
