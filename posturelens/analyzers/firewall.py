"""Firewall rule-base analyzer.

Input: ``firewall/*.json`` (FortiGate-style policy export with address and
service objects) or ``firewall/*.csv`` (generic: id, name, enabled, action,
from_zone, to_zone, src, dst, service, logging, hit_count).

Checks:
- any/any/any permit rules
- rules exposing high-risk services (RDP, SMB, Telnet, databases...) to the internet
- shadowed rules: a later rule fully covered by an earlier rule with a
  different action, so it can never take effect (exact interval containment
  over zones, source, destination and service)
- redundant rules: same as above with the same action
- permit rules with logging disabled
- overly broad source/destination ranges (larger than a /16)
- enabled rules with zero hits (cleanup candidates)
"""

from __future__ import annotations

import csv
import json
from dataclasses import dataclass
from pathlib import Path

from ..frameworks import controls
from ..model import AnalyzerResult, Context, Finding
from ..netsets import AddressSet, ServiceSet, address_set, service_set

INTERNET_ZONES = {"wan", "wan1", "wan2", "untrust", "internet", "outside", "external"}

# (proto, port, label, likelihood, impact)
RISKY_SERVICES = [
    ("tcp", 3389, "RDP", 5, 5),
    ("tcp", 445, "SMB", 5, 5),
    ("tcp", 139, "NetBIOS", 5, 4),
    ("tcp", 23, "Telnet", 5, 4),
    ("tcp", 21, "FTP", 4, 4),
    ("tcp", 1433, "Microsoft SQL Server", 5, 5),
    ("tcp", 3306, "MySQL", 5, 5),
    ("tcp", 5432, "PostgreSQL", 5, 5),
    ("tcp", 1521, "Oracle DB", 5, 5),
    ("tcp", 27017, "MongoDB", 5, 5),
    ("tcp", 6379, "Redis", 5, 5),
    ("tcp", 9200, "Elasticsearch", 5, 5),
    ("tcp", 5900, "VNC", 5, 4),
    ("udp", 161, "SNMP", 4, 3),
    ("tcp", 22, "SSH", 3, 3),
]
BROAD_PREFIX = 16

ASSESSED = {
    "NIST CSF": {"PR.IR", "PR.PS", "DE.CM", "ID.AM"},
    "PCI DSS": {"1", "2", "10"},
    "CIS": {"4", "12", "13", "8"},
}


@dataclass
class Rule:
    id: str
    name: str
    enabled: bool
    action: str
    from_zone: str
    to_zone: str
    src: AddressSet
    dst: AddressSet
    service: ServiceSet
    logging: bool
    hit_count: int | None
    device: str

    @property
    def label(self) -> str:
        return f"{self.device} rule {self.id} ({self.name})"

    def zone_contains(self, other: "Rule") -> bool:
        return (self.from_zone in ("any", other.from_zone)) and (self.to_zone in ("any", other.to_zone))

    def contains(self, other: "Rule") -> bool:
        """True if every packet ``other`` matches is also matched by this rule."""
        return (self.zone_contains(other) and self.src.contains(other.src)
                and self.dst.contains(other.dst) and self.service.contains(other.service))

    @property
    def from_internet(self) -> bool:
        return self.from_zone.lower() in INTERNET_ZONES or (self.from_zone == "any" and self.src.is_any)


def _bool(value) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "enable", "enabled", "all", "on")


def _int_or_none(value) -> int | None:
    if value in (None, ""):
        return None
    return int(value)


def _rule(raw: dict, addrs: dict, svcs: dict, device: str) -> Rule:
    return Rule(
        id=str(raw.get("id") or raw.get("policyid")),
        name=str(raw.get("name", "")),
        enabled=_bool(raw.get("enabled", raw.get("status", True))),
        action=str(raw.get("action", "deny")).lower().replace("allow", "accept").replace("permit", "accept"),
        from_zone=str(raw.get("from_zone", raw.get("srcintf", "any"))).lower(),
        to_zone=str(raw.get("to_zone", raw.get("dstintf", "any"))).lower(),
        src=address_set(raw.get("src", raw.get("srcaddr", "any")), addrs),
        dst=address_set(raw.get("dst", raw.get("dstaddr", "any")), addrs),
        service=service_set(raw.get("service", "any"), svcs),
        logging=_bool(raw.get("logging", raw.get("logtraffic", True))),
        hit_count=_int_or_none(raw.get("hit_count")),
        device=device,
    )


def load_rules(path: Path) -> list[Rule]:
    """Load one rule-base export (JSON or CSV) into ordered Rule objects."""
    if path.suffix.lower() == ".json":
        data = json.loads(path.read_text(encoding="utf-8"))
        device = data.get("device", path.stem)
        addrs = data.get("addresses", {})
        svcs = data.get("services", {})
        return [_rule(r, addrs, svcs, device) for r in data.get("rules", data.get("policies", []))]
    with path.open(newline="", encoding="utf-8") as fh:
        return [_rule(row, {}, {}, path.stem) for row in csv.DictReader(fh)]


class _Ids:
    def __init__(self) -> None:
        self.n = 0

    def next(self) -> str:
        self.n += 1
        return f"FW-{self.n:03d}"


def analyze_rules(rules: list[Rule], ids: _Ids | None = None) -> list[Finding]:
    """Run every firewall check over one ordered rule base."""
    ids = ids or _Ids()
    findings: list[Finding] = []
    active = [r for r in rules if r.enabled]
    net_controls = controls(["PR.IR", "PR.PS"], ["1"], ["4", "12"])

    for r in active:
        if r.action != "accept":
            continue
        if r.src.is_any and r.dst.is_any and r.service.any_proto:
            findings.append(Finding(
                ids.next(), "firewall", "Permit-any rule (any source, any destination, any service)", 5, 5,
                f"{r.label}: {r.from_zone} -> {r.to_zone}, src=any, dst=any, service=any, action=accept",
                "Replace with explicit allow rules for required flows and end the policy with an explicit deny-all with logging.",
                net_controls, [r.label], "low"))
        if r.from_internet:
            exposed = [(label, proto, port, lk, im) for proto, port, label, lk, im in RISKY_SERVICES
                       if r.service.allows(proto, port)]
            already_any_any = r.src.is_any and r.dst.is_any and r.service.any_proto
            if exposed and not already_any_any:
                worst = max(exposed, key=lambda e: e[3] * e[4])
                # A source-restricted rule (partner IP, VPN pool) is far less likely to be abused.
                likelihood = worst[3] if r.src.is_any else max(1, worst[3] - 2)
                restricted = "" if r.src.is_any else " (source-restricted, likelihood reduced)"
                names = ", ".join(f"{label} ({proto}/{port})" for label, proto, port, _, _ in exposed)
                findings.append(Finding(
                    ids.next(), "firewall", f"High-risk services reachable from the internet: {worst[0]}",
                    likelihood, worst[4],
                    f"{r.label}: {r.from_zone} -> {r.to_zone}, src={','.join(r.src.labels)}, "
                    f"dst={','.join(r.dst.labels)}, service={','.join(r.service.labels)} exposes {names}{restricted}",
                    "Remove direct internet exposure. Publish remote access through VPN or a zero-trust access broker with MFA, "
                    "and restrict database and file-sharing ports to internal application tiers.",
                    controls(["PR.IR", "PR.PS", "ID.RA"], ["1"], ["4", "12", "13"]), [r.label], "low"))
        if not r.logging:
            findings.append(Finding(
                ids.next(), "firewall", "Permit rule with traffic logging disabled", 3, 3,
                f"{r.label}: action=accept with logging disabled",
                "Enable traffic logging on all permit rules and forward logs to the SIEM.",
                controls(["DE.CM", "PR.PS"], ["10"], ["8", "13"]), [r.label], "low"))
        for side, aset in (("source", r.src), ("destination", r.dst)):
            prefix = aset.broadest_prefix()
            if not aset.is_any and prefix is not None and prefix < BROAD_PREFIX:
                findings.append(Finding(
                    ids.next(), "firewall", f"Overly broad {side} range in permit rule", 3, 3,
                    f"{r.label}: {side} {','.join(aset.labels)} spans a /{prefix} or larger",
                    f"Narrow the {side} to the specific hosts or subnets that need this flow.",
                    controls(["PR.IR"], ["1"], ["12"]), [r.label], "medium"))

    for j, later in enumerate(active):
        for earlier in active[:j]:
            if earlier.contains(later):
                conflict = earlier.action != later.action
                findings.append(Finding(
                    ids.next(), "firewall",
                    "Shadowed rule: never matches and its action conflicts with the rule above it" if conflict
                    else "Redundant rule: fully covered by an earlier rule with the same action",
                    3 if conflict else 1, 3 if conflict else 2,
                    f"{later.label} ({later.action}) is fully covered by {earlier.label} ({earlier.action}) "
                    f"on zones, source, destination and service",
                    "Reorder or remove the rule after confirming the intended behaviour with the rule owner."
                    if conflict else "Remove the redundant rule to simplify the rule base.",
                    controls(["PR.IR", "PR.PS"], ["1"], ["4", "12"]), [later.label, earlier.label], "low"))
                break

    for r in active:
        if r.hit_count == 0:
            findings.append(Finding(
                ids.next(), "firewall", "Enabled rule with zero hits", 2, 2,
                f"{r.label}: hit_count=0 over the review period",
                "Confirm with the rule owner and disable or remove unused rules during the next change window.",
                controls(["ID.AM", "PR.PS"], ["1"], ["4"]), [r.label], "low"))
    return findings


def analyze(evidence: Path, ctx: Context) -> AnalyzerResult | None:
    folder = evidence / "firewall"
    files = sorted(p for p in folder.glob("*") if p.suffix.lower() in (".json", ".csv")) if folder.is_dir() else []
    if not files:
        return None
    ids = _Ids()
    findings: list[Finding] = []
    total = 0
    for path in files:
        rules = load_rules(path)
        total += len(rules)
        findings += analyze_rules(rules, ids)
    return AnalyzerResult("firewall", findings, ASSESSED, {"rule_bases": len(files), "rules": total})
