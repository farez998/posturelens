"""Identity and access analyzer: directory accounts (Active Directory / Entra ID) and AWS IAM.

Inputs:
- ``identity/users.csv`` with username, display_name, enabled, mfa_enabled, last_logon (ISO date or
  blank for never), password_never_expires, account_type (user/admin/service), groups (';'-separated),
  interactive_logon
- ``identity/aws_iam.json`` with principals and their attached/inline policy documents
- optional ``identity/policy.json`` overriding privileged groups, separation-of-duties pairs and
  the Domain Admins size threshold

Directory checks: no MFA (privileged accounts rated critical), stale enabled accounts, privileged
group sprawl, service accounts with interactive logon or in privileged groups, non-expiring
passwords, and separation-of-duties conflicts.

AWS checks: full-admin wildcards (Action * on Resource *), service-wide wildcards, and known
IAM privilege-escalation paths, evaluated per principal across all of its policies.
"""

from __future__ import annotations

import csv
import fnmatch
import json
from datetime import datetime
from pathlib import Path

from ..frameworks import controls
from ..model import AnalyzerResult, Context, Finding

DEFAULT_PRIVILEGED = [
    "Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators", "Account Operators",
    "Backup Operators", "Global Administrator", "Privileged Role Administrator",
]
DEFAULT_SOD = [
    ["Payments-Initiate", "Payments-Approve"],
    ["AP-Vendor-Create", "AP-Payment-Release"],
    ["Change-Request", "Change-Approve"],
    ["Security-Admins", "Audit-Log-Admins"],
]
DEFAULT_MAX_DOMAIN_ADMINS = 5

# Privilege-escalation paths: every action in a combo must be allowed for the same principal.
# Based on publicly documented AWS IAM escalation techniques.
PRIVESC_PATHS = [
    (["iam:CreatePolicyVersion"], "Create a new default version of a managed policy with admin rights"),
    (["iam:SetDefaultPolicyVersion"], "Switch a managed policy to an older, more permissive version"),
    (["iam:AttachUserPolicy"], "Attach AdministratorAccess to a user"),
    (["iam:AttachRolePolicy"], "Attach AdministratorAccess to an assumable role"),
    (["iam:AttachGroupPolicy"], "Attach AdministratorAccess to a group the principal belongs to"),
    (["iam:PutUserPolicy"], "Write an inline admin policy on a user"),
    (["iam:PutRolePolicy"], "Write an inline admin policy on a role"),
    (["iam:PutGroupPolicy"], "Write an inline admin policy on a group"),
    (["iam:AddUserToGroup"], "Add a user to an administrative group"),
    (["iam:CreateAccessKey"], "Create access keys for a more privileged user"),
    (["iam:CreateLoginProfile"], "Set a console password on a privileged user"),
    (["iam:UpdateLoginProfile"], "Reset a privileged user's console password"),
    (["iam:UpdateAssumeRolePolicy", "sts:AssumeRole"], "Rewrite a role trust policy and assume it"),
    (["iam:PassRole", "ec2:RunInstances"], "Launch an EC2 instance with a privileged instance profile"),
    (["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"], "Run code as a privileged Lambda role"),
    (["iam:PassRole", "cloudformation:CreateStack"], "Deploy a stack that runs with a privileged role"),
    (["iam:PassRole", "glue:CreateDevEndpoint"], "Create a Glue endpoint with a privileged role"),
    (["lambda:UpdateFunctionCode"], "Replace the code of a Lambda that runs with a privileged role"),
]

ASSESSED = {
    "NIST CSF": {"PR.AA", "GV.RR", "ID.AM"},
    "PCI DSS": {"7", "8"},
    "CIS": {"5", "6"},
}
AAA = controls(["PR.AA"], ["8"], ["6"])


def _bool(value) -> bool:
    return str(value).strip().lower() in ("1", "true", "yes", "y", "enabled")


def _date(value: str) -> datetime | None:
    value = (value or "").strip()
    if not value or value.lower() in ("never", "none", "null"):
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00")).replace(tzinfo=None)


class _Ids:
    def __init__(self, prefix: str) -> None:
        self.prefix, self.n = prefix, 0

    def next(self) -> str:
        self.n += 1
        return f"{self.prefix}-{self.n:03d}"


def analyze_users(rows: list[dict], ctx: Context, policy: dict, ids: _Ids) -> list[Finding]:
    privileged = set(policy.get("privileged_groups", DEFAULT_PRIVILEGED))
    sod_pairs = policy.get("sod_conflicts", DEFAULT_SOD)
    max_da = int(policy.get("max_domain_admins", DEFAULT_MAX_DOMAIN_ADMINS))
    findings: list[Finding] = []
    enabled = [r for r in rows if _bool(r.get("enabled", "true"))]
    as_of = ctx.as_of.replace(tzinfo=None)

    def groups(row: dict) -> set[str]:
        return {g.strip() for g in (row.get("groups") or "").split(";") if g.strip()}

    no_mfa_priv, no_mfa_std, stale_priv, stale_std = [], [], [], []
    for r in enabled:
        user = r["username"]
        is_priv = bool(groups(r) & privileged) or r.get("account_type", "").lower() == "admin"
        is_service = r.get("account_type", "").lower() == "service"
        if not is_service and not _bool(r.get("mfa_enabled", "false")):
            (no_mfa_priv if is_priv else no_mfa_std).append(user)
        last = _date(r.get("last_logon", ""))
        if last is None or (as_of - last).days > ctx.stale_days:
            age = "never logged on" if last is None else f"last logon {(as_of - last).days} days ago"
            (stale_priv if is_priv else stale_std).append(f"{user} ({age})")
        if is_service and _bool(r.get("interactive_logon", "false")):
            findings.append(Finding(
                ids.next(), "identity", "Service account allows interactive logon", 3, 4,
                f"{user}: account_type=service, interactive_logon=true",
                "Deny interactive and RDP logon for service accounts by policy, or migrate to group Managed Service Accounts.",
                controls(["PR.AA"], ["8"], ["5"]), [user], "low"))
        if is_service and groups(r) & privileged:
            findings.append(Finding(
                ids.next(), "identity", "Service account is a member of a privileged group", 3, 5,
                f"{user} is in {', '.join(sorted(groups(r) & privileged))}",
                "Remove the service account from privileged groups and grant only the specific rights it needs.",
                controls(["PR.AA"], ["7", "8"], ["5", "6"]), [user], "medium"))
        if _bool(r.get("password_never_expires", "false")):
            if is_service:
                findings.append(Finding(
                    ids.next(), "identity", "Service account password never expires", 2, 3,
                    f"{user}: password_never_expires=true",
                    "Rotate the credential and move to gMSA or a vaulted credential with automatic rotation.",
                    controls(["PR.AA"], ["8"], ["5"]), [user], "medium"))
            else:
                findings.append(Finding(
                    ids.next(), "identity", "User password set to never expire", 2, 2,
                    f"{user}: password_never_expires=true",
                    "Clear the flag and rely on MFA plus breached-password screening.",
                    controls(["PR.AA"], ["8"], ["5"]), [user], "low"))
        for a, b in sod_pairs:
            if {a, b} <= groups(r):
                findings.append(Finding(
                    ids.next(), "identity", f"Separation-of-duties conflict: {a} + {b}", 3, 4,
                    f"{user} holds both {a} and {b}",
                    "Remove one of the conflicting roles or add a compensating approval control owned by a different person.",
                    controls(["PR.AA", "GV.RR"], ["7"], ["6"]), [user], "low"))

    if no_mfa_priv:
        findings.append(Finding(
            ids.next(), "identity", "Privileged accounts without MFA", 4, 5,
            f"{len(no_mfa_priv)} privileged account(s) without MFA: {', '.join(no_mfa_priv)}",
            "Enforce phishing-resistant MFA (FIDO2 or certificate-based) for every privileged account through Conditional Access.",
            AAA, no_mfa_priv, "low"))
    if no_mfa_std:
        pct = 100 * len(no_mfa_std) / max(1, len(enabled))
        findings.append(Finding(
            ids.next(), "identity", "User accounts without MFA", 4, 3,
            f"{len(no_mfa_std)} of {len(enabled)} enabled accounts ({pct:.0f}%) have no MFA: {', '.join(no_mfa_std)}",
            "Require MFA for all users, starting with remote access, email and cardholder-data-environment access.",
            AAA, no_mfa_std, "medium"))
    if stale_priv:
        findings.append(Finding(
            ids.next(), "identity", f"Stale privileged accounts (no logon in {ctx.stale_days}+ days)", 3, 4,
            "; ".join(stale_priv),
            "Disable stale privileged accounts immediately and add them to the quarterly access review.",
            controls(["PR.AA", "ID.AM"], ["8"], ["5"]), [s.split(" (")[0] for s in stale_priv], "low"))
    if stale_std:
        findings.append(Finding(
            ids.next(), "identity", f"Stale user accounts (no logon in {ctx.stale_days}+ days)", 3, 2,
            "; ".join(stale_std),
            f"Automate disabling of accounts inactive for {ctx.stale_days} days through the joiner-mover-leaver process.",
            controls(["PR.AA", "ID.AM"], ["8"], ["5"]), [s.split(" (")[0] for s in stale_std], "low"))

    domain_admins = [r["username"] for r in enabled if "Domain Admins" in groups(r)]
    priv_members = [r["username"] for r in enabled if groups(r) & privileged]
    if len(domain_admins) > max_da:
        findings.append(Finding(
            ids.next(), "identity", "Domain Admins group sprawl", 3, 4,
            f"{len(domain_admins)} enabled Domain Admins (threshold {max_da}): {', '.join(domain_admins)}; "
            f"{len(priv_members)} of {len(enabled)} enabled accounts hold a privileged group",
            "Reduce Domain Admins to break-glass and tier-0 operators, use just-in-time elevation (PIM/PAM) for everyone else.",
            controls(["PR.AA", "GV.RR"], ["7"], ["5", "6"]), domain_admins, "medium"))
    return findings


def _as_list(value) -> list[str]:
    if value is None:
        return []
    return [value] if isinstance(value, str) else list(value)


def allowed_actions(policies: list[dict]) -> tuple[list[str], list[tuple[str, str]]]:
    """Return (allowed action patterns, list of (action, resource) wildcard statements)."""
    actions: list[str] = []
    wild: list[tuple[str, str]] = []
    for policy in policies:
        statements = policy.get("document", {}).get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]
        for stmt in statements:
            if not stmt or stmt.get("Effect") != "Allow" or "NotAction" in stmt:
                continue
            acts = _as_list(stmt.get("Action"))
            resources = _as_list(stmt.get("Resource"))
            actions += acts
            for a in acts:
                if "*" in a and "*" in resources:
                    wild.append((a, policy.get("name", "inline")))
    return actions, wild


def principal_can(patterns: list[str], action: str) -> bool:
    """IAM action matching: case-insensitive with * and ? wildcards."""
    return any(fnmatch.fnmatchcase(action.lower(), p.lower()) for p in patterns)


def analyze_aws(data: dict, ids: _Ids) -> list[Finding]:
    findings: list[Finding] = []
    account = data.get("account", "aws")
    for principal in data.get("principals", []):
        arn = principal.get("arn") or principal.get("name")
        patterns, wild = allowed_actions(principal.get("policies", []))
        full_admin = [p for a, p in wild if a == "*"]
        if full_admin:
            findings.append(Finding(
                ids.next(), "identity", "AWS principal with full administrator wildcard (Action * on Resource *)", 4, 5,
                f"{account} {arn}: policy {', '.join(full_admin)} allows * on *",
                "Replace with least-privilege policies generated from CloudTrail activity (IAM Access Analyzer) and "
                "reserve admin for a break-glass role with MFA.",
                controls(["PR.AA"], ["7"], ["6"]), [arn], "medium"))
            continue
        service_wild = sorted({a for a, _ in wild if a != "*"})
        if service_wild:
            findings.append(Finding(
                ids.next(), "identity", "AWS service-wide wildcard permissions", 3, 3,
                f"{account} {arn}: {', '.join(service_wild)} on Resource *",
                "Scope actions and resources to what the workload uses.",
                controls(["PR.AA"], ["7"], ["6"]), [arn], "medium"))
        paths = [(combo, desc) for combo, desc in PRIVESC_PATHS if all(principal_can(patterns, a) for a in combo)]
        if paths:
            detail = "; ".join(f"{' + '.join(c)} ({d})" for c, d in paths)
            findings.append(Finding(
                ids.next(), "identity", "AWS IAM privilege-escalation path", 3, 5,
                f"{account} {arn} can escalate to administrator via: {detail}. Conditions and permission boundaries "
                "are not evaluated; confirm in the console.",
                "Remove the escalation permissions, restrict iam:PassRole to specific role ARNs, and apply a permission boundary.",
                controls(["PR.AA"], ["7"], ["6"]), [arn], "medium"))
    return findings


def analyze(evidence: Path, ctx: Context) -> AnalyzerResult | None:
    folder = evidence / "identity"
    users_path, aws_path = folder / "users.csv", folder / "aws_iam.json"
    if not users_path.exists() and not aws_path.exists():
        return None
    policy_path = folder / "policy.json"
    policy = json.loads(policy_path.read_text(encoding="utf-8")) if policy_path.exists() else {}
    ids = _Ids("IAM")
    findings: list[Finding] = []
    stats: dict = {}
    if users_path.exists():
        with users_path.open(newline="", encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
        stats["accounts"] = len(rows)
        findings += analyze_users(rows, ctx, policy, ids)
    if aws_path.exists():
        data = json.loads(aws_path.read_text(encoding="utf-8"))
        stats["aws_principals"] = len(data.get("principals", []))
        findings += analyze_aws(data, ids)
    return AnalyzerResult("identity", findings, ASSESSED, stats)
