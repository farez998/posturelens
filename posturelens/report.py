"""Write the assessment deliverables: executive HTML, Markdown, JSON and CSV."""

from __future__ import annotations

import csv
import json
from html import escape
from pathlib import Path

from . import charts
from .attack import PROFILES, TACTICS, TECHNIQUES
from .frameworks import describe


def _findings_json(assessment: dict) -> dict:
    out = {k: v for k, v in assessment.items() if k != "findings"}
    out["findings"] = [f.to_dict() for f in assessment["findings"]]
    return out


def executive_summary(a: dict) -> list[str]:
    """Plain-language summary paragraphs, generated from the results."""
    s, c = a["scores"], a["counts"]
    funcs = {k: v for k, v in s["functions"].items() if v["score"] is not None}
    weakest = min(funcs.items(), key=lambda kv: kv[1]["score"]) if funcs else None
    strongest = max(funcs.items(), key=lambda kv: kv[1]["score"]) if funcs else None
    total = sum(c.values())
    lines = [
        f"{a['client']} scores {s['overall']} out of 100 ({s['overall_tier']}) across the assessed NIST CSF 2.0 functions. "
        f"The review produced {total} findings: {c['critical']} critical, {c['high']} high, {c['medium']} medium and {c['low']} low.",
    ]
    if weakest and strongest:
        lines.append(f"The weakest function is {weakest[1]['name']} ({weakest[1]['score']:.1f}/5, {weakest[1]['tier']}); "
                     f"the strongest is {strongest[1]['name']} ({strongest[1]['score']:.1f}/5).")
    crit = [f for f in a["findings"] if f.severity == "critical"]
    if crit:
        lines.append("Critical exposures that need action this month: "
                     + "; ".join(f"{f.title.rstrip('.')}" for f in crit[:5]) + ".")
    det = a["analyzers"].get("detection")
    if det:
        lines.append(f"Enabled SIEM detections cover {det['coverage_ratio']:.0%} of the bundled ATT&CK techniques; "
                     f"{sum(1 for f in a['findings'] if f.title.startswith('Detection blind spot'))} techniques used by "
                     f"{det['profile_name'].lower()} actors have no detection.")
    w30 = [r for r in a["roadmap"] if r["wave"] == "30 days"]
    lines.append(f"The 30-day wave holds {len(w30)} actions, {sum(r['quick_win'] for r in w30)} of them quick wins, "
                 f"retiring {sum(r['risk'] for r in w30)} of {sum(r['risk'] for r in a['roadmap'])} total risk points.")
    if a["not_assessed"]:
        lines.append("Not assessed (no evidence provided): " + ", ".join(a["not_assessed"]) + ".")
    return lines


def to_markdown(a: dict) -> str:
    s = a["scores"]
    out = [f"# Security Posture Assessment: {a['client']}", "",
           f"As of {a['as_of']} · {a['tool']} · threat profile: {PROFILES.get(a['profile'], {}).get('name', a['profile'])}",
           "", f"**Scope:** {a['scope']}", "", "## Executive summary", ""]
    out += [p + "\n" for p in executive_summary(a)]
    out += ["## NIST CSF 2.0 maturity", "", "| Function | Score (0-5) | Maturity |", "|---|---|---|"]
    for fid, f in s["functions"].items():
        score = "n/a" if f["score"] is None else f"{f['score']:.2f}"
        out.append(f"| {fid} {f['name']} | {score} | {f['tier']} |")
    out += ["", "| Category | Score | Maturity |", "|---|---|---|"]
    for cid, c in s["categories"].items():
        if c["assessed"]:
            out.append(f"| {cid} {c['name']} | {c['score']:.2f} | {c['tier']} |")
    out += ["", "## PCI DSS v4.0 requirements", "", "| Requirement | Score |", "|---|---|"]
    for rid, r in s["pci"].items():
        score = "not assessed" if r["score"] is None else f"{r['score']:.0f}%"
        out.append(f"| {rid}. {r['name']} | {score} |")
    out += ["", "## Top 10 risks", "", "| Risk | Finding | Rating | L x I | Owner |", "|---|---|---|---|---|"]
    for r in a["risk_register"][:10]:
        out.append(f"| {r['risk_id']} | {r['title']} | {r['rating'].upper()} | {r['likelihood']} x {r['impact']} = "
                   f"{r['inherent_risk']} | {r['owner']} |")
    out += ["", "## Remediation roadmap", ""]
    for wave in ("30 days", "60 days", "90 days"):
        items = [r for r in a["roadmap"] if r["wave"] == wave]
        out += [f"### {wave} ({len(items)} actions)", ""]
        out += [f"- [ ] **{r['finding_id']}** {r['title']} (risk {r['risk']}, effort {r['effort']}"
                f"{', quick win' if r['quick_win'] else ''})" for r in items]
        out.append("")
    det = a["analyzers"].get("detection")
    if det:
        out += ["## ATT&CK detection coverage", "", "| Tactic | Covered |", "|---|---|"]
        for tid, tname in TACTICS:
            t = det["per_tactic"][tid]
            out.append(f"| {tname} | {t['covered']}/{t['total']} ({t['ratio']:.0%}) |")
        out.append("")
    out += ["## Findings", ""]
    for f in a["findings"]:
        out += [f"### {f.id}: {f.title}", "",
                f"**{f.severity.upper()}** · likelihood {f.likelihood} x impact {f.impact} = {f.risk} · effort {f.effort}", "",
                f"**Evidence:** {f.evidence}", "", f"**Remediation:** {f.remediation}", "",
                "**Controls:** " + "; ".join(f"{fw} {', '.join(ids)}" for fw, ids in f.controls.items() if ids), ""]
    return "\n".join(out)


CSS = """
body{font-family:Inter,system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#101828;margin:0;background:#f9fafb}
main{max-width:1180px;margin:0 auto;padding:32px 24px 64px}
header{background:#0b1f3a;color:#fff;padding:32px 24px}header .in{max-width:1180px;margin:0 auto}
h1{margin:0 0 6px;font-size:28px}h2{font-size:20px;margin:36px 0 12px}h3{font-size:15px;margin:18px 0 6px}
.meta{color:#c7d2fe;font-size:14px}.card{background:#fff;border:1px solid #e4e7ec;border-radius:12px;padding:20px}
.grid{display:grid;gap:16px}.g3{grid-template-columns:200px 1fr 1fr}.g2{grid-template-columns:1fr 1fr}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{text-align:left;padding:8px;border-bottom:1px solid #eaecf0;vertical-align:top}
th{background:#f9fafb;font-weight:600}.sev{color:#fff;border-radius:4px;padding:2px 7px;font-size:11px;font-weight:700}
.legend span{display:inline-block;margin-right:14px;font-size:12px}.sw{width:12px;height:12px;display:inline-block;border-radius:3px;vertical-align:-2px;margin-right:4px}
details{background:#fff;border:1px solid #e4e7ec;border-radius:10px;padding:12px 16px;margin:8px 0}
summary{cursor:pointer;font-weight:600}code,pre{font-family:ui-monospace,Menlo,monospace;font-size:12px}
pre{white-space:pre-wrap;background:#f2f4f7;padding:8px;border-radius:6px}.qw{color:#027a48;font-weight:700}
p.lead{font-size:15px;line-height:1.55;margin:6px 0}
@media(max-width:900px){.g3,.g2{grid-template-columns:1fr}}
"""


def to_html(a: dict) -> str:
    s, e = a["scores"], escape

    def sev_badge(sev: str) -> str:
        return f'<span class="sev" style="background:{charts.SEV_COLORS[sev]}">{sev.upper()}</span>'

    summary = "".join(f'<p class="lead">{e(p)}</p>' for p in executive_summary(a))
    top = "".join(f"<tr><td>{r['risk_id']}</td><td>{e(r['title'])}</td><td>{sev_badge(r['rating'])}</td>"
                  f"<td>{r['likelihood']} x {r['impact']} = <b>{r['inherent_risk']}</b></td><td>{e(r['owner'])}</td></tr>"
                  for r in a["risk_register"][:10])
    pci_items = [(f"{rid}. {r['name'][:30]}{'…' if len(r['name']) > 30 else ''}", r["score"]) for rid, r in s["pci"].items()]
    cat_rows = "".join(f"<tr><td>{cid}</td><td>{e(c['name'])}</td><td>{c['score']:.2f}</td><td>{c['tier']}</td></tr>"
                       for cid, c in s["categories"].items() if c["assessed"])
    roadmap_html = ""
    for wave in ("30 days", "60 days", "90 days"):
        items = [r for r in a["roadmap"] if r["wave"] == wave]
        rows = "".join(f"<tr><td>{r['finding_id']}</td><td>{e(r['title'])}</td><td>{sev_badge(r['rating'])}</td>"
                       f"<td>{r['effort']}</td><td>{'<span class=qw>Quick win</span>' if r['quick_win'] else ''}</td>"
                       f"<td>{e(r['owner'])}</td></tr>" for r in items)
        roadmap_html += (f"<h3>{wave} ({len(items)} actions)</h3><table><tr><th>ID</th><th>Action</th><th>Rating</th>"
                         f"<th>Effort</th><th></th><th>Owner</th></tr>{rows}</table>")
    det = a["analyzers"].get("detection")
    heat = ""
    if det:
        heat = (f"<h2>ATT&amp;CK detection coverage</h2><div class='card'><p>{det['enabled_rules']} enabled of "
                f"{det['rules']} rules cover {det['coverage_ratio']:.0%} of {len(TECHNIQUES)} techniques. "
                f"Red-outlined cells are used by the <b>{e(det['profile_name'])}</b> profile.</p>"
                "<div class='legend'><span><i class='sw' style='background:#d1fadf'></i>Covered</span>"
                "<span><i class='sw' style='background:#fee4e2'></i>Profile blind spot</span>"
                "<span><i class='sw' style='background:#fef0c7'></i>Rule exists but disabled</span>"
                "<span><i class='sw' style='background:#f2f4f7'></i>Not covered</span></div>"
                + charts.attack_heatmap(TACTICS, TECHNIQUES, set(det["covered"]), set(det["profile_techniques"]),
                                        set(det["disabled_techniques"])) + "</div>")
    appendix = "".join(
        f"<details><summary>{f.id} · {sev_badge(f.severity)} {e(f.title)}</summary>"
        f"<p><b>Risk:</b> likelihood {f.likelihood} x impact {f.impact} = {f.risk} · effort {f.effort}</p>"
        f"<p><b>Evidence</b></p><pre>{e(f.evidence)}</pre>"
        f"<p><b>Affected:</b> {e(', '.join(f.assets))}</p><p><b>Remediation:</b> {e(f.remediation)}</p>"
        "<p><b>Controls:</b> " + "; ".join(e(describe(fw, cid)) + f" ({fw})" for fw, ids in f.controls.items() for cid in ids)
        + "</p></details>" for f in a["findings"])
    stats = " · ".join(
        f"{name}: " + ", ".join(f"{key} {val}" for key, val in st.items()
                                if isinstance(val, int) and not isinstance(val, bool))
        for name, st in a["analyzers"].items())
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Security Posture Assessment: {e(a['client'])}</title>
<style>{CSS}</style></head><body>
<header><div class="in"><h1>Security Posture Assessment</h1>
<div class="meta">{e(a['client'])} · as of {a['as_of']} · {e(a['tool'])} · scope: {e(a['scope'])}</div></div></header>
<main>
<h2>Executive summary</h2>
<div class="grid g3"><div class="card">{charts.gauge(s['overall'], s['overall_tier'])}</div>
<div class="card"><h3>NIST CSF 2.0 function maturity (0-5)</h3>{charts.radar(s['functions'])}</div>
<div class="card"><h3>Findings by severity</h3>{charts.severity_bars(a['counts'])}<h3>Risk matrix</h3>{charts.risk_matrix(a['findings'])}</div></div>
<div class="card" style="margin-top:16px">{summary}<p style="color:#667085;font-size:12px">Evidence reviewed: {e(stats)}</p></div>
<h2>Top 10 risks</h2><div class="card"><table><tr><th>ID</th><th>Risk</th><th>Rating</th><th>L x I</th><th>Owner</th></tr>{top}</table></div>
<h2>Remediation roadmap</h2><div class="card">{charts.roadmap_lanes(a['roadmap'])}{roadmap_html}</div>
{heat}
<h2>Framework alignment</h2><div class="grid g2"><div class="card"><h3>PCI DSS v4.0 requirements</h3>{charts.hbars(pci_items, 100, '%')}</div>
<div class="card"><h3>NIST CSF 2.0 categories assessed</h3><table><tr><th>ID</th><th>Category</th><th>Score</th><th>Maturity</th></tr>{cat_rows}</table></div></div>
<h2>Findings appendix ({len(a['findings'])})</h2>{appendix}
<p style="color:#667085;font-size:12px;margin-top:32px">Scores: category = 5 x 0.5^(penalty/6), penalty critical 2 / high 1 / medium 0.5 / low 0.25 per mapped finding.
Maturity bands are PostureLens bands, not official CSF Implementation Tiers. Controls with no evidence are reported as not assessed.</p>
</main></body></html>"""


def write_all(a: dict, out_dir: str | Path) -> list[Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    files = {
        "report.html": to_html(a),
        "report.md": to_markdown(a),
        "findings.json": json.dumps(_findings_json(a), indent=2, default=list),
    }
    paths = []
    for name, text in files.items():
        (out / name).write_text(text, encoding="utf-8")
        paths.append(out / name)
    for name, rows in (("risk_register.csv", a["risk_register"]), ("roadmap.csv", a["roadmap"])):
        path = out / name
        with path.open("w", newline="", encoding="utf-8") as fh:
            if rows:
                writer = csv.DictWriter(fh, fieldnames=list(rows[0]))
                writer.writeheader()
                writer.writerows(rows)
        paths.append(path)
    return paths

