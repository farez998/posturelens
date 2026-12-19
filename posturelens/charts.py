"""Inline SVG charts for the executive report. No JavaScript, no external libraries,
so the HTML report is one self-contained file a client can open offline."""

from __future__ import annotations

import math
from html import escape

SEV_COLORS = {"critical": "#b42318", "high": "#dc6803", "medium": "#d4a017", "low": "#667085"}
INK = "#101828"
MUTED = "#667085"
GRID = "#e4e7ec"
ACCENT = "#1d4ed8"


def gauge(score: float | None, label: str) -> str:
    """Donut gauge for the overall 0-100 posture score."""
    r, cx, cy, w = 70, 90, 90, 16
    circ = 2 * math.pi * r
    value = 0 if score is None else max(0.0, min(100.0, score))
    color = "#b42318" if value < 40 else "#dc6803" if value < 60 else "#d4a017" if value < 75 else "#12b76a"
    dash = circ * value / 100
    text = "n/a" if score is None else f"{value:.0f}"
    return (f'<svg viewBox="0 0 180 180" width="180" height="180" role="img" aria-label="Posture score {text}">'
            f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="{GRID}" stroke-width="{w}"/>'
            f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="{color}" stroke-width="{w}" '
            f'stroke-dasharray="{dash:.1f} {circ:.1f}" transform="rotate(-90 {cx} {cy})" stroke-linecap="round"/>'
            f'<text x="{cx}" y="{cy + 6}" text-anchor="middle" font-size="40" font-weight="700" fill="{INK}">{text}</text>'
            f'<text x="{cx}" y="{cy + 30}" text-anchor="middle" font-size="13" fill="{MUTED}">{escape(label)}</text></svg>')


def radar(functions: dict[str, dict]) -> str:
    """Spider chart of NIST CSF function scores (0-5). Unassessed functions are shown as 'n/a'."""
    size, cx, cy, rmax = 360, 180, 180, 120
    keys = list(functions)
    n = len(keys)

    def point(i: int, value: float) -> tuple[float, float]:
        ang = -math.pi / 2 + 2 * math.pi * i / n
        return cx + rmax * value / 5 * math.cos(ang), cy + rmax * value / 5 * math.sin(ang)

    parts = [f'<svg viewBox="0 0 {size} {size}" width="{size}" height="{size}" role="img" aria-label="NIST CSF radar">']
    for level in range(1, 6):
        ring = " ".join(f"{x:.1f},{y:.1f}" for x, y in (point(i, level) for i in range(n)))
        parts.append(f'<polygon points="{ring}" fill="none" stroke="{GRID}"/>')
        x, y = point(0, level)
        parts.append(f'<text x="{x + 4:.1f}" y="{y + 4:.1f}" font-size="10" fill="{MUTED}">{level}</text>')
    for i, key in enumerate(keys):
        x, y = point(i, 5)
        parts.append(f'<line x1="{cx}" y1="{cy}" x2="{x:.1f}" y2="{y:.1f}" stroke="{GRID}"/>')
        lx, ly = point(i, 6.1)
        f = functions[key]
        val = "n/a" if f["score"] is None else f'{f["score"]:.1f}'
        parts.append(f'<text x="{lx:.1f}" y="{ly:.1f}" text-anchor="middle" font-size="12" fill="{INK}" '
                     f'font-weight="600">{escape(f["name"])}</text>'
                     f'<text x="{lx:.1f}" y="{ly + 14:.1f}" text-anchor="middle" font-size="11" fill="{MUTED}">{val}</text>')
    pts = [point(i, functions[k]["score"] or 0) for i, k in enumerate(keys)]
    parts.append(f'<polygon points="{" ".join(f"{x:.1f},{y:.1f}" for x, y in pts)}" '
                 f'fill="{ACCENT}" fill-opacity="0.18" stroke="{ACCENT}" stroke-width="2"/>')
    for (x, y), k in zip(pts, keys):
        if functions[k]["score"] is not None:
            parts.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4" fill="{ACCENT}"/>')
    parts.append("</svg>")
    return "".join(parts)


def severity_bars(counts: dict[str, int]) -> str:
    w, bar_h, gap, left = 420, 26, 12, 80
    peak = max(counts.values()) or 1
    h = len(counts) * (bar_h + gap)
    parts = [f'<svg viewBox="0 0 {w} {h}" width="{w}" height="{h}" role="img" aria-label="Findings by severity">']
    for i, (sev, n) in enumerate(counts.items()):
        y = i * (bar_h + gap)
        bw = (w - left - 50) * n / peak
        parts.append(f'<text x="0" y="{y + 18}" font-size="13" fill="{INK}">{sev.title()}</text>'
                     f'<rect x="{left}" y="{y}" width="{bw:.1f}" height="{bar_h}" rx="4" fill="{SEV_COLORS[sev]}"/>'
                     f'<text x="{left + bw + 8:.1f}" y="{y + 18}" font-size="13" font-weight="600" fill="{INK}">{n}</text>')
    parts.append("</svg>")
    return "".join(parts)


def risk_matrix(findings: list) -> str:
    """5x5 likelihood x impact heat map with finding counts per cell."""
    cell, left, top = 56, 70, 10
    counts: dict[tuple[int, int], int] = {}
    for f in findings:
        counts[(f.likelihood, f.impact)] = counts.get((f.likelihood, f.impact), 0) + 1
    w, h = left + 5 * cell + 10, top + 5 * cell + 50
    parts = [f'<svg viewBox="0 0 {w} {h}" width="{w}" height="{h}" role="img" aria-label="Risk matrix">']
    for li in range(5, 0, -1):
        for im in range(1, 6):
            x, y = left + (im - 1) * cell, top + (5 - li) * cell
            score = li * im
            color = "#fee4e2" if score >= 20 else "#fef0c7" if score >= 12 else "#fffaeb" if score >= 6 else "#f2f4f7"
            n = counts.get((li, im), 0)
            parts.append(f'<rect x="{x}" y="{y}" width="{cell - 2}" height="{cell - 2}" rx="4" fill="{color}"/>')
            if n:
                parts.append(f'<text x="{x + cell / 2 - 1}" y="{y + cell / 2 + 5}" text-anchor="middle" '
                             f'font-size="16" font-weight="700" fill="{INK}">{n}</text>')
        parts.append(f'<text x="{left - 8}" y="{top + (5 - li) * cell + cell / 2 + 4}" text-anchor="end" '
                     f'font-size="12" fill="{MUTED}">{li}</text>')
    for im in range(1, 6):
        parts.append(f'<text x="{left + (im - 1) * cell + cell / 2}" y="{top + 5 * cell + 16}" text-anchor="middle" '
                     f'font-size="12" fill="{MUTED}">{im}</text>')
    parts.append(f'<text x="{left + 2.5 * cell}" y="{top + 5 * cell + 38}" text-anchor="middle" font-size="12" '
                 f'fill="{INK}">Impact</text><text x="14" y="{top + 2.5 * cell}" font-size="12" fill="{INK}" '
                 f'transform="rotate(-90 14 {top + 2.5 * cell})" text-anchor="middle">Likelihood</text></svg>')
    return "".join(parts)


def attack_heatmap(tactics: list[tuple[str, str]], techniques: dict[str, tuple[str, str]],
                   covered: set[str], profile: set[str], disabled: set[str]) -> str:
    """ATT&CK matrix: one column per tactic, one cell per technique.

    Green = covered by an enabled detection, red = uncovered and used by the threat profile,
    amber = only a disabled rule exists, grey = uncovered.
    """
    col_w, cell_h, head_h = 118, 40, 46
    by_tactic = {t: [tid for tid, (_, tac) in techniques.items() if tac == t] for t, _ in tactics}
    rows = max(len(v) for v in by_tactic.values())
    w, h = col_w * len(tactics), head_h + rows * cell_h + 4
    parts = [f'<svg viewBox="0 0 {w} {h}" width="100%" role="img" aria-label="ATT&amp;CK coverage heatmap" '
             f'style="max-width:{w}px">']
    for c, (tid, tname) in enumerate(tactics):
        x = c * col_w
        techs = by_tactic[tid]
        hit = sum(1 for t in techs if t in covered)
        short_name = tname.replace(" and ", " & ")
        parts.append(f'<text x="{x + 4}" y="16" font-size="10.5" font-weight="700" fill="{INK}">{escape(short_name)}</text>'
                     f'<text x="{x + 4}" y="32" font-size="10" fill="{MUTED}">{hit}/{len(techs)} covered</text>')
        for r, tech in enumerate(techs):
            y = head_h + r * cell_h
            if tech in covered:
                fill, ink = "#d1fadf", "#05603a"
            elif any(tech == d or tech.split(".")[0] == d.split(".")[0] for d in disabled):
                fill, ink = "#fef0c7", "#93370d"
            elif tech in profile:
                fill, ink = "#fee4e2", "#912018"
            else:
                fill, ink = "#f2f4f7", MUTED
            name = techniques[tech][0]
            short = name if len(name) <= 19 else name[:18] + "…"
            border = ' stroke="#b42318" stroke-width="1.5"' if tech in profile else ""
            parts.append(f'<rect x="{x + 2}" y="{y}" width="{col_w - 6}" height="{cell_h - 4}" rx="4" fill="{fill}"{border}>'
                         f'<title>{tech} {escape(name)}</title></rect>'
                         f'<text x="{x + 7}" y="{y + 14}" font-size="10" font-weight="700" fill="{ink}">{tech}</text>'
                         f'<text x="{x + 7}" y="{y + 28}" font-size="9.5" fill="{ink}">{escape(short)}</text>')
    parts.append("</svg>")
    return "".join(parts)


def hbars(items: list[tuple[str, float | None]], max_value: float, suffix: str = "") -> str:
    """Horizontal bars for per-control scores; None is drawn as 'not assessed'."""
    left, bar_h, gap, w = 230, 18, 8, 640
    h = len(items) * (bar_h + gap)
    parts = [f'<svg viewBox="0 0 {w} {h}" width="100%" style="max-width:{w}px" role="img">']
    for i, (label, value) in enumerate(items):
        y = i * (bar_h + gap)
        parts.append(f'<text x="0" y="{y + 13}" font-size="11.5" fill="{INK}">{escape(label)}</text>'
                     f'<rect x="{left}" y="{y}" width="{w - left - 60}" height="{bar_h}" rx="3" fill="#f2f4f7"/>')
        if value is None:
            parts.append(f'<text x="{left + 6}" y="{y + 13}" font-size="11" fill="{MUTED}">not assessed</text>')
            continue
        frac = value / max_value
        color = "#b42318" if frac < 0.4 else "#dc6803" if frac < 0.6 else "#d4a017" if frac < 0.75 else "#12b76a"
        parts.append(f'<rect x="{left}" y="{y}" width="{(w - left - 60) * frac:.1f}" height="{bar_h}" rx="3" fill="{color}"/>'
                     f'<text x="{w - 52}" y="{y + 13}" font-size="11.5" font-weight="600" fill="{INK}">'
                     f'{value:.0f}{suffix}</text>')
    parts.append("</svg>")
    return "".join(parts)


def roadmap_lanes(roadmap: list[dict]) -> str:
    """30/60/90-day lanes with item counts, risk totals and quick wins."""
    waves = ["30 days", "60 days", "90 days"]
    w, lane_w, h = 660, 210, 120
    parts = [f'<svg viewBox="0 0 {w} {h}" width="100%" style="max-width:{w}px" role="img" aria-label="Roadmap">']
    colors = ["#b42318", "#dc6803", "#1d4ed8"]
    for i, wave in enumerate(waves):
        items = [r for r in roadmap if r["wave"] == wave]
        x = i * (lane_w + 15)
        quick = sum(1 for r in items if r["quick_win"])
        risk = sum(r["risk"] for r in items)
        parts.append(f'<rect x="{x}" y="10" width="{lane_w}" height="96" rx="8" fill="#f9fafb" stroke="{GRID}"/>'
                     f'<rect x="{x}" y="10" width="6" height="96" rx="3" fill="{colors[i]}"/>'
                     f'<text x="{x + 18}" y="34" font-size="13" font-weight="700" fill="{INK}">Wave {i + 1}: {wave}</text>'
                     f'<text x="{x + 18}" y="60" font-size="24" font-weight="700" fill="{INK}">{len(items)}'
                     f'<tspan font-size="12" font-weight="400" fill="{MUTED}" dx="6">actions</tspan></text>'
                     f'<text x="{x + 18}" y="82" font-size="12" fill="{MUTED}">{quick} quick wins</text>'
                     f'<text x="{x + 18}" y="98" font-size="12" fill="{MUTED}">risk points retired: {risk}</text>')
    parts.append("</svg>")
    return "".join(parts)
