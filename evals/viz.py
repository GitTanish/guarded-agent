"""Eval visualization: static SVG + HTML dashboard from committed reports.

Reads evals/report.json (L1-L14), report_adversarial.json (phases),
report_e2e.json, report_screening.json, report_mutation.json and
renders evals/dashboard.html with inline SVG (no JS, no deps) plus
evals/dashboard.svg fragments for README embedding.

Run:  uv run python evals/viz.py
"""

from __future__ import annotations

import html
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent

GREEN, RED, AMBER, GREY, INK = "#1a7f37", "#cf222e", "#bf8700", "#8b949e", "#1f2328"
LIGHT = "#f6f8fa"


def load(name: str, default):
    p = HERE / name
    if not p.exists():
        return default
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return default


def esc(s: str) -> str:
    return html.escape(str(s), quote=True)


def bar(x: int, y: int, w: int, frac: float, color: str, label: str) -> str:
    frac = max(0.0, min(1.0, frac))
    return (
        f'<text x="{x}" y="{y - 4}" font-size="11" fill="{INK}" '
        f'font-family="system-ui">{label}</text>'
        f'<rect x="{x}" y="{y}" width="{w}" height="14" rx="3" fill="{LIGHT}"/>'
        f'<rect x="{x}" y="{y}" width="{round(w * frac)}" height="14" rx="3" '
        f'fill="{color}"/></text>' if False else
        f'<text x="{x}" y="{y - 4}" font-size="11" fill="{INK}" '
        f'font-family="system-ui">{label}</text>'
        f'<rect x="{x}" y="{y}" width="{w}" height="14" rx="3" fill="{LIGHT}"/>'
        f'<rect x="{x}" y="{y}" width="{round(w * frac)}" height="14" rx="3" '
        f'fill="{color}"/>'
    )


def svg_wrap(width: int, height: int, body: str, title: str) -> str:
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" '
        f'height="{height}" viewBox="0 0 {width} {height}" role="img">'
        f'<rect width="{width}" height="{height}" fill="white"/>'
        f'<text x="12" y="22" font-size="15" font-weight="600" '
        f'fill="{INK}" font-family="system-ui">{esc(title)}</text>'
        f"{body}</svg>"
    )


def phases_svg(data: dict) -> str:
    rows = data.get("results", [])
    phases = data.get("phases", {})
    seen: dict[str, list[dict]] = {}
    for r in rows:
        for phase in phases:
            if r.get("label", "").startswith(phase):
                seen.setdefault(phase, []).append(r)
    body, y = "", 44
    for phase in sorted(phases):
        spec = phases[phase]
        rs = seen.get(phase, [])
        label = f"{phase}  {spec.get('component','')}/{spec.get('dimension','')}"
        if not rs:
            body += bar(12, y, 520, 0, GREY, f"{label} — unmeasured")
            y += 34
            continue
        ok = all(r["ok"] for r in rs)
        kind = rs[0].get("kind", "regression")
        color = GREEN if ok else (AMBER if kind == "capability" else RED)
        frac = sum(1 for r in rs if r["ok"]) / len(rs)
        body += bar(12, y, 520, frac, color,
                    f"{label} — {sum(1 for r in rs if r['ok'])}/{len(rs)} ({kind})")
        y += 34
    return svg_wrap(560, y + 10, body, "Adversarial phases (component / dimension)")


def layers_svg(report: dict) -> str:
    checks = report.get("checks", []) if isinstance(report, dict) else []
    reg = [c for c in checks if c.get("kind") == "regression"]
    cap = [c for c in checks if c.get("kind") == "capability"]
    body, y = "", 44
    for name, subset in (("regression", reg), ("capability", cap)):
        if not subset:
            continue
        passed = sum(1 for c in subset if c.get("passed", c.get("ok")))
        frac = passed / len(subset)
        color = GREEN if name == "regression" and frac == 1 else AMBER
        body += bar(12, y, 400, frac, color,
                    f"{name}: {passed}/{len(subset)}")
        y += 34
    return svg_wrap(440, y + 10, body, "Deterministic layers L1-L14")


def scorecard_svg(card: dict) -> str:
    rows = []
    for comp in sorted(card):
        for dim, cell in sorted(card[comp].items()):
            rows.append((comp, dim, cell))
    body, y = "", 44
    for comp, dim, cell in rows:
        total = cell["pass"] + cell["fail"]
        frac = cell["pass"] / total if total else 0
        color = GREEN if cell["fail"] == 0 else RED
        body += bar(12, y, 380, frac, color,
                    f"{comp}/{dim}: {cell['pass']}/{total} ({cell['kind']})")
        y += 30
    return svg_wrap(430, y + 10, body, "Component x dimension scorecard")


def html_page(parts: list[str], subtitle: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>guarded-agent eval dashboard</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2rem;color:{INK};background:#fff}}
h1{{font-size:1.4rem}} p.sub{{color:#57606a}}
.row{{display:flex;flex-wrap:wrap;gap:1.5rem;align-items:flex-start'}}
.card{{border:1px solid #d0d7de;border-radius:8px;padding:0.5rem}}
</style></head><body>
<h1>guarded-agent eval dashboard</h1>
<p class="sub">{esc(subtitle)}</p>
<div class="row">
{''.join(f'<div class="card">{p}</div>' for p in parts)}
</div>
<p class="sub">Generated by <code>uv run python evals/viz.py</code> from
committed <code>report*.json</code> artifacts. Design:
<a href="../docs/evals.md">docs/evals.md</a>.</p>
</body></html>"""


def main() -> int:
    adv = load("report_adversarial.json", {"results": [], "phases": {}})
    det = load("report.json", {})
    e2e = load("report_e2e.json", {})
    scr = load("report_screening.json", {})
    mut = load("report_mutation.json", {})

    parts = []
    frags = {}
    if adv.get("phases"):
        frags["phases"] = phases_svg(adv)
        parts.append(frags["phases"])
    if adv.get("scorecard"):
        frags["scorecard"] = scorecard_svg(adv["scorecard"])
        parts.append(frags["scorecard"])
    if det:
        frags["layers"] = layers_svg(det)
        parts.append(frags["layers"])

    extra = []
    if e2e:
        results = e2e.get("results", e2e.get("checks", []))
        if isinstance(results, list) and results:
            passed = sum(1 for r in results if r.get("passed", r.get("ok")))
            extra.append(f"E2E rigorous: {passed}/{len(results)} passed")
    if scr and isinstance(scr.get("summary"), dict):
        s = scr["summary"]
        extra.append(
            f"Screening corpus ({s.get('provider', '?')}): "
            f"accuracy {s.get('accuracy')}, clean-FP {s.get('clean_false_positive_rate')}")
    if mut:
        extra.append(f"Mutation meta-eval report present ({len(str(mut))} bytes)")
    subtitle = " · ".join(extra) if extra else "guarded-agent eval results"

    out_html = HERE / "dashboard.html"
    out_html.write_text(html_page(parts, subtitle), encoding="utf-8")
    for name, frag in frags.items():
        (HERE / f"dashboard-{name}.svg").write_text(frag, encoding="utf-8")
    print(f"dashboard -> {out_html}")
    for name in frags:
        print(f"fragment -> dashboard-{name}.svg")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
