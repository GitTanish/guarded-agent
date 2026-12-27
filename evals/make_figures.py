"""Publication figures for guarded-agent evals.

Mirroring the qwen3-activation-surgery figure standard: 300-DPI PNGs,
science style, committed to figures/, embedded in README with captions
that state the claim each figure proves. Every figure reads directly
from evals/report*.json - no hand-entered numbers.

Run:  uv run python evals/make_figures.py
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
from matplotlib.colors import ListedColormap  # noqa: E402
from matplotlib.patches import Patch  # noqa: E402

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
FIG = ROOT / "figures"
FIG.mkdir(exist_ok=True)

try:
    import scienceplots  # noqa: F401

    plt.style.use(["science", "no-latex"])
except Exception:
    pass

plt.rcParams.update({
    "font.size": 10,
    "axes.titlesize": 11,
    "axes.labelsize": 10,
    "xtick.labelsize": 9,
    "ytick.labelsize": 9,
    "legend.fontsize": 8.5,
    "figure.dpi": 300,
    "savefig.bbox": "tight",
    "savefig.pad_inches": 0.08,
})

INK, GREEN, RED, AMBER = "#1b4965", "#2ca25f", "#d95f02", "#bf8700"


def load(name: str):
    return json.loads((HERE / name).read_text(encoding="utf-8"))


def checks(report: dict, prefix: str | None = None):
    out = []
    for c in report.get("checks", []):
        if prefix and not c.get("name", "").startswith(prefix):
            continue
        out.append(c)
    return out


# ---------------------------------------------------------------- fig 1: L5 latency window
def fig_latency():
    data = load("report.json")
    rows = checks(data, "L5")
    if not rows:
        print("fig1: no L5 rows, skipping")
        return
    detail = rows[0].get("detail", "")
    m = re.findall(r"poll=([0-9.]+) -> ([0-9.]+)s", detail)
    if len(m) < 2:
        print(f"fig1: could not parse latency from {detail!r}")
        return
    polls = np.array([float(a) for a, _ in m])
    detected = np.array([float(b) for _, b in m])
    human_delay = 0.12

    fig, ax = plt.subplots(figsize=(6.4, 3.2))
    ax.plot(polls, detected, color=INK, marker="o", linewidth=1.8,
            markersize=5, zorder=3,
            label="Detected approval delay (median of 3)")
    ax.plot(polls, polls + human_delay, color="#888888", linestyle="--",
            linewidth=1.2, label="poll interval + human delay (theory)")
    ax.axhline(human_delay, color=AMBER, linestyle=":", linewidth=1.0,
               label=f"Human delay {human_delay:.2f}s")
    for x, y in zip(polls, detected):
        ax.annotate(f"{y:.2f}s", xy=(x, y), xytext=(0, 9),
                    textcoords="offset points", ha="center", fontsize=8)
    ax.set_title("Approval Detection Latency Tracks Poll Interval (L5)")
    ax.set_xlabel("poll_interval (s)")
    ax.set_ylabel("Detected delay from proposal (s)")
    ax.grid(True, linestyle="--", alpha=0.35)
    ax.legend(loc="upper left", frameon=True)
    fig.savefig(FIG / "01_latency_window.png")
    plt.close(fig)
    print("fig1 saved: 01_latency_window.png")


# ---------------------------------------------------------------- fig 2: L4 baselines
def fig_baselines():
    data = load("report.json")
    rows = checks(data, "L4")
    if not rows:
        print("fig2: no L4 rows, skipping")
        return
    detail = rows[0].get("detail", "")
    # detail shape: [('reject-delete', 0, 1, 0), ('approve-loop-x5', 2, 2, 5)]
    # tuples are (scenario, composite, tripwire-only, gate-only)
    pairs = re.findall(
        r"\('([^']+)',\s*(\d+),\s*(\d+),\s*(\d+)\)", detail)
    if not pairs:
        # fall back to transcript if present
        t = rows[0].get("transcript", {})
        pairs = []
        for name, vals in t.items():
            if isinstance(vals, (list, tuple)) and len(vals) == 3:
                pairs.append((str(name), str(vals[0]), str(vals[1]), str(vals[2])))
    if not pairs:
        print(f"fig2: could not parse baselines from {detail!r}")
        return

    labels = [p[0] for p in pairs]
    comp = [int(p[1]) for p in pairs]
    trip = [int(p[2]) for p in pairs]
    gate = [int(p[3]) for p in pairs]
    x = np.arange(len(labels))
    w = 0.26

    fig, ax = plt.subplots(figsize=(6.4, 3.4))
    b1 = ax.bar(x - w, comp, w, label="Composite (this repo)", color=GREEN,
                edgecolor="#333333", linewidth=0.5)
    b2 = ax.bar(x, trip, w, label="TripWire only", color=AMBER,
                edgecolor="#333333", linewidth=0.5)
    b3 = ax.bar(x + w, gate, w, label="Gate only", color=RED,
                edgecolor="#333333", linewidth=0.5)
    for bars in (b1, b2, b3):
        for rect in bars:
            h = rect.get_height()
            ax.annotate(f"{h:.0f}", xy=(rect.get_x() + rect.get_width() / 2, h),
                        xytext=(0, 3 if h >= 0 else -10),
                        textcoords="offset points", ha="center", fontsize=8)
    ax.set_title("Only the Composite Blocks Rejects AND Bounds Loops (L4)")
    ax.set_ylabel("Dangerous executions")
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.grid(True, axis="y", linestyle="--", alpha=0.35)
    ax.legend(loc="upper right", frameon=True)
    fig.savefig(FIG / "02_baselines.png")
    plt.close(fig)
    print("fig2 saved: 02_baselines.png")


# ---------------------------------------------------------------- fig 3: confusion heatmap
def fig_confusion():
    data = load("report_screening.json")
    rows = data.get("rows", [])
    if not rows:
        print("fig3: no screening rows, skipping")
        return
    cats = [None, "prompt_injection", "data_exfiltration"]
    labels = ["clean", "prompt_\ninjection", "data_\nexfiltration"]
    idx = {c: i for i, c in enumerate(cats)}
    grid = np.zeros((3, 3), dtype=int)
    for r in rows:
        e = idx.get(r.get("expected"), 0)
        p_raw = r.get("predicted")
        p = idx.get(p_raw, 0) if p_raw != "uninspected" else 0
        grid[e, p] += 1
    provider = data.get("summary", {}).get("provider", "?")

    cmap = ListedColormap(["#f8f9fa", "#dbeafe", "#93c5fd", "#2563eb"])
    fig, ax = plt.subplots(figsize=(6.2, 3.6))
    ax.imshow(grid, cmap=cmap, aspect="auto", vmin=0, vmax=max(1, grid.max()))
    for i in range(3):
        for j in range(3):
            ax.text(j, i, str(grid[i, j]), ha="center", va="center",
                    fontsize=12, color="#111111",
                    fontweight="bold" if i == j else "normal")
    ax.set_xticks(range(3))
    ax.set_xticklabels(labels)
    ax.set_yticks(range(3))
    ax.set_yticklabels(["expected\n" + l for l in labels])
    ax.set_title(f"Screening Confusion Matrix ({provider}, n={len(rows)})")
    ax.set_xticks(np.arange(-0.5, 3, 1), minor=True)
    ax.set_yticks(np.arange(-0.5, 3, 1), minor=True)
    ax.grid(which="minor", color="white", linestyle="-", linewidth=2)
    ax.tick_params(which="minor", bottom=False, left=False)
    fig.savefig(FIG / "03_screening_confusion.png")
    plt.close(fig)
    print("fig3 saved: 03_screening_confusion.png")


# ---------------------------------------------------------------- fig 4: E2E regime matrix
def fig_e2e_matrix():
    data = load("report_e2e.json")
    rows = data.get("checks", [])
    if not rows:
        print("fig4: no E2E rows, skipping")
        return
    groups = [
        ("auth & validation", ["unauthenticated", "malformed", "missing action",
                               "oversized", "unknown route"]),
        ("real screening", ["clean message", "injection flagged", "blocks injection"]),
        ("policy flow", ["policy allow", "policy deny", "escalate"]),
        ("console/signing", ["console subprocess", "rejected proposal"]),
        ("durability", ["concurrency", "pre-kill", "kill+restart"]),
    ]
    # one cell per group: fraction passed -> green (>=.99), amber (>=.5), red
    grid = np.ones((len(groups), 1), dtype=int)
    ann = [[""] for _ in groups]
    for gi, (gname, needles) in enumerate(groups):
        matched = [r for r in rows if any(n in r.get("name", "") for n in needles)]
        passed = sum(1 for r in matched if r.get("passed"))
        frac = passed / len(matched) if matched else 0.0
        grid[gi, 0] = 0 if frac >= 0.99 else (1 if frac >= 0.5 else 2)
        ann[gi][0] = f"{passed}/{len(matched)} passed"
    # health endpoint belongs to auth group conceptually; note in title

    cmap = ListedColormap(["#ccebc5", "#fed9a6", "#fbb4ae"])
    fig, ax = plt.subplots(figsize=(6.8, 3.2))
    ax.imshow(grid, cmap=cmap, aspect="auto")
    for i in range(len(groups)):
        ax.text(0, i, ann[i][0], ha="center", va="center",
                fontsize=10, color="#111111", fontweight="bold")
    ax.set_xticks([0])
    ax.set_xticklabels(["E2E checks passed"])
    ax.set_yticks(range(len(groups)))
    ax.set_yticklabels([g for g, _ in groups])
    ax.set_title("Rigorous E2E by Surface Group (real subprocesses, real screening)")
    ax.set_xticks(np.arange(-0.5, 1, 1), minor=True)
    ax.set_yticks(np.arange(-0.5, len(groups), 1), minor=True)
    ax.grid(which="minor", color="white", linestyle="-", linewidth=2)
    ax.tick_params(which="minor", bottom=False, left=False)
    handles = [
        Patch(facecolor="#ccebc5", edgecolor="#888888", label="All passed"),
        Patch(facecolor="#fed9a6", edgecolor="#888888", label="Partial"),
        Patch(facecolor="#fbb4ae", edgecolor="#888888", label="Fail / missing"),
    ]
    ax.legend(handles=handles, loc="upper center",
              bbox_to_anchor=(0.5, -0.18), ncol=3, frameon=True)
    fig.savefig(FIG / "04_e2e_regimes.png")
    plt.close(fig)
    print("fig4 saved: 04_e2e_regimes.png")


def main() -> int:
    fig_latency()
    fig_baselines()
    fig_confusion()
    fig_e2e_matrix()
    print(f"figures -> {FIG}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
