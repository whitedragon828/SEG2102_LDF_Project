"""Draws the methodology flow (Fig. 1) and the LDF architecture (Fig. 2) for the report."""
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch

import config as C

plt.rcParams.update({"font.family": "serif", "font.size": 7, "figure.dpi": 220})


def box(ax, x, y, w, h, text, fc="#ffffff", ec="#333333", fs=6.6):
    ax.add_patch(FancyBboxPatch((x - w / 2, y - h / 2), w, h, boxstyle="round,pad=0.008,rounding_size=0.025",
                                fc=fc, ec=ec, lw=0.8))
    ax.text(x, y, text, ha="center", va="center", fontsize=fs)


def arrow(ax, x1, y1, x2, y2, text=None):
    ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="-|>", mutation_scale=7, lw=0.8, color="#333333"))
    if text:
        ax.text((x1 + x2) / 2 + 0.03, (y1 + y2) / 2, text, fontsize=5.6, va="center", style="italic")


def methodology():
    steps = [
        ("1. Research objectives\nO1–O4 (security, FPR, overhead, ablation)", "#e8eef7"),
        ("2. Literature review (20 peer-reviewed sources)\n→ gap → design of LDF (L1–L3)", "#e8eef7"),
        ("3. Evaluation criteria\nASR, FPR, P/R/F1, latency, throughput", "#e8eef7"),
        ("4. Data & workload generation\nsynthetic users/orders · 74 attacks + 600 benign / seed", "#f3efe3"),
        ("5. Experimental setup\n2× MongoDB 8.0 (JS on / --noscripting), auth on", "#f3efe3"),
        ("6. Implementation of 7 configurations\nD0–D2 baselines · L1/L2/L3 ablation · full LDF", "#f3efe3"),
        ("7. Evaluation\nExp. 1 security · Exp. 2 performance (10k–1M users)\nExp. 3 leave-one-layer-out", "#e6f2e8"),
        ("8. Validation\nmean ± SD over 5 seeds · oracle checks · paired t-tests\n· qualitative comparison with published results", "#e6f2e8"),
    ]
    fig, ax = plt.subplots(figsize=(3.4, 4.6))
    ax.set_xlim(0, 1); ax.set_ylim(0, len(steps)); ax.axis("off")
    h = 0.72
    for i, (t, c) in enumerate(steps):
        y = len(steps) - 0.5 - i
        box(ax, 0.5, y, 0.94, h, t, fc=c)
        if i < len(steps) - 1:
            arrow(ax, 0.5, y - h / 2, 0.5, y - 1 + h / 2)
    plt.tight_layout(pad=0.1)
    plt.savefig(os.path.join(C.FIG_DIR, "fig_methodology.png")); plt.close()


def architecture():
    fig, ax = plt.subplots(figsize=(3.4, 3.6))
    ax.set_xlim(0, 1); ax.set_ylim(0, 1); ax.axis("off")
    f = 5.8
    box(ax, 0.5, 0.955, 0.62, 0.05, "Client request (parsed JSON body)", fc="#fbe9e7", fs=f)
    ax.add_patch(FancyBboxPatch((0.03, 0.585), 0.94, 0.315, boxstyle="round,pad=0.005", fc="#f5f7fb",
                                ec="#7a8bb0", lw=0.8, ls="--"))
    ax.text(0.05, 0.878, "Application tier", fontsize=5.6, style="italic", color="#44557a")
    box(ax, 0.5, 0.78, 0.88, 0.1, "L1 · Typed input contract (per endpoint)\n"
        "allow-listed keys and types, no '$' or '.' keys,\n"
        "patterns, regex escaping → reject with error", fc="#e8eef7", fs=f)
    box(ax, 0.5, 0.64, 0.88, 0.055, "Data-access code: $where refactored to an indexed filter", fs=f)
    ax.add_patch(FancyBboxPatch((0.03, 0.03), 0.94, 0.45, boxstyle="round,pad=0.005", fc="#f4f8f3",
                                ec="#6f9a6a", lw=0.8, ls="--"))
    ax.text(0.05, 0.458, "DBMS tier (MongoDB 8.0)", fontsize=5.6, style="italic", color="#3d6b38")
    box(ax, 0.5, 0.36, 0.88, 0.1, "L3 · Access control\n"
        "least-privilege role ldfApp (find/update users, find orders)\n"
        "server-side JavaScript disabled (--noscripting)", fc="#e6f2e8", fs=f)
    box(ax, 0.5, 0.2, 0.88, 0.1, "L2 · Integrity\n"
        "$jsonSchema validators (strict): types, enums,\n"
        "ranges; no undeclared fields in users", fc="#e6f2e8", fs=f)
    box(ax, 0.5, 0.075, 0.5, 0.045, "users / orders collections", fs=f)
    arrow(ax, 0.5, 0.925, 0.5, 0.835)
    arrow(ax, 0.5, 0.725, 0.5, 0.672)
    arrow(ax, 0.5, 0.608, 0.5, 0.415, "authenticated driver call")
    arrow(ax, 0.5, 0.305, 0.5, 0.255)
    arrow(ax, 0.5, 0.145, 0.5, 0.102)
    plt.tight_layout(pad=0.1)
    plt.savefig(os.path.join(C.FIG_DIR, "fig_architecture.png")); plt.close()


if __name__ == "__main__":
    os.makedirs(C.FIG_DIR, exist_ok=True)
    methodology(); architecture()
