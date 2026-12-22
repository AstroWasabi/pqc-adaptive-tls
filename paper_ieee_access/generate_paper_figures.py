#!/usr/bin/env python3
"""
paper_ieee_access/generate_paper_figures.py
═══════════════════════════════════════════════════════════════════════════
Generates all publication-grade vector PDFs, 300-DPI PNG previews, and the
mandatory IEEE Access Graphical Abstract (660x295 px JPG, < 45 KB) inside
paper_ieee_access/figures/.

All plotted values come verbatim from the physical LAN evaluation campaign
(n = 2,500 handshakes per group and execution mode).

Usage:
  python3 paper_ieee_access/generate_paper_figures.py
═══════════════════════════════════════════════════════════════════════════
"""

import io
import os
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch
from PIL import Image

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(SCRIPT_DIR)
OUT_DIR = os.path.join(SCRIPT_DIR, "figures")
sys.path.insert(0, os.path.join(REPO_ROOT, "analysis"))

import plot_operation_timeline as pot
import plot_protocol_structure as pps

SUITE_LABELS = [
    "X25519 +\nML-KEM-768",
    "SecP256r1 +\nML-KEM-768",
    "SecP384r1 +\nML-KEM-1024",
    "SecP384r1 +\nFrodoKEM-1344",
    "SecP384r1 +\nBIKE-L5",
]

# IEEE-clean publication defaults
def apply_style():
    plt.rcParams.update({
        "font.family": "serif",
        "font.serif": ["Times New Roman", "Times", "DejaVu Serif"],
        "axes.edgecolor": "#222222",
        "axes.linewidth": 0.85,
        "grid.color": "#dcdcdc",
        "grid.linestyle": "--",
        "grid.linewidth": 0.65,
        "grid.alpha": 0.8,
        "figure.facecolor": "#ffffff",
        "axes.facecolor": "#ffffff",
    })


def save_both(fig, stem):
    pdf_path = os.path.join(OUT_DIR, f"{stem}.pdf")
    png_path = os.path.join(OUT_DIR, f"{stem}.png")
    fig.savefig(pdf_path, bbox_inches="tight")
    fig.savefig(png_path, dpi=300, bbox_inches="tight")
    plt.close(fig)
    print(f"[✔] Saved {stem}.pdf & .png")


def make_protocol_structure():
    png_path = os.path.join(OUT_DIR, "access_protocol_structure.png")
    pdf_path = os.path.join(OUT_DIR, "access_protocol_structure.pdf")
    pps.render_diagram(png_path=png_path, pdf_path=pdf_path, title=None, show_caption=False)


def make_phase_a_keypool():
    apply_style()
    base = [0.110286, 0.155761, 0.297482, 1.347370, 1.536186]
    pool = [0.016326, 0.019968, 0.021783, 0.027911, 0.023963]

    x = np.arange(len(SUITE_LABELS)) * 1.12
    w = 0.36

    fig, ax = plt.subplots(figsize=(7.2, 4.4))
    r1 = ax.bar(x - w / 2, base, w, label="Baseline (Inline Keygen)",
                color="#c0392b", edgecolor="#222222", lw=0.75)
    r2 = ax.bar(x + w / 2, pool, w, label="Dual Ephemeral Key Pool",
                color="#27ae60", edgecolor="#222222", lw=0.75)

    for bars, col in ((r1, "#7b241c"), (r2, "#196f3d")):
        for bar in bars:
            h = bar.get_height()
            ax.annotate(
                f"{h:.3f}",
                xy=(bar.get_x() + bar.get_width() / 2, h),
                xytext=(0, 3), textcoords="offset points",
                ha="center", va="bottom", fontsize=7.6, fontweight="bold", color=col,
            )

    for i in range(len(SUITE_LABELS)):
        sp = base[i] / pool[i]
        top = max(base[i], pool[i])
        ax.annotate(
            f"{sp:.1f}x",
            xy=(x[i], top),
            xytext=(0, 16), textcoords="offset points",
            ha="center", va="bottom", fontsize=7.8, fontweight="bold", color="#145a32",
            bbox=dict(boxstyle="round,pad=0.20", fc="#e9f7ef", ec="#27ae60", lw=0.75),
        )

    ax.set_ylim(0, 2.02)
    ax.set_ylabel("Phase A Key-Share Prep Latency (ms)", fontsize=9.5, fontweight="bold")
    ax.set_xticks(x)
    ax.set_xticklabels(SUITE_LABELS, fontsize=8.3)
    ax.grid(axis="y")
    ax.set_axisbelow(True)
    ax.legend(loc="upper left", fontsize=8.6, frameon=True, facecolor="#ffffff", edgecolor="#cccccc")
    fig.tight_layout()
    save_both(fig, "access_phase_a_keypool")


def make_client_crypto():
    apply_style()
    base_seq = [0.214616, 0.369274, 1.067812, 3.443520, 6.476938]
    par_pre = [0.191809, 0.244498, 0.802449, 1.611208, 4.491053]
    adap_pre = [0.120104, 0.245323, 0.801049, 1.608945, 4.494634]

    x = np.arange(len(SUITE_LABELS)) * 1.15
    w = 0.26

    fig, ax = plt.subplots(figsize=(8.4, 4.8))
    series = [
        (base_seq, "Sequential Baseline (Inline)", "#c0392b"),
        (par_pre, "Strict Parallel + Key Pool", "#2980b9"),
        (adap_pre, "Adaptive Dispatch + Key Pool", "#27ae60"),
    ]
    for idx, (vals, label, color) in enumerate(series):
        bars = ax.bar(
            x + (idx - 1) * w, vals, w, label=label,
            color=color, edgecolor="#222222", lw=0.75,
        )
        for bar in bars:
            h = bar.get_height()
            ax.annotate(
                f"{h:.3f}",
                xy=(bar.get_x() + bar.get_width() / 2, h),
                xytext=(0, 3), textcoords="offset points",
                ha="center", va="bottom", rotation=90,
                fontsize=7.6, fontweight="bold", color="#1f2937",
            )

    # Highlight key percentage cuts on top of Adaptive Switch + Pool groups
    cuts = [
        (0, "-44.0%"),
        (1, "-33.6%"),
        (2, "-25.0%"),
        (3, "-53.3%"),
        (4, "-30.6%"),
    ]
    for i, txt in cuts:
        top = max(base_seq[i], par_pre[i], adap_pre[i])
        y_off = 44 if i < 3 else 40
        ax.annotate(
            txt,
            xy=(x[i], top),
            xytext=(0, y_off), textcoords="offset points",
            ha="center", va="bottom", fontsize=7.6, fontweight="bold", color="#145a32",
            bbox=dict(boxstyle="round,pad=0.18", fc="#e9f7ef", ec="#27ae60", lw=0.7),
        )

    ax.set_ylim(0, 8.6)
    ax.set_ylabel("Client-Side Processing Latency, $P_{50}$ (ms)", fontsize=9.8, fontweight="bold")
    ax.set_xticks(x)
    ax.set_xticklabels(SUITE_LABELS, fontsize=8.6)
    ax.grid(axis="y")
    ax.set_axisbelow(True)
    ax.legend(loc="upper left", fontsize=8.6, frameon=True, facecolor="#ffffff", edgecolor="#cccccc")
    fig.tight_layout()
    save_both(fig, "access_client_crypto")


def make_timeline_frodokem():
    # Physical LAN phase medians for SecP384r1 + FrodoKEM-1344 (n = 2,500)
    seq_base = {"ch_prep_p50_ms": 1.347370, "post_sh_p50_ms": 2.094449}
    par_base = {"ch_prep_p50_ms": 1.225140, "post_sh_p50_ms": 1.564900}
    par_pre = {"ch_prep_p50_ms": 0.027983, "post_sh_p50_ms": 1.578563}
    t = pot.decompose_timings("Hybrid: SecP384r1 + FrodoKEM-1344", seq_base, par_base, par_pre, prim=None)

    png_path = os.path.join(OUT_DIR, "access_timeline_frodokem.png")
    pdf_path = os.path.join(OUT_DIR, "access_timeline_frodokem.pdf")
    pot.render_timeline("Hybrid: SecP384r1 + FrodoKEM-1344", t, png_path)
    pot.render_timeline("Hybrid: SecP384r1 + FrodoKEM-1344", t, pdf_path)


def make_lan_e2e():
    apply_style()
    labels = [
        "SecP384r1 +\nML-KEM-1024",
        "SecP384r1 +\nBIKE-L5",
        "SecP384r1 +\nFrodoKEM-1344",
    ]
    # Physical LAN p50, p25, p75 (n = 2,500 per mode)
    data = [
        (
            "Sequential Baseline (Inline)", "#c0392b",
            np.array([6.489, 13.648, 25.114]),
            np.array([5.789, 12.879, 21.853]),
            np.array([7.630, 14.828, 28.894]),
        ),
        (
            "Strict Parallel + Key Pool", "#2980b9",
            np.array([5.791, 10.302, 22.144]),
            np.array([4.962, 9.682, 18.054]),
            np.array([7.457, 11.619, 27.349]),
        ),
        (
            "Adaptive Dispatch + Key Pool", "#27ae60",
            np.array([7.021, 10.699, 21.984]),
            np.array([5.758, 9.916, 18.196]),
            np.array([8.760, 11.922, 26.799]),
        ),
    ]

    x = np.arange(len(labels)) * 1.15
    w = 0.27
    fig, ax = plt.subplots(figsize=(7.8, 4.7))

    for idx, (label, color, p50, p25, p75) in enumerate(data):
        yerr = np.vstack([p50 - p25, p75 - p50])
        pos = x + (idx - 1) * w
        bars = ax.bar(
            pos, p50, w, label=label, color=color,
            edgecolor="#222222", lw=0.75, yerr=yerr,
            error_kw=dict(ecolor="#222222", lw=0.95, capsize=3.0, capthick=0.9),
        )
        for j, bar in enumerate(bars):
            top = p75[j]
            ax.annotate(
                f"{p50[j]:.2f}",
                xy=(bar.get_x() + bar.get_width() / 2, top),
                xytext=(0, 3), textcoords="offset points",
                ha="center", va="bottom", fontsize=7.6, fontweight="bold", color="#1f2937",
            )

    # Significance callouts on heavy NIST Level 5 groups
    ax.annotate(
        "-24.5% (p < 1e-16)\nCliff's δ = +0.77",
        xy=(x[1], 14.828),
        xytext=(0, 22), textcoords="offset points",
        ha="center", va="bottom", fontsize=7.5, fontweight="bold", color="#145a32",
        bbox=dict(boxstyle="round,pad=0.22", fc="#e9f7ef", ec="#27ae60", lw=0.75),
    )
    ax.annotate(
        "-12.5% (p < 1e-16)\nCliff's δ = +0.26",
        xy=(x[2], 28.894),
        xytext=(0, 18), textcoords="offset points",
        ha="center", va="bottom", fontsize=7.5, fontweight="bold", color="#145a32",
        bbox=dict(boxstyle="round,pad=0.22", fc="#e9f7ef", ec="#27ae60", lw=0.75),
    )

    ax.set_ylim(0, 36.5)
    ax.set_ylabel("End-to-End Latency, $P_{50}$ with IQR (ms)", fontsize=9.6, fontweight="bold")
    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=9.0)
    ax.grid(axis="y")
    ax.set_axisbelow(True)
    ax.legend(loc="upper left", fontsize=8.4, frameon=True, facecolor="#ffffff", edgecolor="#cccccc")
    fig.tight_layout()
    save_both(fig, "access_lan_e2e")


def make_lan_stacked_anatomy():
    apply_style()
    modes = ["Sequential\nBaseline", "Strict Parallel\n+ Key Pool", "Adaptive Dispatch\n+ Key Pool"]

    # Physical LAN medians (n = 2,500); top segment is total_p50 - ch_p50 - post_p50
    panels = [
        (
            "(a) SecP384r1 + BIKE-L5 (LAN End-to-End)",
            np.array([1.536186, 0.023968, 0.023963]),
            np.array([4.937313, 4.466286, 4.468357]),
            np.array([13.647741, 10.302030, 10.698770]),
            ["13.65 ms", "10.30 ms\n(-24.5%)", "10.70 ms\n(-21.6%)"],
            18.2,
        ),
        (
            "(b) SecP384r1 + FrodoKEM-1344 (LAN End-to-End)",
            np.array([1.347370, 0.027983, 0.027911]),
            np.array([2.094449, 1.578563, 1.579033]),
            np.array([25.113782, 22.143721, 21.983776]),
            ["25.11 ms", "22.14 ms\n(-11.8%)", "21.98 ms\n(-12.5%)"],
            33.0,
        ),
    ]

    x = np.arange(len(modes))
    w = 0.56
    fig, axes = plt.subplots(1, 2, figsize=(9.2, 4.6))

    for ax, (title, ch, post, tot, labels_top, ymax) in zip(axes, panels):
        srv_wire = tot - ch - post
        ax.bar(x, ch, w, label="Phase A: Client Key-Share Prep",
               color="#c0392b", edgecolor="#222222", lw=0.75)
        ax.bar(x, post, w, bottom=ch, label="Phase B: Client Secret Derivation",
               color="#2980b9", edgecolor="#222222", lw=0.75)
        ax.bar(x, srv_wire, w, bottom=ch + post, label="Server Processing & LAN Transit",
               color="#95a5a6", edgecolor="#222222", lw=0.75)

        for i in range(len(modes)):
            col = "#145a32" if i > 0 else "#222222"
            ax.annotate(
                labels_top[i],
                xy=(x[i], tot[i]),
                xytext=(0, 5), textcoords="offset points",
                ha="center", va="bottom", fontsize=7.9, fontweight="bold", color=col,
            )
            # Inside-bar labels for large segments only
            if ch[i] >= 1.1:
                ax.text(x[i], ch[i] / 2, f"{ch[i]:.2f}", ha="center", va="center",
                        fontsize=7.3, fontweight="bold", color="#ffffff")
            if post[i] >= 1.2:
                ax.text(x[i], ch[i] + post[i] / 2, f"{post[i]:.2f}", ha="center", va="center",
                        fontsize=7.3, fontweight="bold", color="#ffffff")
            if srv_wire[i] >= 3.5:
                ax.text(x[i], ch[i] + post[i] + srv_wire[i] / 2, f"{srv_wire[i]:.2f}",
                        ha="center", va="center", fontsize=7.3, fontweight="bold", color="#1f2937")

        ax.set_ylim(0, ymax)
        ax.set_title(title, fontsize=10.3, fontweight="bold", pad=10)
        ax.set_ylabel("End-to-End Latency, $P_{50}$ (ms)", fontsize=9.2, fontweight="bold")
        ax.set_xticks(x)
        ax.set_xticklabels(modes, fontsize=8.8)
        ax.grid(axis="y")
        ax.set_axisbelow(True)

    handles, leg_labels = axes[0].get_legend_handles_labels()
    fig.legend(
        handles, leg_labels, loc="lower center", ncol=3,
        frameon=True, facecolor="#ffffff", edgecolor="#cccccc",
        fontsize=8.6, bbox_to_anchor=(0.5, -0.02),
    )
    fig.tight_layout(rect=[0, 0.06, 1, 1], w_pad=2.4)
    save_both(fig, "access_lan_stacked_anatomy")


def make_graphical_abstract():
    # Exact 660 x 295 px IEEE Access Graphical Abstract (< 45 KB JPG)
    plt.rcParams.update({
        "font.family": "sans-serif",
        "font.sans-serif": ["DejaVu Sans", "Arial", "Helvetica"],
    })
    fig, ax = plt.subplots(figsize=(6.60, 2.95), dpi=100)
    fig.subplots_adjust(left=0.0, right=1.0, top=1.0, bottom=0.0)
    ax.set_xlim(0, 660)
    ax.set_ylim(0, 295)
    ax.axis("off")

    # Background & IEEE Access blue header bar
    ax.add_patch(FancyBboxPatch((0, 0), 660, 295, boxstyle="square,pad=0", facecolor="#f4f8fb", edgecolor="none"))
    ax.add_patch(FancyBboxPatch((0, 246), 660, 49, boxstyle="square,pad=0", facecolor="#00629b", edgecolor="none"))
    ax.text(330, 274, "Optimizing Hybrid Post-Quantum TLS 1.3 Key Exchange",
            ha="center", va="center", fontsize=12.6, fontweight="bold", color="#ffffff")
    ax.text(330, 256, "Two-Phase Ephemeral Key Pooling  +  Hardware- & Load-Aware Adaptive Parallelism",
            ha="center", va="center", fontsize=8.2, color="#dceefb")

    def card(x, y, w, h, fc, ec, title, title_bg, lines):
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=8",
                                    facecolor=fc, edgecolor=ec, lw=1.3))
        ax.add_patch(FancyBboxPatch((x, y + h - 30), w, 30, boxstyle="round,pad=0,rounding_size=6",
                                    facecolor=title_bg, edgecolor=ec, lw=1.0))
        ax.text(x + w / 2, y + h - 15, title, ha="center", va="center",
                fontsize=7.6, fontweight="bold", color="#ffffff")
        for idx, (txt, fs, fw, col) in enumerate(lines):
            yy = y + h - 54 - idx * 24
            ax.text(x + w / 2, yy, txt, ha="center", va="center", fontsize=fs, fontweight=fw, color=col)

    # Column 1: Phase A
    card(
        14, 42, 194, 186, "#edf7f1", "#1e8449",
        "1. Phase A: Pre-ClientHello", "#1e8449",
        [
            ("Dual Ephemeral Key Pool", 7.9, "bold", "#145a32"),
            ("EC + PQC KEM Pre-Generated", 6.9, "normal", "#2d3748"),
            ("O(1) Pop: 0.016–0.028 ms", 7.6, "bold", "#1e8449"),
            ("Up to 64.1x Faster", 7.8, "bold", "#0b5345"),
            ("3.01 MB RAM (32 slots/suite)", 6.7, "normal", "#4a5568"),
            ("Zeroized after single use", 6.7, "normal", "#4a5568"),
        ],
    )

    # Arrow 1 -> 2
    ax.add_patch(FancyArrowPatch((212, 135), (230, 135),
                                 arrowstyle="-|>,head_length=5,head_width=3.5", color="#00629b", lw=1.9))

    # Column 2: Phase B
    card(
        233, 42, 194, 186, "#eef4fa", "#00629b",
        "2. Phase B: Post-ServerHello", "#00629b",
        [
            ("Adaptive Dispatch Switch", 7.9, "bold", "#004770"),
            ("Boot Telemetry + CPU Load", 6.9, "normal", "#2d3748"),
            ("Heavy: Core 0 || Core 1", 7.4, "bold", "#00629b"),
            ("Light / 2-vCPU: Sequential", 7.3, "bold", "#b03a2e"),
            ("Server Idle-Window Pool", 6.9, "normal", "#2d3748"),
            ("RFC 9954 HKDF + HMAC", 6.7, "normal", "#4a5568"),
        ],
    )

    # Arrow 2 -> 3
    ax.add_patch(FancyArrowPatch((431, 135), (449, 135),
                                 arrowstyle="-|>,head_length=5,head_width=3.5", color="#00629b", lw=1.9))

    # Column 3: Empirical Results (Physical LAN focus)
    card(
        452, 42, 194, 186, "#fffaf0", "#b7791f",
        "3. Physical LAN (p < 1e-16)", "#b7791f",
        [
            ("-24.5% LAN E2E (BIKE-L5)", 7.3, "bold", "#00629b"),
            ("+32.5% Handshake Rate", 7.1, "bold", "#145a32"),
            ("-12.5% LAN E2E (FrodoKEM)", 7.1, "bold", "#00629b"),
            ("-53.3% Client Crypto (2.14x)", 7.2, "bold", "#145a32"),
            ("-44.0% X25519+ML-KEM-768", 7.1, "bold", "#7b241c"),
            ("n = 2,500 / mode (Cliff's δ = 1.00)", 6.3, "normal", "#4a5568"),
        ],
    )

    # Footer bar
    ax.text(330, 20, "Evaluated over 2,500 physical LAN handshakes/mode across 5 hybrid key-exchange groups (NIST Levels 3 & 5) + 2-vCPU VM check",
            ha="center", va="center", fontsize=6.6, color="#4a5568")

    # Save to buffer and compress to guaranteed 660x295 JPG < 45 KB
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=100)
    plt.close(fig)
    buf.seek(0)
    img = Image.open(buf).convert("RGB")
    if img.size != (660, 295):
        img = img.resize((660, 295), Image.LANCZOS)

    out_jpg = os.path.join(OUT_DIR, "graphical_abstract.jpg")
    for q in (88, 82, 76, 70, 62):
        img.save(out_jpg, format="JPEG", quality=q, optimize=True)
        sz = os.path.getsize(out_jpg)
        if sz < 45000:
            print(f"[✔] Saved graphical_abstract.jpg ({img.size[0]}x{img.size[1]} px, {sz} bytes, quality={q})")
            break
    else:
        raise RuntimeError(f"graphical_abstract.jpg exceeded 45 KB even at q=62 ({os.path.getsize(out_jpg)} bytes)")


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    make_protocol_structure()
    make_phase_a_keypool()
    make_client_crypto()
    make_timeline_frodokem()
    make_lan_e2e()
    make_lan_stacked_anatomy()
    make_graphical_abstract()
    print(f"\n[✔] All IEEE Access figures generated in {OUT_DIR}")


if __name__ == "__main__":
    main()
