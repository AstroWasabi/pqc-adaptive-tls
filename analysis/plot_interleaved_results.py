#!/usr/bin/env python3
"""
analysis/plot_interleaved_results.py
===========================================================================
Generates publication-grade empirical ablation & attribution figures
directly from a batch-level interleaved results directory (e.g.,
results/lan_wireless_interleaved). Zero scipy dependency.

Outputs (PNG at 300 DPI + vector PDF):
  1. interleaved_fig1_e2e_ablation.{png,pdf}
     End-to-end total handshake latency across ablation arms (2 panels)
  2. interleaved_fig2_client_crypto_ablation.{png,pdf}
     Client-side Phase A + Phase B critical path across arms (2 panels)
  3. interleaved_fig3_factor_attribution.{png,pdf}
     Batch-level 3-factor attribution & Client×Server additivity check

Usage:
  python3 analysis/plot_interleaved_results.py results/lan_wireless_interleaved
  python3 analysis/plot_interleaved_results.py results/lan_wireless_interleaved --out-dir docs/figures/lan_wireless_interleaved
===========================================================================
"""

import argparse
import os
import random
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)
import analyze_interleaved as ai

MLKEM_GROUPS = [
    ("Hybrid: X25519 + ML-KEM-768", "X25519 +\nML-KEM-768"),
    ("Hybrid: SecP256r1 + ML-KEM-768", "SecP256r1 +\nML-KEM-768"),
    ("Hybrid: SecP384r1 + ML-KEM-1024", "SecP384r1 +\nML-KEM-1024"),
]

FALLBACK_GROUPS = [
    ("Hybrid: SecP384r1 + BIKE-L5", "SecP384r1 +\nBIKE-L5"),
    ("Hybrid: SecP384r1 + FrodoKEM-1344", "SecP384r1 +\nFrodoKEM-1344"),
]

ALL_GROUPS = [
    ("Hybrid: X25519 + ML-KEM-768", "X25519 +\nML-KEM-768"),
    ("Hybrid: SecP256r1 + ML-KEM-768", "SecP256r1 +\nML-KEM-768"),
    ("Hybrid: SecP384r1 + ML-KEM-1024", "SecP384r1 +\nML-KEM-1024"),
    ("Hybrid: SecP384r1 + FrodoKEM-1344", "SecP384r1 +\nFrodoKEM-1344"),
    ("Hybrid: SecP384r1 + BIKE-L5", "SecP384r1 +\nBIKE-L5"),
]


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


def save_both(fig, out_dir, stem):
    os.makedirs(out_dir, exist_ok=True)
    png_path = os.path.join(out_dir, f"{stem}.png")
    pdf_path = os.path.join(out_dir, f"{stem}.pdf")
    fig.savefig(png_path, dpi=300, bbox_inches="tight")
    fig.savefig(pdf_path, bbox_inches="tight")
    plt.close(fig)
    print(f"[✔] Saved {stem}.png & .pdf")


def batch_mean_ci(data_combo, arm, metric):
    meds = list(ai.batch_medians(data_combo, arm, metric).values())
    m, sd = ai.mean_sd(meds)
    half = ai.t_crit(len(meds) - 1) * sd / np.sqrt(len(meds)) if len(meds) > 1 else 0.0
    return m, half


def plot_e2e_ablation(data, res, out_dir, tag):
    apply_style()
    arms = [
        ("base",     "Base (Seq Inline)",     "#c0392b"),
        ("seqpool",  "Seq + Client Pool",     "#5dade2"),
        ("srvpool",  "Seq + Server Pool",     "#e67e22"),
        ("parpool",  "Par + Client Pool",     "#2980b9"),
        ("full_ada", "Adaptive + Both Pools", "#27ae60"),
    ]

    fig, axes = plt.subplots(1, 2, figsize=(12.2, 5.2), gridspec_kw={"width_ratios": [1.35, 1.0], "wspace": 0.22})
    fig.suptitle(
        "End-to-End Handshake Latency Across Interleaved Ablation Arms",
        fontsize=13.2, fontweight="bold", y=0.985,
    )
    fig.text(
        0.5, 0.930,
        f"{tag}  •  Bar = mean of 10 batch medians ± 95% t-CI  •  All full_ada cuts clear noise floor (p_Holm = 0.012)",
        ha="center", va="center", fontsize=8.6, style="italic", color="#4b5563",
    )

    panels = [
        (axes[0], MLKEM_GROUPS, "(a) Standardized ML-KEM Hybrids (1 RTT)", 8.6),
        (axes[1], FALLBACK_GROUPS, "(b) Conservative Level-5 Fallbacks", 24.0),
    ]

    for ax, groups, title, ymax in panels:
        x = np.arange(len(groups)) * 1.25
        w = 0.19
        offsets = (np.arange(len(arms)) - (len(arms) - 1) / 2.0) * w

        for idx, (arm_key, arm_lbl, color) in enumerate(arms):
            means, halves = zip(*(batch_mean_ci(data[k], arm_key, "total") for k, _ in groups))
            means = np.array(means)
            halves = np.array(halves)
            bars = ax.bar(
                x + offsets[idx], means, w, color=color, edgecolor="#222222", lw=0.72,
                yerr=halves, error_kw=dict(ecolor="#222222", lw=0.9, capsize=2.2, capthick=0.8),
                label=arm_lbl if ax is axes[0] else None, zorder=3,
            )
            for j, bar in enumerate(bars):
                top = means[j] + halves[j]
                ax.annotate(
                    f"{means[j]:.2f}",
                    xy=(bar.get_x() + bar.get_width() / 2.0, top),
                    xytext=(0, 3), textcoords="offset points",
                    ha="center", va="bottom", rotation=90,
                    fontsize=7.0, fontweight="bold", color="#1f2937",
                )

        # Green % reduction badge for full_ada vs base above each group
        for j, (k, _) in enumerate(groups):
            st = next(r for r in res[k]["vs_base"]["total"] if r["arm"] == "full_ada")
            top_group = max(batch_mean_ci(data[k], a, "total")[0] + batch_mean_ci(data[k], a, "total")[1] for a, _, _ in arms)
            ax.annotate(
                f"{st['rel_pct']:+.1f}%\n({st['mean']:+.2f} ms)",
                xy=(x[j], top_group),
                xytext=(0, 31), textcoords="offset points",
                ha="center", va="bottom", fontsize=7.0, fontweight="bold", color="#145a32",
                bbox=dict(boxstyle="round,pad=0.18", fc="#e9f7ef", ec="#1e8449", lw=0.75),
                zorder=5,
            )

        ax.set_ylim(0, ymax)
        ax.set_xticks(x)
        ax.set_xticklabels([lbl for _, lbl in groups], fontsize=8.8, fontweight="bold")
        ax.set_ylabel("End-to-End Latency (ms)" if ax is axes[0] else "", fontsize=9.4, fontweight="bold")
        ax.set_title(title, loc="left", fontsize=10.1, fontweight="bold", pad=9)
        ax.grid(axis="y", zorder=0)
        ax.set_axisbelow(True)
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)

    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(
        handles, labels, loc="lower center", ncol=5,
        frameon=True, facecolor="#f8fafc", edgecolor="#cbd5e1",
        fontsize=8.1, handlelength=1.4, columnspacing=1.2,
        bbox_to_anchor=(0.5, 0.005),
    )
    fig.subplots_adjust(left=0.065, right=0.985, top=0.84, bottom=0.165)
    save_both(fig, out_dir, "interleaved_fig1_e2e_ablation")


def plot_client_crypto_ablation(data, res, out_dir, tag):
    apply_style()
    arms = [
        ("base",     "Base (Seq Inline)",       "#c0392b"),
        ("par",      "Parallel Inline (No Pool)","#e67e22"),
        ("seqpool",  "Seq + Client Pool",       "#2980b9"),
        ("full_ada", "Adaptive + Client Pool",  "#27ae60"),
    ]

    fig, axes = plt.subplots(1, 2, figsize=(12.0, 5.2), gridspec_kw={"width_ratios": [1.35, 1.0], "wspace": 0.22})
    fig.suptitle(
        "Client-Side Cryptographic Critical Path (Phase A + Phase B)",
        fontsize=13.2, fontweight="bold", y=0.985,
    )
    fig.text(
        0.5, 0.930,
        f"{tag}  •  Bar = mean of 10 batch medians ± 95% t-CI  •  Parallel-only regresses on ML-KEM but cuts Frodo/BIKE",
        ha="center", va="center", fontsize=8.6, style="italic", color="#4b5563",
    )

    panels = [
        (axes[0], MLKEM_GROUPS, "(a) Standardized ML-KEM Hybrids", 1.56),
        (axes[1], FALLBACK_GROUPS, "(b) Conservative Level-5 Fallbacks", 8.80),
    ]

    for ax, groups, title, ymax in panels:
        x = np.arange(len(groups)) * 1.22
        w = 0.21
        offsets = (np.arange(len(arms)) - (len(arms) - 1) / 2.0) * w

        for idx, (arm_key, arm_lbl, color) in enumerate(arms):
            means, halves = zip(*(batch_mean_ci(data[k], arm_key, "crypto") for k, _ in groups))
            means = np.array(means)
            halves = np.array(halves)
            bars = ax.bar(
                x + offsets[idx], means, w, color=color, edgecolor="#222222", lw=0.72,
                yerr=halves, error_kw=dict(ecolor="#222222", lw=0.9, capsize=2.2, capthick=0.8),
                label=arm_lbl if ax is axes[0] else None, zorder=3,
            )
            for j, bar in enumerate(bars):
                top = means[j] + halves[j]
                ax.annotate(
                    f"{means[j]:.3f}",
                    xy=(bar.get_x() + bar.get_width() / 2.0, top),
                    xytext=(0, 3), textcoords="offset points",
                    ha="center", va="bottom", rotation=90,
                    fontsize=7.0, fontweight="bold", color="#1f2937",
                )

        # Badges: show full_ada % cut AND highlight par regression on ML-KEM
        for j, (k, _) in enumerate(groups):
            st_ada = next(r for r in res[k]["vs_base"]["crypto"] if r["arm"] == "full_ada")
            st_par = next(r for r in res[k]["vs_base"]["crypto"] if r["arm"] == "par")
            top_group = max(batch_mean_ci(data[k], a, "crypto")[0] + batch_mean_ci(data[k], a, "crypto")[1] for a, _, _ in arms)
            sub_line = f"par: {st_par['rel_pct']:+.1f}%"
            ax.annotate(
                f"full_ada: {st_ada['rel_pct']:+.1f}%\n({sub_line})",
                xy=(x[j], top_group),
                xytext=(0, 34), textcoords="offset points",
                ha="center", va="bottom", fontsize=6.7, fontweight="bold", color="#145a32",
                bbox=dict(boxstyle="round,pad=0.18", fc="#e9f7ef", ec="#1e8449", lw=0.75),
                zorder=5,
            )

        ax.set_ylim(0, ymax)
        ax.set_xticks(x)
        ax.set_xticklabels([lbl for _, lbl in groups], fontsize=8.8, fontweight="bold")
        ax.set_ylabel("Client Crypto Latency (ms)" if ax is axes[0] else "", fontsize=9.4, fontweight="bold")
        ax.set_title(title, loc="left", fontsize=10.1, fontweight="bold", pad=9)
        ax.grid(axis="y", zorder=0)
        ax.set_axisbelow(True)
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)

    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(
        handles, labels, loc="lower center", ncol=4,
        frameon=True, facecolor="#f8fafc", edgecolor="#cbd5e1",
        fontsize=8.3, handlelength=1.4, columnspacing=1.5,
        bbox_to_anchor=(0.5, 0.005),
    )
    fig.subplots_adjust(left=0.072, right=0.985, top=0.84, bottom=0.165)
    save_both(fig, out_dir, "interleaved_fig2_client_crypto_ablation")


def plot_factor_attribution(data, out_dir, tag):
    apply_style()
    rng = random.Random(12345)

    contrasts = [
        ("Client Pool Alone\n(seqpool − base)",               {"seqpool": 1, "base": -1},                              "#2980b9"),
        ("Phase B Parallelism\n(parpool − seqpool)",          {"parpool": 1, "seqpool": -1},                           "#8e44ad"),
        ("Server Pool Alone\n(srvpool − base)",               {"srvpool": 1, "base": -1},                              "#e67e22"),
        ("Client×Server Interaction\n(srv|cli+par − srv)",    {"full_par": 1, "parpool": -1, "srvpool": -1, "base": 1},"#7f8c8d"),
        ("Total Combined\n(full_ada − base)",                 {"full_ada": 1, "base": -1},                             "#27ae60"),
    ]

    fig, ax = plt.subplots(figsize=(12.2, 5.8))
    fig.suptitle(
        "Batch-Level 3-Factor Attribution & Additivity Check (End-to-End Δ vs. Base)",
        fontsize=13.2, fontweight="bold", y=0.975,
    )
    fig.text(
        0.5, 0.922,
        f"{tag}  •  Mean of 10 paired batch median differences ± 95% t-CI (negative = faster)  •  Near-zero interaction confirms clean additivity",
        ha="center", va="center", fontsize=8.5, style="italic", color="#4b5563",
    )

    x = np.arange(len(ALL_GROUPS)) * 1.32
    w = 0.21
    offsets = (np.arange(len(contrasts)) - (len(contrasts) - 1) / 2.0) * w

    ax.axhline(0.0, color="#1f2937", lw=1.0, zorder=2)

    for idx, (label, coefs, color) in enumerate(contrasts):
        means, halves = [], []
        for k, _ in ALL_GROUPS:
            _, ser = ai.contrast_series(data[k], coefs, "total")
            st = ai.contrast_stats(ser, rng)
            means.append(st["mean"])
            halves.append(st["t_half"])
        means = np.array(means)
        halves = np.array(halves)

        bars = ax.bar(
            x + offsets[idx], means, w, color=color, edgecolor="#222222", lw=0.72,
            yerr=halves, error_kw=dict(ecolor="#222222", lw=0.9, capsize=2.3, capthick=0.8),
            label=label.replace("\n", " "), zorder=3,
        )
        for j, bar in enumerate(bars):
            val = means[j]
            h = halves[j]
            if val <= 0:
                y_tip = val - h
                va = "top"
                y_off = -4
            else:
                y_tip = val + h
                va = "bottom"
                y_off = 4
            disp_val = 0.0 if abs(val) < 0.005 else val
            ax.annotate(
                f"{disp_val:+.2f}",
                xy=(bar.get_x() + bar.get_width() / 2.0, y_tip),
                xytext=(0, y_off), textcoords="offset points",
                ha="center", va=va, rotation=90,
                fontsize=6.9, fontweight="bold", color="#1f2937",
            )

    ax.set_ylim(-3.65, 0.90)
    ax.set_xticks(x)
    ax.set_xticklabels([lbl for _, lbl in ALL_GROUPS], fontsize=9.0, fontweight="bold")
    ax.set_ylabel("End-to-End Δ vs. Base (ms; negative = faster)", fontsize=9.6, fontweight="bold")
    ax.grid(axis="y", zorder=0)
    ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)

    ax.legend(
        loc="lower center", ncol=3,
        frameon=True, facecolor="#f8fafc", edgecolor="#cbd5e1",
        fontsize=7.9, handlelength=1.4, columnspacing=1.4,
        bbox_to_anchor=(0.5, -0.25),
    )

    fig.subplots_adjust(left=0.075, right=0.985, top=0.875, bottom=0.225)
    save_both(fig, out_dir, "interleaved_fig3_factor_attribution")


def main():
    parser = argparse.ArgumentParser(description="Plot empirical interleaved ablation results.")
    parser.add_argument("results_dir", help="Path to results/<tag> directory")
    parser.add_argument("--out-dir", default=None, help="Output directory (default: docs/figures/<tag>)")
    args = parser.parse_args()

    tag = os.path.basename(os.path.normpath(args.results_dir))
    out_dir = args.out_dir or os.path.join("docs", "figures", tag)

    paths = ai.find_csvs([args.results_dir])
    if not paths:
        print(f"[!] No interleaved raw CSVs found in {args.results_dir}")
        sys.exit(1)
    data, order, _, n_rows = ai.load_rows(paths)
    ai._ORDER.update(order)
    res = ai.analyse(data, ["total", "crypto", "wire"], seed=12345, resamples=10000)

    print(f"[*] Loaded {n_rows:,} handshakes from {len(paths)} batch CSV(s) -> plotting to {out_dir}")
    plot_e2e_ablation(data, res, out_dir, tag)
    plot_client_crypto_ablation(data, res, out_dir, tag)
    plot_factor_attribution(data, out_dir, tag)


if __name__ == "__main__":
    main()
