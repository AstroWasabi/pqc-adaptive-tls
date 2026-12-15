#!/usr/bin/env python3
"""
analysis/compare_2way.py
═══════════════════════════════════════════════════════════════════════════
Direct 2-Way Comparison Against Standard Sequential Baseline:
  1. Baseline: Sequential (No Precompute)  -> baseline / Strict_Sequential
  2. Proposed: Parallel + Precompute       -> precomputed / Strict_Parallel

Works on either:
  - A batch results directory (e.g., results/fedora_lan_pharsyde/)
  - c_dispatch/ (or current directory) containing e2e_results_baseline.json
    and e2e_results_precomputed.json

Usage:
  python3 analysis/compare_2way.py [DIR] [--plot]
═══════════════════════════════════════════════════════════════════════════
"""

import argparse
import json
import os
import sys


def load_json_map(path):
    """Load JSON list into a {(cipher_suite, mode): entry} dict and ordered suite list."""
    with open(path, "r") as fp:
        entries = json.load(fp)
    mapping = {}
    suites = []
    for e in entries:
        suite = e["cipher_suite"]
        mode = e["mode"]
        if suite not in suites:
            suites.append(suite)
        mapping[(suite, mode)] = e
    return mapping, suites


def resolve_target_dir(arg_dir):
    """Resolve directory containing e2e_results_baseline.json and e2e_results_precomputed.json."""
    if arg_dir:
        return arg_dir
    for candidate in [".", "c_dispatch"]:
        b_path = os.path.join(candidate, "e2e_results_baseline.json")
        p_path = os.path.join(candidate, "e2e_results_precomputed.json")
        if os.path.exists(b_path) and os.path.exists(p_path):
            return candidate
    return "."


def pct_cut(base_val, new_val):
    if base_val <= 0:
        return 0.0
    return ((base_val - new_val) / base_val) * 100.0


def calc_speedup(base_val, new_val):
    if new_val <= 0:
        return 1.0
    return base_val / new_val


def extract_metrics(entry):
    ch = entry["ch_prep_p50_ms"]
    post = entry["post_sh_p50_ms"]
    return {
        "ch_prep_p50_ms": ch,
        "post_sh_p50_ms": post,
        "crypto_p50_ms": round(ch + post, 6),
        "total_p50_ms": entry["total_p50_ms"],
        "total_p99_ms": entry.get("total_p99_ms", 0.0),
        "pool_hit_rate": entry.get("pool_hit_rate", 0.0),
    }


def _draw_2way_panel(ax, rows, labels, title, metric_key, decimals, bar_font_size=8.3):
    import numpy as np

    x = np.arange(len(labels)) * 1.15
    width = 0.34

    v_base = [r["baseline_seq"][metric_key] for r in rows]
    v_prop = [r["proposed_par_pre"][metric_key] for r in rows]

    b1 = ax.bar(
        x - width / 2, v_base, width,
        label="1. Baseline: Sequential (No Precompute)",
        color="#d9534f", edgecolor="#2c3e50", linewidth=0.85,
    )
    b2 = ax.bar(
        x + width / 2, v_prop, width,
        label="2. Proposed: Parallel + Precompute",
        color="#27ae60", edgecolor="#2c3e50", linewidth=0.85,
    )

    for bars in (b1, b2):
        for bar in bars:
            h = bar.get_height()
            ax.annotate(
                f"{h:.{decimals}f}",
                xy=(bar.get_x() + bar.get_width() / 2, h),
                xytext=(0, 3),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=bar_font_size,
                fontweight="bold",
                color="#1f2937",
            )

    for i in range(len(labels)):
        cut = pct_cut(v_base[i], v_prop[i])
        if cut >= 1.0:
            sp = calc_speedup(v_base[i], v_prop[i])
            top = max(v_base[i], v_prop[i])
            ax.annotate(
                f"-{cut:.1f}% ({sp:.2f}x)",
                xy=(x[i], top),
                xytext=(0, 20),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=8.0,
                fontweight="bold",
                color="#1e5622",
                bbox=dict(boxstyle="round,pad=0.22", fc="#ebfbee", ec="#2b8a3e", lw=0.8),
            )

    max_val = max(v_base + v_prop) if rows else 1.0
    ax.set_ylim(0, max_val * 1.30)
    ax.set_title(title, fontsize=11.5, fontweight="bold", pad=10)
    ax.set_ylabel("Latency (ms)", fontsize=10, fontweight="bold")
    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=8.8)
    ax.grid(axis="y")
    ax.legend(
        loc="upper left",
        fontsize=8.5,
        frameon=True,
        facecolor="#ffffff",
        edgecolor="#cccccc",
    )


def generate_plot(rows, out_dir):
    """Lazily import matplotlib and render 2-panel + standalone 2-way comparison charts."""
    try:
        import matplotlib.pyplot as plt
    except ImportError as exc:
        print(f"[!] Cannot generate plot (--plot requested, but matplotlib unavailable): {exc}")
        return

    plt.rcParams["font.sans-serif"] = ["DejaVu Sans", "Arial", "Helvetica"]
    plt.rcParams["axes.edgecolor"] = "#333333"
    plt.rcParams["axes.linewidth"] = 0.8
    plt.rcParams["grid.color"] = "#e0e0e0"
    plt.rcParams["grid.linestyle"] = "--"
    plt.rcParams["grid.alpha"] = 0.7

    labels = [
        r["cipher_suite"].replace("Hybrid: ", "").replace(" + ", " +\n")
        for r in rows
    ]

    # 1. Combined 2-panel figure
    fig, axes = plt.subplots(1, 2, figsize=(15.5, 6.0), dpi=300)
    _draw_2way_panel(
        axes[0], rows, labels,
        "Client Crypto Critical Path (Phase A + Phase B, p50)",
        "crypto_p50_ms", decimals=3, bar_font_size=8.3,
    )
    _draw_2way_panel(
        axes[1], rows, labels,
        "End-to-End Total Latency (With Wire, p50)",
        "total_p50_ms", decimals=2, bar_font_size=8.3,
    )
    plt.suptitle(
        "2-Way Comparison: Sequential Baseline vs. Parallel + Precompute",
        fontsize=13,
        fontweight="bold",
        y=1.01,
    )
    plt.tight_layout(w_pad=2.5)
    out_comb = os.path.join(out_dir, "fig_2way_comparison.png")
    plt.savefig(out_comb, dpi=300, bbox_inches="tight")
    plt.close(fig)
    print(f"[✔] Saved 2-way comparison plot -> {out_comb}")

    # 2. Standalone Client Crypto Critical Path
    fig, ax = plt.subplots(figsize=(10.0, 5.6), dpi=300)
    _draw_2way_panel(
        ax, rows, labels,
        "Client Crypto Critical Path: Sequential Baseline vs. Parallel + Precompute (p50)",
        "crypto_p50_ms", decimals=3, bar_font_size=8.5,
    )
    plt.tight_layout()
    out_crypto = os.path.join(out_dir, "fig_2way_crypto.png")
    plt.savefig(out_crypto, dpi=300, bbox_inches="tight")
    plt.close(fig)
    print(f"[✔] Saved standalone crypto plot -> {out_crypto}")

    # 3. Standalone End-to-End Total Latency
    fig, ax = plt.subplots(figsize=(10.0, 5.6), dpi=300)
    _draw_2way_panel(
        ax, rows, labels,
        "End-to-End Total Latency: Sequential Baseline vs. Parallel + Precompute (p50)",
        "total_p50_ms", decimals=2, bar_font_size=8.5,
    )
    plt.tight_layout()
    out_e2e = os.path.join(out_dir, "fig_2way_e2e_total.png")
    plt.savefig(out_e2e, dpi=300, bbox_inches="tight")
    plt.close(fig)
    print(f"[✔] Saved standalone E2E total plot -> {out_e2e}")


def main():
    parser = argparse.ArgumentParser(
        description="Direct 2-way comparison: Sequential (No Precompute) vs. Parallel + Precompute."
    )
    parser.add_argument(
        "dir",
        nargs="?",
        default=None,
        help="Directory containing e2e_results_baseline.json and e2e_results_precomputed.json",
    )
    parser.add_argument(
        "--plot",
        action="store_true",
        help="Generate 2-way comparison PNGs (requires matplotlib & numpy)",
    )
    args = parser.parse_args()

    target_dir = resolve_target_dir(args.dir)
    base_path = os.path.join(target_dir, "e2e_results_baseline.json")
    prec_path = os.path.join(target_dir, "e2e_results_precomputed.json")

    if not os.path.exists(base_path) or not os.path.exists(prec_path):
        print(f"[!] Missing baseline/precomputed JSONs in '{target_dir}'.")
        print(f"    Expected: {base_path}")
        print(f"              {prec_path}")
        sys.exit(1)

    base_map, suites = load_json_map(base_path)
    prec_map, _ = load_json_map(prec_path)

    rows = []
    for s in suites:
        e_base = base_map.get((s, "Strict_Sequential"))
        e_prop = prec_map.get((s, "Strict_Parallel"))
        if not (e_base and e_prop):
            continue

        m_base = extract_metrics(e_base)
        m_prop = extract_metrics(e_prop)

        rows.append({
            "cipher_suite": s,
            "baseline_seq": m_base,
            "proposed_par_pre": m_prop,
            "delta": {
                "crypto_saved_ms": round(m_base["crypto_p50_ms"] - m_prop["crypto_p50_ms"], 6),
                "crypto_reduction_pct": round(pct_cut(m_base["crypto_p50_ms"], m_prop["crypto_p50_ms"]), 2),
                "crypto_speedup_x": round(calc_speedup(m_base["crypto_p50_ms"], m_prop["crypto_p50_ms"]), 2),
                "total_p50_saved_ms": round(m_base["total_p50_ms"] - m_prop["total_p50_ms"], 6),
                "total_p50_reduction_pct": round(pct_cut(m_base["total_p50_ms"], m_prop["total_p50_ms"]), 2),
                "total_p50_speedup_x": round(calc_speedup(m_base["total_p50_ms"], m_prop["total_p50_ms"]), 2),
                "total_p99_reduction_pct": round(pct_cut(m_base["total_p99_ms"], m_prop["total_p99_ms"]), 2),
            },
        })

    if not rows:
        print(f"[!] No matching 2-way entries found in '{target_dir}'.")
        sys.exit(1)

    print("\n" + "═" * 108)
    print(f"  TABLE 1: CLIENT CRYPTO CRITICAL PATH (Phase A + Phase B, p50 ms) [{target_dir}]")
    print("═" * 108)
    print(f"{'Key-Exchange Group':<32} | {'Seq (No Pre)':<12} | {'Par + Precomp':<13} | {'Saved (ms)':<11} | {'% Reduction':<11} | {'Speedup'}")
    print("-" * 108)
    for r in rows:
        c1 = r["baseline_seq"]["crypto_p50_ms"]
        c2 = r["proposed_par_pre"]["crypto_p50_ms"]
        d = r["delta"]
        print(
            f"{r['cipher_suite']:<32} | {c1:>9.3f} ms | {c2:>10.3f} ms | "
            f"{d['crypto_saved_ms']:>+8.3f} ms | {d['crypto_reduction_pct']:>+9.1f}% | {d['crypto_speedup_x']:>5.2f}x"
        )
    print("═" * 108)

    print("\n" + "═" * 100)
    print(f"  TABLE 2: TWO-PHASE BREAKDOWN (Phase A -> Phase B, p50 ms) [{target_dir}]")
    print("═" * 100)
    print(f"{'Key-Exchange Group':<32} | {'Seq (No Pre) [A -> B]':<22} | {'Par + Precomp [A -> B]':<23} | {'Pool Hit'}")
    print("-" * 100)
    for r in rows:
        m1, m2 = r["baseline_seq"], r["proposed_par_pre"]
        s1 = f"{m1['ch_prep_p50_ms']:.3f} -> {m1['post_sh_p50_ms']:.3f}"
        s2 = f"{m2['ch_prep_p50_ms']:.3f} -> {m2['post_sh_p50_ms']:.3f}"
        print(f"{r['cipher_suite']:<32} | {s1:<22} | {s2:<23} | {m2['pool_hit_rate']:>6.1f}%")
    print("═" * 100)

    print("\n" + "═" * 114)
    print(f"  TABLE 3: END-TO-END TOTAL LATENCY (With Wire, p50 [p99] ms) [{target_dir}]")
    print("═" * 114)
    print(
        f"{'Key-Exchange Group':<32} | {'Seq (No Pre) p50 [p99]':<22} | "
        f"{'Par + Precomp p50 [p99]':<23} | {'p50 Saved':<10} | {'% Cut':<7} | {'Speedup'}"
    )
    print("-" * 114)
    for r in rows:
        m1, m2 = r["baseline_seq"], r["proposed_par_pre"]
        d = r["delta"]
        s1 = f"{m1['total_p50_ms']:.2f} [{m1['total_p99_ms']:.2f}]"
        s2 = f"{m2['total_p50_ms']:.2f} [{m2['total_p99_ms']:.2f}]"
        print(
            f"{r['cipher_suite']:<32} | {s1:<22} | {s2:<23} | "
            f"{d['total_p50_saved_ms']:>+7.2f} ms | {d['total_p50_reduction_pct']:>+5.1f}% | {d['total_p50_speedup_x']:>5.2f}x"
        )
    print("═" * 114)

    out_json = os.path.join(target_dir, "comparison_2way.json")
    with open(out_json, "w") as fp:
        json.dump(rows, fp, indent=2)
    print(f"\n[✔] Exported 2-way comparison JSON -> {out_json}")

    if args.plot:
        generate_plot(rows, target_dir)


if __name__ == "__main__":
    main()
