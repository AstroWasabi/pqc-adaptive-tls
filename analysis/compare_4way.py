#!/usr/bin/env python3
"""
analysis/compare_4way.py
═══════════════════════════════════════════════════════════════════════════
4-Way Ablation Comparison Against Standard Sequential Baseline:
  1. Baseline (Sequential w/o Precompute)  -> baseline / Strict_Sequential
  2. Parallel w/o Precompute               -> baseline / Strict_Parallel
  3. Sequential + Precompute               -> precomputed / Strict_Sequential
  4. Parallel + Precompute                 -> precomputed / Strict_Parallel

Works on either:
  - A batch results directory (e.g., results/ec2_to_fedora/)
  - c_dispatch/ (or current directory) containing e2e_results_baseline.json
    and e2e_results_precomputed.json

Usage:
  python3 analysis/compare_4way.py [DIR] [--plot]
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


def _draw_4way_panel(ax, rows, labels, series_meta, title, metric_key, decimals, bar_font_size=8.0):
    import numpy as np

    x = np.arange(len(labels)) * 1.18
    width = 0.22
    all_vals = []

    for idx, (s_key, s_label, color) in enumerate(series_meta):
        vals = [r[s_key][metric_key] for r in rows]
        all_vals.extend(vals)
        offsets = x + (idx - 1.5) * width
        bars = ax.bar(
            offsets, vals, width, label=s_label,
            color=color, edgecolor="#2c3e50", linewidth=0.8
        )
        for bar in bars:
            h = bar.get_height()
            ax.annotate(
                f"{h:.{decimals}f}",
                xy=(bar.get_x() + bar.get_width() / 2, h),
                xytext=(0, 4),
                textcoords="offset points",
                ha="center",
                va="bottom",
                rotation=90,
                fontsize=bar_font_size,
                fontweight="bold",
                color="#1f2937",
            )

    max_val = max(all_vals) if all_vals else 1.0
    ax.set_ylim(0, max_val * 1.26)
    ax.set_title(title, fontsize=11.5, fontweight="bold", pad=10)
    ax.set_ylabel("Latency (ms)", fontsize=10, fontweight="bold")
    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=8.5)
    ax.grid(axis="y")
    ax.legend(
        loc="upper left",
        fontsize=8.5,
        frameon=True,
        facecolor="#ffffff",
        edgecolor="#cccccc",
    )


def generate_plot(rows, out_dir):
    """Lazily import matplotlib and render 2-panel + standalone 4-way ablation charts."""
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

    series_meta = [
        ("m1_base_seq", "1. Baseline Seq (No Precompute)", "#e74c3c"),
        ("m2_par_nopre", "2. Parallel (No Precompute)", "#e67e22"),
        ("m3_seq_pre", "3. Sequential + Precompute", "#2980b9"),
        ("m4_par_pre", "4. Parallel + Precompute", "#27ae60"),
    ]

    # 1. Combined 2-panel figure
    fig, axes = plt.subplots(1, 2, figsize=(16.0, 6.2), dpi=300)
    _draw_4way_panel(
        axes[0], rows, labels, series_meta,
        "Client Crypto Critical Path (Phase A + Phase B, p50)",
        "crypto_p50_ms", decimals=3, bar_font_size=8.0,
    )
    _draw_4way_panel(
        axes[1], rows, labels, series_meta,
        "End-to-End Total Latency (With Wire, p50)",
        "total_p50_ms", decimals=2, bar_font_size=8.0,
    )
    plt.suptitle(
        "4-Way Ablation: Standard Sequential Baseline vs. Precompute & Parallelism",
        fontsize=13,
        fontweight="bold",
        y=1.01,
    )
    plt.tight_layout(w_pad=2.5)
    out_png = os.path.join(out_dir, "fig_4way_ablation.png")
    plt.savefig(out_png, dpi=300, bbox_inches="tight")
    plt.close(fig)
    print(f"[✔] Saved 4-way ablation plot -> {out_png}")

    # 2. Standalone Client Crypto Critical Path figure
    fig, ax = plt.subplots(figsize=(10.5, 5.8), dpi=300)
    _draw_4way_panel(
        ax, rows, labels, series_meta,
        "Client Crypto Critical Path (Phase A + Phase B, p50)",
        "crypto_p50_ms", decimals=3, bar_font_size=8.5,
    )
    plt.tight_layout()
    out_crypto = os.path.join(out_dir, "fig_4way_crypto.png")
    plt.savefig(out_crypto, dpi=300, bbox_inches="tight")
    plt.close(fig)
    print(f"[✔] Saved standalone crypto plot -> {out_crypto}")

    # 3. Standalone End-to-End Total Latency figure
    fig, ax = plt.subplots(figsize=(10.5, 5.8), dpi=300)
    _draw_4way_panel(
        ax, rows, labels, series_meta,
        "End-to-End Total Latency (With Wire, p50)",
        "total_p50_ms", decimals=2, bar_font_size=8.5,
    )
    plt.tight_layout()
    out_e2e = os.path.join(out_dir, "fig_4way_e2e_total.png")
    plt.savefig(out_e2e, dpi=300, bbox_inches="tight")
    plt.close(fig)
    print(f"[✔] Saved standalone E2E total plot -> {out_e2e}")


def main():
    parser = argparse.ArgumentParser(
        description="4-way ablation comparison against standard Sequential (no precompute) baseline."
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
        help="Generate fig_4way_ablation.png (requires matplotlib & numpy)",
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
        e1 = base_map.get((s, "Strict_Sequential"))
        e2 = base_map.get((s, "Strict_Parallel"))
        e3 = prec_map.get((s, "Strict_Sequential"))
        e4 = prec_map.get((s, "Strict_Parallel"))
        if not (e1 and e2 and e3 and e4):
            continue

        m1 = extract_metrics(e1)
        m2 = extract_metrics(e2)
        m3 = extract_metrics(e3)
        m4 = extract_metrics(e4)

        rows.append({
            "cipher_suite": s,
            "m1_base_seq": m1,
            "m2_par_nopre": m2,
            "m3_seq_pre": m3,
            "m4_par_pre": m4,
            "reduction_vs_base_seq": {
                "crypto_par_nopre_pct": round(pct_cut(m1["crypto_p50_ms"], m2["crypto_p50_ms"]), 2),
                "crypto_seq_pre_pct": round(pct_cut(m1["crypto_p50_ms"], m3["crypto_p50_ms"]), 2),
                "crypto_par_pre_pct": round(pct_cut(m1["crypto_p50_ms"], m4["crypto_p50_ms"]), 2),
                "total_p50_par_nopre_pct": round(pct_cut(m1["total_p50_ms"], m2["total_p50_ms"]), 2),
                "total_p50_seq_pre_pct": round(pct_cut(m1["total_p50_ms"], m3["total_p50_ms"]), 2),
                "total_p50_par_pre_pct": round(pct_cut(m1["total_p50_ms"], m4["total_p50_ms"]), 2),
                "total_p99_par_nopre_pct": round(pct_cut(m1["total_p99_ms"], m2["total_p99_ms"]), 2),
                "total_p99_seq_pre_pct": round(pct_cut(m1["total_p99_ms"], m3["total_p99_ms"]), 2),
                "total_p99_par_pre_pct": round(pct_cut(m1["total_p99_ms"], m4["total_p99_ms"]), 2),
            },
        })

    if not rows:
        print(f"[!] No matching 4-way entries found in '{target_dir}'.")
        sys.exit(1)

    print("\n" + "═" * 124)
    print(f"  TABLE 1: CLIENT CRYPTO CRITICAL PATH (Phase A + Phase B p50 ms & % Cut vs 1. Base Seq) [{target_dir}]")
    print("═" * 124)
    print(
        f"{'Key-Exchange Group':<32} | {'1. Base Seq':<11} | {'2. Par (NoPre)':<19} | "
        f"{'3. Seq + Precomp':<19} | {'4. Par + Precomp':<19} | {'Best'}"
    )
    print("-" * 124)
    for r in rows:
        c1 = r["m1_base_seq"]["crypto_p50_ms"]
        c2 = r["m2_par_nopre"]["crypto_p50_ms"]
        c3 = r["m3_seq_pre"]["crypto_p50_ms"]
        c4 = r["m4_par_pre"]["crypto_p50_ms"]
        red = r["reduction_vs_base_seq"]
        best_val = min(c1, c2, c3, c4)
        best_tag = "1.Seq" if best_val == c1 else ("2.Par" if best_val == c2 else ("3.Seq+Pre" if best_val == c3 else "4.Par+Pre"))
        print(
            f"{r['cipher_suite']:<32} | {c1:>8.3f} ms | "
            f"{c2:>7.3f} ({red['crypto_par_nopre_pct']:+5.1f}%) | "
            f"{c3:>7.3f} ({red['crypto_seq_pre_pct']:+5.1f}%) | "
            f"{c4:>7.3f} ({red['crypto_par_pre_pct']:+5.1f}%) | {best_tag}"
        )
    print("═" * 124)

    print("\n" + "═" * 124)
    print(f"  TABLE 2: TWO-PHASE BREAKDOWN (Phase A -> Phase B p50 ms) [{target_dir}]")
    print("═" * 124)
    print(
        f"{'Key-Exchange Group':<32} | {'1. Base Seq':<15} | {'2. Par (NoPre)':<15} | "
        f"{'3. Seq + Pre':<15} | {'4. Par + Pre':<15} | {'Pool Hit'}"
    )
    print("-" * 124)
    for r in rows:
        m1, m2, m3, m4 = r["m1_base_seq"], r["m2_par_nopre"], r["m3_seq_pre"], r["m4_par_pre"]
        s1 = f"{m1['ch_prep_p50_ms']:.3f}->{m1['post_sh_p50_ms']:.3f}"
        s2 = f"{m2['ch_prep_p50_ms']:.3f}->{m2['post_sh_p50_ms']:.3f}"
        s3 = f"{m3['ch_prep_p50_ms']:.3f}->{m3['post_sh_p50_ms']:.3f}"
        s4 = f"{m4['ch_prep_p50_ms']:.3f}->{m4['post_sh_p50_ms']:.3f}"
        hit = min(m3["pool_hit_rate"], m4["pool_hit_rate"])
        print(f"{r['cipher_suite']:<32} | {s1:<15} | {s2:<15} | {s3:<15} | {s4:<15} | {hit:>6.1f}%")
    print("═" * 124)

    print("\n" + "═" * 130)
    print(f"  TABLE 3: END-TO-END TOTAL LATENCY (With Wire, p50 [p99] ms & p50 % Cut vs 1. Base Seq) [{target_dir}]")
    print("═" * 130)
    print(
        f"{'Key-Exchange Group':<32} | {'1. Base Seq':<15} | {'2. Par (NoPre)':<23} | "
        f"{'3. Seq + Precomp':<23} | {'4. Par + Precomp'}"
    )
    print("-" * 130)
    for r in rows:
        m1, m2, m3, m4 = r["m1_base_seq"], r["m2_par_nopre"], r["m3_seq_pre"], r["m4_par_pre"]
        red = r["reduction_vs_base_seq"]
        s1 = f"{m1['total_p50_ms']:.2f} [{m1['total_p99_ms']:.2f}]"
        s2 = f"{m2['total_p50_ms']:.2f} [{m2['total_p99_ms']:.2f}] ({red['total_p50_par_nopre_pct']:+.1f}%)"
        s3 = f"{m3['total_p50_ms']:.2f} [{m3['total_p99_ms']:.2f}] ({red['total_p50_seq_pre_pct']:+.1f}%)"
        s4 = f"{m4['total_p50_ms']:.2f} [{m4['total_p99_ms']:.2f}] ({red['total_p50_par_pre_pct']:+.1f}%)"
        print(f"{r['cipher_suite']:<32} | {s1:<15} | {s2:<23} | {s3:<23} | {s4}")
    print("═" * 130)

    out_json = os.path.join(target_dir, "comparison_4way.json")
    with open(out_json, "w") as fp:
        json.dump(rows, fp, indent=2)
    print(f"\n[✔] Exported 4-way comparison JSON -> {out_json}")

    if args.plot:
        generate_plot(rows, target_dir)


if __name__ == "__main__":
    main()
