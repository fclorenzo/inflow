#!/usr/bin/env python3
import argparse
import csv
import math
import os
from typing import Dict, List, Optional

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


DEFAULT_SCENARIOS = ["baseline", "conf_only", "integ_only", "conf_integ"]


def read_summary_csv(path: str) -> List[Dict[str, object]]:
    rows: List[Dict[str, object]] = []

    with open(path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f, delimiter=';')

        if reader.fieldnames is None:
            raise SystemExit("CSV has no header.")

        reader.fieldnames = [
            fn.strip().replace("\ufeff", "") if fn else fn
            for fn in reader.fieldnames
        ]

        for row in reader:
            parsed: Dict[str, object] = {}
            for k, v in row.items():
                key = k.strip().replace("\ufeff", "") if isinstance(k, str) else k

                if v is None:
                    parsed[key] = v
                    continue

                vv = v.strip()
                if vv == "":
                    parsed[key] = vv
                    continue

                if key == "condition":
                    parsed[key] = vv
                    continue

                try:
                    parsed[key] = float(vv)
                except ValueError:
                    parsed[key] = vv

            rows.append(parsed)

    if rows and "condition" not in rows[0]:
        keys = list(rows[0].keys())
        raise SystemExit(
            f'CSV parsed, but "condition" was not found. Parsed keys: {keys}'
        )

    return rows


def infer_sizes(rows: List[Dict[str, object]]) -> List[int]:
    return sorted({int(r["size_bytes"]) for r in rows if "size_bytes" in r})


def pick_scenarios(rows: List[Dict[str, object]], scenarios: Optional[List[str]]) -> List[str]:
    present = []
    seen = set()
    for r in rows:
        c = str(r["condition"])
        if c not in seen:
            present.append(c)
            seen.add(c)
    if scenarios:
        return [c for c in scenarios if c in seen]
    return present


def safe_float(x) -> float:
    try:
        return float(x)
    except Exception:
        return float("nan")


def is_valid_num(x) -> bool:
    return isinstance(x, (int, float)) and not math.isnan(float(x)) and not math.isinf(float(x))


def plot_metric(summary_rows: List[Dict[str, object]], sizes: List[int], metric_prefix: str,
                ylabel: str, title: str, out_path: str, scenarios: List[str]) -> None:
    suffix = "ms" if metric_prefix == "latency" else "mbps"
    markers = {"baseline": "o", "conf_only": "s", "integ_only": "^", "conf_integ": "D"}

    plt.figure(figsize=(9, 5.5))

    for condition in scenarios:
        cond_rows = {int(r["size_bytes"]): r for r in summary_rows if str(r["condition"]) == condition}
        xs = [s for s in sizes if s in cond_rows]
        if not xs:
            continue

        mean_key = f"{metric_prefix}_mean_{suffix}"
        err_key = f"{metric_prefix}_margin_of_error_{suffix}"

        xs2, means, errors = [], [], []
        for s in xs:
            m = safe_float(cond_rows[s].get(mean_key))
            e = safe_float(cond_rows[s].get(err_key))
            if not is_valid_num(m):
                continue
            xs2.append(s)
            means.append(m)
            errors.append(e if is_valid_num(e) else 0.0)

        if not xs2:
            continue

        plt.errorbar(
            xs2, means, yerr=errors,
            marker=markers.get(condition, "o"),
            capsize=4, label=condition
        )

    plt.xlabel("Packet size (bytes)")
    plt.ylabel(ylabel)
    plt.title(title)
    plt.grid(True, alpha=0.3)
    if scenarios:
        plt.legend()
    plt.tight_layout()
    plt.savefig(out_path, dpi=180)
    plt.close()


def plot_overhead(summary_rows: List[Dict[str, object]], sizes: List[int], metric: str,
                  ylabel: str, title: str, out_path: str, scenarios: List[str]) -> None:
    markers = {"conf_only": "s", "integ_only": "^", "conf_integ": "D"}
    conds = [c for c in scenarios if c != "baseline"]

    plt.figure(figsize=(9, 5.5))

    for condition in conds:
        cond_rows = {int(r["size_bytes"]): r for r in summary_rows if str(r["condition"]) == condition}
        xs = [s for s in sizes if s in cond_rows]
        if not xs:
            continue

        xs2, vals = [], []
        for s in xs:
            v = safe_float(cond_rows[s].get(metric))
            if not is_valid_num(v):
                continue
            xs2.append(s)
            vals.append(v)

        if not xs2:
            continue

        plt.plot(xs2, vals, marker=markers.get(condition, "o"), label=condition)

    plt.axhline(0.0, linestyle="--")
    plt.xlabel("Packet size (bytes)")
    plt.ylabel(ylabel)
    plt.title(title)
    plt.grid(True, alpha=0.3)
    if conds:
        plt.legend()
    plt.tight_layout()
    plt.savefig(out_path, dpi=180)
    plt.close()


def write_plot_readme(output_dir: str, scenarios: List[str], sizes: List[int], csv_path: str) -> None:
    path = os.path.join(output_dir, "PLOTS_README.txt")
    with open(path, "w") as f:
        f.write("Plot generation summary\n")
        f.write("=======================\n\n")
        f.write(f"Input CSV: {csv_path}\n")
        f.write(f"Scenarios plotted: {', '.join(scenarios) if scenarios else 'none'}\n")
        f.write(f"Sizes plotted: {', '.join(map(str, sizes)) if sizes else 'none'}\n\n")
        f.write("Generated files:\n")
        f.write("- latency_ci95.png\n")
        f.write("- throughput_ci95.png\n")
        f.write("- latency_overhead_vs_baseline.png\n")
        f.write("- throughput_delta_pct_vs_baseline.png\n\n")
        f.write("Notes:\n")
        f.write("- Missing scenario/size combinations are skipped safely.\n")
        f.write("- Overhead plots omit rows with NaN or missing baseline-derived values.\n")
        f.write("- This script is intended to work with partial reruns as well as full campaigns.\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate plots from benchmark_summary.csv")
    parser.add_argument("--summary-csv", default="benchmark_summary.csv",
                        help="Path to benchmark_summary.csv")
    parser.add_argument("--output-dir", default="plots_from_summary",
                        help="Directory to save generated plots")
    parser.add_argument("--scenarios", nargs="*", default=None, choices=DEFAULT_SCENARIOS,
                        help="Subset of scenarios to plot")
    parser.add_argument("--sizes", nargs="*", type=int, default=None,
                        help="Subset of packet sizes to plot")
    args = parser.parse_args()

    rows = read_summary_csv(args.summary_csv)
    if not rows:
        raise SystemExit("No rows found in summary CSV.")

    scenarios = pick_scenarios(rows, args.scenarios)
    sizes = args.sizes if args.sizes else infer_sizes(rows)

    os.makedirs(args.output_dir, exist_ok=True)

    plot_metric(
        rows, sizes, "latency",
        ylabel="Mean RTT per run (ms)",
        title="Latency with 95% confidence intervals",
        out_path=os.path.join(args.output_dir, "latency_ci95.png"),
        scenarios=scenarios
    )

    plot_metric(
        rows, sizes, "throughput",
        ylabel="TCP throughput (Mbps)",
        title="TCP throughput with 95% confidence intervals",
        out_path=os.path.join(args.output_dir, "throughput_ci95.png"),
        scenarios=scenarios
    )

    plot_overhead(
        rows, sizes, "latency_overhead_ms_vs_baseline",
        ylabel="Latency overhead vs baseline (ms)",
        title="Latency overhead relative to baseline",
        out_path=os.path.join(args.output_dir, "latency_overhead_vs_baseline.png"),
        scenarios=scenarios
    )

    plot_overhead(
        rows, sizes, "throughput_delta_pct_vs_baseline",
        ylabel="Throughput delta vs baseline (%)",
        title="Throughput delta relative to baseline",
        out_path=os.path.join(args.output_dir, "throughput_delta_pct_vs_baseline.png"),
        scenarios=scenarios
    )

    write_plot_readme(args.output_dir, scenarios, sizes, args.summary_csv)
    print(f"Plots saved to: {args.output_dir}")


if __name__ == "__main__":
    main()
