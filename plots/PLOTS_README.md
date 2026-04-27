# Plot generation summary

=======================

Input CSV: benchmark_summary.csv
Scenarios plotted: baseline, conf_integ, conf_only, integ_only
Sizes plotted: 64, 128, 256, 512, 1024

Generated files:

- latency_ci95.png
- throughput_ci95.png
- latency_overhead_vs_baseline.png
- throughput_delta_pct_vs_baseline.png

Notes:

- Missing scenario/size combinations are skipped safely.
- Overhead plots omit rows with NaN or missing baseline-derived values.
- This script is intended to work with partial reruns as well as full campaigns.
