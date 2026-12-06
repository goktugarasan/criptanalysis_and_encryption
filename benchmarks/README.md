# Benchmark Suite

Reproducible multi-seed benchmark suite for **Cryptanalysis & Encryption Lab**, aligned with Appendix B and Appendix C of the book chapter template.

## Single Reproduction Command

Run from the repository root:

```bash
python benchmarks/run_benchmarks.py
```

## Outputs (`benchmarks/results/`)

- `environment.json`: Hardware (CPU, RAM, storage)/OS/Python/package metadata, git commit, and run configuration.
- `raw_results.csv`: Per-run raw measurements (`algorithm`, `method`, `language`, `run_id`, `seed`, `elapsed_ms`, `success`, `accuracy_pct`, `coverage_pct`, `steps_or_evals`, `notes`).
- `summary.csv`: Aggregated `mean`, `std`, `median`, `min`, `max`, 95% confidence interval half-width (`elapsed_ms_ci95_half`), and `success_rate_pct` across `10` seeded runs per configuration for all 10 implemented algorithms.
- `statistical_tests.csv`: Paired `t`-statistics and exact sign-flip permutation `p`-values comparing attack variants and baselines.
- `benchmark_results.png` & `benchmark_results.svg`: Monochrome (grayscale, 300 DPI PNG + vector SVG) summary figures plotting mean latency ± SD and success rate / accuracy across all benchmarked configurations.

## Metrics

- **Latency (`elapsed_ms`):** Wall-clock cryptanalysis time reported by `AttackResult.elapsed_ms` after warm-up of cached n-gram models.
- **Letter / Byte Accuracy (`accuracy_pct`):** Percentage of normalized alphabet letters (or UTF-8 bytes for XOR) matching ground-truth plaintext.
- **Byte Coverage (`coverage_pct`):** Percentage of target ciphertext bytes assigned a keystream hypothesis in XOR reuse attacks.
- **Success Rate (`success_rate_pct`):** Percentage of seeded trials achieving exact recovery (or `≥ 95%` letter accuracy for statistical monoalphabetic substitution).
