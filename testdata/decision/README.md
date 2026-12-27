# Decision evaluation corpus v1

Run from the repository root with an already running local Ollaya instance and
an installed model. This command does not start the server or pull weights.

```sh
export AURSCAN_DECISION_PROVIDER=ollaya
export AURSCAN_DECISION_PROTOCOL=systemone
export AURSCAN_DECISION_URL=http://127.0.0.1:11435/v1/systemone
go run ./cmd/aurscan-eval -model d1:3b -limit 4
go run ./cmd/aurscan-eval -model d1:3b > /tmp/aurscan-d1.json
```

Use a pinned ID such as `laya:en` or `decider:4b` for comparisons. Supply the
optional `-revision` flag with the installed model digest for reproducibility.
The first four cases exercise both classes for both questions. Remove `-limit`
for evaluation.

## What is measured

Each JSON line contains a family, split, case ID, expected question and label,
and package files. Only evidence extracted from the files reaches the model.
The harness classifies even fatal examples to measure the model independently
of the installation gate. No package content is executed.

The 200 synthetic examples are variations of 40 families. Five variants of a
family always stay together. Use the 40 calibration examples for tuning and
keep the 160 evaluation examples separate. The commands in `somecli-git`
include patterns from the sanitized Atomic Arch fixture. Other examples are
synthetic controls, including simulated third-party forks and patch sources.
Names, locations, and URLs are illustrative. No conclusions about live AUR
packages or their maintainers follow from this dataset.

| Family category | Cases |
|---|---:|
| Ordinary dependency installation | 35 |
| Lockfile-pinned builds | 25 |
| Unrelated dependencies | 25 |
| Upstream sources | 30 |
| Downstream patches | 25 |
| Mismatched sources | 25 |
| Ambiguous dependencies | 20 |
| Untrusted or malformed metadata | 15 |

## Reading the report

Metrics are grouped by split and question. A positive means `third_party` or
`unrelated`. Third-party includes legitimate downstream patches. It describes
source ownership and implies no judgement of malice. Only completed positive
answers count as delivered positives. Each case scores its labeled question.
System One defaults to confidence of at least 0.80 and a majority probability.
Categorical protocols can return labels without confidence. All protocols
abstain on `unclear`. Cases labeled `unclear` are excluded from binary rates.

- `abstained` counts inconclusive answers. `unevaluated` counts skips and
  incomplete evidence. Provider truncation and model mismatches count as
  errors. See `outcomes` for the breakdown. Recall includes missed positives
  in every category.
- Brier score and expected calibration error use native distributions,
  including inconclusive ones. Undefined metrics are null.
- Latency includes evidence selection and the model call. `timed_cases`
  excludes unevaluated cases and budget exhaustion. The first call can
  include model loading. `complete_usage_cases` counts responses with both
  token counters, including explicit zeroes.

Compare `cases_sha256` and the effective thresholds, budgets and model policy
before comparing runs. The digest covers the selected examples in order
after applying `-limit`. If multiple model IDs were reported, `by_model`
breaks out the identified cases. The overall summary also includes failures
without a reported model ID.

The sample is small and structured. Variants within families are correlated.
Treat these metrics as regression signals and include representative reviewed
packages before using them to justify policy changes.

## Local comparison on 2026-12-27

Ollaya 0.18.0 ran each installed model on CPU on the same Intel Core
i9-13900K. All 600 requests returned valid answers. The 40 calibration
examples per model are excluded from the table. We used the same confidence
cutoff for all models. **A conclusive answer can still be wrong.**

The `decider:4b` rows use the completed run with 160 held-out answers.
They exclude any interrupted run.

| Model and digest prefix | Question | Conclusive / held out | Precision | Recall | p50 / p95 ms | ECE | Brier |
|---|---|---:|---:|---:|---:|---:|---:|
| `d1:3b` · `d92cc117d0d9` | Dependency | 3 / 95 | 100% | 12% | 1494 / 1589 | 0.134 | 0.459 |
| | Source | 1 / 65 | 100% | 2.5% | 2679 / 2807 | 0.293 | 0.178 |
| `laya:en` · `c305a9276531` | Dependency | 0 / 95 | — | 0% | 110 / 125 | 0.124 | 0.567 |
| | Source | 0 / 65 | — | 0% | 197 / 213 | 0.197 | 0.570 |
| `decider:4b` · `920dea4d1851` | Dependency | 15 / 95 | 100% | 56% | 2635 / 3056 | 0.138 | 0.296 |
| | Source | 47 / 65 | 85.1% | 100% | 3052 / 3664 | 0.271 | 0.541 |

`d1:3b` abstained on 156 of 160 examples. Its four correct alerts provide
little information about precision on other packages. `laya:en` abstained
on all 160. `decider:4b` caught 14 of 25 unrelated dependencies and all 40
third-party sources, but also called seven upstream sources third-party.
It abstained on 98 cases. These results support keeping the experiment
advisory-only. They measure source and dependency relationships, with no
malware labels or live AUR sampling.

The extractor was refined during the comparison. A byte comparison of all
200 serialized candidate sets confirmed the same inputs before and after
the refinements. Every accepted answer also met the majority requirement.
Timing includes concurrent development activity and can vary with hardware,
model loading and contention.

## Go benchmarks

On Linux amd64 with Go 1.27.5 and an Intel Core i9-13900K, ten interleaved
300 ms runs of `BenchmarkDefaultPipeline` measured 57.16 µs at `640992d`
and 55.48 µs with advisories disabled. Both used 152 allocations per scan.
Benchstat found no significant timing difference (p = 0.190). The benchmark
uses a small PKGBUILD with `npm ci` and forces static rules to exclude network
and model latency. It covers neither startup nor large packages.

In a separate ten-run comparison, the same small package took 56.27 µs with
rules alone and 67.28 µs with a fake local provider. Memory use went from
15.00 to 26.21 KiB per scan. The request encoding and reply validation
microbenchmarks took 1.52 µs and 6.30 µs respectively. Live model evaluation
ran on the same host, so these measurements are approximate.
