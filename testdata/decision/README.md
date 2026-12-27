# Decision evaluation corpus v1

Run from the repository root with a running local Ollaya service and an
installed model. The evaluator uses the scanner's [protocol and profile
settings](../../docs/decisions.md). Supply your own provider, protocol,
destination and model selection. Running the evaluator requests inference.
A remote provider receives synthetic evidence and may charge for requests.

```sh
export AURSCAN_DECISION_PROVIDER=ollaya
export AURSCAN_DECISION_PROTOCOL=systemone
export AURSCAN_DECISION_URL=http://127.0.0.1:11435/v1/systemone
go run ./cmd/aurscan-eval -mode local -model d1:3b -limit 4
go run ./cmd/aurscan-eval -mode local -model d1:3b > /tmp/aurscan-d1.json
```

Alternatively, use `-profile NAME` for a configured endpoint. The first four
cases cover both classes for both questions. Remove `-limit` for a full run.
The optional `-revision` flag records the digest you supply. Verify the
installed revision separately before comparing runs.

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

This comparison uses one complete 200-case run per model on Ollaya 0.18.0
with the System One protocol, minimum confidence 0.80 and probability
above 0.50. The table excludes the 40 calibration cases per model.
Latency is from the original runs. **A conclusive answer can still be wrong.**

| Model and digest prefix | Question | Conclusive / held out | Precision | Recall | p50 / p95 ms | ECE | Brier |
|---|---|---:|---:|---:|---:|---:|---:|
| `d1:3b` · `d92cc117d0d9` | Dependency | 3 / 95 | 100% | 12% | 24 / 25 | 0.101 | 0.456 |
|  | Source | 0 / 65 | — | 0% | 35 / 37 | 0.281 | 0.178 |
| `laya:en` · `c305a9276531` | Dependency | 0 / 95 | — | 0% | 8 / 9 | 0.114 | 0.567 |
|  | Source | 0 / 65 | — | 0% | 11 / 12 | 0.194 | 0.569 |
| `decider:4b` · `920dea4d1851` | Dependency | 15 / 95 | 100% | 56% | 222 / 233 | 0.138 | 0.296 |
|  | Source | 47 / 65 | 85.1% | 100% | 266 / 332 | 0.271 | 0.541 |

`d1:3b` abstained on 157 of 160 cases. Three correct alerts provide little
evidence about precision on other packages. `laya:en` abstained on all 160.
`decider:4b` caught 14 of 25 unrelated dependencies and all 40 third-party
sources. It mislabeled seven upstream sources as third-party and abstained
on 98 cases. These results support keeping the model advisory-only.
The cases measure relationships and contain no malware labels.

An earlier comparison produced four conclusive answers for `d1:3b` and none
for `laya:en`. In that series, 67 of the 200 `decider:4b` calls returned
`unavailable`. The table excludes that entire series. Timings can vary with
hardware, model loading and contention.

## Go benchmarks

On Linux amd64 with Go 1.27.5 and an Intel Core i9-13900K, ten interleaved
300 ms runs of `BenchmarkDefaultPipeline` measured 51.07 µs at `1663e65`
and 51.39 µs at `7099815` with advisories disabled. Both used
152 allocations per scan. Benchstat found no significant timing difference
(p = 0.393). The benchmark uses a small PKGBUILD with `npm ci` and forces
static rules to exclude network and model latency. It covers neither startup
nor large packages.

In a separate ten-run comparison (200 ms each), the same package took
55.23 µs with rules alone and 67.77 µs with a fake local provider. Memory
use went from 14.96 to 26.48 KiB per scan. Native request encoding took
1.64 µs and response validation took 7.11 µs. Encoding and decoding together
took 16.51–20.91 µs across the generative fixtures. Live model evaluation
and fuzzing ran on the same host, so these measurements are approximate.
