# Decision evaluation corpus v1

Run from the repository root with an already running local Ollaya instance and
an installed model. This command does not start the server or pull weights.

```sh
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
answers count as delivered positives. Missed positives include abstentions
and errors. Cases labeled `unclear` are excluded from binary rates. Undefined
rates are null.

Abstentions include skipped, incomplete and inconclusive results. The
multiclass Brier score sums squared errors over labels and averages over
answered cases. Expected calibration error uses ten equal-width bins of top
label probability. Both metrics use all valid distributions, including
inconclusive ones. Model confidence is reported separately. Latency includes
evidence selection and the model call and excludes static scanning. The
first request can include model loading.

The sample is small and structured. Variants within families are correlated.
Treat these metrics as regression signals and include representative reviewed
packages before using them to justify policy changes.
