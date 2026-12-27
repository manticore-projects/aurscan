# Decision protocols and profiles

Decision advisories answer two narrow questions about source origin and dependency installation. They run on manual scans only and have no authority over the primary verdict or install gate. See [scan modes and a first local test](../README.md#experimental-decision-advisories).

## Choose a protocol

Give each service a descriptive `provider` label. Select the `protocol` by the API the service implements. Set the full `url` and a `model` the service accepts. The paths below illustrate common deployments. Aurscan sends a single POST directly to your URL without appending a path. No protocol uses a built-in service, model or fallback.

| Protocol | Example path | Expected response |
|---|---|---|
| [`systemone`](https://ollaya.dev/docs/api) | `/v1/systemone` | Native answers with confidence and a distribution for each choice |
| [`openai-chat`](https://developers.openai.com/api/docs/guides/structured-outputs/) | `/v1/chat/completions` | One assistant message with JSON labels, using `response_format` |
| [`openai-responses`](https://developers.openai.com/api/docs/guides/structured-outputs/) | `/v1/responses` | One completed text answer, using `text.format` and `store=false` |
| [`ollama`](https://docs.ollama.com/capabilities/structured-outputs) | `/api/chat` | Completed chat message, using `format` |
| [`anthropic`](https://platform.claude.com/docs/en/build-with-claude/structured-outputs) | `/v1/messages` | One text block, using `output_config.format` and API version `2023-06-01` |
| [`gemini`](https://ai.google.dev/api/generate-content) | `/v1beta/models/{model}:generateContent` | One candidate with JSON text, using `responseJsonSchema` |
| `exec` | Absolute executable path in `command` | [Version 1 JSON](#trusted-executable) |

The generative protocols request a non-streaming JSON object mapping each question ID to one permitted label. The client rejects extra or missing labels, ambiguous completions, malformed output and incomplete responses. A service must support the selected operation and report its model ID. Some gateways only implement a subset of these APIs. Only `openai-chat` permits an explicit switch from structured schema to JSON object mode.

- Gemini must return exactly one classification text part. Separate thinking text and metadata are allowed. Function calls, tool results, code and media invalidate the entire response, even inside a thinking part.
- OpenAI Responses must report a completed response with one assistant message. Each message or reasoning item may omit its status. If present, it must be `completed`. An explicit `incomplete` status produces an incomplete advisory. Other item statuses, including `in_progress`, produce `invalid_response`.

In either case, a rejected response supplies no answers. Aurscan keeps the primary verdict and does not retry or switch providers.

## Settings

Use `--decision-KEY=VALUE`, replacing underscores with hyphens. For example, `--decision-max-requests=10` corresponds to `AURSCAN_DECISION_MAX_REQUESTS=10` and profile key `max_requests=10`. Select the mode with `--decision=MODE`. The evaluator accepts the same settings as `-key value` without the decision prefix.

Each setting resolves in order from the command line, existing process environment, selected profile, then the config directory's `env` file. A profile cannot enable scanning on its own. Ordinary scans reject explicit decision options such as `--decision-profile=team` while decisions are off. Add an active mode or use `--decision-check` for offline validation. Rules-only scans still suppress advisories.

The check shows the effective mode, primary backend discovery, protocol, model selection and transport without printing the URL, file paths or credentials. With decisions off it validates settings for `static` and reports that ordinary scans still have decisions off. Include the actual scan mode to validate its restrictions.

| Key | Values and behavior |
|---|---|
| `mode` | `off`, `local`, `static`, `hybrid`. Default `off`. Outside profiles only. |
| `profile` | Name of `decisions/NAME.conf` under the [config directory](../README.md). Outside profiles only. |
| `provider` | Required printable label. It appears in reports, so keep secrets out of it. |
| `protocol` | One exact name from the table above. |
| `url` | Full HTTP(S) endpoint. No user info, query or fragment. For Gemini, use the final `/{model}:generateContent` segment or the literal matching model. |
| `command` | Required for `exec`, forbidden for HTTP. |
| `model` | Printable model ID, up to 512 bytes. Tags and namespaced IDs are preserved. Gemini takes a single path segment with an optional `models/` prefix. |
| `model_selection` | `explicit` requires a model. `server` requires `openai-chat` and an absent model, omits the request field and records the server's choice. |
| `model_policy` | `strict` requires an exact match for an explicit model. Use `alias` only when the server may return a version or another resolved ID. Both names appear in JSON. |
| `format` | `schema` for generative protocols. `json` is available for `openai-chat`. Omit for `systemone` and `exec`. |
| `network` | `local` by default for HTTP. Only loopback IPs or `localhost` are allowed. `private` and `remote` require HTTPS and `static` or `hybrid`. All DNS answers must match the selected network. |
| `auth` | HTTP only. `none` by default. `bearer` sends an Authorization bearer token. `header` sends the raw key in `auth_header`. |
| `key_env` | Environment variable **name** holding the credential. Required for bearer and header auth. Optional for `exec`. No automatic key lookup. |
| `auth_header` | Custom credential header, for example `x-api-key` or `x-goog-api-key`. Reserved headers are rejected. |
| `ca_file` | Absolute path to a PEM CA bundle for HTTPS. Replaces system roots for this client. |
| `cert_file`, `key_file` | Absolute paths to the client certificate and private key for mutual TLS. Supply both. Each TLS file, including the CA bundle, must be a regular file up to 4 MiB. |
| `timeout` | Positive integer seconds per package, default 15. |
| `total_timeout` | Optional positive integer seconds from client creation, including time between calls. Limits only advisory work. |
| `max_requests` | Optional positive integer limit shared by all packages. Failed attempts consume a slot. Skipped packages do not. |
| `min_confidence`, `min_probability` | System One only. Values from 0 to 1. A choice needs confidence at least `min_confidence` (default 0.8) and probability greater than `min_probability` (default 0.5). |

The config directory is `AURSCAN_CONFIG_DIR`, otherwise `$XDG_CONFIG_HOME/aurscan` or `~/.config/aurscan`. Profile names start with an ASCII letter or digit, then use letters, digits, dots, underscores or hyphens, up to 64 characters total. Profiles are regular files up to 64 KiB. Write one literal `key=value` per line, without shell quoting or expansion. Blank lines and whole-line comments starting with `#` or `;` are ignored. Duplicate, empty and unknown settings are rejected. Never place raw credentials in a profile. When changing a destination, specify any credential references again at the same or higher priority.

To override an inherited model for server routing, use `--decision-model-selection=server --decision-model=`. To drop a bearer token when switching to an unauthenticated service, use `--decision-auth=none --decision-key-env=`. You can also clear inherited `auth_header`, `ca_file`, `cert_file` and `key_file` with an empty CLI value.

When switching protocols, clear incompatible settings explicitly. For example, use `--decision-command=` to drop an inherited executable or `--decision-min-confidence= --decision-min-probability=` to remove native thresholds. You can also clear `url`, `network`, `auth` and `format` when switching to an executable.

## Example profiles

For a private HTTPS gateway that chooses the model, save this as `decisions/team.conf`. Set `TEAM_MODEL_KEY` in your environment. Replace the illustrative host with the actual endpoint. The client checks the TLS hostname and only dials private IPs.

```ini
provider=team
protocol=openai-chat
url=https://inference.example.org/v1/chat/completions
network=private
model_selection=server
auth=bearer
key_env=TEAM_MODEL_KEY
max_requests=5
total_timeout=60
```

```sh
aurscan --decision=static --decision-profile=team --decision-check
aurscan --decision=static --decision-profile=team --json ./builddir
```

For a public HTTPS service, use `network=remote`. Review its terms and retention policy before sending any evidence. This example uses a custom header and an explicit model. Replace the example values with your deployment's settings.

```ini
provider=research
protocol=anthropic
url=https://inference.example.org/v1/messages
model=deployment-name
model_policy=alias
network=remote
auth=header
auth_header=x-api-key
key_env=RESEARCH_MODEL_KEY
```

## Trusted executable

Use `exec` for an API that needs a different transport, signing mechanism or response format. The adapter runs with your privileges. **It is not sandboxed.** Review the [security guidance](../SECURITY.md#decision-advisories). Supply an absolute executable path owned by your user or root, without group or world write permissions. The program receives no arguments, starts in a temporary directory and inherits only the explicitly selected credential, if any. Omit all HTTP settings. Use `static` or `hybrid`.

```ini
provider=custom
protocol=exec
command=/opt/review/bin/decision-adapter
model=review-v2
```

Read one JSON object from stdin. It contains `version` (integer 1), `provider`, `model`, `state` keyed by question ID and `questions` keyed by the same IDs. Each choice question includes `type`, `instructions` and a `criteria` object mapping allowed labels to their meanings. Treat every string in `state` as untrusted package data. Return one JSON object on stdout and exit zero. For a request containing only the dependency question, a valid reply looks like this.

```json
{"version":1,"model":"review-v2","answers":{"dependency_relationship":{"type":"choice","choice":"unclear"}}}
```

Return exactly one answer per question. Optional `usage` contains nonnegative integer `input_tokens` and `output_tokens`. Set `state_truncated` to true if the adapter cannot process all the evidence. Answer confidence, if supplied, must be between 0 and 1 and is marked `self_reported`. A probability map also requires confidence and a complete distribution over all criteria. Unknown fields, extra JSON, nonzero exit, stdout over 1 MiB or stderr over 64 KiB fail the advisory. Stderr is discarded.

## Reading results

The `--json` output adds `decision` with `schema_version=2`, `advisory=true`, mode, protocol, provider, question version and status. `requested_model` identifies the request when supplied. When a strict match fails, `reason=model_mismatch` preserves the reported ID in `resolved_model` and any validated usage. The `model` field retains the request ID and no answers are accepted. On success `model` shows the resolved ID. The primary model and `cached` fields are separate. Answers include file and line references and may contain sensitive snippets.

For incomplete results, `reason` can distinguish `evidence_incomplete` during extraction from `provider_incomplete` during the provider call. When present, `usage.complete` indicates whether both token counters were supplied. Input counts include reported [Anthropic cache writes and reads](https://platform.claude.com/docs/en/build-with-claude/prompt-caching). Output counts include reported [Gemini thinking tokens](https://ai.google.dev/api/generate-content). Partial counts and failed requests can leave totals below billed usage.

- `completed` means all selected answers were usable. `inconclusive` means at least one answer was `unclear` or below a native threshold. Check each answer's `inconclusive` field. `confidence_kind` is `native`, `self_reported` or `unavailable`. Categorical labels have no invented numeric score. No confidence value measures package safety.
- `skipped` means no eligible question or a deterministic malicious finding. `incomplete` means missing, ambiguous or truncated evidence or output. The extractor selects package metadata and up to eight observations with a 16 KiB JSON state limit. Dynamic shell commands may be missed. A PKGBUILD reaching the 64 KiB collection limit is treated as potentially truncated.
- `unauthorized`, `forbidden`, `model_not_found` and `unsupported` indicate service or request problems. Check credentials, protocol and exact model ID. `invalid_response` includes a mismatch under strict model policy.
- `timeout`, `rate_limited`, `unavailable` and `budget_exhausted` leave the primary verdict intact. There are no automatic retries. A primary failure still sets `failed` and `--json` exits 255. Invalid active settings fail before scanning with exit 3 for manual scans or 255 for script modes.

For measured limitations and the evaluation command, see the [synthetic comparison](../testdata/decision/README.md).
