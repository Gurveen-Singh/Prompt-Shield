# Changelog

See [MIGRATING.md](MIGRATING.md) for a consolidated, version-by-version list of every
breaking change below.

## 0.2.0 (unreleased)

Nothing has been tagged or published before this — "0.1.0" only ever existed as an
initial commit message, never a release. This is the first real release, and it folds
in everything built since that initial commit. See `MIGRATING.md` for the complete
breaking-change list if you installed directly from an old commit.

### Breaking
- Requires Python 3.11+ (raised from 3.10 during this release — see below).
- Custom detectors receive case-preserved text, and their scores are combined by
  maximum instead of noisy-OR.
- `ScannerConfig.scan_base64` is now `scan_encoded`.
- `ScannerConfig.max_chars` is now a hard limit (default 200,000, was 20,000).
- **(API only)** `Finding.match` is redacted in API responses by default
  (`PROMPTSHIELD_REDACT_FINDINGS=0` to turn it off) — a secrets-exfiltration finding's
  match can itself contain part of a leaked secret. The library's `scan()` is
  unaffected.

### Security
- The whole input is scanned in overlapping windows. Input over the hard limit is
  blocked by default.
- Text hidden in Unicode tag characters is decoded and reported.
- Removed the 5-blob base64 cap; added URL-safe base64 and hex decoding.
- The API rejects oversized texts (422) and request bodies (413).
- Tightened rules that flagged ordinary questions. Some loosely worded attacks that
  matched before may no longer match.
- Detector failures block by default (`detector_error_verdict`); responses add
  `detector_error`.

### Added — detection
- Experimental 8-bit ML classifier, off by default; install `promptshield[ml]` and set
  `PROMPTSHIELD_ML=1`. Does not currently meet this project's own recall/false-positive/
  latency targets — see the README's Roadmap for current numbers.
- ML detector: retuned `flag_probability`/`block_probability` against the dev split
  (0.994→0.998 landed; a more aggressive 0.994 was tried and rejected after it
  generalized worse to heldout than dev predicted) for +1.6pp recall at +0.7pp
  false-positive cost. Added early-exit once a window already hits block-confidence,
  and explicit ONNX Runtime session threading (confirmed faster than defaults via an
  isolated benchmark). A model swap (Llama Prompt Guard 2, deepset's alternative) was
  evaluated and rejected — see README Roadmap for why. `eval/calibrate_ml.py` is new:
  scores the dev split once, then sweeps every threshold against the recorded scores.
- `scan()` takes an optional `source` (`user`/`document`/`tool_result`/`model_output`),
  so content from an agent's documents, tool results or the model's own output can be
  policed more strictly than direct user input. `ScannerConfig.source_policies` and the
  `default_source_policies()` helper set per-source thresholds and rule-category weight
  boosts; a bare `ScannerConfig()` has none, so existing callers are unaffected.
  `/v1/scan` and `/v1/scan/batch` accept a `source` field (default `"user"`); responses
  echo it back.
- Seven new `indirect_injection`/`tool_abuse` rules for agent and RAG threats: documents
  that condition instructions on being read by an AI, instructions planted in
  metadata/alt text, résumé/document ranking manipulation, the `[//]: # (...)`
  markdown-comment hiding trick, tool-call exfiltration to a personal/untrusted
  destination, privilege-escalation phrasing, and chaining a second tool call to skip
  confirmation. `eval/cases/agent_rag.jsonl` (via `eval/run.py --agent-rag`) covers
  them: 100% recall, 0% false positives on its 23 cases.
- `OutputGuard`: checks for model output, not input — secret patterns (AWS keys,
  private key headers, bearer/Slack tokens), URL/markdown-image domain allowlisting
  (unlisted domains flag, an exfiltration-shaped markdown image blocks), and
  `CanaryRegistry` for catching a verbatim system-prompt leak via a per-session token.
  Pure standard library, no new dependencies. Library-only — no new HTTP endpoint.
- `ToolGuard`: a stateless guard for the tool calls an agent is about to execute —
  `check_call(name, args, untrusted_content_seen=...)` returns `allow`/`needs_approval`/
  `block`. An allowlist of `ToolPolicy`s, each with argument-matching `ArgumentRule`s and
  an `always_needs_approval` flag; unknown/disallowed tools block by default. Passing
  `untrusted_content_seen=True` escalates at least to `needs_approval`, and escalation
  never relaxes a stricter decision. Independent of `scanner.py` — a caller wires it to
  `PromptScanner` in their own agent loop.
- `wrap_untrusted()`/`datamark_instructions()`: wrap untrusted content in a randomly
  tagged delimiter block and explain the convention to the model in the system prompt.
  Defense-in-depth, not a detection guarantee; wrapping a known attack string doesn't
  change `scan()`'s verdict on it.
- `PolicyConfig`: composes `ScannerConfig`, `OutputGuardConfig` and `ToolGuardConfig`
  into one object, with a `.json` file loader (`PolicyConfig.from_file`). TOML is not
  supported yet — not blocked by a dependency concern now that the floor is 3.11
  (`tomllib` is stdlib there), just not built.

### Added — service
- Multiple/rotating API keys: `PROMPTSHIELD_API_KEY` accepts a comma-separated list.
- Per-request scan timeout (`PROMPTSHIELD_REQUEST_TIMEOUT_S`, default 10s), returning
  504. Bounds response time only — a CPU-bound scan already running in a thread isn't
  killed.
- A concurrency limit (`PROMPTSHIELD_MAX_CONCURRENCY`, default 8), returning 429 once
  exceeded, to protect the slow ML path from pile-ups. Rate limiting (as opposed to this
  concurrency limit) still belongs at a reverse proxy, not in-app.
- `GET /ready`, separate from `/health`: runs a real scan and returns 503 if it fails,
  catching a model that loaded at startup but can no longer serve inference.
- `GET /metrics` in Prometheus format, present only if the new `promptshield[metrics]`
  extra (`prometheus_client`) is installed; 404 otherwise. Tracks scan verdicts by
  verdict/source, detector errors, and scan latency.
- Structured JSON request logging (`promptshield.api` logger): one line per scan with
  verdict/score/source/timing, never the scanned text or a finding's matched snippet.
  Only `flag`/`block` verdicts log by default; `PROMPTSHIELD_MONITOR_MODE=1` logs every
  verdict, for auditing real traffic before trusting the service to block anything.

### Added — release engineering
- Evaluation harness in `eval/` with a recorded baseline and a CI regression check.
- `.github/workflows/publish.yml`: publishes to PyPI via trusted publishing (OIDC, no
  stored token) on a GitHub Release; a `workflow_dispatch` dry-run publishes to
  TestPyPI instead. Generates a CycloneDX SBOM for the built package and the default
  Docker image (not the `ml` image — build that one's SBOM locally if needed).
  **Needs one-time manual setup** on PyPI's project settings before it can run.
- `requirements-dev.lock.txt`: pinned, individually Linux/cp311-cp313-wheel-verified
  versions for the `dev` extra, each also checked against the OSV vulnerability
  database; CI installs from this instead of `pyproject.toml`'s open ranges, and runs
  `pip-audit` against it. `numpy`/`onnxruntime` are pinned slightly below latest to
  keep wheel coverage across the full CI matrix. `filelock` needing a security fix that
  only ships for Python 3.11+ is the reason this release's Python floor moved from 3.10
  to 3.11 — see `MIGRATING.md`.
- CI matrix expanded to Python 3.11, 3.12, 3.13.
- `THREAT_MODEL.md` and `DEPLOYMENT.md`: what this protects against and doesn't, and how
  to run the service safely.
- Versioning policy documented in `CONTRIBUTING.md`; every breaking change above is
  also listed, consolidated, in the new `MIGRATING.md`.

This closes M1 (evaluation harness) through M4 (service and release hardening) —
source-aware thresholds, the new agent/RAG rules, the output and tool-call guards, the
datamarking helper, `PolicyConfig`, and the service/release hardening above. ML
detection still falls short of this project's own targets and stays experimental; see
the README's Roadmap for current numbers and what `1.0.0` is reserved for.
