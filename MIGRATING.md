# Migration guide

Breaking changes only, consolidated from `CHANGELOG.md`. Nothing has ever been tagged
or published before 0.2.0 — "0.1.0" only ever existed as an initial commit message, not
a release — so this is a single list of everything that changed since that commit, for
anyone who installed directly from an old git ref rather than a real release.

## Breaking changes in 0.2.0 (first release)

- **Requires Python 3.11+.** Dropped first 3.9, then 3.10, over the course of this
  release. The 3.10→3.11 move specifically isn't a stylistic bump: `filelock` (pulled
  in by the `ml` extra's `huggingface_hub` dependency) has 17 known advisories —
  local-user lock-file tampering, low severity but real — all fixed only in
  `filelock>=4.2.1`, and that release dropped Python 3.10 support entirely. There is no
  version of `filelock` that both supports 3.10 and has the fix, so the floor moved
  instead of shipping a known-vulnerable pin.
- **`ScannerConfig.scan_base64` is renamed to `scan_encoded`** (it now also controls hex
  decoding, not just base64).
- **`ScannerConfig.max_chars` is now a hard limit, not a soft truncation point.** Default
  changed from 20,000 to 200,000. Input past this limit is blocked by default
  (`oversize_verdict`), not silently scanned-and-truncated as `allow`.
- **Custom `Detector`s now receive case-preserved, de-obfuscated text**, not the
  lowercased/normalized text rules match against. If your detector assumed lowercase
  input, it will see different text than before.
- **Detector and rule scores no longer combine the same way.** Rule findings still
  combine via noisy-OR; a detector's score is taken as `max(rule_score, detector_score)`
  instead of being folded into the same noisy-OR. A detector returning a high score no
  longer compounds with rule findings to push the total above either alone.
- **A detector that raises now blocks by default** (`detector_error_verdict`), and
  `ScanResult`/the API response gained a `detector_error` field. A detector that used to
  fail silently (if you were catching its exceptions yourself) now affects the verdict
  unless you set `detector_error_verdict=Verdict.ALLOW` explicitly.
- **`Finding.match` is redacted by default in API responses** (`/v1/scan`,
  `/v1/scan/batch`) — each finding's matched snippet becomes `"[redacted, N chars]"`.
  If you were reading `match` from API responses (e.g. to show *why* something was
  flagged), set `PROMPTSHIELD_REDACT_FINDINGS=0` to get the old behavior back, or switch
  to calling `scan()` directly as a library, which is unaffected and always returns the
  full match.
- **New operational defaults that can reject requests under load or on slow input**,
  though not a change to any response schema: `PROMPTSHIELD_REQUEST_TIMEOUT_S` (default
  10s, returns 504 past it) and `PROMPTSHIELD_MAX_CONCURRENCY` (default 8, returns 429
  past it). If you have legitimately slow scans (very long documents with ML detection
  enabled) or expect bursts above 8 concurrent requests, raise these explicitly rather
  than discovering the defaults in production.
