# Migration guide

Breaking changes only, consolidated from `CHANGELOG.md`. If you're upgrading across
several versions at once, read every section in between — each one assumes the
previous version's behavior as its starting point.

## 0.1.0 → 0.2.0

- **Python 3.9 is no longer supported.** Requires Python 3.10+.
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

## 0.2.0 → 0.3.0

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
