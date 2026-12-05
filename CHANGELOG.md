# Changelog

## 0.2.0 (unreleased)

### Security
- The whole input is scanned in overlapping windows. Input over the hard limit is blocked by default.
- Text hidden in Unicode tag characters is decoded and reported.
- Removed the 5-blob base64 cap; added URL-safe base64 and hex decoding.
- The API rejects oversized texts (422) and request bodies (413).

### Changed
- **Breaking:** requires Python 3.10+, `numpy`, `onnxruntime`, `tokenizers` and a model download.
- **Breaking:** custom detectors receive case-preserved text, and their scores are combined by
  maximum instead of noisy-OR.
- **Breaking:** `ScannerConfig.scan_base64` is now `scan_encoded`.
- **Breaking:** `ScannerConfig.max_chars` is now a hard limit (default 200,000, was 20,000).
- Custom detectors are called once each for input, hidden text and decoded payloads.
- Tightened rules that flagged ordinary questions. Some loosely worded attacks that matched
  before may no longer match.

### Added
- Local ML classifier, on by default; rules-only mode via `PROMPTSHIELD_RULES_ONLY=1`.
- Detector failures block by default (`detector_error_verdict`); responses add `detector_error`.
- Evaluation harness in `eval/` with a recorded baseline and a CI regression check.
