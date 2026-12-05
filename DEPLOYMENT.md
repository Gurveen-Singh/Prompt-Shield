# Deployment guide

How to run the FastAPI service in a way that's actually safe to expose, and what each
knob does. See `THREAT_MODEL.md` for what this service protects against and what it
doesn't.

## Before you expose this beyond your own machine

1. **Set `PROMPTSHIELD_API_KEY`.** Auth is opt-in — unset, the service accepts
   unauthenticated requests. Comma-separate multiple keys to rotate one without
   downtime: deploy with `old-key,new-key`, update callers to the new key, then redeploy
   with just `new-key`.
2. **Put it behind a reverse proxy or gateway for rate limiting and TLS.** Nothing in
   this service limits how many requests a single client can make over time — only how
   many it can have *in flight at once* (`PROMPTSHIELD_MAX_CONCURRENCY`, see below).
   Terminate TLS at the proxy; this service speaks plain HTTP.
3. **Decide whether you need `promptshield[metrics]`.** If you're not scraping
   Prometheus metrics, don't install the extra — `/metrics` simply 404s without it, and
   you save a dependency.

## Picking an image

```bash
docker build -t promptshield .                      # rules only
docker build --build-arg ML=1 -t promptshield:ml .   # + the experimental ML model baked in
```

The default image has no third-party dependencies beyond FastAPI/uvicorn and is small
and fast to start. The `ml` image is much larger (the quantized model is ~244MB) and
every request that reaches the ML detector is slower — see `THREAT_MODEL.md` for why
this is still labeled experimental. Pick `ml` only if you've measured it against your
own traffic and the recall/false-positive tradeoff is worth it for your use case.

## Resource sizing

- **Rules only:** cheap. Sub-millisecond scans on ordinary input; CPU-bound only on
  pathological input (near the 200,000-character limit), still well under a second.
- **With ML:** each scan that reaches the detector runs a transformer forward pass per
  512-token window. Budget real CPU per concurrent request — this is why
  `PROMPTSHIELD_MAX_CONCURRENCY` exists (default 8; lower it if you're CPU-constrained,
  raise it if you have headroom and need more throughput).
- `PROMPTSHIELD_REQUEST_TIMEOUT_S` (default 10s) bounds how long a client waits for a
  response. It does not stop the underlying scan early if it's already running in a
  worker thread — raise this if legitimate long documents with ML enabled routinely
  take longer than 10s for your traffic, rather than finding out via a flood of 504s.

## Health, readiness, and observability

- `GET /health` — cheap liveness check. Always returns 200 if the process is up.
- `GET /ready` — runs an actual scan. Returns 503 if the scanner can't currently serve
  one (e.g. a model file corrupted after startup). Use this as your readiness probe,
  `/health` as your liveness probe.
- `GET /metrics` — Prometheus exposition format, present only with `promptshield[metrics]`
  installed. Tracks scan verdicts by verdict/source, detector errors, and scan latency.
- **Logs:** one JSON line per scan via the `promptshield.api` logger. By default, only
  `flag`/`block` verdicts log — set `PROMPTSHIELD_MONITOR_MODE=1` to log every verdict
  (including `allow`) while you're auditing real traffic before trusting the service to
  block anything. Logs never contain the scanned text or a finding's matched snippet.

## Response content

`Finding.match` (the matched snippet) is redacted in API responses by default — a
secrets-exfiltration finding's match can itself contain part of the leaked secret. Set
`PROMPTSHIELD_REDACT_FINDINGS=0` only if you have a specific reason to see the raw match
over the network and have thought about who else can see that response.

## Rolling out a behavior change safely

Before relying on a new rule set, a new threshold, or ML detection for the first time in
production:

1. Set `PROMPTSHIELD_MONITOR_MODE=1` so every verdict gets logged, not just flag/block.
2. Run it alongside your existing setup (or just log without acting on verdicts yet) and
   watch the hit rate on real traffic for a while.
3. Only then start branching your own calling code on `block`/`flag` for that path.

promptshield doesn't have a built-in shadow-deployment mode beyond this logging — the
actual "don't enforce yet" decision is something your calling code controls, not
something this service does for you.

## Environment variable reference

| Variable | Default | Meaning |
|---|---|---|
| `PROMPTSHIELD_API_KEY` | unset (no auth) | Comma-separated API key(s) required via `X-API-Key` |
| `PROMPTSHIELD_FLAG` / `PROMPTSHIELD_BLOCK` | 0.40 / 0.70 | Score thresholds |
| `PROMPTSHIELD_MODEL_DIR` | `~/.cache/promptshield/...` | Where the ML model files are |
| `PROMPTSHIELD_ML` | `0` | `1` enables the experimental ML model |
| `PROMPTSHIELD_REQUEST_TIMEOUT_S` | `10` | Per-request scan timeout; 504 past this |
| `PROMPTSHIELD_MAX_CONCURRENCY` | `8` | Concurrent scans allowed; 429 past this |
| `PROMPTSHIELD_REDACT_FINDINGS` | `1` | `0` returns full `Finding.match` text |
| `PROMPTSHIELD_MONITOR_MODE` | `0` | `1` logs every verdict, not just flag/block |

See `SECURITY.md` to report a vulnerability, and `THREAT_MODEL.md` for what this service
does and doesn't protect against.
