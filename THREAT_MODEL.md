# Threat model

What promptshield protects against, what it explicitly doesn't, and the assumptions it
makes. Read this before deciding how much to trust it in a given deployment.

## What it is

A layered scanner that estimates whether a piece of text is a prompt-injection or
jailbreak attempt, and (optionally) a set of guards for things specific to agents and
RAG: untrusted documents and tool results, the model's own output, and the tool calls an
agent is about to execute.

**It is defense-in-depth, not a guarantee.** No scanner — rule-based, ML-based, or
otherwise — catches every prompt injection. Treat a `block`/`flag` verdict as a strong
signal, not proof, and treat an `allow` verdict as "nothing matched," not "this input is
safe."

## Trust boundary

- **Input side:** text passed to `scan()` is assumed untrusted by default when you tag
  it with a non-`user` `Source` (`document`, `tool_result`, `model_output`). Text tagged
  `Source.USER` (the default) is scanned too, but at lower sensitivity, since direct user
  input is the normal, expected shape of a conversation.
- **Output side:** `OutputGuard` assumes the model's own output can carry secrets,
  exfiltration attempts, or a leaked system prompt — it checks text *produced* by the
  model, not received by it.
- **Tool-call side:** `ToolGuard` assumes a tool call requested by the model, after
  untrusted content has entered context, is more suspect than one requested cleanly.
  It does not itself know whether untrusted content was seen — the caller tells it.
- **promptshield trusts its caller.** It does not authenticate who is calling `scan()`,
  enforce that you've actually passed the right `source`, or verify that you act on its
  verdict. All of that is your application's responsibility.

## What it detects (and how well)

- **Known injection phrasing in English**, via ~30 weighted regex rules across seven
  categories (`instruction_override`, `prompt_extraction`, `jailbreak`,
  `delimiter_injection`, `exfiltration`, `tool_abuse`, `indirect_injection`) plus common
  obfuscation (encoding, look-alike characters, leetspeak, split letters, hidden Unicode
  tag characters).
- **Rules-only recall on held-out public data: 45.4%**, with **0% false positives** on
  428 benign samples (measured on 0.2.0; see `eval/baseline.json` for current numbers —
  these drift as rules change, so trust that file over this document if they disagree).
  Rules are tuned to be stingy with false positives at the cost of missing paraphrased
  or non-English attacks.
- **Optional ML detection** (opt-in, `PROMPTSHIELD_ML=1`) catches more — including most
  paraphrases — at a real false-positive cost and with much higher latency on long
  input. It does **not** currently meet this project's own stated targets (90% recall at
  ≤2% false positives, p95 latency ≤150ms). Treat it as experimental, not as closing the
  gap rules leave open. See the README's Roadmap for the current numbers and the
  targets it's measured against.
- **Secrets, leaked system prompts, and untrusted output destinations** via
  `OutputGuard` — a fixed list of secret-shaped regexes (AWS keys, private key headers,
  bearer/Slack tokens — not an exhaustive list), a domain allowlist for URLs/markdown
  images, and exact-match canary tokens. These are pattern/exact matches, not semantic
  detection: a secret in an unrecognized shape, or a system-prompt leak that's
  paraphrased rather than verbatim, won't be caught.

## What it explicitly does not do

- **Does not understand meaning.** Every detection path (regex rules, the ML
  classifier, secret patterns) is pattern-matching, not comprehension. A sufficiently
  novel or well-obfuscated attack can get through any of them.
- **Does not stop a model from being influenced by content it reads**, even unflagged
  content — it reduces the odds, it doesn't eliminate them. Pair it with
  least-privilege tool access and human confirmation for sensitive actions; this is
  stated in the README's first paragraph for a reason.
- **Does not sandbox or execute anything.** `ToolGuard` returns a decision
  (`allow`/`needs_approval`/`block`); it does not call, block, or otherwise touch the
  actual tool. You have to act on its decision yourself.
- **Does not persist state across processes.** `CanaryRegistry` is in-memory only. A
  restart loses every issued canary; a multi-process deployment needs its own shared
  store if you want canaries to work across processes (not provided).
- **Does not authenticate or authorize anything** beyond the API's own optional,
  opt-in `PROMPTSHIELD_API_KEY` check. There is no per-tenant policy, no user-level
  permission model.
- **Does not scan images, audio, or non-text file contents.** Only text that is actually
  passed to `scan()` is scanned. If your pipeline extracts text from a PDF or image
  before this point, that extraction step is outside promptshield's view entirely.
- **Does not rate-limit.** The API's concurrency limit (`PROMPTSHIELD_MAX_CONCURRENCY`)
  protects against request pile-ups, not against a client making many requests over
  time — that belongs at a reverse proxy or gateway (see `DEPLOYMENT.md`).
- **Is not a substitute for output encoding/escaping.** It can flag an exfiltration
  attempt; it does not sanitize, encode, or otherwise neutralize anything itself.

## Assumptions this threat model depends on

- You are scanning *before* content reaches the model (input side) and *before* output
  reaches a user or a tool call executes (output side) — scanning after the fact
  doesn't prevent anything.
- You are tagging content with an honest `Source` — passing `document`/`tool_result`
  content as `Source.USER` loses the stricter handling those sources get.
- You are actually branching on the verdict your calling code receives. promptshield
  computing `block` does nothing on its own.
- Your deployment protects `PROMPTSHIELD_API_KEY` and any canary tokens the same way it
  would protect any other secret.

See `DEPLOYMENT.md` for how to run the service consistent with these assumptions, and
`SECURITY.md` for how to report a vulnerability or a reliable bypass.
