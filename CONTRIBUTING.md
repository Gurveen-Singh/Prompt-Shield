# Contributing to promptshield

Thanks for taking the time to contribute. promptshield aims to stay small —
keep that in mind when proposing changes.

## Dev setup

```bash
git clone https://github.com/Gurveen-Singh/Prompt-Shield.git
cd Prompt-Shield
pip install -e ".[dev]"
pytest -q
```

## Adding or changing a detection rule

Rules live in [`src/promptshield/rules.py`](src/promptshield/rules.py). For any new or
changed rule:

1. Add the rule (weighted regex + category) in `rules.py`.
2. Add **both** of these to `tests/test_scanner.py`:
   - an **attack** example that should trigger the rule, and
   - a **benign** example that looks similar but must not trigger it.
3. Run `pytest -q` — a new rule must not break any existing benign test. A rule that
   flags ordinary text is worse than no rule at all.

If you're proposing a new detection *category*, a change to the scoring/noisy-OR logic,
or a change to the default thresholds, please open an issue first to discuss before
writing the PR — these affect every user's false-positive/false-negative balance.

## Code style

This project uses [ruff](https://docs.astral.sh/ruff/) for linting and formatting.

```bash
pip install -e ".[lint]"
ruff check .
```

CI runs `ruff check` on every PR. `ruff format` is not enforced — the existing
regex-heavy rule tables are hand-formatted for readability, so use your judgment
before auto-formatting a file.

## Submitting a change

1. Fork the repo and create a branch off `main`.
2. Keep PRs focused — one logical change per PR is much easier to review.
3. Make sure `pytest -q` and `ruff check .` both pass locally.
4. If your change is user-facing (new rule, new option, new endpoint), update the README.
5. Open the PR against `main` and fill in the PR template. Link an existing issue if
   there is one.

## Reporting bugs and requesting features

Use the GitHub issue templates. If you've found a **security vulnerability** (e.g. a
bypass that lets a known attack pattern slip through undetected, or an issue in the API
service itself), please follow [SECURITY.md](SECURITY.md) instead of opening a public
issue.

## Versioning

promptshield follows [Semantic Versioning](https://semver.org) once it reaches `1.0.0`.
Before that, a `0.x.0` bump may still carry breaking changes — each one is called out in
`CHANGELOG.md` and listed, consolidated, in [MIGRATING.md](MIGRATING.md).

`1.0.0` is reserved for when ML detection meets the recall/false-positive/latency targets
in the README's Roadmap — not just when the service-hardening work is done. See that
section for the current numbers against those targets.

## Code of Conduct

This project follows the [Code of Conduct](CODE_OF_CONDUCT.md). By participating, you're
expected to uphold it.

## Measuring detection quality

CI runs `python eval/run.py --check`, which fails if the cases in `eval/cases/dev.jsonl`
are detected worse than recorded in `eval/baseline.json`.

```bash
python eval/run.py                       # offline dev cases, lists every miss
pip install -e ".[eval]"
python eval/public_data.py               # download the pinned public datasets once
python eval/run.py --public              # include them
python eval/run.py --public --ml         # include the ML model (slow on CPU)
python eval/run.py --split heldout --public   # totals only
python eval/run.py --public --update-baseline # record an intended change
```

Do not tune rules against the held-out split. The cases in `eval/cases/` were written by
the project itself, so treat the public dataset results as the more independent measure.

| Public dataset | Licence |
|---|---|
| [deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections) | Apache-2.0 |
| [jackhhao/jailbreak-classification](https://huggingface.co/datasets/jackhhao/jailbreak-classification) | Apache-2.0 |
| [Lakera/gandalf_ignore_instructions](https://huggingface.co/datasets/Lakera/gandalf_ignore_instructions) | MIT |
| [leolee99/NotInject](https://huggingface.co/datasets/leolee99/NotInject) | MIT |
