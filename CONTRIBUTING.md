# Contributing to promptshield

Thanks for taking the time to contribute. promptshield is small and dependency-free by
design — keep that in mind when proposing changes.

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

## Code of Conduct

This project follows the [Code of Conduct](CODE_OF_CONDUCT.md). By participating, you're
expected to uphold it.
