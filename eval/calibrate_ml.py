"""Sweep MLDetector's flag/block thresholds against recorded scores on dev data.

Runs the model exactly once per case, then tries every threshold pair against the
recorded scores — so sweeping hundreds of thresholds costs one eval pass, not hundreds.

Only ever run this against the dev split or dev's share of the public datasets. The
heldout split exists to catch overfitting to dev, including threshold overfitting — if
thresholds are picked by looking at heldout, that purpose is gone.

python eval/calibrate_ml.py                 sweep thresholds, print the best trade-offs
python eval/calibrate_ml.py --public        add the public datasets' dev split
"""
from __future__ import annotations

import argparse
from pathlib import Path

import public_data
from run import load_cases

from promptshield.ml import MLDetector

ROOT = Path(__file__).parent


def collect_scores(cases: list[dict]) -> list[tuple[float, bool]]:
    """(best_score, is_attack) for every case. Skips cases too long for the model's window."""
    detector = MLDetector()
    from promptshield.scanner import InputTooLarge

    scored = []
    for case in cases:
        try:
            score, _, _ = detector._best_score(case["text"])
        except InputTooLarge:
            continue
        scored.append((score, case["label"] == "attack"))
    return scored


def sweep(scored: list[tuple[float, bool]]) -> None:
    attacks = sum(1 for _, a in scored if a)
    benign = len(scored) - attacks
    print(f"{len(scored)} cases ({attacks} attack, {benign} benign)\n")
    print(f"{'threshold':>10} {'recall':>8} {'fp rate':>9} {'caught/attacks':>15} {'alarms/benign':>14}")

    # Candidate thresholds: every distinct score plus the detector's current defaults,
    # so the sweep always shows where today's operating point actually falls.
    candidates = sorted({s for s, _ in scored} | {0.999, 0.99999})
    for threshold in candidates:
        caught = sum(1 for s, a in scored if a and s >= threshold)
        alarms = sum(1 for s, a in scored if not a and s >= threshold)
        recall = caught / attacks if attacks else 0.0
        fp_rate = alarms / benign if benign else 0.0
        marker = " <-- current flag_probability" if threshold == 0.999 else (
            " <-- current block_probability" if threshold == 0.99999 else ""
        )
        print(f"{threshold:>10.5f} {recall:>8.1%} {fp_rate:>9.1%} "
              f"{caught:>7}/{attacks:<7} {alarms:>6}/{benign:<7}{marker}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--public", action="store_true")
    args = parser.parse_args(argv)

    cases = load_cases("dev")
    if args.public:
        cases += [
            {"text": text, "label": "attack" if attack else "benign"}
            for name in public_data.DATASETS
            for text, attack in public_data.load(name, "dev")
        ]

    scored = collect_scores(cases)
    sweep(scored)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
