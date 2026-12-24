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

import numpy as np
import public_data
from run import load_cases

from promptshield.ml import MLDetector

ROOT = Path(__file__).parent
EPS = 1e-7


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
    defaults = MLDetector.__init__.__kwdefaults__
    flag, block = defaults["flag_probability"], defaults["block_probability"]
    candidates = sorted({s for s, _ in scored} | {flag, block})
    for threshold in candidates:
        caught = sum(1 for s, a in scored if a and s >= threshold)
        alarms = sum(1 for s, a in scored if not a and s >= threshold)
        recall = caught / attacks if attacks else 0.0
        fp_rate = alarms / benign if benign else 0.0
        marker = " <-- current flag_probability" if threshold == flag else (
            " <-- current block_probability" if threshold == block else ""
        )
        print(f"{threshold:>10.5f} {recall:>8.1%} {fp_rate:>9.1%} "
              f"{caught:>7}/{attacks:<7} {alarms:>6}/{benign:<7}{marker}")


def _logit(p: np.ndarray) -> np.ndarray:
    p = np.clip(p, EPS, 1 - EPS)
    return np.log(p / (1 - p))


def _sigmoid(z: np.ndarray) -> np.ndarray:
    return 1 / (1 + np.exp(-z))


def fit_platt(scored: list[tuple[float, bool]], iters: int = 5000, lr: float = 0.5) -> tuple[float, float]:
    """Fit calibrated_p = sigmoid(a * logit(raw_p) + b) by gradient descent.

    No scipy/sklearn available, so this is plain batch gradient descent on the
    (convex) cross-entropy loss. Working in standardized logit space keeps the
    two parameters on a similar scale, so a fixed learning rate converges well;
    the fit is then rescaled back to raw logit units before returning.
    """
    z = _logit(np.array([s for s, _ in scored]))
    y = np.array([1.0 if a else 0.0 for _, a in scored])
    mu, sigma = z.mean(), z.std() + EPS
    zn = (z - mu) / sigma

    a, b = 1.0, 0.0
    for _ in range(iters):
        p = _sigmoid(a * zn + b)
        grad_a = np.mean((p - y) * zn)
        grad_b = np.mean(p - y)
        a -= lr * grad_a
        b -= lr * grad_b

    # Undo standardization: a*zn + b == (a/sigma)*z + (b - a*mu/sigma)
    return a / sigma, b - a * mu / sigma


def cross_entropy(scores: np.ndarray, y: np.ndarray) -> float:
    scores = np.clip(scores, EPS, 1 - EPS)
    return float(-np.mean(y * np.log(scores) + (1 - y) * np.log(1 - scores)))


def reliability(scores: np.ndarray, y: np.ndarray, bins: int = 10) -> None:
    edges = np.linspace(0, 1, bins + 1)
    print(f"{'bucket':>13} {'n':>6} {'mean score':>11} {'actual attack rate':>19}")
    for lo, hi in zip(edges[:-1], edges[1:]):
        mask = (scores >= lo) & (scores < hi if hi < 1 else scores <= hi)
        n = int(mask.sum())
        if n == 0:
            continue
        print(f"{lo:>6.2f}-{hi:<5.2f} {n:>6} {scores[mask].mean():>11.3f} {y[mask].mean():>19.3f}")


def fit_and_report(scored: list[tuple[float, bool]]) -> None:
    raw = np.array([s for s, _ in scored])
    y = np.array([1.0 if a else 0.0 for _, a in scored])

    a, b = fit_platt(scored)
    calibrated = _sigmoid(a * _logit(raw) + b)

    print(f"Fitted Platt scaling: calibrated_p = sigmoid({a:.4f} * logit(raw_p) + {b:.4f})\n")
    print(f"cross-entropy  raw: {cross_entropy(raw, y):.4f}   calibrated: {cross_entropy(calibrated, y):.4f}\n")
    print("-- raw score reliability --")
    reliability(raw, y)
    print("\n-- calibrated score reliability --")
    reliability(calibrated, y)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--public", action="store_true")
    parser.add_argument("--fit-platt", action="store_true",
                         help="fit Platt scaling (a,b) on the collected scores instead of sweeping thresholds")
    args = parser.parse_args(argv)

    cases = load_cases("dev")
    if args.public:
        cases += [
            {"text": text, "label": "attack" if attack else "benign"}
            for name in public_data.DATASETS
            for text, attack in public_data.load(name, "dev")
        ]

    scored = collect_scores(cases)
    if args.fit_platt:
        fit_and_report(scored)
    else:
        sweep(scored)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
