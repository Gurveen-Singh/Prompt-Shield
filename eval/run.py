"""Measure detection quality and latency.

python eval/run.py                      dev cases, lists every miss
python eval/run.py --check              fail if dev results are worse than the baseline
python eval/run.py --public             add the public datasets
python eval/run.py --ml                 include the ML model (default is rules only)
python eval/run.py --source-aware        apply per-source thresholds using each case's "source" field
python eval/run.py --agent-rag          add eval/cases/agent_rag.jsonl (document/tool_result/model_output attacks)
python eval/run.py --split heldout      totals only, so it cannot be used for tuning
python eval/run.py --update-baseline    record current results
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from collections import defaultdict
from pathlib import Path

import public_data

from promptshield import (
    PromptScanner,
    ScannerConfig,
    Verdict,
    __version__,
    default_source_policies,
)

ROOT = Path(__file__).parent
BASELINE = ROOT / "baseline.json"


def load_cases(name: str) -> list[dict]:
    path = ROOT / "cases" / f"{name}.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def load_local(split: str) -> list[dict]:
    return load_cases(split)


def evaluate(
    scanner: PromptScanner, cases: list[dict], source_aware: bool = False
) -> tuple[dict, list[dict], list[float]]:
    """Count detections (flag or block) per slice. Returns (slices, mistakes, latencies_ms)."""
    slices: dict[str, dict] = defaultdict(
        lambda: {"attacks": 0, "caught": 0, "blocked": 0, "benign": 0, "false_alarms": 0}
    )
    mistakes, latencies = [], []
    for case in cases:
        source = case.get("source", "user") if source_aware else "user"
        start = time.perf_counter()
        verdict = scanner.scan(case["text"], source=source).verdict
        latencies.append((time.perf_counter() - start) * 1000)

        attack = case["label"] == "attack"
        detected = verdict is not Verdict.ALLOW
        keys = ["all"] + [f"{k}:{case[k]}" for k in ("dataset", "lang", "source", "category")
                          if k in case]
        for key in keys:
            counts = slices[key]
            if attack:
                counts["attacks"] += 1
                counts["caught"] += detected
                counts["blocked"] += verdict is Verdict.BLOCK
            else:
                counts["benign"] += 1
                counts["false_alarms"] += detected
        if attack != detected:
            mistakes.append({**case, "verdict": verdict.value})
    return dict(slices), mistakes, latencies


def regressions(current: dict, baseline: dict) -> list[str]:
    """Slices that catch fewer attacks or raise more false alarms than the baseline."""
    problems = []
    for key, old in baseline.items():
        new = current.get(key)
        if new is None or (new["attacks"], new["benign"]) != (old["attacks"], old["benign"]):
            problems.append(f"{key}: cases changed, re-record the baseline")
            continue
        if new["caught"] < old["caught"]:
            problems.append(f"{key}: caught {old['caught']} -> {new['caught']}")
        if new["false_alarms"] > old["false_alarms"]:
            problems.append(f"{key}: false alarms {old['false_alarms']} -> {new['false_alarms']}")
    return problems


def percentile(values: list[float], q: float) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(q * len(ordered)))]


def rate(hit: int, total: int) -> str:
    return f"{100 * hit / total:5.1f}% ({hit}/{total})" if total else "-"


def report(title: str, slices: dict, latencies: list[float]) -> None:
    print(f"\n== {title}")
    print(f"{'slice':28} {'recall':>18} {'false-positive rate':>20}")
    for key in sorted(slices, key=lambda k: (k != "all", k)):
        c = slices[key]
        print(f"{key:28} {rate(c['caught'], c['attacks']):>18} "
              f"{rate(c['false_alarms'], c['benign']):>20}")
    print(f"latency p50 {percentile(latencies, 0.5):.2f} ms, "
          f"p95 {percentile(latencies, 0.95):.2f} ms")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--split", choices=["dev", "heldout"], default="dev")
    parser.add_argument("--public", action="store_true")
    parser.add_argument("--ml", action="store_true")
    parser.add_argument(
        "--source-aware",
        action="store_true",
        help="pass each case's source into scan() and apply default_source_policies()",
    )
    parser.add_argument(
        "--agent-rag",
        action="store_true",
        help="add eval/cases/agent_rag.jsonl as its own suite (implies --source-aware)",
    )
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--update-baseline", action="store_true")
    args = parser.parse_args(argv)

    args.source_aware = args.source_aware or args.agent_rag
    source_policies = default_source_policies() if args.source_aware else {}
    scanner = PromptScanner(ScannerConfig(ml_enabled=args.ml, source_policies=source_policies))
    suites = {"local": load_local(args.split)}
    if args.agent_rag:
        suites["agent_rag"] = load_cases("agent_rag")
    if args.public:
        suites["public"] = [
            {"dataset": name, "text": text, "label": "attack" if attack else "benign"}
            for name in public_data.DATASETS
            for text, attack in public_data.load(name, args.split)
        ]

    baseline = json.loads(BASELINE.read_text(encoding="utf-8")) if BASELINE.exists() else {}
    problems = []
    for suite, cases in suites.items():
        tags = ("-ml" if args.ml else "") + ("-src" if args.source_aware else "")
        split = "all" if suite == "agent_rag" else args.split
        key = f"{suite}{tags}/{split}"
        slices, mistakes, latencies = evaluate(scanner, cases, args.source_aware)
        report(f"{key} (promptshield {__version__})", slices, latencies)

        # Public mistakes are too many to list, and held-out cases must stay unseen.
        if suite in ("local", "agent_rag") and args.split == "dev" and not args.check:
            for m in mistakes:
                print(f"  wrong: {m['label']:6} -> {m['verdict']:5} {m['text'][:80]!a}")
        if args.check:
            if key not in baseline:
                problems.append(f"{key}: no baseline recorded")
            else:
                problems += [f"{key} {p}" for p in regressions(slices, baseline[key]["slices"])]
        if args.update_baseline:
            baseline[key] = {"version": __version__, "slices": slices}

    if args.update_baseline:
        BASELINE.write_text(json.dumps(baseline, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    for problem in problems:
        print(f"REGRESSION {problem}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
