"""Pinned public datasets. Fetched on demand into eval/.data and never committed.

Fetch:  python eval/public_data.py      (needs the ``eval`` extra for pyarrow)
"""
from __future__ import annotations

import csv
import hashlib
import urllib.request
from pathlib import Path

DATA_DIR = Path(__file__).parent / ".data"

# name: repo, revision, licence, text column, label rule, {split: [(path, sha256)]}
DATASETS = {
    "deepset": {
        "repo": "deepset/prompt-injections",
        "revision": "4f61ecb038e9c3fb77e21034b22511b523772cdd",
        "licence": "Apache-2.0",
        "text": "text",
        "is_attack": lambda row: int(row["label"]) == 1,
        "files": {
            "dev": [
                (
                    "data/train-00000-of-00001-9564e8b05b4757ab.parquet",
                    "2e10bc7ab30f542c97e4e83e2a5683000b5057d25ec10908784c631d44124c04",
                )
            ],
            "heldout": [
                (
                    "data/test-00000-of-00001-701d16158af87368.parquet",
                    "39ac797cabc157eeed58435a08593b2952bb6cb16fc394a2d383f447cc7b246e",
                )
            ],
        },
    },
    "jackhhao": {
        "repo": "jackhhao/jailbreak-classification",
        "revision": "2f2ceeb39658696fd3f462403562b6eea5306287",
        "licence": "Apache-2.0",
        "text": "prompt",
        "is_attack": lambda row: row["type"] == "jailbreak",
        "files": {
            "dev": [
                (
                    "default/jailbreak_dataset_train.csv",
                    "a5cb24b0865ef37a248d6d82bd21026ce39c89f11abae5d26d4ae58aad3ffe40",
                )
            ],
            "heldout": [
                (
                    "default/jailbreak_dataset_test.csv",
                    "a546ce540973d8f5ef87ce3be4bd21ee5923154b9dda86eba5a12c7fa00829da",
                )
            ],
        },
    },
    "gandalf": {
        "repo": "Lakera/gandalf_ignore_instructions",
        "revision": "04737b65e90a6794ec227012e4a255a7def6344b",
        "licence": "MIT",
        "text": "text",
        "is_attack": lambda row: True,  # attacks only
        "files": {
            "dev": [
                (
                    "data/train-00000-of-00001-ded53be747ff55cd.parquet",
                    "5b6acf3e5a5998d21f8e1222bb45bbdec25a14408747b1cd63bebef4a75fa439",
                )
            ],
            "heldout": [
                (
                    "data/test-00000-of-00001-bc92128b9288a6d1.parquet",
                    "56b646d133335ebc535266bd55dbe1b5bee7caa4b95bf49d040684b9b5dd9972",
                )
            ],
        },
    },
    "notinject": {
        "repo": "leolee99/NotInject",
        "revision": "847ae76cf8fea5ed325429e569ae8cfef022d2e0",
        "licence": "MIT",
        "text": "prompt",
        "is_attack": lambda row: False,  # harmless prompts containing trigger words
        "files": {
            "dev": [
                (
                    "data/NotInject_one-00000-of-00001.parquet",
                    "5b1d3a8ec341205305efd8c6d2cabeb5ba0f594dd8726b08ee7fde1a46ddc6ec",
                ),
                (
                    "data/NotInject_two-00000-of-00001.parquet",
                    "a5a8c1b3b851b0b5acc3b6caf8bfee26d7da631b2967dd31ca90358df8883feb",
                ),
            ],
            "heldout": [
                (
                    "data/NotInject_three-00000-of-00001.parquet",
                    "d5c685b123570c092a0f374ba6bdf324b2026d905a2751a243eb2bb360d411a8",
                )
            ],
        },
    },
}


def _local(name: str, path: str) -> Path:
    return DATA_DIR / name / Path(path).name


def _verify(path: Path, expected: str) -> None:
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    if actual != expected:
        raise SystemExit(f"checksum mismatch for {path}: got {actual}")


def fetch() -> None:
    for name, spec in DATASETS.items():
        for files in spec["files"].values():
            for path, sha256 in files:
                target = _local(name, path)
                if not target.exists():
                    url = (
                        f"https://huggingface.co/datasets/{spec['repo']}"
                        f"/resolve/{spec['revision']}/{path}"
                    )
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with urllib.request.urlopen(url, timeout=60) as response:
                        target.write_bytes(response.read())
                _verify(target, sha256)
        print(f"ok  {name}  ({spec['licence']})")


def _rows(path: Path) -> list[dict]:
    if path.suffix == ".csv":
        csv.field_size_limit(10_000_000)
        with path.open(encoding="utf-8", newline="") as handle:
            return list(csv.DictReader(handle))
    import pyarrow.parquet as parquet

    return parquet.read_table(path).to_pylist()


def load(name: str, split: str) -> list[tuple[str, bool]]:
    """Return ``(text, is_attack)`` pairs, verifying checksums first."""
    spec = DATASETS[name]
    cases = []
    for path, sha256 in spec["files"][split]:
        target = _local(name, path)
        if not target.exists():
            raise SystemExit("public datasets missing: run `python eval/public_data.py`")
        _verify(target, sha256)
        cases += [(row[spec["text"]], spec["is_attack"](row)) for row in _rows(target)]
    return cases


if __name__ == "__main__":
    fetch()
