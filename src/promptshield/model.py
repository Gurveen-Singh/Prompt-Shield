"""Pinned default model: location, checksums and download.

Download:  python -m promptshield.model [--dir PATH]
"""
from __future__ import annotations

import argparse
import hashlib
import os
import urllib.request
from pathlib import Path

REPO = "protectai/deberta-v3-base-prompt-injection-v2"  # Apache-2.0, English only
REVISION = "90c9989b1a342275dd0d1a95aad283c04e075671"
FILES = {
    "config.json": "3093743035223c46b1497a72e939e56fa0a50afbd7bafbf7eb8aad060b8d23f8",
    "tokenizer.json": "752fe5f0d5678ad563e1bd2ecc1ddf7a3ba7e2024d0ac1dba1a72975e26dff2f",
    "model.onnx": "f0ea7f239f765aedbde7c9e163a7cb38a79c5b8853d3f76db5152172047b228c",
}


class ModelNotAvailable(RuntimeError):
    pass


def default_dir() -> Path:
    configured = os.environ.get("PROMPTSHIELD_MODEL_DIR")
    if configured:
        return Path(configured)
    return Path.home() / ".cache" / "promptshield" / REVISION[:12]


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def check(directory: Path, verify: bool = True) -> None:
    """Raise ``ModelNotAvailable`` unless every file is present (and matches its checksum)."""
    for name, expected in FILES.items():
        path = directory / name
        if not path.is_file():
            raise ModelNotAvailable(
                f"model file {path} is missing. Run `python -m promptshield.model`, "
                "or set PROMPTSHIELD_RULES_ONLY=1 to run without ML detection."
            )
        if verify and _sha256(path) != expected:
            raise ModelNotAvailable(f"checksum mismatch for {path}; delete it and download again")


def download(directory: Path | None = None) -> Path:
    directory = directory or default_dir()
    directory.mkdir(parents=True, exist_ok=True)
    for name, expected in FILES.items():
        target = directory / name
        if target.is_file() and _sha256(target) == expected:
            continue
        print(f"downloading {name} ...", flush=True)
        partial = target.with_suffix(target.suffix + ".part")
        url = f"https://huggingface.co/{REPO}/resolve/{REVISION}/onnx/{name}"
        with urllib.request.urlopen(url, timeout=60) as response, partial.open("wb") as handle:
            for block in iter(lambda: response.read(1 << 20), b""):
                handle.write(block)
        if _sha256(partial) != expected:
            partial.unlink()
            raise ModelNotAvailable(f"checksum mismatch while downloading {name}")
        partial.replace(target)
    return directory


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dir", type=Path)
    print(f"model ready in {download(parser.parse_args().dir)}")
