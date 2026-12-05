"""Pinned default model: download, checksum and 8-bit quantization.

Set up:  python -m promptshield.model [--dir PATH]      (needs the ``ml`` extra)

The source files are verified against pinned checksums, then the model is quantized on this
machine. The quantized file's checksum is recorded next to it to detect later corruption.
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
MODEL_FILE = "model.int8.onnx"


class ModelNotAvailable(RuntimeError):
    pass


def default_dir() -> Path:
    configured = os.environ.get("PROMPTSHIELD_MODEL_DIR")
    if configured:
        return Path(configured)
    return Path.home() / ".cache" / "promptshield" / f"{REVISION[:12]}-int8"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _record(directory: Path) -> Path:
    return directory / f"{MODEL_FILE}.sha256"


def check(directory: Path, verify: bool = True) -> None:
    """Raise ``ModelNotAvailable`` unless every file is present (and matches its checksum)."""
    needed = ["config.json", "tokenizer.json", MODEL_FILE]
    if verify:
        needed.append(_record(directory).name)
    for name in needed:
        if not (directory / name).is_file():
            raise ModelNotAvailable(
                f"model file {directory / name} is missing. Run `python -m promptshield.model`, "
                "or unset PROMPTSHIELD_ML to run without ML detection."
            )
    if not verify:
        return
    expected = {name: FILES[name] for name in ("config.json", "tokenizer.json")}
    expected[MODEL_FILE] = _record(directory).read_text(encoding="utf-8").strip()
    for name, checksum in expected.items():
        if _sha256(directory / name) != checksum:
            raise ModelNotAvailable(
                f"checksum mismatch for {directory / name}; delete it and run setup again"
            )


def _fetch(directory: Path, name: str) -> Path:
    target, expected = directory / name, FILES[name]
    if target.is_file() and _sha256(target) == expected:
        return target
    print(f"downloading {name} ...", flush=True)
    partial = target.with_name(name + ".part")
    url = f"https://huggingface.co/{REPO}/resolve/{REVISION}/onnx/{name}"
    with urllib.request.urlopen(url, timeout=60) as response, partial.open("wb") as handle:
        for block in iter(lambda: response.read(1 << 20), b""):
            handle.write(block)
    if _sha256(partial) != expected:
        partial.unlink()
        raise ModelNotAvailable(f"checksum mismatch while downloading {name}")
    partial.replace(target)
    return target


def _quantize(source: Path, target: Path) -> None:
    from onnxruntime.quantization import QuantType, quantize_dynamic

    quantize_dynamic(
        source, target, weight_type=QuantType.QInt8, per_channel=True, reduce_range=True
    )


def download(directory: Path | None = None) -> Path:
    directory = directory or default_dir()
    directory.mkdir(parents=True, exist_ok=True)
    try:
        check(directory)
        return directory
    except ModelNotAvailable:
        pass
    for name in ("config.json", "tokenizer.json"):
        _fetch(directory, name)
    source = _fetch(directory, "model.onnx")
    print("quantizing to 8-bit ...", flush=True)
    partial = directory / ("partial-" + MODEL_FILE)
    _quantize(source, partial)
    partial.replace(directory / MODEL_FILE)
    _record(directory).write_text(_sha256(directory / MODEL_FILE) + "\n", encoding="utf-8")
    source.unlink()  # about 740 MB that is no longer needed
    return directory


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dir", type=Path)
    print(f"model ready in {download(parser.parse_args().dir)}")
