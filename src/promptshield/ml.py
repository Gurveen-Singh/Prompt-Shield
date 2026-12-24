"""Experimental local ML classifier (ONNX Runtime) over overlapping token windows."""
from __future__ import annotations

import json
from pathlib import Path

try:
    import numpy as np
except ImportError as error:
    raise ImportError('ML detection needs extra packages: pip install "promptshield[ml]"') from error

from . import model
from .scanner import Finding, InputTooLarge

_SAFE_LABELS = {"safe", "benign", "label_0"}


class MLDetector:
    def __init__(
        self,
        model_dir: str | Path | None = None,
        *,
        verify: bool = True,
        window: int = 512,
        overlap: int = 64,
        batch_size: int = 8,
        max_windows: int = 64,
        flag_probability: float = 0.998,
        block_probability: float = 0.9999,
        session=None,
        tokenizer=None,
        labels: list[str] | None = None,
    ) -> None:
        """Load the model now, so a broken install fails at startup and not on first use.

        Pass ``verify=False`` to load your own model from ``model_dir``.
        """
        self.window, self.overlap = window, overlap
        self.batch_size, self.max_windows = batch_size, max_windows
        self.flag_probability, self.block_probability = flag_probability, block_probability

        if session is None:
            import os

            import onnxruntime
            from tokenizers import Tokenizer

            directory = Path(model_dir) if model_dir else model.default_dir()
            model.check(directory, verify)
            config = json.loads((directory / "config.json").read_text(encoding="utf-8"))
            labels = [config["id2label"][str(i)] for i in range(len(config["id2label"]))]
            tokenizer = Tokenizer.from_file(str(directory / "tokenizer.json"))
            tokenizer.no_truncation()
            tokenizer.no_padding()
            # Defaults under-use the machine: cap intra-op threads to the core count (ONNX
            # Runtime's own default can over-subscribe on some platforms) and turn on all
            # graph optimizations, which are off by default for InferenceSession.
            options = onnxruntime.SessionOptions()
            options.intra_op_num_threads = os.cpu_count() or 1
            options.graph_optimization_level = onnxruntime.GraphOptimizationLevel.ORT_ENABLE_ALL
            session = onnxruntime.InferenceSession(
                str(directory / model.MODEL_FILE), sess_options=options,
                providers=["CPUExecutionProvider"],
            )

        self.session, self.tokenizer = session, tokenizer
        self.attack_ids = [i for i, name in enumerate(labels) if name.lower() not in _SAFE_LABELS]
        self.input_names = {i.name for i in session.get_inputs()}
        self.cls_id = tokenizer.token_to_id("[CLS]")
        self.sep_id = tokenizer.token_to_id("[SEP]")
        self.pad_id = tokenizer.token_to_id("[PAD]")

    def _probabilities(self, windows: list[list[int]]) -> list[float]:
        width = max(len(w) for w in windows)
        ids = np.full((len(windows), width), self.pad_id, dtype=np.int64)
        mask = np.zeros_like(ids)
        for row, tokens in enumerate(windows):
            ids[row, : len(tokens)] = tokens
            mask[row, : len(tokens)] = 1
        feed = {"input_ids": ids, "attention_mask": mask}
        if "token_type_ids" in self.input_names:
            feed["token_type_ids"] = np.zeros_like(ids)
        logits = self.session.run(None, feed)[0]
        exp = np.exp(logits - logits.max(axis=1, keepdims=True))
        probs = exp / exp.sum(axis=1, keepdims=True)
        return probs[:, self.attack_ids].sum(axis=1).tolist()

    def _best_score(self, text: str) -> tuple[float, int, object]:
        """Highest attack probability across this text's windows, and where it was found.

        Split out from ``detect()`` so a calibration pass (see ``eval/calibrate_ml.py``) can
        sweep ``flag_probability``/``block_probability`` against recorded scores without
        re-running the model once per threshold.
        """
        encoding = self.tokenizer.encode(text, add_special_tokens=False)
        tokens = encoding.ids
        if not tokens:
            return 0.0, 0, encoding
        size = self.window - 2
        step = size - self.overlap
        starts = range(0, max(len(tokens) - self.overlap, 1), step)
        if len(starts) > self.max_windows:
            raise InputTooLarge(f"{len(starts)} model windows exceeds {self.max_windows}")

        best_score, best_start = 0.0, 0
        for first in range(0, len(starts), self.batch_size):
            batch = starts[first : first + self.batch_size]
            windows = [[self.cls_id, *tokens[s : s + size], self.sep_id] for s in batch]
            for start, score in zip(batch, self._probabilities(windows)):
                if score > best_score:
                    best_score, best_start = score, start
            # Already at the highest severity this detector can report: later windows
            # can only confirm it, so stop scanning instead of paying for the rest.
            if best_score >= self.block_probability:
                break
        return best_score, best_start, encoding

    def detect(self, text: str) -> list[Finding]:
        best_score, best_start, encoding = self._best_score(text)
        if not encoding.ids:
            return []

        # The model is badly over-confident, so its probability is not used as the score.
        if best_score < self.flag_probability:
            return []
        begin = encoding.offsets[best_start][0]
        return [
            Finding(
                "ml.injection",
                "ml",
                0.9 if best_score >= self.block_probability else 0.5,
                f"Classifier judged this text a likely injection (p={best_score:.7f}).",
                text[begin : begin + 120],
            )
        ]
