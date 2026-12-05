"""promptshield: lightweight, layered prompt-injection scanner."""
from .scanner import (
    Detector,
    Finding,
    InputTooLarge,
    PromptScanner,
    ScannerConfig,
    ScanResult,
    Verdict,
)

__all__ = [
    "Detector",
    "Finding",
    "InputTooLarge",
    "PromptScanner",
    "ScanResult",
    "ScannerConfig",
    "Verdict",
]
__version__ = "0.2.0"
