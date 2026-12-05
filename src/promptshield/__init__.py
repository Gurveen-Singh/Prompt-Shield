"""promptshield: lightweight, layered prompt-injection scanner."""
from .scanner import (
    Detector,
    Finding,
    PromptScanner,
    ScannerConfig,
    ScanResult,
    Verdict,
)

__all__ = ["Detector", "Finding", "PromptScanner", "ScanResult", "ScannerConfig", "Verdict"]
__version__ = "0.1.0"
