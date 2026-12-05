"""promptshield: lightweight, layered prompt-injection scanner."""
from .scanner import (
    Detector,
    Finding,
    InputTooLarge,
    PromptScanner,
    ScannerConfig,
    ScanResult,
    Source,
    SourcePolicy,
    Verdict,
    default_source_policies,
)

__all__ = [
    "Detector",
    "Finding",
    "InputTooLarge",
    "PromptScanner",
    "ScanResult",
    "ScannerConfig",
    "Source",
    "SourcePolicy",
    "Verdict",
    "default_source_policies",
]
__version__ = "0.2.0"
