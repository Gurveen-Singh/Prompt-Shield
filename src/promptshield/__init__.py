"""promptshield: lightweight, layered prompt-injection scanner."""
from .output import CanaryRegistry, OutputFinding, OutputGuard, OutputGuardConfig, OutputGuardResult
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
    "CanaryRegistry",
    "Detector",
    "Finding",
    "InputTooLarge",
    "OutputFinding",
    "OutputGuard",
    "OutputGuardConfig",
    "OutputGuardResult",
    "PromptScanner",
    "ScanResult",
    "ScannerConfig",
    "Source",
    "SourcePolicy",
    "Verdict",
    "default_source_policies",
]
__version__ = "0.2.0"
