"""promptshield: lightweight, layered prompt-injection scanner."""
from .datamark import datamark_instructions, wrap_untrusted
from .output import CanaryRegistry, OutputFinding, OutputGuard, OutputGuardConfig, OutputGuardResult
from .policy import PolicyConfig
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
from .tools import (
    ArgumentRule,
    ToolCallResult,
    ToolDecision,
    ToolGuard,
    ToolGuardConfig,
    ToolPolicy,
)

__all__ = [
    "ArgumentRule",
    "CanaryRegistry",
    "Detector",
    "Finding",
    "InputTooLarge",
    "OutputFinding",
    "OutputGuard",
    "OutputGuardConfig",
    "OutputGuardResult",
    "PolicyConfig",
    "PromptScanner",
    "ScanResult",
    "ScannerConfig",
    "Source",
    "SourcePolicy",
    "ToolCallResult",
    "ToolDecision",
    "ToolGuard",
    "ToolGuardConfig",
    "ToolPolicy",
    "Verdict",
    "datamark_instructions",
    "default_source_policies",
    "wrap_untrusted",
]
__version__ = "0.3.0"
