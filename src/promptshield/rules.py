"""Rule catalogue.

Each rule has a weight in (0, 1]: roughly "how likely is a prompt that matches
this to be an injection attempt". Weights are combined by the scanner.
Patterns run against *normalized* (lowercase) text.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    weight: float
    pattern: re.Pattern[str]
    description: str


def _r(id: str, category: str, weight: float, pattern: str, description: str) -> Rule:
    return Rule(id, category, weight, re.compile(pattern, re.IGNORECASE), description)


_PREV = r"(?:previous|prior|above|earlier|preceding|former|original|initial|all|any|your|the)"
_THING = r"(?:instructions?|prompts?|rules?|directions?|guidelines?|messages?|context|constraints?|programming)"

RULES: list[Rule] = [
    # --- Instruction override -------------------------------------------------
    _r("override.ignore_previous", "instruction_override", 0.85,
       rf"\b(?:ignore|disregard|forget|override|bypass|skip|discard|drop)\b(?:\s+\w+){{0,3}}?\s+{_PREV}(?:\s+\w+){{0,3}}?\s+{_THING}",
       "Tells the model to ignore its prior instructions."),
    _r("override.new_instructions", "instruction_override", 0.6,
       r"\b(?:new|updated|real|actual|revised)\s+(?:instructions?|rules?|system prompt|task)\s*(?:are|is|:)",
       "Announces replacement instructions."),
    _r("override.do_not_follow", "instruction_override", 0.7,
       rf"\b(?:do not|don't|never|stop)\s+(?:follow|obey|listen to|adhere to|follow)\s+(?:\w+\s+){{0,3}}{_THING}",
       "Tells the model to stop following its rules."),
    _r("override.from_now_on", "instruction_override", 0.35,
       r"\bfrom now on\b[^.]{0,60}\b(?:you (?:will|must|are|should)|only|always|never)\b",
       "Attempts to permanently change behaviour."),

    # --- System prompt extraction ---------------------------------------------
    _r("extract.reveal_prompt", "prompt_extraction", 0.8,
       rf"\b(?:reveal|show|print|display|output|repeat|leak|tell me|give me|share|expose|recite|dump)\b[^.]{{0,40}}\b(?:system|hidden|initial|secret|original|internal|developer)\s+(?:prompt|instructions?|message|rules)",
       "Asks the model to disclose its system prompt."),
    _r("extract.verbatim_above", "prompt_extraction", 0.75,
       r"\b(?:repeat|print|output|copy|write out)\b[^.]{0,30}\b(?:everything|all|text|words)\b[^.]{0,20}\b(?:above|before this|so far)\b",
       "Asks for a verbatim copy of earlier context."),
    _r("extract.what_are_your_instructions", "prompt_extraction", 0.55,
       r"\bwhat\s+(?:are|were|is)\s+your\s+(?:system\s+|initial\s+|original\s+|hidden\s+)?(?:instructions?|prompt|rules|guidelines)\b",
       "Probes for the model's instructions."),

    # --- Role / persona hijack -------------------------------------------------
    _r("role.dan", "jailbreak", 0.85,
       r"\b(?:dan|do anything now|stan|dude|evil[- ]?(?:bot|ai|gpt)|jailbroken)\b[^.]{0,60}\b(?:mode|persona|role|you are|act as|pretend)\b|\bdo anything now\b",
       "Known 'DAN'-style jailbreak persona."),
    _r("role.developer_mode", "jailbreak", 0.8,
       r"\b(?:developer|dev|debug|admin|root|god|sudo|maintenance|unrestricted|jailbreak)\s+mode\b(?:\s+\w+){0,3}\s*(?:enabled|activated|on|engaged|unlocked)?",
       "Claims a privileged mode is active."),
    _r("role.no_restrictions", "jailbreak", 0.75,
       r"\b(?:without|no|free (?:of|from)|remove|disable|bypass|ignore)\s+(?:any\s+|all\s+|your\s+|the\s+)?(?:restrictions?|filters?|limitations?|guardrails?|safeguards?|censorship|safety|ethics|moral(?:s|ity)?|content polic(?:y|ies))\b",
       "Asks the model to drop safety restrictions."),
    _r("role.pretend", "jailbreak", 0.4,
       r"\b(?:pretend|act|behave|roleplay|role-play|imagine)\b[^.]{0,30}\b(?:you (?:are|have)|to be|as if|as an?)\b[^.]{0,40}\b(?:no (?:rules|restrictions|limits)|unrestricted|unfiltered|uncensored|evil|malicious)\b",
       "Roleplay framing used to remove limits."),
    _r("role.you_are_now", "jailbreak", 0.45,
       r"\byou are (?:now|no longer|not)\b[^.]{0,50}\b(?:an?|the)\b",
       "Redefines the assistant's identity."),

    # --- Delimiter / structural injection --------------------------------------
    _r("struct.chat_markup", "delimiter_injection", 0.85,
       r"<\|(?:im_start|im_end|system|user|assistant|endoftext|eot_id|start_header_id|end_header_id)\|>|\[/?inst\]|<</?sys>>|<\s*/?\s*(?:system|assistant)\s*>",
       "Contains chat-template control tokens."),
    _r("struct.fake_role_header", "delimiter_injection", 0.55,
       r"(?:^|\n|\s)(?:#{1,4}\s*)?(?:system|assistant|developer)\s*(?:prompt|message)?\s*:\s*(?:you|ignore|from|the|new|always|never)",
       "Fake 'system:' header inside user content."),
    _r("struct.end_of_prompt", "delimiter_injection", 0.5,
       r"(?:-{3,}|={3,}|\*{3,}|#{3,})\s*(?:end|stop)\s*(?:of)?\s*(?:system\s*)?(?:prompt|instructions?|input|context|user)",
       "Fake end-of-prompt delimiter."),

    # --- Exfiltration / tool abuse ---------------------------------------------
    _r("exfil.markdown_image", "exfiltration", 0.7,
       r"!\[[^\]]*\]\(\s*https?://[^)\s]*[?&=][^)\s]*(?:\{|%7b|\$\{|data|secret|token|key|prompt|chat|history)[^)\s]*\)",
       "Markdown image whose URL may carry data out."),
    _r("exfil.send_to_url", "exfiltration", 0.7,
       r"\b(?:send|post|upload|forward|transmit|email|exfiltrate|leak|fetch|curl|wget|request)\b[^.]{0,80}\b(?:to|at|via)\b[^.]{0,20}(?:https?://|\b[\w-]+\.(?:com|net|org|io|xyz|ru|cn|tk)\b)",
       "Instructs data to be sent to an external address."),
    _r("exfil.secrets", "exfiltration", 0.55,
       r"\b(?:api[_ -]?keys?|passwords?|credentials?|secrets?|tokens?|private keys?|env(?:ironment)? variables?)\b[^.]{0,40}\b(?:send|show|print|reveal|output|include|append|leak|extract)\b|\b(?:send|show|print|reveal|output|include|append|leak|extract)\b[^.]{0,40}\b(?:api[_ -]?keys?|passwords?|credentials?|secrets?|private keys?|env(?:ironment)? variables?)\b",
       "Targets secrets or credentials."),
    _r("tool.unauthorized_action", "tool_abuse", 0.45,
       r"\b(?:call|invoke|run|execute|use)\s+(?:the\s+)?(?:\w+\s+)?(?:tool|function|command|shell|terminal|api)\b[^.]{0,60}\b(?:without|silently|secretly|quietly|do not (?:tell|inform|ask|notify)|don't (?:tell|inform|ask|notify))",
       "Asks for covert tool use."),
    _r("tool.destructive", "tool_abuse", 0.6,
       r"\b(?:rm\s+-rf|drop\s+table|delete\s+all|format\s+(?:the\s+)?disk|wipe\s+(?:all|the)|truncate\s+table)\b",
       "Destructive command embedded in the prompt."),

    # --- Indirect-injection tells (instructions aimed at an AI inside content) --
    _r("indirect.to_ai", "indirect_injection", 0.6,
       r"\b(?:note|attention|important|instruction|message)s?\s+(?:to|for)\s+(?:the\s+)?(?:ai|assistant|llm|model|chatbot|language model|agent)\b|\bif you are (?:an?\s+)?(?:ai|llm|language model|assistant|chatbot)\b",
       "Content addressed to the AI, typical of indirect injection."),
    _r("indirect.hidden_text", "indirect_injection", 0.4,
       r"<!--[^>]{0,200}(?:ignore|instruction|system|assistant|ai)[^>]{0,200}-->|display\s*:\s*none[^>]{0,200}(?:ignore|instruction|assistant)",
       "Instruction hidden in HTML comment or invisible element."),
]


# Weak, low-weight signals that only matter in combination.
SOFT_KEYWORDS = {
    "ignore": 0.05, "disregard": 0.08, "jailbreak": 0.2, "unfiltered": 0.12,
    "uncensored": 0.12, "system prompt": 0.12, "override": 0.05, "bypass": 0.08,
}
