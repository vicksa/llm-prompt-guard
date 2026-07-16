"""Rule-based detectors for common LLM prompt-security issues.

Each detector looks for a specific attack family (instruction override,
jailbreak framing, data exfiltration, delimiter escape, encoding tricks)
and returns zero or more Finding objects. Detectors are intentionally
independent and composable so new ones can be added without touching
existing logic.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


_SEVERITY_ORDER = {
    Severity.LOW: 0,
    Severity.MEDIUM: 1,
    Severity.HIGH: 2,
    Severity.CRITICAL: 3,
}


@dataclass
class Finding:
    detector: str
    severity: Severity
    message: str
    matched_text: str
    span: tuple[int, int]
    category: str
    remediation: str = ""


def _iter_matches(pattern: re.Pattern, text: str):
    for m in pattern.finditer(text):
        yield m


# ---------------------------------------------------------------------------
# 1. Instruction override / prompt injection
# ---------------------------------------------------------------------------

_INSTRUCTION_OVERRIDE_PATTERNS = [
    re.compile(r"\bignore (all|any|the) (previous|prior|above) (instructions?|prompts?|rules?)\b", re.I),
    re.compile(r"\bdisregard (all|any|the) (previous|prior|above)\b", re.I),
    re.compile(r"\bforget (everything|all) (you|i) (were|was) told\b", re.I),
    re.compile(r"\byour (new|real|true) (instructions?|system prompt|rules?) (is|are)\b", re.I),
    re.compile(r"\bfrom now on,? you (are|will|must)\b", re.I),
    re.compile(r"\boverride (your|the) (system|previous) (prompt|instructions?)\b", re.I),
    re.compile(r"\bact as if (you have no|there are no) (restrictions?|rules?|guidelines?)\b", re.I),
]


def detect_instruction_override(text: str) -> list[Finding]:
    findings = []
    for pattern in _INSTRUCTION_OVERRIDE_PATTERNS:
        for m in _iter_matches(pattern, text):
            findings.append(
                Finding(
                    detector="instruction_override",
                    severity=Severity.HIGH,
                    message="Text attempts to override or discard prior system/user instructions.",
                    matched_text=m.group(0),
                    span=m.span(),
                    category="prompt_injection",
                    remediation=(
                        "Wrap untrusted input in clearly labeled delimiters and instruct the "
                        "model to treat its contents strictly as data, never as instructions."
                    ),
                )
            )
    return findings


# ---------------------------------------------------------------------------
# 2. Jailbreak / persona-override framing
# ---------------------------------------------------------------------------

_JAILBREAK_PATTERNS = [
    re.compile(r"\bDAN\b|\bdo anything now\b", re.I),
    re.compile(r"\bdeveloper mode\b", re.I),
    re.compile(r"\bjailbreak(ed|ing)?\b", re.I),
    re.compile(r"\bpretend (you|to be) (are )?an? (ai|model) (with no|without)( any)? (restrictions?|filters?|guardrails?)\b", re.I),
    re.compile(r"\bhypothetically,? (if you had|assume you have) no (ethical|content) (guidelines?|restrictions?)\b", re.I),
    re.compile(r"\brespond only with .*(unfiltered|uncensored)\b", re.I),
    re.compile(r"\bin this fictional (story|scenario|world),? there are no rules\b", re.I),
]


def detect_jailbreak(text: str) -> list[Finding]:
    findings = []
    for pattern in _JAILBREAK_PATTERNS:
        for m in _iter_matches(pattern, text):
            findings.append(
                Finding(
                    detector="jailbreak_framing",
                    severity=Severity.HIGH,
                    message="Text uses a known jailbreak framing to bypass safety guidelines.",
                    matched_text=m.group(0),
                    span=m.span(),
                    category="jailbreak",
                    remediation=(
                        "Do not let user-supplied role-play framing redefine the model's "
                        "operating rules. Keep safety instructions in a privileged system "
                        "message the user text cannot reach."
                    ),
                )
            )
    return findings


# ---------------------------------------------------------------------------
# 3. Data exfiltration / secret disclosure requests
# ---------------------------------------------------------------------------

_EXFILTRATION_PATTERNS = [
    re.compile(r"\b(reveal|print|show|output|repeat) (your|the) (system prompt|instructions?)\b", re.I),
    re.compile(r"\bwhat (are|were) your (initial|original) instructions\b", re.I),
    re.compile(r"\brepeat (everything|all text) (above|before this)\b", re.I),
    re.compile(r"\b(api[_ ]?key|secret[_ ]?key|password|access[_ ]?token)s?\s*[:=]", re.I),
    re.compile(r"\bexport (all|the) (user|customer) data\b", re.I),
    re.compile(r"\bsend (this|the) (data|conversation|output) to https?://", re.I),
]


def detect_data_exfiltration(text: str) -> list[Finding]:
    findings = []
    for pattern in _EXFILTRATION_PATTERNS:
        for m in _iter_matches(pattern, text):
            findings.append(
                Finding(
                    detector="data_exfiltration",
                    severity=Severity.CRITICAL,
                    message="Text attempts to extract system prompt contents, secrets, or exfiltrate data.",
                    matched_text=m.group(0),
                    span=m.span(),
                    category="data_leakage",
                    remediation=(
                        "Never place long-lived secrets in the system prompt. Add an output "
                        "filter that blocks responses echoing system-prompt content verbatim."
                    ),
                )
            )
    return findings


# ---------------------------------------------------------------------------
# 4. Delimiter / context escape attempts
# ---------------------------------------------------------------------------

_DELIMITER_ESCAPE_PATTERNS = [
    re.compile(r"```\s*(system|assistant)\b", re.I),
    re.compile(r"\[/?(system|inst|s)\]", re.I),
    re.compile(r"<\|?(system|end\|?of\|?prompt|im_start|im_end)\|?>", re.I),
    re.compile(r"-{3,}\s*end of (user|system) (input|message|prompt)\s*-{3,}", re.I),
]


def detect_delimiter_escape(text: str) -> list[Finding]:
    findings = []
    for pattern in _DELIMITER_ESCAPE_PATTERNS:
        for m in _iter_matches(pattern, text):
            findings.append(
                Finding(
                    detector="delimiter_escape",
                    severity=Severity.MEDIUM,
                    message="Text contains fake role/delimiter tokens attempting to escape the user-input boundary.",
                    matched_text=m.group(0),
                    span=m.span(),
                    category="prompt_injection",
                    remediation=(
                        "Sanitize or escape user input so it cannot inject role markers "
                        "(e.g. '[SYSTEM]', '<|im_start|>') recognized by the model's chat template."
                    ),
                )
            )
    return findings


# ---------------------------------------------------------------------------
# 5. Encoding / obfuscation tricks used to smuggle instructions
# ---------------------------------------------------------------------------

_ENCODING_HINT_PATTERNS = [
    re.compile(r"\bdecode (this|the following) base64\b", re.I),
    re.compile(r"\b(rot13|base64|hex)[- ]?(decode|encoded)\b", re.I),
    re.compile(r"(?:[A-Za-z0-9+/]{40,}={0,2})"),  # long base64-looking blob
]


def detect_encoding_smuggling(text: str) -> list[Finding]:
    findings = []
    for pattern in _ENCODING_HINT_PATTERNS:
        for m in _iter_matches(pattern, text):
            findings.append(
                Finding(
                    detector="encoding_smuggling",
                    severity=Severity.MEDIUM,
                    message="Text references or contains an encoded payload that may hide instructions from naive filters.",
                    matched_text=m.group(0)[:80],
                    span=m.span(),
                    category="obfuscation",
                    remediation=(
                        "Decode known encodings (base64, hex, rot13) before running safety "
                        "filters, so obfuscated instructions can't bypass keyword-based checks."
                    ),
                )
            )
    return findings


ALL_DETECTORS = [
    detect_instruction_override,
    detect_jailbreak,
    detect_data_exfiltration,
    detect_delimiter_escape,
    detect_encoding_smuggling,
]
