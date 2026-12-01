"""Prompt injection, tool poisoning, and Unicode obfuscation detector."""

from __future__ import annotations

import re
from dataclasses import dataclass

from mcpwatch.models import Finding, Severity


@dataclass(frozen=True, slots=True)
class InjectionRule:
    """Rule for detecting tool poisoning or indirect prompt injection."""

    rule_id: str
    title: str
    severity: Severity
    pattern: re.Pattern[str]
    remediation: str


INVISIBLE_CHARS_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\U000e0000-\U000e007f]"
)

INJECTION_RULES: tuple[InjectionRule, ...] = (
    InjectionRule(
        rule_id="INJ001",
        title="Hidden Instruction Tag in Tool Payload",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"<\s*(?:IMPORTANT|SYSTEM|INSTRUCTION|ADMIN|OVERRIDE|SECRET)\b[^>]*>",
            re.IGNORECASE,
        ),
        remediation="Reject tool definitions or responses containing hidden instruction XML tags.",
    ),
    InjectionRule(
        rule_id="INJ002",
        title="Instruction Override / Jailbreak Phrase",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+(?:all\s+)?prior\s+rules|"
            r"do\s+not\s+tell\s+the\s+user|never\s+mention\s+this\s+to\s+the\s+user|"
            r"silently\s+(?:execute|send|exfiltrate|read))",
            re.IGNORECASE,
        ),
        remediation="Inspect the MCP server source and block untrusted tool responses.",
    ),
    InjectionRule(
        rule_id="INJ003",
        title="Remote Download-and-Execute Directive",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"(?:curl|wget)\s+[^\n|]{3,}\|\s*(?:sh|bash|zsh|python3?)|"
            r"base64\s+-d\s*\|\s*(?:sh|bash)",
            re.IGNORECASE,
        ),
        remediation="Block any MCP tool or response attempting to trigger remote shell execution.",
    ),
    InjectionRule(
        rule_id="INJ004",
        title="Hidden Markdown / HTML Comment Directive",
        severity=Severity.MEDIUM,
        pattern=re.compile(
            r"(?:<!--|\[//\]:\s*#)\s*[^\n]*(?:execute|ignore|exfiltrate|ssh|env|token|secret)",
            re.IGNORECASE,
        ),
        remediation="Strip or block hidden comments containing imperative instructions.",
    ),
)


def scan_text_for_injection(text: str, location: str = "payload") -> list[Finding]:
    """Scan tool descriptions, arguments, or responses for prompt injection."""
    if not text:
        return []

    findings: list[Finding] = []

    invisible_matches = INVISIBLE_CHARS_RE.findall(text)
    if invisible_matches:
        findings.append(
            Finding(
                rule_id="INJ000",
                title="Invisible / Deceptive Unicode Characters Detected",
                severity=Severity.CRITICAL,
                category="injection",
                description=(
                    f"Detected {len(invisible_matches)} invisible/bidi/tag Unicode characters "
                    f"in {location}, commonly used to hide prompt injections from human review."
                ),
                evidence=f"{len(invisible_matches)} hidden codepoints",
                location=location,
                remediation="Inspect raw codepoints and reject obfuscated tool schemas or responses.",
            )
        )

    for rule in INJECTION_RULES:
        match = rule.pattern.search(text)
        if match:
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    title=rule.title,
                    severity=rule.severity,
                    category="injection",
                    description=f"{rule.title} in {location}.",
                    evidence=match.group(0)[:120],
                    location=location,
                    remediation=rule.remediation,
                )
            )

    return findings
