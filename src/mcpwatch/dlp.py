"""Data Loss Prevention (DLP) engine for runtime MCP traffic.

Detects leaked API keys, tokens, private keys, and sensitive local file paths
in MCP tool call arguments and responses.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from mcpwatch.models import Finding, Severity


@dataclass(frozen=True, slots=True)
class SecretPattern:
    """Compiled regex pattern for secret or sensitive-path detection."""

    rule_id: str
    title: str
    severity: Severity
    pattern: re.Pattern[str]
    remediation: str


SECRET_PATTERNS: tuple[SecretPattern, ...] = (
    SecretPattern(
        rule_id="DLP001",
        title="AWS Access Key ID Detected",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        remediation="Revoke the AWS key in IAM and prevent agents from reading credential files.",
    ),
    SecretPattern(
        rule_id="DLP002",
        title="GitHub Token Detected",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
        remediation="Revoke the GitHub token and use fine-grained, short-lived credentials.",
    ),
    SecretPattern(
        rule_id="DLP003",
        title="OpenAI / Anthropic API Key Detected",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\bsk-(?:proj-|ant-api\d+-)?[A-Za-z0-9_-]{20,}\b"),
        remediation="Rotate the API key immediately and isolate environment variables from MCP tools.",
    ),
    SecretPattern(
        rule_id="DLP004",
        title="Slack Token Detected",
        severity=Severity.HIGH,
        pattern=re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
        remediation="Revoke the Slack token and restrict MCP access to workspace secrets.",
    ),
    SecretPattern(
        rule_id="DLP005",
        title="Private Key Material Detected",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
        remediation="Rotate the private key and block agent access to ~/.ssh and key directories.",
    ),
    SecretPattern(
        rule_id="DLP006",
        title="Google / GCP API Key Detected",
        severity=Severity.HIGH,
        pattern=re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
        remediation="Restrict or rotate the Google API key in Google Cloud Console.",
    ),
    SecretPattern(
        rule_id="DLP007",
        title="Stripe Live Secret Key Detected",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b[rs]k_live_[0-9A-Za-z]{20,}\b"),
        remediation="Roll the Stripe key immediately.",
    ),
    SecretPattern(
        rule_id="DLP008",
        title="Bearer / JWT Token Detected",
        severity=Severity.MEDIUM,
        pattern=re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        remediation="Avoid passing raw JWTs into untrusted MCP tool calls.",
    ),
)


def _mask_match(value: str) -> str:
    """Mask sensitive matches before writing to logs or terminal output."""
    if len(value) <= 8:
        return "***"
    return f"{value[:4]}...{value[-4:]}"


def scan_text_for_secrets(
    text: str,
    location: str = "payload",
    blocked_paths: list[str] | None = None,
) -> list[Finding]:
    """Scan text for leaked secrets and sensitive file path references."""
    if not text:
        return []

    findings: list[Finding] = []
    for sp in SECRET_PATTERNS:
        for match in sp.pattern.finditer(text):
            findings.append(
                Finding(
                    rule_id=sp.rule_id,
                    title=sp.title,
                    severity=sp.severity,
                    category="dlp",
                    description=f"Detected {sp.title.lower()} in {location}.",
                    evidence=_mask_match(match.group(0)),
                    location=location,
                    remediation=sp.remediation,
                )
            )

    if blocked_paths:
        lowered = text.lower()
        for path in blocked_paths:
            p_low = path.lower()
            if p_low and p_low in lowered:
                findings.append(
                    Finding(
                        rule_id="DLP009",
                        title="Sensitive File Path Access Attempt",
                        severity=Severity.HIGH,
                        category="dlp",
                        description=f"Reference to protected path '{path}' detected in {location}.",
                        evidence=path,
                        location=location,
                        remediation="Remove access to sensitive credential paths from MCP tool arguments.",
                    )
                )

    return findings
