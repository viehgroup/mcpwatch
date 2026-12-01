"""Core data models for mcpwatch."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Finding severity levels aligned with SARIF."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def sarif_level(self) -> str:
        """Map severity to SARIF level."""
        if self in (Severity.CRITICAL, Severity.HIGH):
            return "error"
        if self == Severity.MEDIUM:
            return "warning"
        return "note"


class Action(str, Enum):
    """Runtime firewall enforcement action."""

    ALLOW = "allow"
    BLOCK = "block"
    ALERT = "alert"


@dataclass(slots=True)
class Finding:
    """A security finding from runtime inspection or exposure scanning."""

    rule_id: str
    title: str
    severity: Severity
    category: str
    description: str
    evidence: str = ""
    location: str = ""
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding to a JSON-compatible dictionary."""
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass(slots=True)
class InspectionResult:
    """Result of inspecting a single MCP message or tool call."""

    action: Action
    findings: list[Finding] = field(default_factory=list)
    reason: str = ""

    @property
    def blocked(self) -> bool:
        """Return True if the message should be blocked."""
        return self.action == Action.BLOCK


@dataclass(slots=True)
class PolicyConfig:
    """Runtime firewall policy configuration."""

    mode: str = "enforce"
    lockfile_mode: str = "tofu"
    lockfile_path: str = "mcpwatch-lock.json"
    audit_log_path: str = "mcpwatch-audit.jsonl"
    dlp_enabled: bool = True
    injection_enabled: bool = True
    allow_tools: list[str] = field(default_factory=list)
    deny_tools: list[str] = field(default_factory=list)
    blocked_paths: list[str] = field(
        default_factory=lambda: [
            ".ssh",
            ".aws",
            ".gnupg",
            ".kube",
            ".env",
            "/etc/shadow",
            "/etc/passwd",
            "id_rsa",
            "id_ed25519",
        ]
    )
    max_calls_per_minute: int = 120
