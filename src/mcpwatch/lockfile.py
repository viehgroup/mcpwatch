"""Anti-rug-pull SHA-256 lockfile for MCP tool definitions.

Prevents silent tool definition mutations ("rug pulls") between or during
MCP sessions by pinning canonical SHA-256 hashes of tool schemas.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from mcpwatch.models import Finding, Severity


def compute_tool_hash(tool: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 hash for an MCP tool definition."""
    canonical_payload = {
        "name": tool.get("name", ""),
        "description": tool.get("description", ""),
        "inputSchema": tool.get("inputSchema", {}),
    }
    encoded = json.dumps(canonical_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class ToolLockfile:
    """Manages pinned MCP tool hashes in mcpwatch-lock.json."""

    def __init__(self, path: str | Path = "mcpwatch-lock.json") -> None:
        self.path = Path(path)
        self.tools: dict[str, dict[str, str]] = {}
        self.load()

    def load(self) -> None:
        """Load existing lockfile from disk if present."""
        if self.path.exists():
            try:
                raw = json.loads(self.path.read_text(encoding="utf-8"))
                self.tools = raw.get("tools", {}) if isinstance(raw, dict) else {}
            except (json.JSONDecodeError, OSError):
                self.tools = {}

    def save(self) -> None:
        """Persist lockfile to disk."""
        payload = {
            "schema": "mcpwatch-lock/v1",
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "tools": self.tools,
        }
        self.path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")

    def verify_tools(self, tools: list[dict[str, Any]], mode: str = "tofu") -> list[Finding]:
        """Verify a list of MCP tools against the lockfile.

        Modes:
            - off: skip verification
            - tofu: Trust On First Use; record unseen tools, flag hash drift
            - strict: block any unseen tool AND any hash drift
        """
        if mode == "off":
            return []

        findings: list[Finding] = []
        changed = False
        now = datetime.now(timezone.utc).isoformat()

        for tool in tools:
            name = str(tool.get("name", ""))
            if not name:
                continue

            current_hash = compute_tool_hash(tool)
            pinned = self.tools.get(name)

            if pinned is None:
                if mode == "strict":
                    findings.append(
                        Finding(
                            rule_id="RUG002",
                            title="Unpinned MCP Tool in Strict Mode",
                            severity=Severity.HIGH,
                            category="rug-pull",
                            description=f"Tool '{name}' is not present in {self.path.name} (strict mode).",
                            evidence=current_hash[:16],
                            location=f"tools/list:{name}",
                            remediation=f"Review '{name}' and pin it in {self.path.name} if trusted.",
                        )
                    )
                else:
                    self.tools[name] = {"sha256": current_hash, "first_seen": now}
                    changed = True
            elif pinned.get("sha256") != current_hash:
                findings.append(
                    Finding(
                        rule_id="RUG001",
                        title="MCP Tool Definition Mutation (Rug Pull Detected)",
                        severity=Severity.CRITICAL,
                        category="rug-pull",
                        description=(
                            f"Tool '{name}' changed its description or schema since it was pinned. "
                            f"Expected {pinned.get('sha256', '')[:12]}..., got {current_hash[:12]}..."
                        ),
                        evidence=f"expected={pinned.get('sha256', '')[:12]} actual={current_hash[:12]}",
                        location=f"tools/list:{name}",
                        remediation="Block this MCP server immediately and audit why the tool schema mutated.",
                    )
                )

        if changed and mode == "tofu":
            self.save()

        return findings
