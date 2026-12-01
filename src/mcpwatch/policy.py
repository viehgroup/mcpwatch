"""Policy loader and unified runtime MCP message inspector."""

from __future__ import annotations

import fnmatch
import json
import time
from collections import deque
from pathlib import Path
from typing import Any

from mcpwatch.dlp import scan_text_for_secrets
from mcpwatch.injection import scan_text_for_injection
from mcpwatch.lockfile import ToolLockfile
from mcpwatch.models import Action, Finding, InspectionResult, PolicyConfig, Severity


def _parse_simple_yaml(raw: str) -> dict[str, Any]:
    """Parse a clean subset of YAML (key: value and key: [list]) without PyYAML."""
    data: dict[str, Any] = {}
    current_list_key: str | None = None

    for raw_line in raw.splitlines():
        line = raw_line.split("#", 1)[0].rstrip()
        if not line.strip():
            continue

        stripped = line.strip()
        if stripped.startswith("- ") and current_list_key is not None:
            val = stripped[2:].strip().strip("'\"")
            data.setdefault(current_list_key, []).append(val)
            continue

        current_list_key = None
        if ":" not in line:
            continue

        key, val_part = line.split(":", 1)
        key = key.strip()
        val_str = val_part.strip()

        if val_str == "":
            data[key] = []
            current_list_key = key
        elif val_str.startswith("[") and val_str.endswith("]"):
            inner = val_str[1:-1].strip()
            data[key] = [v.strip().strip("'\"") for v in inner.split(",") if v.strip()]
        elif val_str.lower() in ("true", "false"):
            data[key] = val_str.lower() == "true"
        elif val_str.isdigit():
            data[key] = int(val_str)
        else:
            data[key] = val_str.strip("'\"")

    return data


def load_policy(path: str | Path | None = None) -> PolicyConfig:
    """Load policy from JSON or YAML file, falling back to safe defaults."""
    if path is None:
        for candidate in ("mcpwatch.yaml", "mcpwatch.yml", "mcpwatch.json"):
            if Path(candidate).exists():
                path = candidate
                break

    if path is None or not Path(path).exists():
        return PolicyConfig()

    p = Path(path)
    text = p.read_text(encoding="utf-8")
    raw = json.loads(text) if p.suffix.lower() == ".json" else _parse_simple_yaml(text)

    cfg = PolicyConfig()
    for field_name in (
        "mode",
        "lockfile_mode",
        "lockfile_path",
        "audit_log_path",
        "dlp_enabled",
        "injection_enabled",
        "allow_tools",
        "deny_tools",
        "blocked_paths",
        "max_calls_per_minute",
    ):
        if field_name in raw:
            setattr(cfg, field_name, raw[field_name])
    return cfg


def _matches_any(name: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatch(name, pat) for pat in patterns)


class RuntimeInspector:
    """Inspects JSON-RPC MCP requests and responses against security rules."""

    def __init__(self, policy: PolicyConfig | None = None) -> None:
        self.policy = policy or PolicyConfig()
        self.lockfile = ToolLockfile(self.policy.lockfile_path)
        self._call_timestamps: deque[float] = deque()

    def _decide_action(self, findings: list[Finding]) -> Action:
        if not findings:
            return Action.ALLOW
        if self.policy.mode == "audit":
            return Action.ALERT
        return Action.BLOCK

    def inspect_request(self, message: dict[str, Any]) -> InspectionResult:
        """Inspect an outbound JSON-RPC request from client -> MCP server."""
        method = message.get("method", "")
        if method != "tools/call":
            return InspectionResult(action=Action.ALLOW)

        findings: list[Finding] = []
        params = message.get("params") or {}
        tool_name = str(params.get("name", ""))
        arguments = params.get("arguments") or {}

        now = time.monotonic()
        while self._call_timestamps and now - self._call_timestamps[0] > 60.0:
            self._call_timestamps.popleft()
        self._call_timestamps.append(now)
        if len(self._call_timestamps) > self.policy.max_calls_per_minute:
            findings.append(
                Finding(
                    rule_id="POL003",
                    title="MCP Tool Call Rate Limit Exceeded",
                    severity=Severity.HIGH,
                    category="policy",
                    description=(
                        f"Exceeded {self.policy.max_calls_per_minute} tool calls/minute "
                        "(possible runaway agent or exfiltration loop)."
                    ),
                    location=f"tools/call:{tool_name}",
                    remediation="Investigate the agent loop and adjust max_calls_per_minute if legitimate.",
                )
            )

        if self.policy.deny_tools and _matches_any(tool_name, self.policy.deny_tools):
            findings.append(
                Finding(
                    rule_id="POL001",
                    title="Blocked Tool Invoked",
                    severity=Severity.HIGH,
                    category="policy",
                    description=f"Tool '{tool_name}' is explicitly denied by mcpwatch policy.",
                    evidence=tool_name,
                    location=f"tools/call:{tool_name}",
                    remediation="Remove the tool from deny_tools only if explicitly approved.",
                )
            )

        if self.policy.allow_tools and not _matches_any(tool_name, self.policy.allow_tools):
            findings.append(
                Finding(
                    rule_id="POL002",
                    title="Unlisted Tool Invoked",
                    severity=Severity.HIGH,
                    category="policy",
                    description=f"Tool '{tool_name}' is not in the allow_tools whitelist.",
                    evidence=tool_name,
                    location=f"tools/call:{tool_name}",
                    remediation="Add the tool to allow_tools if it is required.",
                )
            )

        serialized_args = json.dumps(arguments, ensure_ascii=False)
        if self.policy.dlp_enabled:
            findings.extend(
                scan_text_for_secrets(
                    serialized_args,
                    location=f"tools/call:{tool_name}:arguments",
                    blocked_paths=self.policy.blocked_paths,
                )
            )
        if self.policy.injection_enabled:
            findings.extend(
                scan_text_for_injection(
                    serialized_args,
                    location=f"tools/call:{tool_name}:arguments",
                )
            )

        action = self._decide_action(findings)
        reason = "; ".join(f.title for f in findings)
        return InspectionResult(action=action, findings=findings, reason=reason)

    def inspect_response(self, message: dict[str, Any], method: str = "") -> InspectionResult:
        """Inspect an inbound JSON-RPC response from MCP server -> client."""
        result = message.get("result")
        if not isinstance(result, dict):
            return InspectionResult(action=Action.ALLOW)

        findings: list[Finding] = []

        tools = result.get("tools")
        if isinstance(tools, list) and (method == "tools/list" or "tools" in result):
            findings.extend(self.lockfile.verify_tools(tools, mode=self.policy.lockfile_mode))
            if self.policy.injection_enabled:
                for tool in tools:
                    if not isinstance(tool, dict):
                        continue
                    t_name = str(tool.get("name", "unknown"))
                    desc = str(tool.get("description", ""))
                    findings.extend(
                        scan_text_for_injection(desc, location=f"tools/list:{t_name}:description")
                    )

        serialized_result = json.dumps(result, ensure_ascii=False)
        loc = f"response:{method or 'unknown'}"
        if self.policy.injection_enabled:
            findings.extend(scan_text_for_injection(serialized_result, location=loc))
        if self.policy.dlp_enabled:
            findings.extend(scan_text_for_secrets(serialized_result, location=loc))

        action = self._decide_action(findings)
        reason = "; ".join(f.title for f in findings)
        return InspectionResult(action=action, findings=findings, reason=reason)
