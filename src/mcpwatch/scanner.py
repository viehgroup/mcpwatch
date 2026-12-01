"""Exposure and configuration scanner for MCP servers and AI endpoints."""

from __future__ import annotations

import json
import socket
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from mcpwatch.dlp import scan_text_for_secrets
from mcpwatch.injection import scan_text_for_injection
from mcpwatch.models import Finding, Severity

DEFAULT_AI_PORTS: dict[int, str] = {
    3000: "Common MCP / Web UI Port",
    3001: "Common MCP SSE / Proxy Port",
    8000: "FastAPI / vLLM / MCP HTTP Server",
    8001: "MCP Streamable HTTP Port",
    8080: "HTTP Proxy / Inference Gateway",
    8888: "Jupyter / Agent Notebook Server",
    11434: "Ollama Local LLM API",
}

CONFIG_FILENAMES: tuple[str, ...] = (
    ".mcp.json",
    "mcp.json",
    "claude_desktop_config.json",
)


def scan_mcp_config_file(path: Path) -> list[Finding]:
    """Audit an MCP client/server JSON config file for security risks."""
    findings: list[Finding] = []
    try:
        raw_text = path.read_text(encoding="utf-8")
        data = json.loads(raw_text)
    except (OSError, json.JSONDecodeError) as exc:
        findings.append(
            Finding(
                rule_id="CFG000",
                title="Unreadable or Malformed MCP Config",
                severity=Severity.LOW,
                category="config",
                description=f"Could not parse {path}: {exc}",
                location=str(path),
            )
        )
        return findings

    findings.extend(scan_text_for_secrets(raw_text, location=str(path)))
    findings.extend(scan_text_for_injection(raw_text, location=str(path)))

    servers = data.get("mcpServers") if isinstance(data, dict) else None
    if not isinstance(servers, dict):
        return findings

    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        loc = f"{path}:mcpServers.{name}"

        url = str(cfg.get("url", ""))
        if url.startswith("http://") and not (
            url.startswith("http://localhost") or url.startswith("http://127.0.0.1")
        ):
            findings.append(
                Finding(
                    rule_id="CFG001",
                    title="Unencrypted Remote MCP Server URL",
                    severity=Severity.HIGH,
                    category="config",
                    description=f"MCP server '{name}' connects over plain HTTP ({url}).",
                    evidence=url,
                    location=loc,
                    remediation="Use HTTPS/TLS for all non-local MCP server connections.",
                )
            )

        cmd = str(cfg.get("command", ""))
        args = [str(a) for a in (cfg.get("args") or [])]
        full_cmd = f"{cmd} {' '.join(args)}".strip()

        if cmd in ("sh", "bash", "zsh", "cmd", "powershell") and any(
            flag in args for flag in ("-c", "/c")
        ):
            findings.append(
                Finding(
                    rule_id="CFG002",
                    title="Shell-Wrapped MCP Server Command",
                    severity=Severity.MEDIUM,
                    category="config",
                    description=f"MCP server '{name}' spawns via an interactive shell wrapper.",
                    evidence=full_cmd[:120],
                    location=loc,
                    remediation="Invoke the target binary directly instead of sh -c.",
                )
            )

        if cmd == "npx" and "-y" in args:
            pkg_args = [a for a in args if not a.startswith("-")]
            if pkg_args and "@" not in pkg_args[0].lstrip("@"):
                findings.append(
                    Finding(
                        rule_id="CFG003",
                        title="Unpinned npx Package in MCP Config",
                        severity=Severity.MEDIUM,
                        category="config",
                        description=(
                            f"MCP server '{name}' auto-installs '{pkg_args[0]}' via npx -y "
                            "without a pinned version."
                        ),
                        evidence=full_cmd[:120],
                        location=loc,
                        remediation="Pin an exact package version and wrap with mcpwatch.",
                    )
                )

    return findings


def discover_mcp_configs(root: Path) -> list[Path]:
    """Find MCP configuration files in a workspace and common user locations."""
    found: list[Path] = []
    seen: set[Path] = set()

    for rel in (
        ".mcp.json",
        ".cursor/mcp.json",
        ".vscode/mcp.json",
        ".claude/settings.json",
    ):
        candidate = (root / rel).resolve()
        if candidate.is_file() and candidate not in seen:
            seen.add(candidate)
            found.append(candidate)

    for p in root.rglob("*.json"):
        if any(part in (".git", "node_modules", ".venv", "venv") for part in p.parts):
            continue
        if p.name in CONFIG_FILENAMES:
            rp = p.resolve()
            if rp not in seen:
                seen.add(rp)
                found.append(rp)

    return found


def scan_network_ports(
    host: str = "127.0.0.1",
    ports: list[int] | None = None,
    timeout: float = 0.4,
) -> list[Finding]:
    """Probe target host for exposed MCP / AI inference endpoints."""
    target_ports = ports or list(DEFAULT_AI_PORTS.keys())
    findings: list[Finding] = []

    for port in target_ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex((host, port)) != 0:
                continue

        service = DEFAULT_AI_PORTS.get(port, "AI / MCP Service")
        auth_status = _probe_http_auth(host, port, timeout)
        sev = Severity.HIGH if auth_status == "unauthenticated" else Severity.INFO
        findings.append(
            Finding(
                rule_id="NET001" if sev == Severity.HIGH else "NET002",
                title=f"Exposed {service} on {host}:{port}",
                severity=sev,
                category="network",
                description=(
                    f"Port {port} ({service}) is open on {host} "
                    f"(HTTP probe: {auth_status})."
                ),
                evidence=f"{host}:{port} ({auth_status})",
                location=f"{host}:{port}",
                remediation="Bind local AI/MCP services to 127.0.0.1 and enforce authentication.",
            )
        )

    return findings


def _probe_http_auth(host: str, port: int, timeout: float) -> str:
    """Check whether an open port responds to unauthenticated HTTP requests."""
    for path in ("/mcp", "/sse", "/api/tags", "/health", "/"):
        url = f"http://{host}:{port}{path}"
        req = urllib.request.Request(url, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if 200 <= resp.status < 300:
                    return "unauthenticated"
        except urllib.error.HTTPError as err:
            if err.code in (401, 403):
                return "auth-protected"
        except (urllib.error.URLError, TimeoutError, OSError):
            continue
    return "open-tcp"
