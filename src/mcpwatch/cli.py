"""Command-line interface for mcpwatch."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from mcpwatch import __version__
from mcpwatch.models import Finding, Severity
from mcpwatch.policy import RuntimeInspector, load_policy
from mcpwatch.proxy import MCPStdioProxy
from mcpwatch.reporting import format_html, format_json, format_sarif, format_text
from mcpwatch.scanner import discover_mcp_configs, scan_mcp_config_file, scan_network_ports

SEVERITY_ORDER: dict[str, int] = {
    Severity.INFO.value: 0,
    Severity.LOW.value: 1,
    Severity.MEDIUM.value: 2,
    Severity.HIGH.value: 3,
    Severity.CRITICAL.value: 4,
}

STARTER_POLICY = """# mcpwatch runtime firewall policy — VIEH Security
mode: enforce           # enforce | audit
lockfile_mode: tofu     # tofu | strict | off
lockfile_path: mcpwatch-lock.json
audit_log_path: mcpwatch-audit.jsonl
dlp_enabled: true
injection_enabled: true
max_calls_per_minute: 120
deny_tools: []
allow_tools: []
blocked_paths:
  - .ssh
  - .aws
  - .gnupg
  - .kube
  - .env
  - /etc/shadow
  - id_rsa
"""


def _cmd_init(args: argparse.Namespace) -> int:
    target = Path(args.output)
    if target.exists() and not args.force:
        print(f"Policy file already exists: {target} (use --force to overwrite)", file=sys.stderr)
        return 1
    target.write_text(STARTER_POLICY, encoding="utf-8")
    print(f"Created starter policy at {target}")
    return 0


def _cmd_wrap(args: argparse.Namespace) -> int:
    cmd = list(args.command)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("Error: provide an MCP server command after '--'", file=sys.stderr)
        return 2

    policy = load_policy(args.policy)
    if args.mode:
        policy.mode = args.mode
    if args.lockfile_mode:
        policy.lockfile_mode = args.lockfile_mode

    inspector = RuntimeInspector(policy=policy)
    proxy = MCPStdioProxy(command=cmd, inspector=inspector)
    return proxy.run()


def _cmd_scan(args: argparse.Namespace) -> int:
    root = Path(args.path).resolve()
    findings: list[Finding] = []

    if root.is_file():
        findings.extend(scan_mcp_config_file(root))
    elif root.is_dir():
        for cfg in discover_mcp_configs(root):
            findings.extend(scan_mcp_config_file(cfg))
    else:
        print(f"Path not found: {root}", file=sys.stderr)
        return 2

    if args.network:
        findings.extend(scan_network_ports(host=args.host))

    if args.format == "json":
        rendered = format_json(findings)
    elif args.format == "sarif":
        rendered = format_sarif(findings)
    elif args.format == "html":
        rendered = format_html(findings)
    else:
        rendered = format_text(findings)

    if args.out:
        Path(args.out).write_text(rendered, encoding="utf-8")
        print(f"Wrote {args.format.upper()} report to {args.out}")
    else:
        print(rendered)

    if args.fail_on:
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f.severity.value] >= threshold for f in findings):
            return 1
    return 0


def _cmd_audit_log(args: argparse.Namespace) -> int:
    path = Path(args.file)
    if not path.exists():
        print(f"No audit log found at {path}")
        return 0

    total = 0
    blocked = 0
    alerted = 0
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            evt = json.loads(line)
        except json.JSONDecodeError:
            continue
        total += 1
        act = evt.get("action")
        if act == "block":
            blocked += 1
        elif act == "alert":
            alerted += 1

    print(f"Audit log: {path} | total={total}, blocked={blocked}, alerted={alerted}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Construct CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="mcpwatch",
        description="Runtime MCP Firewall, Anti-Rug-Pull Proxy, and Exposure Scanner by VIEH Security.",
    )
    parser.add_argument("--version", action="version", version=f"mcpwatch {__version__}")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_init = sub.add_parser("init", help="Create a starter mcpwatch.yaml policy file.")
    p_init.add_argument("-o", "--output", default="mcpwatch.yaml", help="Output policy path.")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing policy file.")
    p_init.set_defaults(func=_cmd_init)

    p_wrap = sub.add_parser("wrap", help="Wrap an MCP stdio server with the runtime firewall.")
    p_wrap.add_argument("--policy", default=None, help="Path to mcpwatch.yaml or mcpwatch.json.")
    p_wrap.add_argument("--mode", choices=("enforce", "audit"), default=None)
    p_wrap.add_argument("--lockfile-mode", choices=("tofu", "strict", "off"), default=None)
    p_wrap.add_argument("command", nargs=argparse.REMAINDER, help="Target MCP server command.")
    p_wrap.set_defaults(func=_cmd_wrap)

    p_scan = sub.add_parser("scan", help="Scan MCP configs and optional local/LAN AI ports.")
    p_scan.add_argument("path", nargs="?", default=".", help="Workspace directory or config file.")
    p_scan.add_argument("--network", action="store_true", help="Probe common AI/MCP ports.")
    p_scan.add_argument("--host", default="127.0.0.1", help="Target host for --network probe.")
    p_scan.add_argument("--format", choices=("text", "json", "sarif", "html"), default="text")
    p_scan.add_argument("--out", default=None, help="Write report to file instead of stdout.")
    p_scan.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "info"),
        default=None,
        help="Exit non-zero if findings meet or exceed this severity.",
    )
    p_scan.set_defaults(func=_cmd_scan)

    p_audit = sub.add_parser("audit-log", help="Summarize mcpwatch-audit.jsonl events.")
    p_audit.add_argument("--file", default="mcpwatch-audit.jsonl", help="Path to audit JSONL file.")
    p_audit.set_defaults(func=_cmd_audit_log)

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
