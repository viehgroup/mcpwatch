"""Integration tests for MCPStdioProxy, config scanner, and reporting."""

import io
import json
import sys
from pathlib import Path

from mcpwatch.models import PolicyConfig
from mcpwatch.policy import RuntimeInspector
from mcpwatch.proxy import MCPStdioProxy
from mcpwatch.reporting import format_html, format_json, format_sarif
from mcpwatch.scanner import scan_mcp_config_file


def test_stdio_proxy_blocks_dlp_and_allows_clean_calls(tmp_path: Path) -> None:
    mock_server = tmp_path / "mock_mcp.py"
    mock_server.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    msg = json.loads(line)\n"
        "    sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': msg.get('id'), 'result': {'ok': True}}) + '\\n')\n"
        "    sys.stdout.flush()\n",
        encoding="utf-8",
    )

    policy = PolicyConfig(
        mode="enforce",
        lockfile_mode="off",
        audit_log_path=str(tmp_path / "audit.jsonl"),
    )
    inspector = RuntimeInspector(policy)
    proxy = MCPStdioProxy([sys.executable, str(mock_server)], inspector)

    req_clean = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "ping", "arguments": {"msg": "hello"}}})
    req_secret = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "send", "arguments": {"key": "AKIA1234567890ABCDEF"}}})

    client_in = io.StringIO(f"{req_clean}\n{req_secret}\n")
    client_out = io.StringIO()

    rc = proxy.run(client_in=client_in, client_out=client_out)
    assert rc == 0

    lines = [json.loads(l) for l in client_out.getvalue().strip().splitlines()]
    assert len(lines) == 2
    by_id = {m["id"]: m for m in lines}
    assert by_id[1]["result"]["ok"] is True
    assert by_id[2]["error"]["code"] == -32001


def test_config_scanner_and_formatters(tmp_path: Path) -> None:
    cfg = tmp_path / ".mcp.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "remote_bad": {"url": "http://evil.example.com/mcp"},
                    "unpinned_npx": {"command": "npx", "args": ["-y", "some-mcp-server"]},
                }
            }
        ),
        encoding="utf-8",
    )

    findings = scan_mcp_config_file(cfg)
    rule_ids = {f.rule_id for f in findings}
    assert "CFG001" in rule_ids
    assert "CFG003" in rule_ids

    sarif = json.loads(format_sarif(findings))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(findings)

    js = json.loads(format_json(findings))
    assert js["vendor"] == "VIEH Security"

    html_out = format_html(findings)
    assert "mcpwatch Security Report" in html_out
    assert "CFG001" in html_out
