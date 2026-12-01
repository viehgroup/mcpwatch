"""Transparent stdio MCP Firewall Proxy."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import IO, Any

from mcpwatch.models import InspectionResult
from mcpwatch.policy import RuntimeInspector


def _jsonrpc_error(req_id: Any, code: int, message: str, findings: list[dict[str, Any]]) -> str:
    payload = {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {
            "code": code,
            "message": message,
            "data": {"mcpwatch_findings": findings},
        },
    }
    return json.dumps(payload, ensure_ascii=False) + "\n"


class MCPStdioProxy:
    """Sits between an MCP client (stdin/stdout) and a wrapped MCP server."""

    def __init__(self, command: list[str], inspector: RuntimeInspector) -> None:
        if not command:
            raise ValueError("Wrapped MCP server command cannot be empty.")
        self.command = command
        self.inspector = inspector
        self._pending_methods: dict[Any, str] = {}
        self._lock = threading.Lock()
        self._audit_path = Path(self.inspector.policy.audit_log_path)

    def _log_audit(self, direction: str, message: dict[str, Any], result: InspectionResult) -> None:
        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "direction": direction,
            "method": message.get("method", ""),
            "id": message.get("id"),
            "action": result.action.value,
            "reason": result.reason,
            "findings": [f.to_dict() for f in result.findings],
        }
        try:
            with self._audit_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(event, ensure_ascii=False) + "\n")
        except OSError:
            pass

        if result.findings:
            sys.stderr.write(
                f"[mcpwatch:{result.action.value.upper()}] {direction} -> {result.reason}\n"
            )
            sys.stderr.flush()

    def _forward_client_to_server(
        self,
        client_in: IO[str],
        server_in: IO[str],
        client_out: IO[str],
    ) -> None:
        try:
            for line in client_in:
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    msg = json.loads(stripped)
                except json.JSONDecodeError:
                    server_in.write(line)
                    server_in.flush()
                    continue

                if isinstance(msg, dict) and "id" in msg and "method" in msg:
                    with self._lock:
                        self._pending_methods[msg["id"]] = str(msg["method"])

                result = self.inspector.inspect_request(msg) if isinstance(msg, dict) else None
                if result is not None:
                    self._log_audit("client->server", msg, result)
                    if result.blocked and "id" in msg:
                        err = _jsonrpc_error(
                            msg["id"],
                            -32001,
                            f"mcpwatch blocked request: {result.reason}",
                            [f.to_dict() for f in result.findings],
                        )
                        with self._lock:
                            client_out.write(err)
                            client_out.flush()
                        continue

                server_in.write(line)
                server_in.flush()
        finally:
            try:
                server_in.close()
            except OSError:
                pass

    def _forward_server_to_client(self, server_out: IO[str], client_out: IO[str]) -> None:
        for line in server_out:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                msg = json.loads(stripped)
            except json.JSONDecodeError:
                with self._lock:
                    client_out.write(line)
                    client_out.flush()
                continue

            method = ""
            if isinstance(msg, dict) and "id" in msg:
                with self._lock:
                    method = self._pending_methods.pop(msg["id"], "")

            result = (
                self.inspector.inspect_response(msg, method=method)
                if isinstance(msg, dict)
                else None
            )
            if result is not None:
                self._log_audit("server->client", msg, result)
                if result.blocked and "id" in msg:
                    err = _jsonrpc_error(
                        msg["id"],
                        -32002,
                        f"mcpwatch blocked response: {result.reason}",
                        [f.to_dict() for f in result.findings],
                    )
                    with self._lock:
                        client_out.write(err)
                        client_out.flush()
                    continue

            with self._lock:
                client_out.write(line)
                client_out.flush()

    def run(
        self,
        client_in: IO[str] | None = None,
        client_out: IO[str] | None = None,
    ) -> int:
        """Start the wrapped MCP server and proxy traffic until exit."""
        c_in = client_in or sys.stdin
        c_out = client_out or sys.stdout

        proc = subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
            text=True,
            bufsize=1,
        )
        assert proc.stdin is not None and proc.stdout is not None

        t_req = threading.Thread(
            target=self._forward_client_to_server,
            args=(c_in, proc.stdin, c_out),
            daemon=True,
        )
        t_res = threading.Thread(
            target=self._forward_server_to_client,
            args=(proc.stdout, c_out),
            daemon=True,
        )
        t_req.start()
        t_res.start()

        rc = proc.wait()
        t_res.join(timeout=2.0)
        return rc
