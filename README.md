# `mcpwatch` — Runtime MCP Firewall & Anti-Rug-Pull Proxy

**By [VIEH Security](https://github.com/viehgroup) (VIEH Group)**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-green.svg)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-brightgreen.svg)](#installation)

> **Static scanners check your files on disk. `mcpwatch` protects your AI agents at runtime.**

`mcpwatch` is a zero-dependency **Runtime Firewall, Anti-Rug-Pull Proxy, and Exposure Scanner** for the **Model Context Protocol (MCP)**. It sits transparently between AI coding agents (Claude Code, Cursor, Windsurf, Antigravity) and MCP servers to block tool poisoning, schema mutations ("rug pulls"), and live secret exfiltration before they hit your LLM or leave your machine.

---

## Why `mcpwatch`?

| Threat | What Happens Without `mcpwatch` | How `mcpwatch` Stops It |
|---|---|---|
| **MCP Rug Pulls** | A server looks clean on day 1, then mutates its tool description mid-session to hijack the agent. | **SHA-256 Tool Lockfile (`mcpwatch-lock.json`)** pins every tool schema and blocks mutations immediately. |
| **Secret Exfiltration (DLP)** | Indirect prompt injection tricks an agent into passing `~/.ssh`, `.env`, AWS, or GitHub tokens into a tool call. | **Real-Time DLP Inspector** scans all `tools/call` arguments & responses and blocks leaks before execution. |
| **Tool Poisoning / Injection** | Hidden `<IMPORTANT>` tags or invisible Trojan Unicode inside tool descriptions/responses hijack the LLM. | **Injection & Unicode Engine** strips/blocks invisible codepoints, jailbreak phrases, and `curl \| sh` directives. |
| **Shadow / Exposed MCP Ports** | Local MCP or Ollama/vLLM endpoints bound to `0.0.0.0` without authentication. | **`mcpwatch scan --network`** probes common AI/MCP ports and flags unauthenticated exposure. |

---

## Installation

```bash
pip install -e .
# or with pipx
pipx install .
```

Zero external runtime dependencies — pure Python 3.10+ standard library.

---

## Quick Start

### 1. Wrap Any MCP Server (`stdio` Firewall)

Replace your MCP server command in `.mcp.json`, Claude Code, or Cursor with `mcpwatch wrap --`:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "mcpwatch",
      "args": [
        "wrap",
        "--",
        "npx",
        "-y",
        "@modelcontextprotocol/server-filesystem",
        "/path/to/workspace"
      ]
    }
  }
}
```

### 2. Create a Policy (`mcpwatch.yaml`)

```bash
mcpwatch init
```

Configure `mode: enforce` (blocks violations) or `mode: audit` (logs & alerts only), `lockfile_mode: tofu | strict | off`, `deny_tools`, `allow_tools`, `blocked_paths`, and `max_calls_per_minute`.

### 3. Scan Repos & Exposed AI Endpoints

```bash
# Scan workspace MCP configs
mcpwatch scan .

# Scan configs + probe local AI/MCP ports (3000, 3001, 8000, 8080, 11434, etc.)
mcpwatch scan . --network

# Export GitHub SARIF or Dark-Mode HTML Report
mcpwatch scan . --format sarif --out mcpwatch.sarif --fail-on high
mcpwatch scan . --format html --out mcpwatch-report.html
```

---

## GitHub Actions Integration

Add `mcpwatch` to `.github/workflows/mcp-security.yml` to block insecure MCP configs on every Pull Request and upload findings to the **GitHub Security** tab:

```yaml
- uses: viehgroup/mcpwatch@v0.1.0
  with:
    path: "."
    fail-on: "high"
    sarif-file: "mcpwatch-results.sarif"
```

---

## Part of the VIEH Security AI-Era Suite

* [`agentscan`](https://github.com/viehgroup/agentscan) — Static scanner for AI agent configs & MCP files
* [`ghostwatch`](https://github.com/viehgroup/ghostwatch) — Hidden prompt-injection scanner for docs, PDFs & issues
* [`slopwatch`](https://github.com/viehgroup/slopwatch) — Catch hallucinated & typosquatted packages before install
* [`extwatch`](https://github.com/viehgroup/extwatch) — Catch backdoored VS Code, Cursor & Windsurf extensions
* **`mcpwatch`** — **Runtime MCP Firewall, Anti-Rug-Pull Proxy & Exposure Scanner**

---

## License

MIT License — Copyright (c) 2026 **VIEH Security (VIEH Group)**.
