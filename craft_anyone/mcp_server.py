"""Sandboxed JSON-RPC 2.0 MCP server over stdio for Craft Anyone 2.0."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, TextIO

from .ledger import EvidenceLedger
from .models import AnalysisMode, ExecutionContext, PathSandbox
from .registry import ToolRegistry


class McpServer:
    """Model Context Protocol server enforcing explicit read/write sandbox roots."""

    PROTOCOL_VERSION = "2024-11-05"

    def __init__(
        self,
        registry: ToolRegistry,
        read_root: Path,
        write_root: Path,
        mode: AnalysisMode = AnalysisMode.CLEAN_ROOM,
        workspace_dir: Path | None = None,
    ) -> None:
        if not read_root or not write_root:
            raise ValueError("MCP server refuses to start without both read_root and write_root.")
        self.registry = registry
        self.ctx = ExecutionContext(
            mode=mode,
            workspace_dir=(workspace_dir or write_root).resolve(),
            sandbox=PathSandbox(read_root=read_root.resolve(), write_root=write_root.resolve()),
        )
        self.ledger = EvidenceLedger(self.ctx.workspace_dir)

    def handle_request(self, request: dict[str, Any]) -> dict[str, Any] | None:
        req_id = request.get("id")
        method = request.get("method", "")
        params = request.get("params") or {}

        if method == "notifications/initialized":
            return None
        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": self.PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "craft-anyone", "version": "2.0.0"},
                },
            }
        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": [t.to_mcp_schema() for t in self.registry.list_tools()]},
            }
        if method == "tools/call":
            tool_name = str(params.get("name", ""))
            tool_args = params.get("arguments") or {}
            record = self.registry.call(tool_name, self.ctx, tool_args)
            self.ledger.append(record)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "isError": record.status in ("error", "refused"),
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(record.to_dict(), indent=2, ensure_ascii=False),
                        }
                    ],
                },
            }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def serve_stdio(self, stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> None:
        for raw_line in stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except json.JSONDecodeError as exc:
                err = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
                stdout.write(json.dumps(err) + "\n")
                stdout.flush()
                continue
            resp = self.handle_request(req)
            if resp is not None:
                stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                stdout.flush()
