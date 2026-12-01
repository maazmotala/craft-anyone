"""Command-line interface for Craft Anyone 2.0."""

from __future__ import annotations

import argparse
import json
import platform
import sys
from pathlib import Path
from typing import Any

from . import __version__, create_default_registry
from .ledger import EvidenceLedger
from .mcp_server import McpServer
from .models import AnalysisMode, ExecutionContext, PathSandbox
from .web_ui import make_workbench_server


def _print_json(data: Any) -> None:
    print(json.dumps(data, indent=2, ensure_ascii=False))


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="craft-anyone",
        description="Craft Anyone 2.0 — Clean-room analysis, binary inspection, and rebuild engine.",
    )
    parser.add_argument("--version", action="version", version=f"craft-anyone {__version__}")
    parser.add_argument("--deep", action="store_true", help="Enable Deep mode (binary/internal inspection).")
    parser.add_argument("--workspace", default=".", help="Workspace directory for .craft-anyone/ ledger and plugins.")

    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("commands", help="List all registered tools grouped by toolset.")
    sub.add_parser("doctor", help="Check runtime environment, tools, and loaded plugins.")

    p_tool = sub.add_parser("tool", help="Invoke any registered tool by id.")
    p_tool.add_argument("tool_id", help="Tool identifier (see 'craft-anyone commands').")
    p_tool.add_argument("--args", default="{}", help="JSON object of tool arguments.")

    p_inspect = sub.add_parser("inspect", help="Auto-detect and inspect a file or directory.")
    p_inspect.add_argument("target", help="File or directory path.")

    p_scan = sub.add_parser("scan", help="Scan a binary for AOB patterns, strings, or engine fingerprints.")
    p_scan.add_argument("target", help="Target file or directory.")
    p_scan.add_argument("--aob", help="Hex pattern with ?? wildcards (e.g. '48 8B ?? ?? E8').")
    p_scan.add_argument("--strings", action="store_true", help="Extract categorized ASCII/UTF-16LE strings.")
    p_scan.add_argument("--fingerprint", action="store_true", help="Detect game engines and runtimes.")

    p_diff = sub.add_parser("diff", help="Structurally diff two binaries or directories.")
    p_diff.add_argument("left", help="Baseline file or directory.")
    p_diff.add_argument("right", help="Updated file or directory.")

    p_rebuild = sub.add_parser("rebuild", help="Run the 4-step clean-room rebuild pipeline (Study -> Spec -> Scaffold -> Verify).")
    p_rebuild.add_argument("target", help="Target name, URL, or local directory.")
    p_rebuild.add_argument("goal", help="Plain-language description of what to build.")
    p_rebuild.add_argument("--name", default="rebuilt-app", help="New project name.")
    p_rebuild.add_argument("--stack", choices=["python", "rust", "cpp", "web"], default="python")
    p_rebuild.add_argument("--out", required=True, help="Output directory for the new clean-room project.")

    p_ledger = sub.add_parser("ledger", help="Browse or export the workspace evidence ledger.")
    p_ledger.add_argument("--limit", type=int, default=20)
    p_ledger.add_argument("--export", help="Export ledger to a .md or .html file.")

    p_mcp = sub.add_parser("mcp", help="Run the sandboxed JSON-RPC 2.0 MCP server over stdio.")
    p_mcp.add_argument("--automation-read-root", required=True, help="Mandatory read sandbox root directory.")
    p_mcp.add_argument("--automation-write-root", required=True, help="Mandatory write sandbox root directory.")

    p_serve = sub.add_parser("serve", help="Start the local interactive Web Workbench.")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=7860)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    workspace = Path(args.workspace).resolve()
    plugin_dir = workspace / ".craft-anyone" / "plugins"
    registry = create_default_registry(plugin_dir=plugin_dir)
    mode = AnalysisMode.DEEP if args.deep else AnalysisMode.CLEAN_ROOM
    ctx = ExecutionContext(mode=mode, workspace_dir=workspace)
    ledger = EvidenceLedger(workspace)

    if args.command == "commands":
        for toolset, ids in registry.toolsets().items():
            print(f"\n[{toolset}]")
            for tid in ids:
                spec = registry.get(tid)
                assert spec is not None
                badge = "clean-room" if spec.clean_room_allowed else "deep"
                print(f"  {tid:<26} ({badge:<10})  {spec.description}")
        return 0

    if args.command == "doctor":
        _print_json(
            {
                "version": __version__,
                "python": sys.version.split()[0],
                "platform": platform.platform(),
                "workspace": str(workspace),
                "mode": mode.value,
                "registered_tools": len(registry.list_tools()),
                "plugin_dir": str(plugin_dir),
                "plugin_dir_exists": plugin_dir.is_dir(),
            }
        )
        return 0

    if args.command == "tool":
        try:
            payload = json.loads(args.args)
        except json.JSONDecodeError as exc:
            print(f"Invalid --args JSON: {exc}", file=sys.stderr)
            return 2
        rec = registry.call(args.tool_id, ctx, payload)
        ledger.append(rec)
        _print_json(rec.to_dict())
        return 0 if rec.status in ("ok", "partial") else 1

    if args.command == "inspect":
        target_path = Path(args.target)
        if target_path.is_dir():
            rec = registry.call("scan_fingerprint", ctx, {"target": str(target_path)})
        else:
            sniff = registry.call("core_sniff", ctx, {"target": str(target_path)})
            fmt = sniff.data.get("format", "unknown")
            dispatch = {
                "pe": "binary_inspect_pe",
                "elf": "binary_inspect_elf",
                "macho": "binary_inspect_macho",
                "macho-fat": "binary_inspect_macho",
                "zip": "archive_inspect",
                "apk": "archive_inspect",
                "jar": "archive_inspect",
                "tar": "archive_inspect",
                "sqlite": "db_inspect_sqlite",
                "html": "web_inspect_html",
            }
            tool_id = dispatch.get(fmt, "core_sniff")
            rec = sniff if tool_id == "core_sniff" else registry.call(tool_id, ctx, {"target": str(target_path)})
        ledger.append(rec)
        _print_json(rec.to_dict())
        return 0 if rec.status in ("ok", "partial") else 1

    if args.command == "scan":
        if args.aob:
            rec = registry.call("scan_aob", ctx, {"target": args.target, "pattern": args.aob})
        elif args.strings:
            rec = registry.call("scan_strings", ctx, {"target": args.target})
        else:
            rec = registry.call("scan_fingerprint", ctx, {"target": args.target})
        ledger.append(rec)
        _print_json(rec.to_dict())
        return 0 if rec.status in ("ok", "partial") else 1

    if args.command == "diff":
        rec = registry.call("diff_targets", ctx, {"left": args.left, "right": args.right})
        ledger.append(rec)
        _print_json(rec.to_dict())
        return 0 if rec.status in ("ok", "partial") else 1

    if args.command == "rebuild":
        observations: dict[str, Any] = {}
        tpath = Path(args.target)
        if tpath.exists():
            obs_rec = registry.call("scan_fingerprint", ctx, {"target": str(tpath)})
            ledger.append(obs_rec)
            observations = obs_rec.data
        spec_rec = registry.call(
            "rebuild_spec",
            ctx,
            {
                "target": args.target,
                "goal": args.goal,
                "stack": args.stack,
                "out_dir": args.out,
                "observations": observations,
            },
        )
        ledger.append(spec_rec)
        scaf_rec = registry.call(
            "rebuild_scaffold",
            ctx,
            {"out_dir": args.out, "name": args.name, "stack": args.stack},
        )
        ledger.append(scaf_rec)
        ver_rec = registry.call("rebuild_verify", ctx, {"out_dir": args.out})
        ledger.append(ver_rec)
        _print_json(
            {
                "spec": spec_rec.to_dict(),
                "scaffold": scaf_rec.to_dict(),
                "verify": ver_rec.to_dict(),
            }
        )
        return 0 if ver_rec.data.get("all_passed") else 1

    if args.command == "ledger":
        if args.export:
            fmt = "html" if args.export.lower().endswith(".html") else "markdown"
            rec = registry.call("core_ledger_export", ctx, {"output": args.export, "format": fmt})
            _print_json(rec.to_dict())
            return 0 if rec.status == "ok" else 1
        rec = registry.call("core_ledger_browse", ctx, {"limit": args.limit})
        _print_json(rec.to_dict())
        return 0

    if args.command == "mcp":
        server = McpServer(
            registry=registry,
            read_root=Path(args.automation_read_root),
            write_root=Path(args.automation_write_root),
            mode=mode,
            workspace_dir=workspace,
        )
        server.serve_stdio()
        return 0

    if args.command == "serve":
        httpd = make_workbench_server(
            registry=registry,
            workspace_dir=workspace,
            host=args.host,
            port=args.port,
            sandbox=PathSandbox(),
        )
        print(f"Craft Anyone 2.0 Workbench running at http://{args.host}:{args.port} (Ctrl+C to stop)")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            httpd.server_close()
        return 0

    return 1
