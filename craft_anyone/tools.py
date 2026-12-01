"""Built-in tool definitions for Craft Anyone 2.0."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .diffing import diff_directories, diff_files
from .formats import (
    entropy_profile,
    parse_archive,
    parse_elf,
    parse_macho,
    parse_pe,
    parse_sqlite,
    parse_web_asset,
    sniff_format,
)
from .ledger import EvidenceLedger
from .models import EvidenceRecord, ExecutionContext, ToolSpec
from .pipeline import generate_spec, scaffold_project, verify_project
from .registry import ToolRegistry
from .scanner import extract_strings, fingerprint_target, scan_aob


def _record(
    tool: str,
    target: str,
    ctx: ExecutionContext,
    summary: str,
    data: dict[str, Any],
    *,
    sha256: str | None = None,
    truncated: bool = False,
    confidence: float = 1.0,
    limitations: list[str] | None = None,
) -> EvidenceRecord:
    lims = list(limitations or [])
    if truncated:
        lims.append(f"Input read was capped at {ctx.max_read_bytes} bytes.")
    rec = EvidenceRecord(
        tool=tool,
        target=target,
        mode=ctx.mode.value,
        status="partial" if truncated else "ok",
        summary=summary,
        data=data,
        confidence=confidence,
        coverage="partial" if truncated else "complete",
        limitations=lims,
        target_sha256=sha256,
    )
    return rec


def register_builtin_tools(registry: ToolRegistry) -> None:
    """Register all 17 built-in Craft Anyone 2.0 tools."""

    # 1. core_sniff (clean-room safe: magic header only)
    def handle_sniff(ctx: ExecutionContext, args: dict[str, Any]) -> EvidenceRecord:
        target = str(args["target"])
        blob, truncated, sha = ctx.read_file_bounded(target, limit=65536)
        fmt = sniff_format(blob, Path(target).name)
        return _record(
            "core_sniff",
            target,
            ctx,
            f"Detected format '{fmt}' ({len(blob)} bytes sampled).",
            {"format": fmt, "sampled_bytes": len(blob)},
            sha256=sha,
            truncated=truncated,
        )

    registry.register(
        ToolSpec(
            id="core_sniff",
            toolset="core",
            description="Identify file format from magic bytes (PE, ELF, Mach-O, WASM, ZIP/APK/JAR, SQLite, HTML, etc.).",
            clean_room_allowed=True,
            input_schema={
                "type": "object",
                "properties": {"target": {"type": "string", "description": "File path to sniff"}},
                "required": ["target"],
            },
            handler=handle_sniff,
        )
    )

    # 2. core_ledger_browse
    def handle_ledger_browse(ctx: ExecutionContext, args: dict[str, Any]) -> EvidenceRecord:
        ledger = EvidenceLedger(ctx.workspace_dir)
        listing = ledger.list_records(
            offset=int(args.get("offset", 0)),
            limit=int(args.get("limit", 25)),
            tool=args.get("tool"),
            status=args.get("status"),
        )
        return _record(
            "core_ledger_browse",
            str(ledger.path),
            ctx,
            f"Returned {len(listing['items'])} of {listing['total']} evidence records.",
            listing,
        )

    registry.register(
        ToolSpec(
            id="core_ledger_browse",
            toolset="core",
            description="Browse paged evidence records stored in the workspace ledger.",
            clean_room_allowed=True,
            input_schema={
                "type": "object",
                "properties": {
                    "offset": {"type": "integer", "default": 0},
                    "limit": {"type": "integer", "default": 25},
                    "tool": {"type": "string"},
                    "status": {"type": "string"},
                },
            },
            handler=handle_ledger_browse,
        )
    )

    # 3. core_ledger_export
    def handle_ledger_export(ctx: ExecutionContext, args: dict[str, Any]) -> EvidenceRecord:
        fmt = str(args.get("format", "markdown")).lower()
        out_path = ctx.sandbox.check_write(args["output"])
        ledger = EvidenceLedger(ctx.workspace_dir)
        content = ledger.export_html() if fmt == "html" else ledger.export_markdown()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(content, encoding="utf-8")
        return _record(
            "core_ledger_export",
            str(out_path),
            ctx,
            f"Exported evidence ledger ({fmt}) to {out_path}.",
            {"output": str(out_path), "format": fmt, "bytes": len(content.encode("utf-8"))},
        )

    registry.register(
        ToolSpec(
            id="core_ledger_export",
            toolset="core",
            description="Export the evidence ledger to a Markdown or HTML report.",
            clean_room_allowed=True,
            input_schema={
                "type": "object",
                "properties": {
                    "output": {"type": "string"},
                    "format": {"type": "string", "enum": ["markdown", "html"], "default": "markdown"},
                },
                "required": ["output"],
            },
            handler=handle_ledger_export,
        )
    )

    # 4. binary_inspect_pe (deep)
    def handle_pe(ctx: ExecutionContext, args: dict[str, Any]) -> EvidenceRecord:
        target = str(args["target"])
        blob, truncated, sha = ctx.read_file_bounded(target)
        parsed = parse_pe(blob)
        return _record(
            "binary_inspect_pe",
            target,
            ctx,
            f"{parsed['format']} {parsed['machine']}: {parsed['section_count']} sections, "
            f"{len(parsed['imports'])} imported DLLs, {len(parsed['exports'])} exports.",
            parsed,
            sha256=sha,
            truncated=truncated,
        )

    registry.register(
        ToolSpec(
            id="binary_inspect_pe",
            toolset="binary",
            description="Parse Windows PE32/PE32+ headers, sections, entropy, CLR flag, imports, and exports.",
            clean_room_allowed=False,
            input_schema={
                "type": "object",
                "properties": {"target": {"type": "string"}},
                "required": ["target"],
            },
            handler=handle_pe,
        )
    )

    # 5. binary_inspect_elf (deep)
    def handle_elf(ctx: ExecutionContext, args: dict[str, Any]) -> EvidenceRecord:
        target = str(args["target"])
        blob, truncated, sha = ctx.read_file_bounded(target)
        parsed = parse_elf(blob)
        return _record(
            "binary_inspect_elf",
            target,
            ctx,
            f"{parsed['format']} {parsed['machine']} ({parsed['type']}): {parsed['section_count']} sections.",
            parsed,
            sha256=sha,
            truncated=truncated,
        )

    registry.register(
        ToolSpec(
            id="binary_inspect_elf",
            toolset="binary",
            description="Parse Linux ELF32/ELF64 headers, architecture, entry point, and sections.",
            clean_room_allowed=False,
            input_schema={
                "type": "object",
                "properties": {"target": {"type": "string"}},
                "required": ["target"],
            },
            handler=handle_elf,
        )
    )

    # 6. binary_inspect_macho (deep)
    def handle_macho(ctx: ExecutionContext, args: dict[str, Any]) -> EvidenceRecord:
        target = str(args["target"])
        blob, truncated, sha = ctx.read_file_bounded(target)
        parsed = parse_macho(blob)
        return _record(
            "binary_inspect_macho",
            target,
            ctx,
            f"{parsed['format']} parsed successfully.",
            parsed,
            sha256=sha,
            truncated=truncated,
        )

    registry.register(
        ToolSpec(
            id="binary_inspect_macho",
            toolset="binary",
            description="Parse macOS Mach-O 32/64 and Fat Universal headers and linked dylibs.",
            clean_room_allowed=False,
            input_schema={
                "type": "object",
                "properties": {"target": {"type": "string"}},
                "required": ["target"],
            },
            handler=handle_macho,
        )
    )

    # 7. binary_entropy_profile (deep)
    def handle_entropy(ctx: ExecutionContext, args: dict[str, Any]) -> EvidenceRecord:
        target = str(args["target"])
        buckets = int(args.get("buckets", 32))
        blob, truncated, sha = ctx.read_file_bounded(target)
        prof = entropy_profile(blob, buckets=buckets)
        peak = max((b["entropy"] for b in prof), default=0.0)
        return _record(
            "binary_entropy_profile",
            target,
            ctx,
            f"Computed {len(prof)} entropy buckets (peak {peak:.2f} bits/byte).",
            {"buckets": prof, "peak_entropy": peak, "size": len(blob)},
            sha256=sha,
            truncated=truncated,
        )

    registry.register(
        ToolSpec(
            id="binary_entropy_profile",
            toolset="binary",
            description="Generate a chunked Shannon entropy profile to spot packed or encrypted regions.",
            clean_room_allowed=False,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string"},
                    "buckets": {"type": "integer", "default": 32},
                },
                "required": ["target"],
            },
            handler=handle_entropy,
        )
    )

    # 8. archive_inspect (deep)
    def handle_archive(ctx: ExecutionContext, args: dict[str, Any]) -> EvidenceRecord:
        resolved = ctx.sandbox.check_read(args["target"])
        max_entries = int(args.get("max_entries", 300))
        parsed = parse_archive(resolved, max_entries=max_entries)
        return _record(
            "archive_inspect",
            str(resolved),
            ctx,
            f"{parsed['format'].upper()} archive with {parsed['total_entries']} entries.",
            parsed,
            truncated=bool(parsed.get("truncated")),
        )

    registry.register(
        ToolSpec(
            id="archive_inspect",
            toolset="archive",
            description="List entries in ZIP, APK, JAR, or TAR archives with bounded entry limits.",
            clean_room_allowed=False,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string"},
                    "max_entries": {"type": "integer", "default": 300},
                },
                "required": ["target"],
            },
            handler=handle_archive,
        )
    )

    # 9. db_inspect_sqlite (deep)
    def handle_sqlite(ctx: ExecutionContext, args: dict[str, Any]) -> EvidenceRecord:
        resolved = ctx.sandbox.check_read(args["target"])
        parsed = parse_sqlite(resolved)
        return _record(
            "db_inspect_sqlite",
            str(resolved),
            ctx,
            f"SQLite database with {parsed['table_count']} tables.",
            parsed,
        )

    registry.register(
        ToolSpec(
            id="db_inspect_sqlite",
            toolset="database",
            description="Read-only inspection of SQLite database schemas and table row counts.",
            clean_room_allowed=False,
            input_schema={
                "type": "object",
                "properties": {"target": {"type": "string"}},
                "required": ["target"],
            },
            handler=handle_sqlite,
        )
    )

    # 10. web_inspect_html (clean-room safe on user-supplied HTML)
    def handle_web_html(ctx: ExecutionContext, args: dict[str, Any]) -> EvidenceRecord:
        target = str(args["target"])
        blob, truncated, sha = ctx.read_file_bounded(target, limit=4 * 1024 * 1024)
        parsed = parse_web_asset(blob.decode("utf-8", errors="replace"))
        return _record(
            "web_inspect_html",
            target,
            ctx,
            f"HTML parsed: title={parsed['title']!r}, {len(parsed['scripts'])} scripts, {len(parsed['endpoints'])} endpoints.",
            parsed,
            sha256=sha,
            truncated=truncated,
        )

    registry.register(
        ToolSpec(
            id="web_inspect_html",
            toolset="web",
            description="Extract title, scripts, stylesheets, form actions, endpoints, and CSS variables from an HTML file.",
            clean_room_allowed=True,
            input_schema={
                "type": "object",
                "properties": {"target": {"type": "string"}},
                "required": ["target"],
            },
            handler=handle_web_html,
        )
    )

    # 11. scan_aob (deep)
    def handle_aob(ctx: ExecutionContext, args: dict[str, Any]) -> EvidenceRecord:
        target = str(args["target"])
        pattern = str(args["pattern"])
        max_matches = int(args.get("max_matches", 100))
        blob, truncated, sha = ctx.read_file_bounded(target)
        res = scan_aob(blob, pattern, max_matches=max_matches)
        return _record(
            "scan_aob",
            target,
            ctx,
            f"AOB scan found {res['match_count']} match(es) for '{res['pattern']}'.",
            res,
            sha256=sha,
            truncated=truncated or res["truncated"],
        )

    registry.register(
        ToolSpec(
            id="scan_aob",
            toolset="scan",
            description="Scan a binary for an IDA/Cheat-Engine style hex pattern with '??' wildcards.",
            clean_room_allowed=False,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string"},
                    "pattern": {"type": "string", "description": "Hex pattern e.g. '48 8B ?? ?? E8'"},
                    "max_matches": {"type": "integer", "default": 100},
                },
                "required": ["target", "pattern"],
            },
            handler=handle_aob,
        )
    )

    # 12. scan_strings (deep)
    def handle_strings(ctx: ExecutionContext, args: dict[str, Any]) -> EvidenceRecord:
        target = str(args["target"])
        min_len = int(args.get("min_len", 4))
        max_strings = int(args.get("max_strings", 300))
        blob, truncated, sha = ctx.read_file_bounded(target)
        res = extract_strings(blob, min_len=min_len, max_strings=max_strings)
        return _record(
            "scan_strings",
            target,
            ctx,
            f"Extracted {res['count']} printable ASCII/UTF-16LE strings.",
            res,
            sha256=sha,
            truncated=truncated or res["truncated"],
        )

    registry.register(
        ToolSpec(
            id="scan_strings",
            toolset="scan",
            description="Extract ASCII and UTF-16LE strings in offset order with URL/IP/path/library categorization.",
            clean_room_allowed=False,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string"},
                    "min_len": {"type": "integer", "default": 4},
                    "max_strings": {"type": "integer", "default": 300},
                },
                "required": ["target"],
            },
            handler=handle_strings,
        )
    )

    # 13. scan_fingerprint (clean-room for directory layouts, deep for raw binary internals)
    def handle_fingerprint(ctx: ExecutionContext, args: dict[str, Any]) -> EvidenceRecord:
        resolved = ctx.sandbox.check_read(args["target"])
        if resolved.is_dir():
            res = fingerprint_target(resolved)
            return _record(
                "scan_fingerprint",
                str(resolved),
                ctx,
                f"Detected {res['detection_count']} engine/stack marker(s) in directory.",
                res,
            )
        if ctx.clean_room:
            return EvidenceRecord(
                tool="scan_fingerprint",
                target=str(resolved),
                mode=ctx.mode.value,
                status="refused",
                summary="Fingerprinting raw binary contents requires '--deep' mode (directory layout fingerprinting works in clean-room mode).",
                confidence=1.0,
                coverage="none",
                limitations=["Blocked by clean-room policy for binary files."],
            )
        blob, truncated, sha = ctx.read_file_bounded(resolved)
        res = fingerprint_target(resolved, sample_bytes=blob)
        return _record(
            "scan_fingerprint",
            str(resolved),
            ctx,
            f"Detected {res['detection_count']} engine/runtime signature(s) in {res['file_kind']}.",
            res,
            sha256=sha,
            truncated=truncated,
        )

    registry.register(
        ToolSpec(
            id="scan_fingerprint",
            toolset="scan",
            description="Fingerprint game engines (Unreal, Unity, Godot), runtimes (Electron, .NET, Go, Rust), and source stacks.",
            clean_room_allowed=True,
            input_schema={
                "type": "object",
                "properties": {"target": {"type": "string"}},
                "required": ["target"],
            },
            handler=handle_fingerprint,
        )
    )

    # 14. diff_targets (deep for binaries, clean-room for directories)
    def handle_diff(ctx: ExecutionContext, args: dict[str, Any]) -> EvidenceRecord:
        left = ctx.sandbox.check_read(args["left"])
        right = ctx.sandbox.check_read(args["right"])
        if left.is_dir() and right.is_dir():
            res = diff_directories(left, right)
            return _record(
                "diff_targets",
                f"{left} <-> {right}",
                ctx,
                f"Directory diff: +{res['added_count']} -{res['removed_count']} ~{res['modified_count']} modified.",
                res,
            )
        if ctx.clean_room:
            return EvidenceRecord(
                tool="diff_targets",
                target=f"{left} <-> {right}",
                mode=ctx.mode.value,
                status="refused",
                summary="Binary diffing requires '--deep' mode (directory diffing works in clean-room mode).",
                confidence=1.0,
                coverage="none",
                limitations=["Blocked by clean-room policy for binary files."],
            )
        res = diff_files(left, right)
        return _record(
            "diff_targets",
            f"{left} <-> {right}",
            ctx,
            f"Binary diff: identical={res['identical']}, size_delta={res['size_delta']:+d} bytes, entropy_delta={res['entropy_delta']:+.4f}.",
            res,
        )

    registry.register(
        ToolSpec(
            id="diff_targets",
            toolset="diff",
            description="Structurally diff two builds (binaries: sections, imports, strings, entropy; directories: file tree hashes).",
            clean_room_allowed=True,
            input_schema={
                "type": "object",
                "properties": {
                    "left": {"type": "string"},
                    "right": {"type": "string"},
                },
                "required": ["left", "right"],
            },
            handler=handle_diff,
        )
    )

    # 15. rebuild_spec (clean-room safe)
    def handle_rebuild_spec(ctx: ExecutionContext, args: dict[str, Any]) -> EvidenceRecord:
        res = generate_spec(
            ctx=ctx,
            target=str(args["target"]),
            goal=str(args["goal"]),
            stack=str(args.get("stack", "python")),
            out_dir=Path(args["out_dir"]),
            observations=args.get("observations"),
        )
        return _record(
            "rebuild_spec",
            res["out_dir"],
            ctx,
            f"Generated versioned craft.json and SPEC.md for '{args['target']}' ({res['stack']}).",
            res,
        )

    registry.register(
        ToolSpec(
            id="rebuild_spec",
            toolset="rebuild",
            description="Generate a versioned clean-room behavioral specification (craft.json + SPEC.md).",
            clean_room_allowed=True,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string"},
                    "goal": {"type": "string"},
                    "stack": {"type": "string", "enum": ["python", "rust", "cpp", "web"], "default": "python"},
                    "out_dir": {"type": "string"},
                },
                "required": ["target", "goal", "out_dir"],
            },
            handler=handle_rebuild_spec,
        )
    )

    # 16. rebuild_scaffold (clean-room safe)
    def handle_rebuild_scaffold(ctx: ExecutionContext, args: dict[str, Any]) -> EvidenceRecord:
        res = scaffold_project(
            ctx=ctx,
            out_dir=Path(args["out_dir"]),
            project_name=str(args["name"]),
            stack=str(args.get("stack", "python")),
        )
        return _record(
            "rebuild_scaffold",
            res["out_dir"],
            ctx,
            f"Scaffolded clean-room {res['stack']} project '{args['name']}' ({len(res['files_created'])} files).",
            res,
        )

    registry.register(
        ToolSpec(
            id="rebuild_scaffold",
            toolset="rebuild",
            description="Scaffold a clean-room starter project in Python, Rust, C++20, or Web.",
            clean_room_allowed=True,
            input_schema={
                "type": "object",
                "properties": {
                    "out_dir": {"type": "string"},
                    "name": {"type": "string"},
                    "stack": {"type": "string", "enum": ["python", "rust", "cpp", "web"], "default": "python"},
                },
                "required": ["out_dir", "name"],
            },
            handler=handle_rebuild_scaffold,
        )
    )

    # 17. rebuild_verify (clean-room safe)
    def handle_rebuild_verify(ctx: ExecutionContext, args: dict[str, Any]) -> EvidenceRecord:
        res = verify_project(ctx, Path(args["out_dir"]))
        return _record(
            "rebuild_verify",
            res["out_dir"],
            ctx,
            f"Verification {'PASSED' if res['all_passed'] else 'FAILED'} ({res['passed_count']}/{res['total_checks']} checks).",
            res,
        )

    registry.register(
        ToolSpec(
            id="rebuild_verify",
            toolset="rebuild",
            description="Verify a clean-room rebuild workspace against its craft.json manifest and stack requirements.",
            clean_room_allowed=True,
            input_schema={
                "type": "object",
                "properties": {"out_dir": {"type": "string"}},
                "required": ["out_dir"],
            },
            handler=handle_rebuild_verify,
        )
    )
