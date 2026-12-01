# Craft Anyone 2.0

**An open-source, zero-dependency clean-room analysis, binary inspection, structural diffing, and rebuild engine — with a CLI, sandboxed MCP server, plugin system, and local Web Workbench.**

Inspired by [storytold/craft-anything](https://github.com/storytold/craft-anything), rebuilt from scratch as a portable Python 3.10+ engine with zero external runtime dependencies, no native GPU startup crashes, and new 2.0 capabilities.

## What's New in 2.0

- **Zero-dependency, instant cross-platform run:** Uses only the Python 3.10+ standard library — works immediately on Windows, macOS, and Linux without compiling Rust/C++ toolchains.
- **17 Registry-Driven Tools (`CLI` + `MCP` + `Web UI`):** Every capability is a typed `ToolSpec` returning a provenance-tracked `EvidenceRecord` (`id`, `sha256`, `mode`, `confidence`, `coverage`, `limitations`).
- **Clean-Room vs. Deep Mode Policy:** Clean-room mode is on by default and blocks binary-internal tools (`PE/ELF/Mach-O`, `AOB`, `strings`, `binary diff`) unless `--deep` is explicitly passed.
- **Pure-Python Format Parsers:** Bounds-checked parsers for **PE32/PE32+** (headers, sections, Shannon entropy, CLR/.NET flag, imports, exports), **ELF32/ELF64**, **Mach-O / Fat Universal**, **ZIP/APK/JAR/TAR**, **SQLite** (read-only), and **HTML/Web assets**.
- **AOB Wildcard Scanner & Categorized Strings:** Scan binaries for IDA/Cheat-Engine style hex signatures (`48 8B ?? ?? E8`) and extract ASCII + UTF-16LE strings grouped by URLs, IPs, paths, and libraries.
- **Game Engine & Runtime Fingerprinter:** Detects Unreal Engine, Unity (IL2CPP/Mono), Godot, Electron, PyInstaller, Go, Rust, .NET, and source stacks.
- **Structural Binary & Directory Diffing:** Compare two builds (`v1` vs `v2`) for section size/entropy changes, added/removed imports, string deltas, and directory file-hash deltas.
- **4-Step Clean-Room Rebuild Pipeline:** `Study → Spec (craft.json + SPEC.md) → Scaffold (Python/Rust/C++20/Web) → Verify`.
- **Sandboxed MCP JSON-RPC 2.0 Server:** Enforces mandatory `--automation-read-root` and `--automation-write-root` path containment.
- **Interactive Local Web Workbench:** Run `craft-anyone serve` for a dark-mode browser workbench (`http://127.0.0.1:7860`) with live entropy bar charts and an Evidence Ledger viewer.
- **Drop-In Plugin System:** Add `.py` files with `register_tools(registry)` under `.craft-anyone/plugins/`.

## Quick Start

```bash
# Install in editable mode (or run directly with python3 -m craft_anyone)
pip install -e .

# List all registered tools
craft-anyone commands

# Inspect a binary (Deep mode)
craft-anyone --deep inspect path/to/app.exe

# Scan an AOB wildcard signature
craft-anyone --deep scan path/to/app.exe --aob "48 8B ?? ?? E8"

# Diff two builds
craft-anyone --deep diff build_v1.exe build_v2.exe

# Run the 4-step clean-room rebuild pipeline
craft-anyone rebuild ./reference-dir "Clean-room CLI tool" --name my-tool --stack python --out ./rebuilt

# Export the Evidence Ledger to Markdown or HTML
craft-anyone ledger --export report.html

# Launch the local Web Workbench
craft-anyone serve --port 7860

# Start the sandboxed MCP server for Claude Desktop / Cursor / VS Code
craft-anyone mcp --automation-read-root ./targets --automation-write-root ./output
```

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## License & Attribution

Licensed under the MIT License (`LICENSE-MIT`). See `ATTRIBUTION.md` for acknowledgments.
