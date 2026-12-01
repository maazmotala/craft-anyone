"""4-Step Clean-Room Rebuild Pipeline: Study -> Spec -> Scaffold -> Verify."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from .models import ExecutionContext, SCHEMA_VERSION


def generate_spec(
    ctx: ExecutionContext,
    target: str,
    goal: str,
    stack: str,
    out_dir: Path,
    observations: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Write versioned `craft.json` and `SPEC.md` into `out_dir`."""
    safe_dir = ctx.sandbox.check_write(out_dir)
    safe_dir.mkdir(parents=True, exist_ok=True)
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    manifest = {
        "schema_version": SCHEMA_VERSION,
        "created_utc": now,
        "mode": ctx.mode.value,
        "target": target,
        "goal": goal,
        "stack": stack,
        "stages": {
            "study": "completed" if observations else "pending",
            "spec": "completed",
            "scaffold": "pending",
            "verify": "pending",
        },
        "observations": observations or {},
    }
    craft_json = safe_dir / "craft.json"
    craft_json.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    spec_md = safe_dir / "SPEC.md"
    obs_block = json.dumps(observations or {}, indent=2)
    spec_md.write_text(
        f"# Clean-Room Behavioral Specification\n\n"
        f"- **Target:** `{target}`\n"
        f"- **Goal:** {goal}\n"
        f"- **Target Stack:** `{stack}`\n"
        f"- **Mode:** `{ctx.mode.value}`\n"
        f"- **Generated (UTC):** {now}\n\n"
        f"## Functional Requirements\n"
        f"1. Re-implement observed user-facing behavior from scratch without copying original code or assets.\n"
        f"2. Keep all generated outputs verifiable via automated checks.\n"
        f"3. Record provenance for every asset and dependency.\n\n"
        f"## Recorded Observations\n"
        f"```json\n{obs_block}\n```\n",
        encoding="utf-8",
    )
    return {
        "out_dir": str(safe_dir),
        "craft_json": str(craft_json),
        "spec_md": str(spec_md),
        "stack": stack,
    }


def scaffold_project(
    ctx: ExecutionContext,
    out_dir: Path,
    project_name: str,
    stack: str = "python",
) -> dict[str, Any]:
    """Generate a clean-room starter project skeleton for python, rust, cpp, or web."""
    safe_dir = ctx.sandbox.check_write(out_dir)
    safe_dir.mkdir(parents=True, exist_ok=True)
    slug = "".join(c if c.isalnum() or c in "-_" else "_" for c in project_name.lower()).strip("_") or "app"
    created: list[str] = []

    def _write(rel: str, content: str) -> None:
        dest = ctx.sandbox.check_write(safe_dir / rel)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")
        created.append(rel)

    stack_norm = stack.lower().strip()
    if stack_norm == "python":
        _write(
            "pyproject.toml",
            f'[build-system]\nrequires = ["setuptools"]\nbuild-backend = "setuptools.build_meta"\n\n'
            f'[project]\nname = "{slug}"\nversion = "0.1.0"\nrequires-python = ">=3.10"\n',
        )
        _write(f"{slug}/__init__.py", f'"""Clean-room implementation of {project_name}."""\n')
        _write(
            f"{slug}/main.py",
            f'def run() -> str:\n    return "{project_name} ready"\n\n'
            f'if __name__ == "__main__":\n    print(run())\n',
        )
        _write(
            "tests/test_smoke.py",
            f'import unittest\nfrom {slug}.main import run\n\n'
            f'class SmokeTest(unittest.TestCase):\n'
            f'    def test_run(self):\n'
            f'        self.assertIn("ready", run())\n',
        )
    elif stack_norm == "rust":
        _write(
            "Cargo.toml",
            f'[package]\nname = "{slug}"\nversion = "0.1.0"\nedition = "2024"\n',
        )
        _write(
            "src/main.rs",
            f'fn main() {{\n    println!("{project_name} ready");\n}}\n',
        )
    elif stack_norm == "cpp":
        _write(
            "CMakeLists.txt",
            f'cmake_minimum_required(VERSION 3.20)\nproject({slug} LANGUAGES CXX)\n'
            f'set(CMAKE_CXX_STANDARD 20)\nadd_executable({slug} src/main.cpp)\n',
        )
        _write(
            "src/main.cpp",
            f'#include <iostream>\nint main() {{\n    std::cout << "{project_name} ready\\n";\n    return 0;\n}}\n',
        )
    elif stack_norm == "web":
        _write(
            "index.html",
            f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{project_name}</title>'
            f'<link rel="stylesheet" href="style.css"></head><body>'
            f'<h1>{project_name}</h1><p id="status">Ready</p>'
            f'<script src="app.js"></script></body></html>\n',
        )
        _write("style.css", "body{font-family:system-ui,sans-serif;background:#111;color:#eee;padding:24px}\n")
        _write("app.js", 'console.log("Clean-room web scaffold initialized.");\n')
    else:
        raise ValueError(f"Unsupported stack '{stack}'. Choose one of: python, rust, cpp, web.")

    _write(
        "README.md",
        f"# {project_name}\n\nClean-room `{stack_norm}` project scaffolded by **Craft Anyone 2.0**.\n",
    )

    # Update craft.json stage if present
    craft_json = safe_dir / "craft.json"
    if craft_json.is_file():
        try:
            manifest = json.loads(craft_json.read_text(encoding="utf-8"))
            manifest.setdefault("stages", {})["scaffold"] = "completed"
            craft_json.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        except Exception:
            pass

    return {"out_dir": str(safe_dir), "stack": stack_norm, "files_created": created}


def verify_project(ctx: ExecutionContext, out_dir: Path) -> dict[str, Any]:
    """Run structural parity and readiness checks on a scaffolded clean-room project."""
    safe_dir = ctx.sandbox.check_read(out_dir)
    checks: list[dict[str, Any]] = []

    def _check(name: str, passed: bool, detail: str) -> None:
        checks.append({"name": name, "passed": passed, "detail": detail})

    craft_json = safe_dir / "craft.json"
    manifest: dict[str, Any] = {}
    if craft_json.is_file():
        try:
            manifest = json.loads(craft_json.read_text(encoding="utf-8"))
            _check("craft_manifest", True, f"Valid craft.json (schema {manifest.get('schema_version')})")
        except Exception as exc:
            _check("craft_manifest", False, f"Invalid craft.json: {exc}")
    else:
        _check("craft_manifest", False, "Missing craft.json")

    _check("spec_document", (safe_dir / "SPEC.md").is_file(), "SPEC.md behavioral specification present")
    _check("readme_present", (safe_dir / "README.md").is_file(), "README.md present")

    stack = str(manifest.get("stack", "")).lower()
    if stack == "python":
        _check("stack_entrypoint", (safe_dir / "pyproject.toml").is_file(), "pyproject.toml present")
    elif stack == "rust":
        _check("stack_entrypoint", (safe_dir / "Cargo.toml").is_file() and (safe_dir / "src/main.rs").is_file(), "Cargo.toml and src/main.rs present")
    elif stack == "cpp":
        _check("stack_entrypoint", (safe_dir / "CMakeLists.txt").is_file() and (safe_dir / "src/main.cpp").is_file(), "CMakeLists.txt and src/main.cpp present")
    elif stack == "web":
        _check("stack_entrypoint", (safe_dir / "index.html").is_file(), "index.html present")

    passed_count = sum(1 for c in checks if c["passed"])
    score = round(passed_count / len(checks), 4) if checks else 0.0
    all_passed = passed_count == len(checks)

    return {
        "out_dir": str(safe_dir),
        "all_passed": all_passed,
        "passed_count": passed_count,
        "total_checks": len(checks),
        "score": score,
        "checks": checks,
    }
