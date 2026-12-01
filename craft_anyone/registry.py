"""Registry-driven tool dispatch and drop-in plugin loader."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

from .models import EvidenceRecord, ExecutionContext, PathSandboxError, ToolSpec


class ToolRegistry:
    """Central registry powering CLI, MCP, Python API, and Web Workbench."""

    def __init__(self) -> None:
        self._tools: dict[str, ToolSpec] = {}

    def register(self, spec: ToolSpec) -> None:
        if spec.id in self._tools:
            raise ValueError(f"Duplicate tool id: {spec.id}")
        self._tools[spec.id] = spec

    def get(self, tool_id: str) -> ToolSpec | None:
        return self._tools.get(tool_id)

    def list_tools(self, toolset: str | None = None) -> list[ToolSpec]:
        items = list(self._tools.values())
        if toolset:
            items = [t for t in items if t.toolset == toolset]
        return sorted(items, key=lambda t: (t.toolset, t.id))

    def toolsets(self) -> dict[str, list[str]]:
        grouped: dict[str, list[str]] = {}
        for spec in self.list_tools():
            grouped.setdefault(spec.toolset, []).append(spec.id)
        return grouped

    def call(
        self,
        tool_id: str,
        ctx: ExecutionContext,
        args: dict[str, Any] | None = None,
    ) -> EvidenceRecord:
        spec = self._tools.get(tool_id)
        if spec is None:
            return EvidenceRecord(
                tool=tool_id,
                target="",
                mode=ctx.mode.value,
                status="error",
                summary=f"Unknown tool '{tool_id}'. Run 'craft-anyone commands' to list available tools.",
                confidence=0.0,
                coverage="none",
            )

        if ctx.clean_room and not spec.clean_room_allowed:
            return EvidenceRecord(
                tool=tool_id,
                target=str((args or {}).get("target", "")),
                mode=ctx.mode.value,
                status="refused",
                summary=(
                    f"Tool '{tool_id}' inspects internal code or binary data and is refused in "
                    "clean-room mode. Re-run with '--deep' to inspect private/authorized targets."
                ),
                confidence=1.0,
                coverage="none",
                limitations=["Blocked by clean-room policy."],
            )

        try:
            return spec.handler(ctx, args or {})
        except PathSandboxError as exc:
            return EvidenceRecord(
                tool=tool_id,
                target=str((args or {}).get("target", "")),
                mode=ctx.mode.value,
                status="refused",
                summary=str(exc),
                confidence=1.0,
                coverage="none",
                limitations=["Blocked by path sandbox."],
            )
        except Exception as exc:
            return EvidenceRecord(
                tool=tool_id,
                target=str((args or {}).get("target", "")),
                mode=ctx.mode.value,
                status="error",
                summary=f"{type(exc).__name__}: {exc}",
                confidence=0.0,
                coverage="none",
                limitations=["Tool raised an unexpected exception."],
            )

    def load_plugins(self, plugin_dir: Path) -> list[str]:
        """Load drop-in Python plugins exporting `register_tools(registry)`."""
        loaded: list[str] = []
        if not plugin_dir.is_dir():
            return loaded
        for py_file in sorted(plugin_dir.glob("*.py")):
            if py_file.name.startswith("_"):
                continue
            mod_name = f"craft_anyone_plugin_{py_file.stem}"
            spec = importlib.util.spec_from_file_location(mod_name, py_file)
            if spec is None or spec.loader is None:
                continue
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            register_fn = getattr(module, "register_tools", None)
            if callable(register_fn):
                register_fn(self)
                loaded.append(py_file.name)
        return loaded
