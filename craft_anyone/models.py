"""Core data models, safety policy, and path sandbox for Craft Anyone 2.0."""

from __future__ import annotations

import hashlib
import os
import time
import uuid
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable

SCHEMA_VERSION = "2.0.0"
DEFAULT_MAX_READ_BYTES = 64 * 1024 * 1024  # 64 MiB hard cap for hostile inputs


class AnalysisMode(str, Enum):
    CLEAN_ROOM = "clean-room"
    DEEP = "deep"


@dataclass
class EvidenceRecord:
    """Structured, provenance-tracked output returned by every Craft Anyone 2.0 tool."""

    tool: str
    target: str
    mode: str
    status: str  # "ok" | "partial" | "refused" | "error"
    summary: str
    data: dict[str, Any] = field(default_factory=dict)
    confidence: float = 1.0
    coverage: str = "complete"  # "complete" | "partial" | "none"
    limitations: list[str] = field(default_factory=list)
    target_sha256: str | None = None
    id: str = field(default_factory=lambda: f"ev_{uuid.uuid4().hex[:12]}")
    timestamp_utc: str = field(
        default_factory=lambda: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    )
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ToolSpec:
    """Metadata and handler for a registered engine tool."""

    id: str
    toolset: str
    description: str
    clean_room_allowed: bool
    input_schema: dict[str, Any]
    handler: Callable[["ExecutionContext", dict[str, Any]], EvidenceRecord]

    def to_mcp_schema(self) -> dict[str, Any]:
        return {
            "name": self.id,
            "description": f"[{self.toolset}] {self.description}"
            + (" (clean-room safe)" if self.clean_room_allowed else " (deep mode required)"),
            "inputSchema": self.input_schema,
        }


class PathSandboxError(PermissionError):
    """Raised when a path escapes configured read/write roots."""


@dataclass
class PathSandbox:
    """Enforces read/write root boundaries (mandatory for MCP mode)."""

    read_root: Path | None = None
    write_root: Path | None = None

    def _resolve_within(self, raw_path: str | Path, root: Path | None, label: str) -> Path:
        candidate = Path(raw_path).expanduser().resolve()
        if root is not None:
            resolved_root = root.expanduser().resolve()
            try:
                candidate.relative_to(resolved_root)
            except ValueError as exc:
                raise PathSandboxError(
                    f"Access denied: '{candidate}' is outside {label} root '{resolved_root}'."
                ) from exc
        return candidate

    def check_read(self, raw_path: str | Path) -> Path:
        return self._resolve_within(raw_path, self.read_root, "read")

    def check_write(self, raw_path: str | Path) -> Path:
        return self._resolve_within(raw_path, self.write_root, "write")


@dataclass
class ExecutionContext:
    """Runtime context passed to every tool invocation."""

    mode: AnalysisMode = AnalysisMode.CLEAN_ROOM
    workspace_dir: Path = field(default_factory=lambda: Path.cwd())
    sandbox: PathSandbox = field(default_factory=PathSandbox)
    max_read_bytes: int = DEFAULT_MAX_READ_BYTES

    @property
    def clean_room(self) -> bool:
        return self.mode == AnalysisMode.CLEAN_ROOM

    def read_file_bounded(self, path: str | Path, limit: int | None = None) -> tuple[bytes, bool, str]:
        """Safely read up to `limit` bytes, returning (data, truncated, sha256_of_read)."""
        resolved = self.sandbox.check_read(path)
        if not resolved.is_file():
            raise FileNotFoundError(f"Target is not a regular file: {resolved}")
        cap = min(limit if limit is not None else self.max_read_bytes, self.max_read_bytes)
        file_size = os.path.getsize(resolved)
        with resolved.open("rb") as fh:
            blob = fh.read(cap)
        truncated = file_size > len(blob)
        digest = hashlib.sha256(blob).hexdigest()
        return blob, truncated, digest
