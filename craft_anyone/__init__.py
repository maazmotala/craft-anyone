"""Craft Anyone 2.0 — Clean-room analysis, binary inspection, and rebuild engine."""

from .ledger import EvidenceLedger
from .models import AnalysisMode, EvidenceRecord, ExecutionContext, PathSandbox, SCHEMA_VERSION, ToolSpec
from .registry import ToolRegistry
from .tools import register_builtin_tools

__version__ = "2.0.0"

__all__ = [
    "AnalysisMode",
    "EvidenceLedger",
    "EvidenceRecord",
    "ExecutionContext",
    "PathSandbox",
    "SCHEMA_VERSION",
    "ToolRegistry",
    "ToolSpec",
    "create_default_registry",
    "__version__",
]


def create_default_registry(plugin_dir=None) -> ToolRegistry:
    registry = ToolRegistry()
    register_builtin_tools(registry)
    if plugin_dir is not None:
        registry.load_plugins(plugin_dir)
    return registry
