"""Structural binary and directory diffing engine (Craft Anyone 2.0)."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from .formats import parse_elf, parse_pe, shannon_entropy, sniff_format
from .scanner import extract_strings


def _file_sha256(path: Path, cap: int = 32 * 1024 * 1024) -> str:
    with path.open("rb") as fh:
        return hashlib.sha256(fh.read(cap)).hexdigest()


def diff_files(left: Path, right: Path, max_bytes: int = 32 * 1024 * 1024) -> dict[str, Any]:
    """Compare two binaries or files structurally (hashes, sections, imports, strings, entropy)."""
    left_blob = left.read_bytes()[:max_bytes]
    right_blob = right.read_bytes()[:max_bytes]
    left_hash = hashlib.sha256(left_blob).hexdigest()
    right_hash = hashlib.sha256(right_blob).hexdigest()
    left_fmt = sniff_format(left_blob, left.name)
    right_fmt = sniff_format(right_blob, right.name)

    result: dict[str, Any] = {
        "identical": left_hash == right_hash,
        "left": {
            "path": str(left),
            "format": left_fmt,
            "size": len(left_blob),
            "sha256": left_hash,
            "entropy": shannon_entropy(left_blob),
        },
        "right": {
            "path": str(right),
            "format": right_fmt,
            "size": len(right_blob),
            "sha256": right_hash,
            "entropy": shannon_entropy(right_blob),
        },
        "size_delta": len(right_blob) - len(left_blob),
        "entropy_delta": round(shannon_entropy(right_blob) - shannon_entropy(left_blob), 4),
    }

    # Section & import diff for PE/ELF
    if left_fmt == right_fmt == "pe":
        l_pe, r_pe = parse_pe(left_blob), parse_pe(right_blob)
        l_secs = {s["name"]: s for s in l_pe["sections"]}
        r_secs = {s["name"]: s for s in r_pe["sections"]}
        result["sections_added"] = sorted(set(r_secs) - set(l_secs))
        result["sections_removed"] = sorted(set(l_secs) - set(r_secs))
        changed_secs = []
        for name in sorted(set(l_secs) & set(r_secs)):
            if l_secs[name]["raw_size"] != r_secs[name]["raw_size"] or l_secs[name]["entropy"] != r_secs[name]["entropy"]:
                changed_secs.append(
                    {
                        "name": name,
                        "size_delta": r_secs[name]["raw_size"] - l_secs[name]["raw_size"],
                        "entropy_delta": round(r_secs[name]["entropy"] - l_secs[name]["entropy"], 4),
                    }
                )
        result["sections_changed"] = changed_secs
        l_imps = {f"{i['dll']}:{fn}" for i in l_pe["imports"] for fn in i["functions"]}
        r_imps = {f"{i['dll']}:{fn}" for i in r_pe["imports"] for fn in i["functions"]}
        result["imports_added"] = sorted(r_imps - l_imps)[:100]
        result["imports_removed"] = sorted(l_imps - r_imps)[:100]
    elif left_fmt == right_fmt == "elf":
        l_elf, r_elf = parse_elf(left_blob), parse_elf(right_blob)
        l_secs = {s["name"]: s for s in l_elf["sections"]}
        r_secs = {s["name"]: s for s in r_elf["sections"]}
        result["sections_added"] = sorted(set(r_secs) - set(l_secs))
        result["sections_removed"] = sorted(set(l_secs) - set(r_secs))

    # String delta
    l_strs = {s["value"] for s in extract_strings(left_blob, max_strings=400)["strings"]}
    r_strs = {s["value"] for s in extract_strings(right_blob, max_strings=400)["strings"]}
    result["strings_added"] = sorted(r_strs - l_strs)[:80]
    result["strings_removed"] = sorted(l_strs - r_strs)[:80]
    return result


def diff_directories(left: Path, right: Path, max_files: int = 2000) -> dict[str, Any]:
    """Compare two directories by relative paths and SHA-256 hashes."""
    def _index(root: Path) -> dict[str, Path]:
        mapping: dict[str, Path] = {}
        for idx, p in enumerate(sorted(root.rglob("*"))):
            if idx >= max_files:
                break
            if p.is_file() and ".git" not in p.parts:
                mapping[p.relative_to(root).as_posix()] = p
        return mapping

    l_idx = _index(left)
    r_idx = _index(right)
    added = sorted(set(r_idx) - set(l_idx))
    removed = sorted(set(l_idx) - set(r_idx))
    modified: list[str] = []
    unchanged = 0
    for rel in sorted(set(l_idx) & set(r_idx)):
        if _file_sha256(l_idx[rel]) != _file_sha256(r_idx[rel]):
            modified.append(rel)
        else:
            unchanged += 1

    return {
        "kind": "directory-diff",
        "left": str(left),
        "right": str(right),
        "added_count": len(added),
        "removed_count": len(removed),
        "modified_count": len(modified),
        "unchanged_count": unchanged,
        "added": added[:200],
        "removed": removed[:200],
        "modified": modified[:200],
    }
