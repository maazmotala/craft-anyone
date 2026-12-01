"""AOB wildcard pattern scanner, categorized string extractor, and engine fingerprinter."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .formats import sniff_format


def parse_aob_pattern(pattern: str) -> list[int | None]:
    """Parse an IDA/Cheat-Engine style hex pattern like '48 8B ?? ?? E8 ??'."""
    tokens = pattern.strip().split()
    if not tokens:
        raise ValueError("Empty AOB pattern.")
    parsed: list[int | None] = []
    for tok in tokens:
        if tok in ("?", "??", "**"):
            parsed.append(None)
        else:
            if len(tok) != 2:
                raise ValueError(f"Invalid AOB byte token: '{tok}'")
            parsed.append(int(tok, 16))
    if all(b is None for b in parsed):
        raise ValueError("AOB pattern must contain at least one concrete byte.")
    return parsed


def scan_aob(data: bytes, pattern: str, max_matches: int = 100) -> dict[str, Any]:
    """Scan a byte buffer for an AOB wildcard pattern with bounded results."""
    parsed = parse_aob_pattern(pattern)
    pat_len = len(parsed)
    anchor_idx = next(i for i, b in enumerate(parsed) if b is not None)
    anchor_byte = parsed[anchor_idx]
    assert anchor_byte is not None

    matches: list[dict[str, Any]] = []
    truncated = False
    pos = anchor_idx
    end_limit = len(data) - pat_len + anchor_idx

    while pos <= end_limit:
        hit = data.find(bytes([anchor_byte]), pos, end_limit + 1)
        if hit == -1:
            break
        start = hit - anchor_idx
        matched = True
        for i, expected in enumerate(parsed):
            if expected is not None and data[start + i] != expected:
                matched = False
                break
        if matched:
            if len(matches) >= max_matches:
                truncated = True
                break
            matches.append(
                {
                    "offset": start,
                    "offset_hex": f"0x{start:08x}",
                    "bytes": data[start : start + pat_len].hex(" ").upper(),
                }
            )
        pos = hit + 1

    return {
        "pattern": pattern.strip(),
        "pattern_length": pat_len,
        "match_count": len(matches),
        "truncated": truncated,
        "matches": matches,
    }


_URL_RE = re.compile(r"https?://[^\s\"'<>]{4,}", re.IGNORECASE)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_PATH_RE = re.compile(r"(?:[A-Za-z]:\\[^\s\"']{3,}|/(?:usr|etc|var|opt|home|assets|Content)/[^\s\"']{2,})")
_DLL_RE = re.compile(r"\b[A-Za-z0-9_.-]+\.(?:dll|so|dylib|exe|pdb|pck|pak|asar)\b", re.IGNORECASE)


def extract_strings(
    data: bytes,
    min_len: int = 4,
    max_strings: int = 300,
    include_utf16: bool = True,
) -> dict[str, Any]:
    """Extract ASCII and UTF-16LE printable strings in offset order with categorization."""
    min_len = max(3, min_len)
    ascii_re = re.compile(rb"[\x20-\x7e]{" + str(min_len).encode() + rb",}")
    hits: list[tuple[int, str, str]] = []

    for m in ascii_re.finditer(data):
        hits.append((m.start(), "ascii", m.group(0).decode("ascii", errors="ignore")))
        if len(hits) >= max_strings * 2:
            break

    if include_utf16:
        utf16_re = re.compile(rb"(?:[\x20-\x7e]\x00){" + str(min_len).encode() + rb",}")
        for m in utf16_re.finditer(data):
            hits.append((m.start(), "utf16le", m.group(0).decode("utf-16le", errors="ignore")))
            if len(hits) >= max_strings * 4:
                break

    hits.sort(key=lambda item: item[0])
    truncated = len(hits) > max_strings
    retained = hits[:max_strings]

    categories: dict[str, list[str]] = {
        "urls": [],
        "ips": [],
        "paths": [],
        "libraries_and_packs": [],
    }
    items: list[dict[str, Any]] = []
    for off, enc, text in retained:
        items.append({"offset": off, "offset_hex": f"0x{off:08x}", "encoding": enc, "value": text})
        if _URL_RE.search(text) and len(categories["urls"]) < 50:
            categories["urls"].append(text)
        if _IP_RE.search(text) and len(categories["ips"]) < 50:
            categories["ips"].append(text)
        if _PATH_RE.search(text) and len(categories["paths"]) < 50:
            categories["paths"].append(text)
        if _DLL_RE.search(text) and len(categories["libraries_and_packs"]) < 50:
            categories["libraries_and_packs"].append(text)

    return {
        "count": len(items),
        "truncated": truncated,
        "categories": categories,
        "strings": items,
    }


_ENGINE_SIGNATURES: list[tuple[str, str, list[bytes]]] = [
    ("Unreal Engine", "game-engine", [b"UnrealEngine", b"UE4-", b"UE5-", b"FNamePool", b"UWorld", b".uasset"]),
    ("Unity (IL2CPP)", "game-engine", [b"GameAssembly.dll", b"global-metadata.dat", b"il2cpp_init", b"UnityPlayer"]),
    ("Unity (Mono)", "game-engine", [b"Assembly-CSharp.dll", b"mono-2.0-bdwgc.dll", b"UnityEngine"]),
    ("Godot Engine", "game-engine", [b"GDPC", b"Godot Engine", b"GDScript", b"res://"]),
    ("Electron", "desktop-runtime", [b"electron.asar", b"app.asar", b"Electron/", b"ELECTRON_RUN_AS_NODE"]),
    ("PyInstaller", "packager", [b"MEI\x0c\x0b\x0a\x0b\x0e", b"pyi-runtime-tmpdir", b"PYZ-00.pyz"]),
    ("Go Runtime", "language-runtime", [b"Go build ID:", b"runtime.gopanic", b"go.buildid"]),
    ("Rust Binary", "language-runtime", [b"rustc/", b"panicked at", b"core::panicking"]),
    (".NET / CLR", "language-runtime", [b"mscoree.dll", b"BSJB", b"_CorExeMain", b"System.Runtime"]),
]


def fingerprint_target(path: Path, sample_bytes: bytes | None = None) -> dict[str, Any]:
    """Detect engines, frameworks, and runtimes for a file or project directory."""
    detections: list[dict[str, Any]] = []
    file_kind = "directory" if path.is_dir() else sniff_format(sample_bytes or b"", path.name)

    if path.is_dir():
        names: list[str] = []
        for idx, p in enumerate(path.rglob("*")):
            if idx >= 1500:
                break
            names.append(p.name)
        joined = "\n".join(names).encode("utf-8", errors="ignore")
        for engine_name, category, markers in _ENGINE_SIGNATURES:
            matched = [m.decode("latin1") for m in markers if m in joined]
            if matched:
                detections.append(
                    {
                        "name": engine_name,
                        "category": category,
                        "confidence": min(0.95, 0.55 + 0.15 * len(matched)),
                        "markers": matched,
                    }
                )
        # Source project markers
        name_set = set(names)
        if "Cargo.toml" in name_set:
            detections.append({"name": "Rust Cargo Workspace", "category": "source-stack", "confidence": 0.99, "markers": ["Cargo.toml"]})
        if "pyproject.toml" in name_set or "requirements.txt" in name_set:
            detections.append({"name": "Python Project", "category": "source-stack", "confidence": 0.95, "markers": ["pyproject.toml/requirements.txt"]})
        if "package.json" in name_set:
            detections.append({"name": "Node.js / Web Project", "category": "source-stack", "confidence": 0.95, "markers": ["package.json"]})
        if "CMakeLists.txt" in name_set:
            detections.append({"name": "C/C++ CMake Project", "category": "source-stack", "confidence": 0.95, "markers": ["CMakeLists.txt"]})
    else:
        blob = sample_bytes or b""
        for engine_name, category, markers in _ENGINE_SIGNATURES:
            matched = [m.decode("latin1") for m in markers if m in blob]
            if matched:
                detections.append(
                    {
                        "name": engine_name,
                        "category": category,
                        "confidence": min(0.98, 0.6 + 0.15 * len(matched)),
                        "markers": matched,
                    }
                )

    detections.sort(key=lambda d: d["confidence"], reverse=True)
    return {
        "file_kind": file_kind,
        "detection_count": len(detections),
        "detections": detections,
    }
