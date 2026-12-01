"""Pure-Python, bounds-checked binary, archive, database, and web format parsers."""

from __future__ import annotations

import io
import json
import math
import re
import sqlite3
import struct
import tarfile
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any


def shannon_entropy(data: bytes) -> float:
    """Return Shannon entropy in bits/byte [0.0, 8.0]."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    ent = 0.0
    for count in counts.values():
        p = count / length
        ent -= p * math.log2(p)
    return round(ent, 4)


def entropy_profile(data: bytes, buckets: int = 32) -> list[dict[str, Any]]:
    """Compute a chunked entropy heatmap across a file."""
    if not data:
        return []
    buckets = max(1, min(buckets, 128))
    chunk_size = max(1, (len(data) + buckets - 1) // buckets)
    profile: list[dict[str, Any]] = []
    for idx in range(0, len(data), chunk_size):
        chunk = data[idx : idx + chunk_size]
        profile.append(
            {
                "offset": idx,
                "size": len(chunk),
                "entropy": shannon_entropy(chunk),
            }
        )
    return profile


def sniff_format(data: bytes, filename: str = "") -> str:
    """Identify binary, archive, database, or web format from header bytes."""
    if len(data) >= 2 and data[:2] == b"MZ":
        if len(data) >= 0x40:
            pe_off = struct.unpack_from("<I", data, 0x3C)[0]
            if pe_off + 4 <= len(data) and data[pe_off : pe_off + 4] == b"PE\x00\x00":
                return "pe"
        return "dos-mz"
    if data[:4] == b"\x7fELF":
        return "elf"
    if data[:4] in (
        b"\xfe\xed\xfa\xce",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
    ):
        return "macho"
    if data[:4] in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca", b"\xca\xfe\xba\xbf"):
        if len(data) >= 8:
            val = struct.unpack_from(">I", data, 4)[0]
            if val <= 32:
                return "macho-fat"
        return "java-class"
    if data[:4] == b"\x00asm":
        return "wasm"
    if data[:4] == b"GDPC":
        return "godot-pck"
    if data[:16] == b"SQLite format 3\x00":
        return "sqlite"
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        ext = Path(filename).suffix.lower()
        if ext == ".apk":
            return "apk"
        if ext == ".jar":
            return "jar"
        return "zip"
    if len(data) >= 265 and data[257:262] == b"ustar":
        return "tar"
    if len(data) >= 17 and struct.unpack_from("<I", data, 0)[0] == 4 and data[16:17] == b"{":
        return "asar"
    if data[:4] == b"%PDF":
        return "pdf"
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "png"
    head_text = data[:256].lstrip()
    if head_text.startswith((b"<!DOCTYPE html", b"<!doctype html", b"<html", b"<HTML")):
        return "html"
    if head_text.startswith((b"{", b"[")):
        try:
            json.loads(data[:65536].decode("utf-8"))
            return "json"
        except Exception:
            pass
    if data and all(b in (9, 10, 13) or 32 <= b <= 126 for b in data[:512]):
        return "text"
    return "unknown"


_PE_MACHINES = {
    0x014C: "x86 (i386)",
    0x8664: "x86_64 (AMD64)",
    0x01C0: "ARM",
    0xAA64: "ARM64 (AArch64)",
}

_PE_SUBSYSTEMS = {
    1: "Native",
    2: "Windows GUI",
    3: "Windows CUI (Console)",
    9: "Windows CE GUI",
    10: "EFI Application",
}


def _rva_to_offset(rva: int, sections: list[dict[str, Any]]) -> int | None:
    for sec in sections:
        vaddr = sec["virtual_address"]
        span = max(sec["virtual_size"], sec["raw_size"])
        if vaddr <= rva < vaddr + span:
            raw_off = sec["raw_offset"] + (rva - vaddr)
            if raw_off < sec["raw_offset"] + sec["raw_size"]:
                return raw_off
    return None


def _read_cstr(data: bytes, offset: int, max_len: int = 256) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset, min(len(data), offset + max_len))
    if end == -1:
        end = min(len(data), offset + max_len)
    return data[offset:end].decode("ascii", errors="replace")


def parse_pe(data: bytes) -> dict[str, Any]:
    """Parse PE32/PE32+ headers, sections, entropy, CLR marker, imports, and exports."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("Not a valid MZ/PE binary.")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError("Invalid or truncated PE signature.")

    machine, num_sections, timestamp, _, _, opt_size, characteristics = struct.unpack_from(
        "<HHIIIHH", data, pe_off + 4
    )
    opt_off = pe_off + 24
    if opt_off + opt_size > len(data) or opt_size < 2:
        raise ValueError("Truncated PE optional header.")

    magic = struct.unpack_from("<H", data, opt_off)[0]
    is_pe64 = magic == 0x20B
    if magic not in (0x10B, 0x20B):
        raise ValueError(f"Unsupported PE optional magic: 0x{magic:x}")

    entry_rva = struct.unpack_from("<I", data, opt_off + 16)[0] if opt_size >= 20 else 0
    if is_pe64 and opt_size >= 112:
        image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
        subsystem = struct.unpack_from("<H", data, opt_off + 68)[0]
        num_rva_sizes = struct.unpack_from("<I", data, opt_off + 108)[0]
        dd_off = opt_off + 112
    elif not is_pe64 and opt_size >= 96:
        image_base = struct.unpack_from("<I", data, opt_off + 28)[0]
        subsystem = struct.unpack_from("<H", data, opt_off + 68)[0]
        num_rva_sizes = struct.unpack_from("<I", data, opt_off + 92)[0]
        dd_off = opt_off + 96
    else:
        image_base, subsystem, num_rva_sizes, dd_off = 0, 0, 0, opt_off + opt_size

    data_dirs: list[tuple[int, int]] = []
    max_dirs = min(num_rva_sizes, 16)
    for i in range(max_dirs):
        pos = dd_off + i * 8
        if pos + 8 <= opt_off + opt_size and pos + 8 <= len(data):
            data_dirs.append(struct.unpack_from("<II", data, pos))

    sec_off = opt_off + opt_size
    sections: list[dict[str, Any]] = []
    for i in range(min(num_sections, 96)):
        pos = sec_off + i * 40
        if pos + 40 > len(data):
            break
        raw_name, vsize, vaddr, raw_size, raw_ptr, _, _, _, _, sec_chars = struct.unpack_from(
            "<8sIIIIIIHHI", data, pos
        )
        name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace")
        sec_bytes = data[raw_ptr : min(len(data), raw_ptr + raw_size)] if raw_ptr < len(data) else b""
        ent = shannon_entropy(sec_bytes)
        sections.append(
            {
                "name": name,
                "virtual_address": vaddr,
                "virtual_size": vsize,
                "raw_offset": raw_ptr,
                "raw_size": raw_size,
                "characteristics": f"0x{sec_chars:08x}",
                "executable": bool(sec_chars & 0x20000000),
                "writable": bool(sec_chars & 0x80000000),
                "entropy": ent,
                "packed_suspect": ent >= 7.2 and raw_size >= 512,
            }
        )

    # Bounded import table parsing
    imports: list[dict[str, Any]] = []
    if len(data_dirs) > 1 and data_dirs[1][0] != 0:
        imp_off = _rva_to_offset(data_dirs[1][0], sections)
        if imp_off is not None:
            for idx in range(128):
                desc_pos = imp_off + idx * 20
                if desc_pos + 20 > len(data):
                    break
                ilt_rva, _, _, name_rva, iat_rva = struct.unpack_from("<IIIII", data, desc_pos)
                if ilt_rva == 0 and name_rva == 0 and iat_rva == 0:
                    break
                dll_off = _rva_to_offset(name_rva, sections)
                dll_name = _read_cstr(data, dll_off) if dll_off is not None else "<unknown>"
                thunk_rva = ilt_rva or iat_rva
                funcs: list[str] = []
                thunk_off = _rva_to_offset(thunk_rva, sections) if thunk_rva else None
                if thunk_off is not None:
                    step = 8 if is_pe64 else 4
                    ord_flag = 1 << 63 if is_pe64 else 1 << 31
                    fmt = "<Q" if is_pe64 else "<I"
                    for fidx in range(256):
                        tpos = thunk_off + fidx * step
                        if tpos + step > len(data):
                            break
                        val = struct.unpack_from(fmt, data, tpos)[0]
                        if val == 0:
                            break
                        if val & ord_flag:
                            funcs.append(f"ordinal#{val & 0xFFFF}")
                        else:
                            hint_off = _rva_to_offset(val & 0x7FFFFFFF, sections)
                            if hint_off is not None and hint_off + 2 < len(data):
                                funcs.append(_read_cstr(data, hint_off + 2))
                imports.append({"dll": dll_name, "functions": funcs, "count": len(funcs)})

    # Bounded export table parsing
    exports: list[str] = []
    if len(data_dirs) > 0 and data_dirs[0][0] != 0:
        exp_off = _rva_to_offset(data_dirs[0][0], sections)
        if exp_off is not None and exp_off + 40 <= len(data):
            _, _, _, _, _, _, _, num_names, _, names_rva, _ = struct.unpack_from(
                "<IIHHIIIIIII", data, exp_off
            )
            names_off = _rva_to_offset(names_rva, sections)
            if names_off is not None:
                for i in range(min(num_names, 512)):
                    npos = names_off + i * 4
                    if npos + 4 > len(data):
                        break
                    fn_rva = struct.unpack_from("<I", data, npos)[0]
                    fn_off = _rva_to_offset(fn_rva, sections)
                    if fn_off is not None:
                        exports.append(_read_cstr(data, fn_off))

    clr_present = len(data_dirs) > 14 and data_dirs[14][0] != 0 and data_dirs[14][1] > 0

    return {
        "format": "PE32+" if is_pe64 else "PE32",
        "machine": _PE_MACHINES.get(machine, f"0x{machine:04x}"),
        "timestamp": timestamp,
        "characteristics": f"0x{characteristics:04x}",
        "is_dll": bool(characteristics & 0x2000),
        "entry_point_rva": f"0x{entry_rva:08x}",
        "image_base": f"0x{image_base:016x}" if is_pe64 else f"0x{image_base:08x}",
        "subsystem": _PE_SUBSYSTEMS.get(subsystem, f"Unknown ({subsystem})"),
        "is_dotnet_clr": clr_present,
        "section_count": len(sections),
        "sections": sections,
        "imports": imports,
        "exports": exports,
        "overall_entropy": shannon_entropy(data),
    }


_ELF_MACHINES = {
    3: "x86",
    40: "ARM",
    62: "x86_64",
    183: "AArch64",
    243: "RISC-V",
}

_ELF_TYPES = {
    1: "ET_REL (Relocatable)",
    2: "ET_EXEC (Executable)",
    3: "ET_DYN (Shared / PIE)",
    4: "ET_CORE (Core)",
}


def parse_elf(data: bytes) -> dict[str, Any]:
    """Parse ELF32/ELF64 headers and section table."""
    if len(data) < 52 or data[:4] != b"\x7fELF":
        raise ValueError("Not a valid ELF binary.")
    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        raise ValueError("Unsupported ELF class or endianness.")
    endian = "<" if ei_data == 1 else ">"
    is_64 = ei_class == 2

    if is_64:
        if len(data) < 64:
            raise ValueError("Truncated ELF64 header.")
        e_type, e_machine, _, e_entry, e_phoff, e_shoff, _, _, _, e_phnum, e_shentsize, e_shnum, e_shstrndx = (
            struct.unpack_from(f"{endian}HHIQQQIHHHHHH", data, 16)
        )
    else:
        e_type, e_machine, _, e_entry, e_phoff, e_shoff, _, _, _, e_phnum, e_shentsize, e_shnum, e_shstrndx = (
            struct.unpack_from(f"{endian}HHIIIIIHHHHHH", data, 16)
        )

    sections: list[dict[str, Any]] = []
    shstr_bytes = b""
    if e_shoff and e_shentsize and e_shstrndx < e_shnum:
        str_hdr_off = e_shoff + e_shstrndx * e_shentsize
        if is_64 and str_hdr_off + 64 <= len(data):
            _, _, _, _, sh_off, sh_size = struct.unpack_from(f"{endian}IIQQQQ", data, str_hdr_off)
            shstr_bytes = data[sh_off : min(len(data), sh_off + sh_size)]
        elif not is_64 and str_hdr_off + 40 <= len(data):
            _, _, _, _, sh_off, sh_size = struct.unpack_from(f"{endian}IIIIII", data, str_hdr_off)
            shstr_bytes = data[sh_off : min(len(data), sh_off + sh_size)]

    for i in range(min(e_shnum, 128)):
        pos = e_shoff + i * e_shentsize
        if is_64 and pos + 64 <= len(data):
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
                f"{endian}IIQQQQ", data, pos
            )
        elif not is_64 and pos + 40 <= len(data):
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
                f"{endian}IIIIII", data, pos
            )
        else:
            break
        name = _read_cstr(shstr_bytes, sh_name) if shstr_bytes else f"section_{i}"
        sec_blob = data[sh_offset : min(len(data), sh_offset + sh_size)] if sh_type != 8 else b""
        sections.append(
            {
                "name": name,
                "type": sh_type,
                "address": f"0x{sh_addr:x}",
                "offset": sh_offset,
                "size": sh_size,
                "executable": bool(sh_flags & 0x4),
                "writable": bool(sh_flags & 0x1),
                "entropy": shannon_entropy(sec_blob),
            }
        )

    return {
        "format": "ELF64" if is_64 else "ELF32",
        "endianness": "little" if ei_data == 1 else "big",
        "type": _ELF_TYPES.get(e_type, f"0x{e_type:x}"),
        "machine": _ELF_MACHINES.get(e_machine, f"0x{e_machine:x}"),
        "entry_point": f"0x{e_entry:x}",
        "program_headers": e_phnum,
        "section_count": len(sections),
        "sections": sections,
        "overall_entropy": shannon_entropy(data),
    }


_MACHO_CPUS = {
    7: "x86",
    0x01000007: "x86_64",
    12: "ARM",
    0x0100000C: "ARM64",
}


def parse_macho(data: bytes) -> dict[str, Any]:
    """Parse Mach-O 32/64 and Fat Universal binaries."""
    if len(data) < 28:
        raise ValueError("Truncated Mach-O binary.")
    magic = data[:4]
    if magic in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca", b"\xca\xfe\xba\xbf"):
        nfat = struct.unpack_from(">I", data, 4)[0]
        arches = []
        for i in range(min(nfat, 16)):
            pos = 8 + i * 20
            if pos + 20 > len(data):
                break
            cputype, cpusub, offset, size, _ = struct.unpack_from(">IIIII", data, pos)
            arches.append(
                {
                    "cpu": _MACHO_CPUS.get(cputype, f"0x{cputype:x}"),
                    "subtype": cpusub,
                    "offset": offset,
                    "size": size,
                }
            )
        return {
            "format": "Mach-O Fat Universal",
            "architectures": arches,
            "overall_entropy": shannon_entropy(data),
        }

    is_64 = magic in (b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe")
    endian = "<" if magic in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe") else ">"
    hdr_size = 32 if is_64 else 28
    if len(data) < hdr_size:
        raise ValueError("Truncated Mach-O header.")
    cputype, cpusub, filetype, ncmds, sizeofcmds, flags = struct.unpack_from(
        f"{endian}IIIIII", data, 4
    )
    dylibs: list[str] = []
    pos = hdr_size
    for _ in range(min(ncmds, 256)):
        if pos + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from(f"{endian}II", data, pos)
        if cmdsize < 8 or pos + cmdsize > len(data):
            break
        if cmd in (0xC, 0x18, 0x80000018) and cmdsize >= 24:  # LC_LOAD_*DYLIB
            name_off = struct.unpack_from(f"{endian}I", data, pos + 8)[0]
            if name_off < cmdsize:
                dylibs.append(_read_cstr(data, pos + name_off, cmdsize - name_off))
        pos += cmdsize

    return {
        "format": "Mach-O 64" if is_64 else "Mach-O 32",
        "cpu": _MACHO_CPUS.get(cputype, f"0x{cputype:x}"),
        "subtype": cpusub,
        "filetype": filetype,
        "load_commands": ncmds,
        "flags": f"0x{flags:08x}",
        "dylibs": dylibs,
        "overall_entropy": shannon_entropy(data),
    }


def parse_archive(path: Path, max_entries: int = 300) -> dict[str, Any]:
    """Inspect ZIP/APK/JAR/TAR archives with strict entry caps."""
    if zipfile.is_zipfile(path):
        entries: list[dict[str, Any]] = []
        total_uncompressed = 0
        kind = "zip"
        with zipfile.ZipFile(path, "r") as zf:
            infos = zf.infolist()
            names = {i.filename for i in infos}
            if "AndroidManifest.xml" in names:
                kind = "apk"
            elif "META-INF/MANIFEST.MF" in names:
                kind = "jar"
            for info in infos[:max_entries]:
                total_uncompressed += info.file_size
                entries.append(
                    {
                        "name": info.filename,
                        "size": info.file_size,
                        "compressed_size": info.compress_size,
                    }
                )
            return {
                "format": kind,
                "total_entries": len(infos),
                "truncated": len(infos) > max_entries,
                "listed_uncompressed_bytes": total_uncompressed,
                "entries": entries,
            }

    if tarfile.is_tarfile(path):
        entries = []
        total_size = 0
        with tarfile.open(path, "r:*") as tf:
            members = tf.getmembers()
            for m in members[:max_entries]:
                total_size += m.size
                entries.append({"name": m.name, "size": m.size, "is_dir": m.isdir()})
            return {
                "format": "tar",
                "total_entries": len(members),
                "truncated": len(members) > max_entries,
                "listed_bytes": total_size,
                "entries": entries,
            }

    raise ValueError("Unsupported or invalid archive format.")


def parse_sqlite(path: Path) -> dict[str, Any]:
    """Inspect SQLite schema and row counts in strict read-only mode."""
    uri = f"file:{path.as_posix()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    try:
        cur = conn.cursor()
        tables: list[dict[str, Any]] = []
        for name, sql in cur.execute(
            "SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' LIMIT 100"
        ).fetchall():
            safe_name = name.replace('"', '""')
            count = cur.execute(f'SELECT COUNT(*) FROM "{safe_name}"').fetchone()[0]
            tables.append({"name": name, "row_count": count, "sql": sql})
        return {"format": "sqlite", "table_count": len(tables), "tables": tables}
    finally:
        conn.close()


def parse_web_asset(text: str) -> dict[str, Any]:
    """Extract structural metadata from HTML/CSS/JS assets."""
    title_match = re.search(r"<title[^>]*>(.*?)</title>", text, re.IGNORECASE | re.DOTALL)
    scripts = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', text, re.IGNORECASE)
    links = re.findall(r'<link[^>]+href=["\']([^"\']+)["\']', text, re.IGNORECASE)
    forms = re.findall(r'<form[^>]*action=["\']([^"\']*)["\']', text, re.IGNORECASE)
    endpoints = sorted(
        set(re.findall(r"(?:https?://[^\s\"'<>`]+|/(?:api|v[0-9]+)/[A-Za-z0-9_./-]+)", text))
    )[:100]
    css_vars = sorted(set(re.findall(r"--[a-zA-Z0-9_-]+\s*:", text)))[:100]
    return {
        "title": title_match.group(1).strip() if title_match else None,
        "scripts": scripts[:100],
        "stylesheets_and_links": links[:100],
        "form_actions": forms[:50],
        "endpoints": endpoints,
        "css_variables": [v.rstrip(":").strip() for v in css_vars],
    }
