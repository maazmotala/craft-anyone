"""Comprehensive unit and integration tests for Craft Anyone 2.0."""

from __future__ import annotations

import json
import sqlite3
import struct
import tempfile
import threading
import unittest
import urllib.request
import zipfile
from pathlib import Path

from craft_anyone import AnalysisMode, ExecutionContext, PathSandbox, create_default_registry
from craft_anyone.cli import main as cli_main
from craft_anyone.mcp_server import McpServer
from craft_anyone.web_ui import make_workbench_server


def _build_synthetic_pe64(extra_text: bytes = b"\x48\x8b\x05\x11\x22\x33\x44\xe8\x99\x00\x00\x00") -> bytes:
    """Create a minimal valid PE32+ binary with a .text section."""
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    pe_sig = b"PE\x00\x00"
    coff = struct.pack("<HHIIIHH", 0x8664, 1, 0x65000000, 0, 0, 240, 0x0022)
    opt = bytearray(240)
    struct.pack_into("<H", opt, 0, 0x20B)  # PE32+
    struct.pack_into("<I", opt, 16, 0x1000)  # EntryPoint RVA
    struct.pack_into("<Q", opt, 24, 0x140000000)  # ImageBase
    struct.pack_into("<H", opt, 68, 3)  # CUI
    struct.pack_into("<I", opt, 108, 16)  # NumberOfRvaAndSizes

    raw_off = 0x200
    raw_payload = extra_text + b"\x00" * max(0, 0x200 - len(extra_text))
    sec_hdr = struct.pack(
        "<8sIIIIIIHHI",
        b".text\x00\x00\x00",
        len(extra_text),
        0x1000,
        len(raw_payload),
        raw_off,
        0,
        0,
        0,
        0,
        0x60000020,
    )
    headers = bytes(dos) + pe_sig + coff + bytes(opt) + sec_hdr
    pad = b"\x00" * (raw_off - len(headers))
    return headers + pad + raw_payload


def _build_synthetic_elf64() -> bytes:
    """Create a minimal valid ELF64 little-endian executable header."""
    hdr = bytearray(64)
    hdr[0:4] = b"\x7fELF"
    hdr[4] = 2  # ELF64
    hdr[5] = 1  # little-endian
    hdr[6] = 1  # version
    struct.pack_into("<HHIQQQIHHHHHH", hdr, 16, 2, 62, 1, 0x401000, 0, 0, 0, 64, 0, 0, 64, 0, 0)
    return bytes(hdr) + b"rustc/1.97 panicked at https://example.com\x00"


def _build_synthetic_macho64() -> bytes:
    """Create a minimal Mach-O 64-bit header with one LC_LOAD_DYLIB command."""
    dylib_path = b"/usr/lib/libSystem.B.dylib\x00"
    cmd_size = (24 + len(dylib_path) + 7) & ~7
    dylib_cmd = struct.pack("<IIIIII", 0xC, cmd_size, 24, 0, 0, 0) + dylib_path
    dylib_cmd += b"\x00" * (cmd_size - len(dylib_cmd))
    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 1, cmd_size, 0, 0)
    return hdr + dylib_cmd


class CraftAnyoneTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.registry = create_default_registry()
        self.deep_ctx = ExecutionContext(mode=AnalysisMode.DEEP, workspace_dir=self.root)
        self.clean_ctx = ExecutionContext(mode=AnalysisMode.CLEAN_ROOM, workspace_dir=self.root)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_clean_room_blocks_deep_tools(self) -> None:
        pe_file = self.root / "sample.exe"
        pe_file.write_bytes(_build_synthetic_pe64())
        rec = self.registry.call("binary_inspect_pe", self.clean_ctx, {"target": str(pe_file)})
        self.assertEqual(rec.status, "refused")
        self.assertIn("--deep", rec.summary)

    def test_pe_elf_macho_parsers_and_entropy(self) -> None:
        pe_file = self.root / "sample.exe"
        pe_file.write_bytes(_build_synthetic_pe64(b"\x48\x8b\x05\xaa\xbb\xcc\xdd\xe8GameAssembly.dll\x00"))
        pe_rec = self.registry.call("binary_inspect_pe", self.deep_ctx, {"target": str(pe_file)})
        self.assertEqual(pe_rec.status, "ok")
        self.assertEqual(pe_rec.data["format"], "PE32+")
        self.assertEqual(pe_rec.data["machine"], "x86_64 (AMD64)")
        self.assertEqual(pe_rec.data["sections"][0]["name"], ".text")

        elf_file = self.root / "sample.elf"
        elf_file.write_bytes(_build_synthetic_elf64())
        elf_rec = self.registry.call("binary_inspect_elf", self.deep_ctx, {"target": str(elf_file)})
        self.assertEqual(elf_rec.status, "ok")
        self.assertEqual(elf_rec.data["format"], "ELF64")
        self.assertEqual(elf_rec.data["machine"], "x86_64")

        macho_file = self.root / "sample.macho"
        macho_file.write_bytes(_build_synthetic_macho64())
        m_rec = self.registry.call("binary_inspect_macho", self.deep_ctx, {"target": str(macho_file)})
        self.assertEqual(m_rec.status, "ok")
        self.assertEqual(m_rec.data["cpu"], "ARM64")
        self.assertIn("/usr/lib/libSystem.B.dylib", m_rec.data["dylibs"])

        ent_rec = self.registry.call("binary_entropy_profile", self.deep_ctx, {"target": str(pe_file), "buckets": 8})
        self.assertEqual(ent_rec.status, "ok")
        self.assertGreater(len(ent_rec.data["buckets"]), 0)

    def test_aob_strings_and_fingerprint(self) -> None:
        pe_file = self.root / "game.exe"
        payload = (
            b"\x48\x8b\x05\x11\x22\x33\x44\xe8"
            + b"https://api.example.com/v1/login\x00"
            + "UnrealEngine".encode("utf-16le")
            + b"\x00\x00GameAssembly.dll\x00global-metadata.dat\x00"
        )
        pe_file.write_bytes(_build_synthetic_pe64(payload))

        aob = self.registry.call("scan_aob", self.deep_ctx, {"target": str(pe_file), "pattern": "48 8B ?? 11 ?? 33 44 E8"})
        self.assertEqual(aob.status, "ok")
        self.assertEqual(aob.data["match_count"], 1)

        strs = self.registry.call("scan_strings", self.deep_ctx, {"target": str(pe_file)})
        self.assertEqual(strs.status, "ok")
        self.assertTrue(any("api.example.com" in u for u in strs.data["categories"]["urls"]))
        self.assertTrue(any(s["encoding"] == "utf16le" and "UnrealEngine" in s["value"] for s in strs.data["strings"]))

        fp = self.registry.call("scan_fingerprint", self.deep_ctx, {"target": str(pe_file)})
        self.assertEqual(fp.status, "ok")
        names = [d["name"] for d in fp.data["detections"]]
        self.assertIn("Unity (IL2CPP)", names)

    def test_archive_sqlite_and_web(self) -> None:
        apk_path = self.root / "demo.apk"
        with zipfile.ZipFile(apk_path, "w") as zf:
            zf.writestr("AndroidManifest.xml", b"manifest")
            zf.writestr("classes.dex", b"dex")
        arc = self.registry.call("archive_inspect", self.deep_ctx, {"target": str(apk_path)})
        self.assertEqual(arc.status, "ok")
        self.assertEqual(arc.data["format"], "apk")
        self.assertEqual(arc.data["total_entries"], 2)

        db_path = self.root / "save.db"
        conn = sqlite3.connect(db_path)
        conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
        conn.execute("INSERT INTO items (name) VALUES ('sword'), ('shield')")
        conn.commit()
        conn.close()
        db_rec = self.registry.call("db_inspect_sqlite", self.deep_ctx, {"target": str(db_path)})
        self.assertEqual(db_rec.status, "ok")
        self.assertEqual(db_rec.data["tables"][0]["row_count"], 2)

        html_path = self.root / "page.html"
        html_path.write_text(
            "<html><head><title>Demo</title><style>:root{--brand:#fff;}</style></head>"
            '<body><script src="/app.js"></script><a href="https://example.org/api/v1/items">x</a></body></html>',
            encoding="utf-8",
        )
        web_rec = self.registry.call("web_inspect_html", self.clean_ctx, {"target": str(html_path)})
        self.assertEqual(web_rec.status, "ok")
        self.assertEqual(web_rec.data["title"], "Demo")
        self.assertIn("--brand", web_rec.data["css_variables"])

    def test_diff_binaries_and_directories(self) -> None:
        v1 = self.root / "v1.exe"
        v2 = self.root / "v2.exe"
        v1.write_bytes(_build_synthetic_pe64(b"build_v1_string\x00"))
        v2.write_bytes(_build_synthetic_pe64(b"build_v2_string\x00new_feature_flag\x00"))
        diff = self.registry.call("diff_targets", self.deep_ctx, {"left": str(v1), "right": str(v2)})
        self.assertEqual(diff.status, "ok")
        self.assertFalse(diff.data["identical"])
        self.assertIn("new_feature_flag", diff.data["strings_added"])

        d1, d2 = self.root / "d1", self.root / "d2"
        d1.mkdir()
        d2.mkdir()
        (d1 / "a.txt").write_text("one", encoding="utf-8")
        (d2 / "a.txt").write_text("two", encoding="utf-8")
        (d2 / "b.txt").write_text("new", encoding="utf-8")
        ddiff = self.registry.call("diff_targets", self.clean_ctx, {"left": str(d1), "right": str(d2)})
        self.assertEqual(ddiff.status, "ok")
        self.assertEqual(ddiff.data["added"], ["b.txt"])
        self.assertEqual(ddiff.data["modified"], ["a.txt"])

    def test_rebuild_pipeline_and_cli(self) -> None:
        out_dir = self.root / "rebuilt_app"
        exit_code = cli_main(
            [
                "--workspace",
                str(self.root),
                "rebuild",
                "example-target",
                "Build a clean-room CLI tool",
                "--name",
                "demo_cli",
                "--stack",
                "python",
                "--out",
                str(out_dir),
            ]
        )
        self.assertEqual(exit_code, 0)
        self.assertTrue((out_dir / "craft.json").is_file())
        self.assertTrue((out_dir / "SPEC.md").is_file())
        self.assertTrue((out_dir / "demo_cli" / "main.py").is_file())

    def test_mcp_server_and_sandbox_containment(self) -> None:
        read_dir = self.root / "allowed_read"
        write_dir = self.root / "allowed_write"
        outside = self.root / "secret.txt"
        read_dir.mkdir()
        write_dir.mkdir()
        outside.write_text("top-secret", encoding="utf-8")
        (read_dir / "ok.html").write_text("<title>Safe</title>", encoding="utf-8")

        server = McpServer(self.registry, read_root=read_dir, write_root=write_dir, mode=AnalysisMode.CLEAN_ROOM)
        init_resp = server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertEqual(init_resp["result"]["serverInfo"]["version"], "2.0.0")

        list_resp = server.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        self.assertGreaterEqual(len(list_resp["result"]["tools"]), 17)

        # Escape attempt must be refused
        esc_resp = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "core_sniff", "arguments": {"target": str(outside)}},
            }
        )
        self.assertTrue(esc_resp["result"]["isError"])
        self.assertIn("outside read root", esc_resp["result"]["content"][0]["text"])

        # Allowed path succeeds
        ok_resp = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "web_inspect_html", "arguments": {"target": str(read_dir / "ok.html")}},
            }
        )
        self.assertFalse(ok_resp["result"]["isError"])

    def test_plugin_loader_and_web_workbench(self) -> None:
        plugin_dir = self.root / ".craft-anyone" / "plugins"
        plugin_dir.mkdir(parents=True)
        (plugin_dir / "hello_plugin.py").write_text(
            "from craft_anyone.models import EvidenceRecord, ToolSpec\n"
            "def register_tools(registry):\n"
            "    registry.register(ToolSpec(\n"
            "        id='plugin_ping', toolset='plugin', description='Plugin ping',\n"
            "        clean_room_allowed=True, input_schema={'type':'object','properties':{}},\n"
            "        handler=lambda ctx, args: EvidenceRecord(tool='plugin_ping', target='', mode=ctx.mode.value, status='ok', summary='pong', data={'pong': True})\n"
            "    ))\n",
            encoding="utf-8",
        )
        reg = create_default_registry(plugin_dir=plugin_dir)
        rec = reg.call("plugin_ping", self.clean_ctx, {})
        self.assertEqual(rec.status, "ok")
        self.assertTrue(rec.data["pong"])

        # Spin up local Web Workbench on ephemeral port 0
        httpd = make_workbench_server(reg, workspace_dir=self.root, host="127.0.0.1", port=0, sandbox=PathSandbox())
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/tools", timeout=3) as resp:
                tools_payload = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(any(t["id"] == "plugin_ping" for t in tools_payload["tools"]))

            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/call",
                data=json.dumps({"tool": "plugin_ping", "args": {}, "mode": "clean-room"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=3) as resp:
                call_payload = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(call_payload["summary"], "pong")
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()
