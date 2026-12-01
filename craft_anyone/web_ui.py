"""Zero-dependency local Web Workbench for Craft Anyone 2.0."""

from __future__ import annotations

import json
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .ledger import EvidenceLedger
from .models import AnalysisMode, ExecutionContext, PathSandbox
from .registry import ToolRegistry

_INDEX_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Craft Anyone 2.0 — Workbench</title>
<style>
  :root { --bg:#0d1117; --panel:#161b22; --border:#30363d; --text:#e6edf3; --muted:#8b949e; --accent:#58a6ff; --ok:#3fb950; --warn:#d29922; --err:#f85149; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); display:flex; flex-direction:column; min-height:100vh; }
  header { display:flex; align-items:center; justify-content:space-between; padding:12px 20px; background:var(--panel); border-bottom:1px solid var(--border); }
  header h1 { margin:0; font-size:17px; letter-spacing:.3px; }
  .badge { font-size:12px; padding:3px 8px; border-radius:999px; border:1px solid var(--border); background:#0d1117; color:var(--accent); }
  main { display:grid; grid-template-columns:300px 1fr; flex:1; min-height:0; }
  aside { border-right:1px solid var(--border); padding:14px; overflow-y:auto; background:#0f141b; }
  section { padding:18px; overflow-y:auto; display:flex; flex-direction:column; gap:14px; }
  .tool-item { width:100%; text-align:left; background:transparent; border:1px solid transparent; color:var(--text); padding:8px 10px; border-radius:6px; cursor:pointer; margin-bottom:4px; }
  .tool-item:hover, .tool-item.active { background:var(--panel); border-color:var(--border); }
  .tool-item small { display:block; color:var(--muted); font-size:11px; margin-top:2px; }
  .card { background:var(--panel); border:1px solid var(--border); border-radius:8px; padding:14px; }
  label { display:block; font-size:12px; color:var(--muted); margin-bottom:6px; }
  textarea, select { width:100%; background:#0d1117; color:var(--text); border:1px solid var(--border); border-radius:6px; padding:8px; font-family:ui-monospace,monospace; font-size:13px; }
  button.primary { background:var(--accent); color:#0d1117; border:none; border-radius:6px; padding:8px 14px; font-weight:600; cursor:pointer; }
  pre { background:#0d1117; border:1px solid var(--border); border-radius:6px; padding:12px; overflow:auto; font-size:12px; max-height:420px; }
  .row { display:flex; gap:10px; align-items:center; flex-wrap:wrap; }
  .bars { display:flex; align-items:flex-end; gap:3px; height:80px; margin-top:8px; }
  .bar { flex:1; background:var(--accent); border-radius:2px 2px 0 0; min-width:4px; }
</style>
</head>
<body>
<header>
  <div class="row">
    <h1>Craft Anyone 2.0</h1>
    <span class="badge">Workbench</span>
  </div>
  <div class="row">
    <label for="mode" style="margin:0">Mode:</label>
    <select id="mode" style="width:auto">
      <option value="clean-room">Clean Room (default)</option>
      <option value="deep">Deep (private targets)</option>
    </select>
    <button class="primary" onclick="loadLedger()">Refresh Ledger</button>
  </div>
</header>
<main>
  <aside>
    <div style="font-size:12px;color:var(--muted);margin-bottom:8px;">REGISTERED TOOLS</div>
    <div id="tool-list">Loading...</div>
  </aside>
  <section>
    <div class="card">
      <div class="row" style="justify-content:space-between;margin-bottom:8px;">
        <strong id="selected-tool">Select a tool on the left</strong>
        <span id="selected-policy" class="badge"></span>
      </div>
      <div id="selected-desc" style="font-size:13px;color:var(--muted);margin-bottom:10px;"></div>
      <label for="args-input">Arguments (JSON)</label>
      <textarea id="args-input" rows="5">{}</textarea>
      <div class="row" style="margin-top:10px;">
        <button class="primary" onclick="runTool()">Run Tool</button>
        <span id="run-status" style="font-size:13px;color:var(--muted);"></span>
      </div>
    </div>
    <div class="card">
      <strong>Result</strong>
      <div id="entropy-bars" class="bars" style="display:none"></div>
      <pre id="output">Run any tool to inspect structured EvidenceRecord output.</pre>
    </div>
    <div class="card">
      <strong>Evidence Ledger (recent)</strong>
      <pre id="ledger-out">Loading...</pre>
    </div>
  </section>
</main>
<script>
let tools = [];
let activeTool = null;
async function init() {
  const res = await fetch('/api/tools');
  const data = await res.json();
  tools = data.tools || [];
  const list = document.getElementById('tool-list');
  list.innerHTML = '';
  for (const t of tools) {
    const btn = document.createElement('button');
    btn.className = 'tool-item';
    btn.innerHTML = `<strong>${t.id}</strong><small>${t.toolset} · ${t.clean_room_allowed ? 'clean-room' : 'deep'}</small>`;
    btn.onclick = () => selectTool(t, btn);
    list.appendChild(btn);
  }
  if (tools.length) selectTool(tools[0], list.firstChild);
  loadLedger();
}
function selectTool(t, el) {
  activeTool = t;
  document.querySelectorAll('.tool-item').forEach(b => b.classList.remove('active'));
  if (el) el.classList.add('active');
  document.getElementById('selected-tool').textContent = t.id;
  document.getElementById('selected-policy').textContent = t.clean_room_allowed ? 'Clean-Room Safe' : 'Deep Mode Required';
  document.getElementById('selected-desc').textContent = t.description;
  const props = (t.input_schema && t.input_schema.properties) || {};
  const sample = {};
  for (const k of Object.keys(props)) sample[k] = props[k].default ?? "";
  document.getElementById('args-input').value = JSON.stringify(sample, null, 2);
}
async function runTool() {
  if (!activeTool) return;
  const statusEl = document.getElementById('run-status');
  statusEl.textContent = 'Running...';
  let parsedArgs = {};
  try { parsedArgs = JSON.parse(document.getElementById('args-input').value || '{}'); }
  catch (e) { statusEl.textContent = 'Invalid JSON arguments'; return; }
  const mode = document.getElementById('mode').value;
  const res = await fetch('/api/call', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ tool: activeTool.id, args: parsedArgs, mode })
  });
  const rec = await res.json();
  statusEl.textContent = `${rec.status.toUpperCase()} — ${rec.summary}`;
  document.getElementById('output').textContent = JSON.stringify(rec, null, 2);
  const bars = document.getElementById('entropy-bars');
  if (rec.data && Array.isArray(rec.data.buckets)) {
    bars.style.display = 'flex';
    bars.innerHTML = rec.data.buckets.map(b => {
      const pct = Math.max(4, Math.min(100, (b.entropy / 8) * 100));
      const color = b.entropy >= 7.2 ? '#f85149' : (b.entropy >= 6.0 ? '#d29922' : '#58a6ff');
      return `<div class="bar" style="height:${pct}%;background:${color}" title="offset 0x${b.offset.toString(16)}: ${b.entropy} bits/byte"></div>`;
    }).join('');
  } else {
    bars.style.display = 'none';
  }
  loadLedger();
}
async function loadLedger() {
  const res = await fetch('/api/ledger?limit=15');
  const data = await res.json();
  document.getElementById('ledger-out').textContent = JSON.stringify(data, null, 2);
}
init();
</script>
</body>
</html>
"""


def make_workbench_server(
    registry: ToolRegistry,
    workspace_dir: Path,
    host: str = "127.0.0.1",
    port: int = 7860,
    sandbox: PathSandbox | None = None,
) -> ThreadingHTTPServer:
    """Create a ThreadingHTTPServer for the local Craft Anyone 2.0 Web Workbench."""
    ledger = EvidenceLedger(workspace_dir)
    active_sandbox = sandbox or PathSandbox()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, payload: Any, status: int = HTTPStatus.OK) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/" or self.path.startswith("/?"):
                body = _INDEX_HTML.encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/api/tools":
                self._send_json(
                    {
                        "tools": [
                            {
                                "id": t.id,
                                "toolset": t.toolset,
                                "description": t.description,
                                "clean_room_allowed": t.clean_room_allowed,
                                "input_schema": t.input_schema,
                            }
                            for t in registry.list_tools()
                        ]
                    }
                )
                return
            if self.path.startswith("/api/ledger"):
                self._send_json(ledger.list_records(offset=0, limit=25))
                return
            self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/api/call":
                self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(min(length, 1024 * 1024))
            try:
                body = json.loads(raw.decode("utf-8"))
            except json.JSONDecodeError as exc:
                self._send_json({"error": f"Invalid JSON: {exc}"}, status=HTTPStatus.BAD_REQUEST)
                return
            tool_id = str(body.get("tool", ""))
            args = body.get("args") or {}
            mode_str = str(body.get("mode", "clean-room")).lower()
            mode = AnalysisMode.DEEP if mode_str == "deep" else AnalysisMode.CLEAN_ROOM
            ctx = ExecutionContext(mode=mode, workspace_dir=workspace_dir, sandbox=active_sandbox)
            rec = registry.call(tool_id, ctx, args)
            ledger.append(rec)
            self._send_json(rec.to_dict())

    return ThreadingHTTPServer((host, port), Handler)
