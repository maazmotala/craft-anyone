"""Append-only evidence ledger with paging and Markdown/HTML report export."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from .models import EvidenceRecord


class EvidenceLedger:
    """Stores structured EvidenceRecords in `.craft-anyone/evidence.jsonl`."""

    def __init__(self, workspace_dir: Path) -> None:
        self.root = workspace_dir / ".craft-anyone"
        self.path = self.root / "evidence.jsonl"

    def append(self, record: EvidenceRecord) -> Path:
        self.root.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record.to_dict(), ensure_ascii=False) + "\n")
        return self.path

    def list_records(
        self,
        offset: int = 0,
        limit: int = 50,
        tool: str | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        if not self.path.is_file():
            return {"total": 0, "offset": offset, "limit": limit, "items": []}
        records: list[dict[str, Any]] = []
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if tool and item.get("tool") != tool:
                    continue
                if status and item.get("status") != status:
                    continue
                records.append(item)
        total = len(records)
        page = records[max(0, offset) : max(0, offset) + max(1, limit)]
        return {"total": total, "offset": offset, "limit": limit, "items": page}

    def export_markdown(self) -> str:
        listing = self.list_records(offset=0, limit=10_000)
        lines = [
            "# Craft Anyone 2.0 — Evidence Ledger",
            "",
            f"Total records: **{listing['total']}**",
            "",
            "| ID | Timestamp (UTC) | Mode | Tool | Status | Confidence | Target | Summary |",
            "|---|---|---|---|---|---:|---|---|",
        ]
        for rec in listing["items"]:
            summary = str(rec.get("summary", "")).replace("|", "\\|").replace("\n", " ")
            target = str(rec.get("target", "")).replace("|", "\\|")
            lines.append(
                f"| `{rec.get('id')}` | {rec.get('timestamp_utc')} | {rec.get('mode')} | "
                f"`{rec.get('tool')}` | {rec.get('status')} | {rec.get('confidence', 0):.2f} | "
                f"`{target}` | {summary} |"
            )
        return "\n".join(lines) + "\n"

    def export_html(self) -> str:
        listing = self.list_records(offset=0, limit=10_000)
        rows = []
        for rec in listing["items"]:
            rows.append(
                "<tr>"
                f"<td><code>{html.escape(str(rec.get('id', '')))}</code></td>"
                f"<td>{html.escape(str(rec.get('timestamp_utc', '')))}</td>"
                f"<td>{html.escape(str(rec.get('mode', '')))}</td>"
                f"<td><code>{html.escape(str(rec.get('tool', '')))}</code></td>"
                f"<td>{html.escape(str(rec.get('status', '')))}</td>"
                f"<td>{float(rec.get('confidence', 0)):.2f}</td>"
                f"<td><code>{html.escape(str(rec.get('target', '')))}</code></td>"
                f"<td>{html.escape(str(rec.get('summary', '')))}</td>"
                "</tr>"
            )
        body_rows = "\n".join(rows) if rows else "<tr><td colspan='8'>No records yet.</td></tr>"
        return (
            "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<title>Craft Anyone 2.0 Evidence Ledger</title>"
            "<style>body{font-family:system-ui,sans-serif;background:#0d1117;color:#e6edf3;padding:24px}"
            "table{border-collapse:collapse;width:100%;font-size:13px}"
            "th,td{border:1px solid #30363d;padding:8px;text-align:left}"
            "th{background:#161b22}code{color:#79c0ff}</style></head><body>"
            f"<h1>Craft Anyone 2.0 — Evidence Ledger ({listing['total']} records)</h1>"
            "<table><thead><tr><th>ID</th><th>UTC</th><th>Mode</th><th>Tool</th>"
            "<th>Status</th><th>Confidence</th><th>Target</th><th>Summary</th></tr></thead>"
            f"<tbody>{body_rows}</tbody></table></body></html>"
        )
