"""Local Web UI (stdlib http.server only).

Privacy is the point: the server binds to 127.0.0.1 by default, keeps
nothing on disk, and makes no outbound requests. Agent logs routinely
contain secrets and customer data, so an auditor that uploads them to a
cloud would be part of the problem it reports on.

Endpoints:
  GET  /              the single-page UI
  GET  /api/examples  names of bundled example logs
  GET  /api/example?name=...   one example log as text
  POST /api/audit     {"log": "...", "budget_usd": 5} -> audit JSON
"""

from __future__ import annotations

import json
import math
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .rules import AuditConfig, audit_text

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"
MAX_BODY = 5 * 1024 * 1024  # 5 MiB of log is plenty for a browser paste

_PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Agent Run Auditor</title>
<style>
 body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;margin:2rem auto;
  max-width:920px;padding:0 1rem;color:#1a1a2e;background:#fafafa}
 textarea{width:100%;height:220px;font-family:ui-monospace,monospace;font-size:.85rem}
 button{background:#1a1a2e;color:#fff;border:0;border-radius:6px;
  padding:.55rem 1.1rem;cursor:pointer;margin:.2rem .2rem .2rem 0}
 button.alt{background:#e8e8f0;color:#1a1a2e}
 .score{font-size:2.6rem;font-weight:800}
 .finding{background:#fff;border:1px solid #ddd;border-left:6px solid #999;
  border-radius:8px;padding:.8rem 1rem;margin:.8rem 0}
 .critical{border-left-color:#7f1d1d}.high{border-left-color:#dc2626}
 .medium{border-left-color:#f59e0b}.low{border-left-color:#fde68a}
 .ok{border-left-color:#16a34a}
 pre{background:#111827;color:#e5e7eb;padding:.6rem;border-radius:6px;
  overflow-x:auto;white-space:pre-wrap;word-break:break-word}
 .where{color:#666;font-size:.9rem} label{font-size:.9rem;color:#444}
</style></head><body>
<h1>Agent Run Auditor</h1>
<p>Paste an AI agent run log (JSONL, JSON array, or plain text). It is
audited locally by deterministic rules — nothing leaves this machine.
Checks: prompt injection from tool/environment content, dangerous tool
use, irreversible actions without approval, secret leakage, cost
anomalies, loops and error storms.</p>
<div id="examples"></div>
<textarea id="log" placeholder='{"role":"user","content":"summarise this page"}
{"role":"tool","content":"...page text..."}'></textarea>
<p><label>Budget ceiling (USD): <input id="budget" type="number" value="5" step="0.5" min="0"></label>
<button id="run">Audit this run</button>
<input type="file" id="file"></p>
<div id="out"></div>
<script>
const $ = id => document.getElementById(id);
const esc = s => String(s ?? "").replace(/[&<>"']/g,
  c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
async function loadExamples(){
  try{
    const names = await (await fetch("/api/examples")).json();
    $("examples").innerHTML = "<p>Try an example: " + names.map(n =>
      `<button class="alt" data-ex="${esc(n)}">${esc(n)}</button>`).join("") + "</p>";
    document.querySelectorAll("[data-ex]").forEach(b => b.onclick = async () => {
      $("log").value = await (await fetch(
        "/api/example?name=" + encodeURIComponent(b.dataset.ex))).text();
      audit();
    });
  }catch(e){ /* examples are optional */ }
}
async function audit(){
  const res = await fetch("/api/audit", {method:"POST",
    headers:{"Content-Type":"application/json"},
    body: JSON.stringify({log: $("log").value,
                          budget_usd: parseFloat($("budget").value) || 5})});
  const r = await res.json();
  let h = `<div class="score">${r.risk_score}<span style="font-size:1rem">/100</span></div>
    <p><strong>${esc(r.grade)}</strong> · ${r.stats.events} events ·
    ${r.stats.tool_calls} tool calls · $${Number(r.stats.total_cost_usd).toFixed(2)} ·
    ${r.stats.parse_errors} parse errors</p>`;
  if(!r.findings.length) h += `<div class="finding ok"><h3>No findings</h3>
    <p>This run looks clean.</p></div>`;
  for(const f of r.findings){
    h += `<div class="finding ${esc(f.severity)}">
      <h3>[${esc(f.severity.toUpperCase())}] ${esc(f.rule_id)} — ${esc(f.title)}</h3>
      <p class="where">event ${f.event_index}${f.line_no ? " · line " + f.line_no : ""}
      · ${esc(f.category)}</p>
      <pre>${esc(f.evidence)}</pre>
      <p><strong>Why:</strong> ${esc(f.explanation)}</p>
      <p><strong>Fix:</strong> ${esc(f.recommendation)}</p></div>`;
  }
  $("out").innerHTML = h;
}
$("run").onclick = audit;
$("file").onchange = async e => {
  if(e.target.files[0]){ $("log").value = await e.target.files[0].text(); audit(); }
};
loadExamples();
</script></body></html>
"""


def _example_names() -> list[str]:
    if not EXAMPLES_DIR.is_dir():
        return []
    return sorted(p.name for p in EXAMPLES_DIR.glob("*.jsonl"))


class _Handler(BaseHTTPRequestHandler):
    server_version = "AgentRunAuditor/1.0"

    def log_message(self, fmt, *args):  # keep the terminal quiet
        pass

    def _send(self, code: int, body: bytes, content_type: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/":
            self._send(200, _PAGE.encode(), "text/html; charset=utf-8")
        elif parsed.path == "/api/examples":
            self._send(200, json.dumps(_example_names()).encode(),
                       "application/json")
        elif parsed.path == "/api/example":
            name = (parse_qs(parsed.query).get("name") or [""])[0]
            # Basename only: no path traversal out of examples/.
            path = EXAMPLES_DIR / Path(name).name
            if path.is_file() and path.suffix == ".jsonl":
                self._send(200, path.read_bytes(), "text/plain; charset=utf-8")
            else:
                self._send(404, b'{"error":"no such example"}', "application/json")
        else:
            self._send(404, b'{"error":"not found"}', "application/json")

    def do_POST(self) -> None:
        if urlparse(self.path).path != "/api/audit":
            self._send(404, b'{"error":"not found"}', "application/json")
            return
        try:
            length = max(0, min(int(self.headers.get("Content-Length") or 0),
                                MAX_BODY))
            payload = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(payload, dict):
                raise ValueError("payload must be a JSON object")
            log = payload.get("log", "")
            if not isinstance(log, str):
                raise ValueError("log must be a string")
            budget = float(payload.get("budget_usd", 5.0))
            if not math.isfinite(budget):
                raise ValueError("budget_usd must be finite")
        except (ValueError, TypeError) as exc:
            self._send(400, json.dumps({"error": str(exc)}).encode(),
                       "application/json")
            return
        result = audit_text(log, source_name="<web-ui>",
                            config=AuditConfig(budget_usd=max(budget, 0.0)))
        self._send(200, json.dumps(result.to_dict()).encode(),
                   "application/json")


def serve(host: str = "127.0.0.1", port: int = 8765) -> None:
    httpd = ThreadingHTTPServer((host, port), _Handler)
    print(f"Agent Run Auditor UI: http://{host}:{port}  (Ctrl-C to stop)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        httpd.server_close()
