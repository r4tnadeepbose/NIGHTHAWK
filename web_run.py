#!/usr/bin/env python3
"""Minimal dependency-free web launcher for Docker deployments."""

import datetime
import html
import sys
import tempfile
import urllib.parse
import uuid
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from nighthawk_app.reports.exporters import ensure_reports_dir, write_reports
from nighthawk_app.reports.html import render_report
from nighthawk_app.scanning.options import build_command
from nighthawk_app.scanning.parser import parse_nmap_xml

PALETTES = {
    "dark": {
        "BG": "#0d1116", "PANEL": "#141a21", "PANEL2": "#10161c", "PANEL3": "#1b232b",
        "BORDER": "#2a343d", "BORDER2": "#1d252c", "FG": "#d6dae0", "MUTED": "#8b949e",
        "ACCENT": "#7fa6c9", "ACCENT_HOVER": "#95b8d6", "WARN": "#008000",
        "ERROR": "#FF0000", "ORANGE": "#FFA500", "CRITICAL": "#800000",
        "HEALTHY": "#0000FF", "ON_ACCENT": "#0b1015",
    },
    "light": {
        "BG": "#f7f4f6", "PANEL": "#ffffff", "PANEL2": "#f7f3f6", "PANEL3": "#eae4e9",
        "BORDER": "#d9d2d9", "BORDER2": "#e8e2e7", "FG": "#232630", "MUTED": "#6b6f7c",
        "ACCENT": "#45688c", "ACCENT_HOVER": "#587fa5", "WARN": "#008000",
        "ERROR": "#FF0000", "ORANGE": "#FFA500", "CRITICAL": "#800000",
        "HEALTHY": "#0000FF", "ON_ACCENT": "#ffffff",
    },
}


PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8000


class NightHawkHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/reports/"):
            self._serve_report(self.path.removeprefix("/reports/"))
            return
        if self.path == "/":
            self._send_html(self._form())
            return
        self.send_error(404)

    def do_POST(self):
        if self.path != "/scan":
            self.send_error(404)
            return
        size = int(self.headers.get("Content-Length", "0"))
        fields = urllib.parse.parse_qs(self.rfile.read(size).decode("utf-8"))
        target = fields.get("target", [""])[0].strip()
        ports = fields.get("ports", ["1-65535"])[0].strip()
        if not target:
            self._send_html(self._form("Target is required"))
            return
        try:
            self._run_scan(target, ports)
        except Exception as error:
            self._send_html(self._form(f"Scan failed: {html.escape(str(error))}"))
            return
        self.send_response(303)
        self.send_header("Location", "/")
        self.end_headers()

    def _run_scan(self, target, ports):
        with tempfile.NamedTemporaryFile(suffix=".xml", delete=False) as handle:
            xml_path = Path(handle.name)
        state = {
            "service": True, "os": True, "nse_default": True, "nse_vuln": True,
            "nse_http": True, "nse_ssl": True, "traceroute": True, "open_only": True,
            "skip_ping": True, "resolve_dns": True, "verbose": True, "reasons": True,
        }
        command = build_command(
            "nmap", scan_type="TCP Connect (-sT)", timing="Aggressive (T4)",
            ports=ports, flags_text="", check_state=state, xml_path=xml_path,
            target=target,
        )
        import subprocess
        subprocess.run(command, check=True)
        parsed = parse_nmap_xml(xml_path, target)
        folder = ensure_reports_dir()
        stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        base = folder / f"nighthawk_{stamp}_{uuid.uuid4().hex[:8]}"
        data = {
            "target": target, "ports": ports, "info": parsed["info"],
            "created": datetime.datetime.now().isoformat(),
            "nighthawk_version": "5.0.0", "nmap_version": parsed["meta"].get("nmap_version"),
            "started": parsed["meta"].get("started"), "duration": "completed",
            "command": " ".join(command), "options": [], "results": parsed["records"],
        }
        write_reports(base, data, parsed["features"])
        base.with_suffix(".html").write_text(
            render_report(data, base, PALETTES), encoding="utf-8"
        )
        xml_path.unlink(missing_ok=True)

    def _serve_report(self, name):
        path = ensure_reports_dir() / Path(name).name
        if not path.exists():
            self.send_error(404)
            return
        content_type = "text/html" if path.suffix == ".html" else "application/octet-stream"
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(path.stat().st_size))
        self.end_headers()
        self.wfile.write(path.read_bytes())

    def _form(self, message=""):
        reports = "".join(
            f'<li><a href="/reports/{path.name}">{html.escape(path.name)}</a></li>'
            for path in sorted(ensure_reports_dir().glob("*.html"), reverse=True)[:10]
        )
        return f"""<!doctype html><html><head><meta charset="utf-8">
<title>NIGHTHAWK 5.0.0</title><style>
body{{font-family:Segoe UI,sans-serif;background:#0d1116;color:#d6dae0;margin:0;padding:32px}}
.card{{max-width:720px;margin:auto;background:#141a21;padding:24px;border:1px solid #2a343d}}
input,button{{font:inherit;padding:10px;margin:6px 0;width:100%;box-sizing:border-box}}
button{{background:#7fa6c9;color:#0d1116;border:0;font-weight:bold}}
a{{color:#7fa6c9}}.message{{color:#ff3b3b}}
</style></head><body><div class="card"><h1>NIGHTHAWK 5.0.0</h1>
<p>Enterprise network scan interface.</p><p class="message">{message}</p>
<form method="post" action="/scan"><label>Target<input name="target" value="127.0.0.1"></label>
<label>Ports<input name="ports" value="1-65535"></label>
<button type="submit">RUN ENTERPRISE SCAN</button></form>
<h2>Reports</h2><ul>{reports}</ul></div></body></html>"""

    def _send_html(self, body):
        payload = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


if __name__ == "__main__":
    server = ThreadingHTTPServer(("0.0.0.0", PORT), NightHawkHandler)
    if not sys.platform.startswith("linux") or sys.platform == "win32":
        webbrowser.open(f"http://127.0.0.1:{PORT}")
    server.serve_forever()
