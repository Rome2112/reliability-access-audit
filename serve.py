#!/usr/bin/env python3
"""Serve the dashboard locally and expose a loopback-only on-demand audit API."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import audit


ROOT = Path(__file__).resolve().parent
MAX_REQUEST_BYTES = 1_000_000
RUN_LOCK = threading.Lock()


class AuditRequestHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, directory=str(ROOT), **kwargs)

    def _local_request(self) -> bool:
        try:
            host = urlsplit(f"//{self.headers.get('Host', '')}").hostname
        except ValueError:
            host = None
        if host not in {"localhost", "127.0.0.1"}:
            self._send_json(403, {"error": "This service accepts loopback requests only."})
            return False

        origin = self.headers.get("Origin")
        if origin:
            try:
                parsed_origin = urlsplit(origin)
                origin_host = parsed_origin.hostname
                origin_port = parsed_origin.port or (443 if parsed_origin.scheme == "https" else 80)
            except ValueError:
                self._send_json(403, {"error": "Invalid request origin."})
                return False
            if (
                origin_host not in {"localhost", "127.0.0.1"}
                or parsed_origin.scheme != "http"
                or origin_port != self.server.server_port
            ):
                self._send_json(403, {"error": "Cross-origin requests are not allowed."})
                return False
        return True

    def _send_json(self, status: int, value: dict[str, Any]) -> None:
        encoded = (json.dumps(value, ensure_ascii=False) + "\n").encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self) -> None:
        if not self._local_request():
            return
        if urlsplit(self.path).path == "/api/report":
            try:
                report = json.loads((ROOT / "report.json").read_text(encoding="utf-8"))
            except FileNotFoundError:
                self._send_json(404, {"error": "No report.json yet. Run python audit.py first."})
                return
            except json.JSONDecodeError:
                self._send_json(500, {"error": "report.json contains invalid JSON."})
                return
            self._send_json(200, report)
            return
        super().do_GET()

    def do_POST(self) -> None:
        if not self._local_request():
            return
        if urlsplit(self.path).path != "/api/run":
            self._send_json(404, {"error": "Unknown API endpoint."})
            return
        if self.headers.get_content_type() != "application/json":
            self._send_json(415, {"error": "POST application/json only."})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= 0 or length > MAX_REQUEST_BYTES:
            self._send_json(413, {"error": "Request body is empty or exceeds 1 MB."})
            return

        try:
            payload = json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._send_json(400, {"error": "Request body must be valid UTF-8 JSON."})
            return
        if not isinstance(payload, dict) or not isinstance(payload.get("targets"), list):
            self._send_json(400, {"error": "JSON must contain a targets array."})
            return
        if not payload["targets"] or len(payload["targets"]) > 100:
            self._send_json(400, {"error": "Provide between 1 and 100 targets."})
            return
        timeout = payload.get("timeout", 10)
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 < timeout <= 120:
            self._send_json(400, {"error": "timeout must be a number greater than 0 and at most 120."})
            return

        with tempfile.TemporaryDirectory(prefix="reliability-audit-") as temporary_directory:
            config_path = Path(temporary_directory) / "targets.json"
            config_path.write_text(json.dumps({"targets": payload["targets"]}), encoding="utf-8")
            try:
                audit.load_targets(config_path)
            except (OSError, json.JSONDecodeError, ValueError) as exc:
                self._send_json(400, {"error": f"Invalid target configuration: {exc}"})
                return

            command = [
                sys.executable,
                str(ROOT / "audit.py"),
                "--config",
                str(config_path),
                "--timeout",
                str(timeout),
                "--out",
                str(ROOT / "index.html"),
            ]
            with RUN_LOCK:
                try:
                    process = subprocess.run(
                        command,
                        cwd=ROOT,
                        capture_output=True,
                        text=True,
                        timeout=180,
                        check=False,
                    )
                except subprocess.TimeoutExpired:
                    self._send_json(504, {"error": "Audit exceeded the 180-second local run limit."})
                    return
        if process.returncode:
            detail = process.stderr.strip() or process.stdout.strip() or "Audit process failed."
            self._send_json(500, {"error": detail[-2000:]})
            return
        try:
            report = json.loads((ROOT / "report.json").read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            self._send_json(500, {"error": f"Audit output could not be read: {exc}"})
            return
        self._send_json(200, report)

    def log_message(self, format: str, *args: Any) -> None:
        super().log_message(format, *args)


def main() -> int:
    parser = argparse.ArgumentParser(description="Serve the dashboard on loopback with local rerun support.")
    parser.add_argument("--port", type=int, default=8000, help="Local HTTP port (default: 8000)")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    server = ThreadingHTTPServer(("127.0.0.1", args.port), AuditRequestHandler)
    print(f"Dashboard server listening at http://127.0.0.1:{args.port}/")
    print("Run python audit.py first if index.html and report.json do not exist. Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping local dashboard server.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
