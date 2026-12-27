import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

import audit


class TestHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        status = 503 if self.path == "/unavailable" else 200
        self.send_response(status)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *_):
        pass


class AuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), TestHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.thread.join()
        cls.server.server_close()

    def test_http_result_includes_status_and_latency(self):
        check, headers = audit.check_uptime(self.base_url, 2)

        self.assertEqual(check["status"], "PASS")
        self.assertEqual(check["status_code"], 200)
        self.assertGreaterEqual(check["latency_ms"], 0)
        self.assertIsInstance(headers, dict)

    def test_http_error_fails_and_overall_status_includes_it(self):
        target = audit.audit_target(
            {"name": "unavailable", "url": f"{self.base_url}/unavailable"},
            timeout=2,
        )

        self.assertEqual(target["checks"]["uptime"]["status"], "FAIL")
        self.assertEqual(target["status"], "FAIL")
        self.assertTrue(target["checks"]["uptime"]["remediation"])

    def test_missing_security_headers_warn_overall(self):
        target = audit.audit_target({"url": self.base_url}, timeout=2)

        self.assertEqual(target["status"], "WARN")
        self.assertTrue(
            all(
                check["remediation"]
                for check in target["checks"]["headers"].values()
                if check["status"] == "WARN"
            )
        )

    def test_invalid_url_fails_without_raising(self):
        target = audit.audit_target({"url": "file:///etc/passwd"}, timeout=2)

        self.assertEqual(target["status"], "FAIL")
        self.assertTrue(target["checks"]["uptime"]["remediation"])

    def test_disabled_target_is_skipped(self):
        target = audit.audit_target(
            {"name": "paused", "url": self.base_url, "enabled": False},
            timeout=2,
        )

        self.assertEqual(target["status"], "SKIP")
        self.assertTrue(
            all(
                check["status"] == "SKIP"
                for key, check in target["checks"].items()
                if key != "headers"
            )
        )
        self.assertTrue(
            all(check["status"] == "SKIP" for check in target["checks"]["headers"].values())
        )

    def test_target_overrides_are_validated(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "targets.json"
            config.write_text(
                json.dumps(
                    {
                        "targets": [
                            {
                                "name": "custom",
                                "url": self.base_url,
                                "timeout": 2,
                                "tls_warn_days": 20,
                                "tls_critical_days": 5,
                            }
                        ]
                    }
                )
            )
            loaded = audit.load_targets(config)
            self.assertEqual(loaded[0]["timeout"], 2)
            loaded[0]["tls_warn_days"] = 5
            config.write_text(json.dumps({"targets": loaded}))
            with self.assertRaisesRegex(ValueError, "tls_warn_days"):
                audit.load_targets(config)

    @patch("audit.check_tls")
    @patch("audit.check_uptime")
    def test_overrides_reach_checks(self, check_uptime, check_tls):
        headers = {header: "set" for header in audit.HEADERS_TO_CHECK}
        check_uptime.return_value = audit.result("PASS", "HTTP 200"), headers
        check_tls.return_value = audit.result("PASS", "Certificate valid")

        target = audit.audit_target(
            {
                "name": "custom",
                "url": "https://example.com",
                "timeout": 2.5,
                "tls_warn_days": 20,
                "tls_critical_days": 5,
            },
            timeout=10,
        )

        check_uptime.assert_called_once_with("https://example.com", 2.5)
        check_tls.assert_called_once_with("example.com", 443, 2.5, 20, 5)
        self.assertEqual(target["tls_warn_days"], 20)
        self.assertEqual(target["status"], "PASS")


if __name__ == "__main__":
    unittest.main()
