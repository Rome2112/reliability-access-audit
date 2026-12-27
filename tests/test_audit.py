import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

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


if __name__ == "__main__":
    unittest.main()
