#!/usr/bin/env python3
"""Run a small reliability and access-hygiene audit using only Python's stdlib."""

from __future__ import annotations

import argparse
import json
import math
import socket
import ssl
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


HEADERS_TO_CHECK = {
    "strict-transport-security": "HSTS",
    "x-content-type-options": "X-Content-Type-Options",
    "x-frame-options": "X-Frame-Options",
    "content-security-policy": "Content-Security-Policy",
}

COLORS = {
    "PASS": "\033[32m",
    "WARN": "\033[33m",
    "FAIL": "\033[31m",
    "SKIP": "\033[90m",
}
RESET = "\033[0m"
DEFAULT_TLS_WARN_DAYS = 30
DEFAULT_TLS_CRITICAL_DAYS = 7


def result(status: str, message: str, remediation: str = "") -> dict[str, Any]:
    return {"status": status, "message": message, "remediation": remediation}


def parse_target_url(value: Any) -> tuple[str, str, int]:
    if not isinstance(value, str):
        raise ValueError("url must be a string")
    parsed = urlsplit(value)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("url must be an absolute HTTP or HTTPS URL")
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError as exc:
        raise ValueError("url contains an invalid port") from exc
    return parsed.scheme, parsed.hostname, port


def check_dns(host: str) -> tuple[dict[str, str], list[str]]:
    try:
        addresses = sorted({entry[4][0] for entry in socket.getaddrinfo(host, None)})
    except socket.gaierror as exc:
        return result("FAIL", f"DNS lookup failed: {exc}", "Check the hostname and its DNS records."), []
    if not addresses:
        return result("FAIL", "DNS returned no addresses.", "Add a valid A or AAAA record for this hostname."), []
    return result("PASS", f"Resolved to {', '.join(addresses)}."), addresses


def check_uptime(url: str, timeout: float) -> tuple[dict[str, Any], dict[str, str] | None]:
    request = urllib.request.Request(url, headers={"User-Agent": "ReliabilityAccessAudit/1.0"})
    started = time.perf_counter()
    try:
        try:
            response = urllib.request.urlopen(request, timeout=timeout)
        except urllib.error.HTTPError as exc:
            response = exc
        with response:
            elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
            status_code = response.getcode()
            headers = {key.lower(): value for key, value in response.headers.items()}
        details = {"status_code": status_code, "latency_ms": elapsed_ms}
        if 200 <= status_code < 400:
            check = result("PASS", f"HTTP {status_code} in {elapsed_ms} ms.")
        else:
            check = result(
                "FAIL",
                f"HTTP {status_code} in {elapsed_ms} ms.",
                "Restore a successful 2xx/3xx response; inspect the server and application logs.",
            )
        check.update(details)
        return check, headers
    except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as exc:
        elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
        reason = getattr(exc, "reason", exc)
        details = {"latency_ms": elapsed_ms}
        if isinstance(reason, (TimeoutError, socket.timeout)):
            message = f"Request timed out after {elapsed_ms} ms."
            remediation = "Check endpoint health and network latency, or increase --timeout."
        else:
            message = f"Request failed after {elapsed_ms} ms: {reason}."
            remediation = "Verify the URL, DNS, firewall rules, and that the service is listening."
        check = result("FAIL", message, remediation)
        check.update(details)
        return check, None


def _decode_der_certificate(der_certificate: bytes) -> dict[str, Any]:
    pem = ssl.DER_cert_to_PEM_cert(der_certificate)
    with tempfile.NamedTemporaryFile(mode="w", encoding="ascii", delete=False) as certificate_file:
        certificate_file.write(pem)
        certificate_file.flush()
        certificate_path = Path(certificate_file.name)
    try:
        # The stdlib has no public decoder for certificate metadata from an unverified DER cert.
        return ssl._ssl._test_decode_cert(str(certificate_path))  # type: ignore[attr-defined]
    finally:
        certificate_path.unlink(missing_ok=True)


def _common_name(name: Any) -> str:
    for group in name or ():
        for key, value in group:
            if key == "commonName":
                return value
    return "Unknown"


def check_tls(
    host: str,
    port: int,
    timeout: float,
    warn_days: int = DEFAULT_TLS_WARN_DAYS,
    critical_days: int = DEFAULT_TLS_CRITICAL_DAYS,
) -> dict[str, Any]:
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw_socket:
            try:
                with ssl.create_default_context().wrap_socket(raw_socket, server_hostname=host) as tls_socket:
                    certificate = tls_socket.getpeercert()
                verification_error = None
            except ssl.SSLCertVerificationError as exc:
                verification_error = exc
                with socket.create_connection((host, port), timeout=timeout) as retry_socket:
                    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_NONE
                    with context.wrap_socket(retry_socket, server_hostname=host) as tls_socket:
                        certificate = _decode_der_certificate(tls_socket.getpeercert(binary_form=True))
    except (OSError, ssl.SSLError, ValueError, AttributeError, TypeError) as exc:
        return {
            **result(
                "FAIL",
                f"TLS handshake failed: {exc}.",
                "Enable HTTPS on this endpoint and install a trusted, hostname-matching certificate.",
            ),
            "issuer": None,
            "days_until_expiration": None,
        }

    issuer = _common_name(certificate.get("issuer"))
    not_after = certificate.get("notAfter")
    not_before = certificate.get("notBefore")
    now = time.time()
    try:
        expiration = ssl.cert_time_to_seconds(not_after)
        days_remaining = max(-1, int((expiration - now) // 86400))
        starts = ssl.cert_time_to_seconds(not_before) if not_before else 0
    except (TypeError, ValueError, OverflowError):
        return {
            **result(
                "FAIL",
                "TLS certificate dates could not be read.",
                "Replace the certificate with a valid certificate containing standard validity dates.",
            ),
            "issuer": issuer,
            "days_until_expiration": None,
        }

    if expiration <= now:
        status, message = "FAIL", f"Certificate expired {abs(days_remaining)} day(s) ago."
        remediation = "Renew and install the TLS certificate immediately."
    elif starts > now:
        status, message = "FAIL", "Certificate is not valid yet."
        remediation = "Install the certificate only after its not-before date, and check system time."
    elif verification_error:
        status, message = "FAIL", f"Certificate validation failed: {verification_error.verify_message}."
        remediation = "Install a trusted certificate whose names cover this hostname and serve its full certificate chain."
    elif expiration - now < critical_days * 86400:
        status, message = "FAIL", f"Certificate expires in {days_remaining} day(s)."
        remediation = "Renew the TLS certificate immediately and verify automatic renewal."
    elif expiration - now < warn_days * 86400:
        status, message = "WARN", f"Certificate expires in {days_remaining} day(s)."
        remediation = "Schedule certificate renewal before expiration and verify the renewal process."
    else:
        status, message, remediation = "PASS", f"Certificate is valid for {days_remaining} more day(s).", ""

    return {
        **result(status, message, remediation),
        "issuer": issuer,
        "days_until_expiration": days_remaining,
    }


def check_headers(
    scheme: str, headers: dict[str, str] | None
) -> dict[str, dict[str, str]]:
    checks: dict[str, dict[str, str]] = {}
    for header, label in HEADERS_TO_CHECK.items():
        if headers is None:
            checks[header] = result(
                "SKIP", f"{label} could not be checked without an HTTP response."
            )
        elif header == "strict-transport-security" and scheme != "https":
            checks[header] = result(
                "WARN",
                "HSTS requires HTTPS and cannot protect this HTTP endpoint.",
                "Serve this endpoint over HTTPS, then add a Strict-Transport-Security header.",
            )
        elif header in headers:
            checks[header] = result("PASS", f"{label} is present.")
        else:
            checks[header] = result(
                "WARN",
                f"{label} is missing.",
                f"Configure the server to send the {label} response header.",
            )
    return checks


def audit_target(target: dict[str, Any], timeout: float) -> dict[str, Any]:
    name = target.get("name") or target.get("url") or "Unnamed target"
    url = target.get("url")
    checks: dict[str, Any] = {}
    if target.get("enabled", True) is False:
        checks = {
            "uptime": result("SKIP", "Target is disabled in the current configuration."),
            "tls": result("SKIP", "Target is disabled in the current configuration."),
            "headers": {
                header: result("SKIP", "Target is disabled in the current configuration.")
                for header in HEADERS_TO_CHECK
            },
            "dns": result("SKIP", "Target is disabled in the current configuration."),
        }
        target_result = {
            "name": name,
            "url": url,
            "enabled": False,
            "check_dns": bool(target.get("check_dns", False)),
            "status": "SKIP",
            "checks": checks,
        }
        for option in ("timeout", "tls_warn_days", "tls_critical_days"):
            if option in target:
                target_result[option] = target[option]
        return target_result
    target_timeout = target.get("timeout", timeout)
    warn_days = target.get("tls_warn_days", DEFAULT_TLS_WARN_DAYS)
    critical_days = target.get("tls_critical_days", DEFAULT_TLS_CRITICAL_DAYS)
    try:
        scheme, host, port = parse_target_url(url)
    except ValueError as exc:
        checks["uptime"] = result(
            "FAIL", f"Invalid target URL: {exc}.", "Set url to a valid absolute HTTP or HTTPS URL."
        )
        checks["tls"] = result("SKIP", "TLS check skipped because the URL is invalid.")
        checks["headers"] = {}
        checks["dns"] = result("SKIP", "DNS check skipped because the URL is invalid.")
    else:
        checks["uptime"], response_headers = check_uptime(url, target_timeout)
        checks["tls"] = (
            check_tls(host, port, target_timeout, warn_days, critical_days)
            if scheme == "https"
            else result("SKIP", "TLS check does not apply to an HTTP URL.")
        )
        checks["headers"] = check_headers(scheme, response_headers)
        if target.get("check_dns", False):
            checks["dns"], addresses = check_dns(host)
            checks["dns"]["addresses"] = addresses
        else:
            checks["dns"] = result("SKIP", "DNS check is disabled for this target.")

    statuses: list[str] = []
    for key, check in checks.items():
        if key == "headers":
            statuses.extend(item["status"] for item in check.values())
        elif isinstance(check, dict) and "status" in check:
            statuses.append(check["status"])
    if any(status == "FAIL" for status in statuses):
        overall = "FAIL"
    elif any(status == "WARN" for status in statuses):
        overall = "WARN"
    else:
        overall = "PASS"
    target_result = {
        "name": name,
        "url": url,
        "enabled": target.get("enabled", True),
        "check_dns": target.get("check_dns", False),
        "status": overall,
        "checks": checks,
    }
    for option in ("timeout", "tls_warn_days", "tls_critical_days"):
        if option in target:
            target_result[option] = target[option]
    return target_result


def render_dashboard(template_path: Path, report: dict[str, Any], output_path: Path) -> None:
    template = template_path.read_text(encoding="utf-8")
    embedded_json = json.dumps(report).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    output_path.write_text(template.replace("__REPORT_DATA__", embedded_json), encoding="utf-8")


def print_summary(report: dict[str, Any]) -> None:
    print(f"\nReliability & Access-Hygiene Audit — {report['timestamp']}")
    print(f"{'TARGET':<32} {'STATUS':<8} {'HTTP':<8} {'LATENCY':<11} {'TLS DAYS':<10}")
    print("-" * 76)
    for target in report["targets"]:
        checks = target["checks"]
        uptime = checks["uptime"]
        tls_days = checks["tls"].get("days_until_expiration")
        status = target["status"]
        color = COLORS[status] if sys.stdout.isatty() else ""
        reset = RESET if color else ""
        print(
            f"{target['name'][:31]:<32} {color}{status:<8}{reset} "
            f"{uptime.get('status_code', '—')!s:<8} "
            f"{str(uptime.get('latency_ms', '—')) + ' ms':<11} "
            f"{str(tls_days) if tls_days is not None else '—':<10}"
        )
    summary = report["summary"]
    print(
        f"\nTargets: {summary['pass']} PASS, {summary['warn']} WARN, "
        f"{summary['fail']} FAIL, {summary['skip']} SKIP"
    )


def load_targets(config_path: Path) -> list[dict[str, Any]]:
    data = json.loads(config_path.read_text(encoding="utf-8"))
    targets = data.get("targets") if isinstance(data, dict) else None
    if not isinstance(targets, list) or not targets:
        raise ValueError("configuration must contain a non-empty targets array")
    if not all(isinstance(target, dict) for target in targets):
        raise ValueError("each item in targets must be an object")
    for index, target in enumerate(targets, start=1):
        if "name" in target and not isinstance(target["name"], str):
            raise ValueError(f"target {index}: name must be a string")
        for key in ("enabled", "check_dns"):
            if key in target and not isinstance(target[key], bool):
                raise ValueError(f"target {index}: {key} must be true or false")
        timeout = target.get("timeout")
        if timeout is not None and (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout)
            or timeout <= 0
        ):
            raise ValueError(f"target {index}: timeout must be a positive number")
        warn_days = target.get("tls_warn_days", DEFAULT_TLS_WARN_DAYS)
        critical_days = target.get("tls_critical_days", DEFAULT_TLS_CRITICAL_DAYS)
        if (
            isinstance(warn_days, bool)
            or not isinstance(warn_days, int)
            or isinstance(critical_days, bool)
            or not isinstance(critical_days, int)
            or critical_days <= 0
            or warn_days <= critical_days
        ):
            raise ValueError(
                f"target {index}: tls_warn_days and tls_critical_days must be integers "
                "with tls_warn_days greater than tls_critical_days greater than zero"
            )
    return targets


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit HTTP endpoints for reliability and access hygiene.")
    parser.add_argument("--config", default="targets.json", help="JSON target configuration (default: targets.json)")
    parser.add_argument("--timeout", type=float, default=10, help="Per-request timeout in seconds (default: 10)")
    parser.add_argument("--out", default="index.html", help="Dashboard output path (default: index.html)")
    parser.add_argument("--strict", action="store_true", help="Exit non-zero if any target has FAIL status")
    args = parser.parse_args(argv)
    if args.timeout <= 0:
        parser.error("--timeout must be greater than zero")

    config_path = Path(args.config)
    output_path = Path(args.out)
    try:
        targets = load_targets(config_path)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        parser.error(f"cannot load configuration {config_path}: {exc}")

    audited = [audit_target(target, args.timeout) for target in targets]
    counts = {
        status.lower(): sum(target["status"] == status for target in audited)
        for status in ("PASS", "WARN", "FAIL", "SKIP")
    }
    report = {
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "summary": counts,
        "targets": audited,
    }
    report_path = output_path.with_name("report.json")
    template_path = Path(__file__).with_name("template.html")
    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        render_dashboard(template_path, report, output_path)
    except OSError as exc:
        parser.error(f"cannot write report output: {exc}")

    print_summary(report)
    print(f"\nWrote {report_path} and {output_path}")
    return 1 if args.strict and counts["fail"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
