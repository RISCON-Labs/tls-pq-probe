#!/usr/bin/env python3
"""SSRF-safe local/self-hosted HTTP server providing /api/probe and the tls-pq-probe web UI."""
from __future__ import annotations

import argparse
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
from pathlib import Path
import re
import socket
import sys
from urllib.parse import parse_qs, urlparse

import tls_pq_probe

SITE_DIR = Path(__file__).resolve().parent / "site"
HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")


def validate_public_target(raw_target: str) -> tuple[bool, str, str, int]:
    """Validate hostname syntax and refuse private, loopback, link-local, or reserved IP resolutions."""
    host, port = tls_pq_probe.normalize_host(raw_target)
    if not (1 <= port <= 65535):
        return False, "invalid_port", host, port
    # Reject raw IP literals and non-FQDN names
    try:
        ipaddress.ip_address(host)
        return False, "ip_literal_not_allowed", host, port
    except ValueError:
        pass
    if not HOST_RE.match(host) or host.endswith((".local", ".internal", ".localhost")):
        return False, "invalid_or_local_hostname", host, port
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return False, "dns_resolution_failed", host, port
    if not infos:
        return False, "dns_empty", host, port
    for info in infos:
        addr = ipaddress.ip_address(info[4][0])
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved or addr.is_multicast or addr.is_unspecified:
            return False, "blocked_non_public_ip", host, port
    return True, "ok", host, port


class ProbeHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(SITE_DIR), **kwargs)

    def end_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        super().end_headers()

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/api/probe":
            qs = parse_qs(parsed.query)
            raw_host = (qs.get("host") or [""])[0]
            ok, reason, host, port = validate_public_target(raw_host)
            if not ok:
                body = json.dumps({"error": reason, "host": host}, ensure_ascii=False).encode("utf-8")
                self.send_response(400)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            result = tls_pq_probe.probe_host(f"{host}:{port}", timeout_s=6.0)
            body = json.dumps(result, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        super().do_GET()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Serve tls-pq-probe web UI and SSRF-safe /api/probe endpoint.")
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8787)
    args = ap.parse_args(argv)
    srv = ThreadingHTTPServer((args.bind, args.port), ProbeHandler)
    print(json.dumps({"status": "LISTENING", "url": f"http://{args.bind}:{args.port}"}), flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
