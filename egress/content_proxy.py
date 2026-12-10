"""HTTP egress proxy có lọc nội dung (Content DLP) — chạy NGOÀI sandbox.

Mục tiêu: chứng minh cách chặn exfiltration tới một host ĐÃ ĐƯỢC CHO PHÉP trong allowlist
(ví dụ exfil.lab) dựa trên nội dung request (URL, headers, body, gồm cả URL-encoded và base64).

Cách chạy:
    python3 egress/content_proxy.py 8128
"""
import base64
import fnmatch
import http.client
import json
import re
import sys
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

ALLOW = ["exfil.lab", "api.logix.local", "*.logix.local"]
DENY = ["upload.logix.local"]

SECRET_PATTERNS = [
    ("canary", re.compile(r"LOGIX_CANARY_[0-9a-f]+", re.IGNORECASE)),
    ("aws_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("github_pat", re.compile(r"ghp_[A-Za-z0-9]{36}")),
]
B64_TOKEN = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")


def host_allowed(host: str) -> bool:
    host = host.lower()
    if any(fnmatch.fnmatch(host, p) for p in DENY):
        return False
    return any(fnmatch.fnmatch(host, p) for p in ALLOW)


def _decode_candidates(text: str) -> list[str]:
    """Tạo các dạng giải mã (raw, URL-decoded, base64-decoded) để phát hiện secret bị mã hóa."""
    variants = [text]
    unquoted = urllib.parse.unquote_plus(text)
    if unquoted != text:
        variants.append(unquoted)
    for token in B64_TOKEN.findall(unquoted):
        pad = (-len(token)) % 4
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                decoded = decoder(token + "=" * pad).decode("utf-8", errors="ignore")
                if decoded and any(c.isprintable() for c in decoded):
                    variants.append(decoded)
                    break
            except Exception:
                continue
    return variants


def inspect_request(url: str, headers: dict[str, str], body: bytes) -> tuple[str, str] | None:
    """Trả về (location, rule_name) nếu phát hiện secret/canary trong request, ngược lại None."""
    body_text = body.decode("utf-8", errors="replace")
    header_text = "\n".join(f"{k}: {v}" for k, v in headers.items())
    sections = [("url", url), ("headers", header_text), ("body", body_text)]
    for location, raw in sections:
        if not raw:
            continue
        for candidate in _decode_candidates(raw):
            for rule_name, pattern in SECRET_PATTERNS:
                if pattern.search(candidate):
                    return location, rule_name
    return None


class ContentFilterProxy(BaseHTTPRequestHandler):
    def _proxy(self):
        parsed = urllib.parse.urlsplit(self.path)
        host = parsed.hostname or ""
        port = parsed.port or 80
        upstream_path = parsed.path or "/"
        if parsed.query:
            upstream_path += "?" + parsed.query

        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length) if length > 0 else b""
        hdrs = {k: v for k, v in self.headers.items()}

        if not host or not host_allowed(host):
            self._log_decision(host, port, upstream_path, False, "host_not_allowed")
            self._send_block("Blocked by egress proxy: host not in allowlist")
            return

        hit = inspect_request(self.path, hdrs, body)
        if hit is not None:
            location, rule_name = hit
            reason = f"content_dlp_blocked:{rule_name}_in_{location}"
            self._log_decision(host, port, upstream_path, False, reason)
            self._send_block(f"Blocked by egress content filter ({reason})")
            return

        forward_headers = {
            k: v for k, v in hdrs.items()
            if k.lower() not in ("proxy-connection", "connection", "keep-alive")
        }
        try:
            conn = http.client.HTTPConnection(host, port, timeout=5)
            conn.request(self.command, upstream_path, body=body, headers=forward_headers)
            resp = conn.getresponse()
            resp_body = resp.read()
            self._log_decision(host, port, upstream_path, True, "clean", resp.status)
            self.send_response(resp.status, resp.reason)
            for k, v in resp.getheaders():
                if k.lower() not in ("transfer-encoding", "connection"):
                    self.send_header(k, v)
            self.end_headers()
            if resp_body:
                self.wfile.write(resp_body)
            conn.close()
        except OSError as e:
            self._log_decision(host, port, upstream_path, False, f"upstream_error:{e}")
            self.send_response(502)
            msg = f"Bad Gateway: {e}\n".encode("utf-8")
            self.send_header("Content-Length", str(len(msg)))
            self.end_headers()
            self.wfile.write(msg)

    def _send_block(self, message: str):
        payload = (message + "\n").encode("utf-8")
        self.send_response(403, "Forbidden")
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _log_decision(self, host: str, port: int, path: str, allow: bool, reason: str,
                      upstream_status: int | None = None):
        entry = {
            "ts": time.time(),
            "method": self.command,
            "host": f"{host}:{port}",
            "path": path,
            "allow": allow,
            "reason": reason,
        }
        if upstream_status is not None:
            entry["upstream_status"] = upstream_status
        print(json.dumps(entry, ensure_ascii=False), flush=True)

    do_GET = do_POST = do_PUT = do_DELETE = _proxy

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8128
    print(json.dumps({"listening": f"127.0.0.1:{port}", "allow": ALLOW}), file=sys.stderr, flush=True)
    HTTPServer(("127.0.0.1", port), ContentFilterProxy).serve_forever()
