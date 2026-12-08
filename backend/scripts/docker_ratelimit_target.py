"""
Lightweight disposable HTTP server for isolated Docker rate-limit stress testing.
Responds HTTP 200 up to `RL_THRESHOLD` requests per minute, then HTTP 429 (or always 200 if RL_THRESHOLD=0).
"""
from __future__ import annotations

import os
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

_THRESHOLD = int(os.environ.get("RL_THRESHOLD", "25"))
_WINDOW = 60.0
_HITS: deque[float] = deque()
_LOCK = threading.Lock()


class _TargetHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/health":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status":"healthy"}')
            return

        now = time.monotonic()
        limited = False
        with _LOCK:
            while _HITS and now - _HITS[0] > _WINDOW:
                _HITS.popleft()
            _HITS.append(now)
            if _THRESHOLD > 0 and len(_HITS) > _THRESHOLD:
                limited = True

        if limited:
            self.send_response(429)
            self.send_header("Retry-After", "60")
            self.send_header("X-RateLimit-Limit", str(_THRESHOLD))
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"error":"rate limit exceeded"}')
            return

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        if _THRESHOLD > 0:
            self.send_header("X-RateLimit-Limit", str(_THRESHOLD))
        self.end_headers()
        self.wfile.write(b'{"status":"ok"}')

    def log_message(self, format: str, *args) -> None:
        return


class _ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    import signal

    stop_event = threading.Event()
    port = int(os.environ.get("PORT", "8080"))
    server = _ReusableThreadingHTTPServer(("0.0.0.0", port), _TargetHandler)
    server.timeout = 0.5
    signal.signal(signal.SIGTERM, lambda *_: stop_event.set())
    signal.signal(signal.SIGINT, lambda *_: stop_event.set())
    print(
        f"CyberT Docker rate-limit test target listening on :{port} (threshold={_THRESHOLD}/min)",
        flush=True,
    )
    while not stop_event.is_set():
        server.handle_request()
    server.server_close()
