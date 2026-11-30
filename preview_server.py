"""
preview_server.py — Instant MEGA preview (no full download).
127.0.0.1 par chhota HTTP server: browser / video player Range request bhejta hai,
hum MEGA se sirf wohi bytes la kar decrypt karke stream kar dete hain.
→ video foran chalti hai, seek (aage-peechhe) bhi chalta hai, image/audio/PDF foran khulte hain.
Sirf localhost par bind hota hai + har file ka random token (bahar se koi access nahi kar sakta).
"""
from __future__ import annotations
import mimetypes, re, secrets, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote, unquote

_EXTRA_MIME = {"mkv": "video/x-matroska", "m4v": "video/mp4", "opus": "audio/ogg",
               "flac": "audio/flac", "m4a": "audio/mp4", "avif": "image/avif"}
_RANGE = re.compile(r"^bytes=(\d*)-(\d*)$", re.I)


def _mime(name: str) -> str:
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    return _EXTRA_MIME.get(ext) or mimetypes.guess_type(name)[0] or "application/octet-stream"


class PreviewServer:
    def __init__(self, engine) -> None:
        self.engine = engine
        self.items: dict[str, dict] = {}
        self.httpd: ThreadingHTTPServer | None = None
        self._lock = threading.Lock()

    def _ensure_started(self) -> None:
        with self._lock:
            if self.httpd:
                return
            outer = self

            class Handler(BaseHTTPRequestHandler):
                protocol_version = "HTTP/1.1"
                def log_message(self, *a, **k): pass
                def do_HEAD(self): self._serve(head=True)
                def do_GET(self): self._serve(head=False)

                def _serve(self, head: bool) -> None:
                    m = re.match(r"^/p/([A-Za-z0-9_-]+)/", self.path)
                    info = outer.items.get(m.group(1)) if m else None
                    if not info:
                        self.send_error(404); return
                    total = int(info["size"])
                    a, b, partial = 0, total - 1, False
                    rm = _RANGE.match((self.headers.get("Range") or "").strip())
                    if rm:
                        partial = True
                        if rm.group(1) == "" and rm.group(2) != "":
                            a = max(0, total - int(rm.group(2)))
                        else:
                            a = int(rm.group(1) or 0)
                            b = min(int(rm.group(2)), total - 1) if rm.group(2) else total - 1
                        if a > b or a >= total:
                            self.send_response(416)
                            self.send_header("Content-Range", f"bytes */{total}")
                            self.send_header("Content-Length", "0"); self.end_headers(); return
                    self.send_response(206 if partial else 200)
                    self.send_header("Content-Type", _mime(info["name"]))
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Content-Length", str(max(0, b - a + 1)))
                    if partial:
                        self.send_header("Content-Range", f"bytes {a}-{b}/{total}")
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    if head or total == 0:
                        return
                    try:
                        for blob in outer.engine.iter_range(info, a, b):
                            self.wfile.write(blob)
                    except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                        pass          # player ne connection band kar diya (seek) — normal
                    except Exception:
                        self.close_connection = True

            self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            self.httpd.daemon_threads = True
            threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def url_for(self, info: dict) -> str:
        """Register an engine.file_info() dict → local streaming URL."""
        self._ensure_started()
        token = secrets.token_urlsafe(12)
        self.items[token] = info
        port = self.httpd.server_address[1]
        return f"http://127.0.0.1:{port}/p/{token}/{quote(info['name'])}"

    def stop(self) -> None:
        if self.httpd:
            self.httpd.shutdown(); self.httpd = None
