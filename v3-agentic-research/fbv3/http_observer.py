"""Standalone, standard-library HTTP witness for an offline reproduction."""
from __future__ import annotations

import hashlib
import http.server
import json
import os
import subprocess
import threading
from pathlib import Path

MAX_BODY = 65536
MAX_REQUESTS = 32
RESPONSE = b"FBv3 local HTTP witness\n"


def main() -> int:
    bundle = Path(os.environ["FBV3_BUNDLE"])
    output = Path(os.environ["FBV3_OUTPUT"])
    data = json.loads((bundle / ".fbv3-oracle.json").read_text())
    token = hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    receipt = output / ".fbv3-http-receipt.json"
    if receipt.exists() or receipt.is_symlink():
        raise RuntimeError("HTTP witness already exists before execution")
    if (output / ".fbv3-oracle-ready").read_text().strip() != token:
        raise RuntimeError("HTTP observer pre-execution check is missing")
    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(2)

        def observe(self):
            if len(seen) >= MAX_REQUESTS:
                self.send_error(429)
                return
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 <= size <= MAX_BODY or self.headers.get("Transfer-Encoding"):
                    self.send_error(413)
                    return
                body = self.rfile.read(size)
                if len(body) != size:
                    self.send_error(400)
                    return
            except (OSError, ValueError):
                self.send_error(400)
                return
            seen.append({"method": self.command, "path": self.path,
                         "body_size": len(body), "body_sha256": hashlib.sha256(body).hexdigest()})
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(RESPONSE)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(RESPONSE)

        do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = observe

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", data["oracle"]["port"]), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        completed = subprocess.run(["bash", str(bundle / "run.sh")], check=False)
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
    code = completed.returncode if completed.returncode >= 0 else 128 - completed.returncode
    evidence = {"format": "fbv3-http-receipt-v1", "token": token, "completed": True,
                "exit_code": code, "requests": seen}
    # The application cannot pre-create or replace an accepted receipt. This
    # observer writes its in-memory measurements only after the child stops.
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(receipt, flags, 0o600), "w") as stream:
        json.dump(evidence, stream, indent=2, sort_keys=True)
        stream.write("\n")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
