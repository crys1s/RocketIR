"""Receive syslog from the SIFT VM over TCP and append it to daily files the VM can't reach."""
import os, socketserver
from datetime import datetime, timezone
from pathlib import Path

OUT = Path(os.environ.get("RIR_AUDIT", "/audit")) / "sift"


class Handler(socketserver.StreamRequestHandler):
    timeout = 86400

    def handle(self):
        while line := self.rfile.readline(65536):
            now = datetime.now(timezone.utc)
            with open(OUT / f"{now:%Y-%m-%d}.log", "ab") as f:
                f.write(f"{now.isoformat()} {self.client_address[0]} ".encode() + line.rstrip(b"\n") + b"\n")


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = daemon_threads = True


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    Server(("0.0.0.0", int(os.environ.get("PORT", 5514))), Handler).serve_forever()
