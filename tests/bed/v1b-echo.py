#!/usr/bin/env python3
"""V1b stand-in backend: echoes the request line and headers as JSON, on a Unix socket behind
`tailscale serve --accept-app-caps ajam.dev/cap/console`. Usage: v1b-echo.py SOCKET_PATH (run as root)."""
import http.server
import json
import os
import socketserver
import sys


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"method": self.command, "path": self.path, "version": self.request_version,
                           "headers": [[k, v] for k, v in self.headers.items()]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass

    def address_string(self):
        return "unix"


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


path = sys.argv[1]
if os.path.exists(path):
    os.unlink(path)
old = os.umask(0o077)
srv = Server(path, Handler)
os.umask(old)
os.chmod(path, 0o600)
srv.serve_forever()
