"""Single-use HTTPS peer for CLI unit tests. No login or persistent state."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading
from urllib.parse import parse_qsl, urlencode, urlsplit


replies = iter(json.loads(sys.argv[1]))
hits = []


class Handler(BaseHTTPRequestHandler):
    def respond(self):
        url = urlsplit(self.path)
        query = [(k, v) for k, v in parse_qsl(url.query, keep_blank_values=True)
                 if k != "token"]
        path = url.path.removeprefix("/ugreen/v1/")
        if query:
            path += "?" + urlencode(query)
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        hits.append([self.command + " " + path, json.loads(body or b"null")])
        data = next(replies, 599)
        code = data if type(data) is int else 200
        payload = json.dumps({"code": code, "msg": "synthetic", "data": data}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST = do_DELETE = respond

    def log_message(self, *args):
        pass


with tempfile.TemporaryDirectory() as root:
    cert, key = Path(root) / "cert", Path(root) / "key"
    # Match the other fixtures: macOS system Python's LibreSSL fails the EC handshake.
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                    "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-keyout", key, "-out", cert],
                   check=True, stderr=subprocess.PIPE)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)

with HTTPServer(("127.0.0.1", 0), Handler) as server:
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    worker = threading.Thread(target=server.serve_forever, args=(0.01,))
    worker.start()
    print(server.server_port, flush=True)
    sys.stdin.read()
    server.shutdown()
    worker.join()
    print(json.dumps(hits))
