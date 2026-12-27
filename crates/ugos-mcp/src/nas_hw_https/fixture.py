"""One loopback HTTPS exchange per input line; report actual requests on stdout."""
import http.server
import json
import pathlib
import socketserver
import ssl
import subprocess
import sys
import tempfile


class Handler(http.server.BaseHTTPRequestHandler):
    def exchange(self):
        size = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(size)) if size else None
        print(json.dumps([self.command, self.path, body]), flush=True)
        self.send_response_only(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(self.server.reply)))
        self.end_headers()
        self.wfile.write(self.server.reply)

    do_GET = do_POST = exchange


context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
with tempfile.TemporaryDirectory() as directory:
    cert = pathlib.Path(directory) / "cert.pem"
    key = pathlib.Path(directory) / "key.pem"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-subj", "/CN=localhost", "-days", "1", "-out", cert, "-keyout", key,
    ], check=True, stdin=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=10)
    context.load_cert_chain(cert, key)
    der = ssl.PEM_cert_to_DER_cert(cert.read_text())

with socketserver.TCPServer(("127.0.0.1", 0), Handler) as server:
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.timeout = 5
    print(json.dumps([server.server_address[1], list(der)]), flush=True)
    for server.reply in sys.stdin.buffer:
        server.handle_request()
