"""Loopback-only UGOS fixture for vm_dispatch.rs (Python 3 and openssl)."""
import base64
import json
import ssl
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # Never log the session query string.

    def do_GET(self):
        url = urlsplit(self.path)
        route = url.path.split('/')[-1]
        raw = self.rfile.read(int(self.headers.get('Content-Length', 0)))
        code = 200
        if route in ('', 'check'):
            data = {}
        elif route == 'login' and Path('reject-login').exists():
            code = 1003
            data = {'detail': 'fixture-secret-login'}
        elif route == 'login':
            data = {'token': 'fixture-secret-session', 'public_key': public}
        else:
            hit = [self.command, route, parse_qs(url.query).get('name'),
                   json.loads(raw) if raw else None]
            with open('hits', 'a') as log:
                print(json.dumps(hit), file=log)
            data = {'result': 'ok'}
            if Path('fail').exists():
                code = 7777
                data = {'detail': 'fixture-secret-backend'}
            elif route == 'ShowLocalVirtualList':
                guests = [{'virName': 'other', 'virDisplayName': 'Lab2'},
                          {'virName': 'guest', 'virDisplayName': 'Lab', 'storageName': 'pool'}]
                if Path('created').exists():
                    guests.append({'virName': 'assigned', 'virDisplayName': 'New'})
                data = {'result': guests}
            elif route == 'ShowLocalVirtualMachine':
                data = dict(virtualMachineName='guest', virtualMachineDisplayName='Lab',
                            storageName='pool', storageUUID='vol', systemType='linux',
                            systemVersion='test', core={'value': 2}, memory={'value': 1048576},
                            images=[], networks=[], dists=[],
                            device=dict(usbController=0, usbDevices=[], graphicsCard='virtio', bootType='bios'),
                            otherConfig=dict(autoMaticStartUp=False, keyboardLanguage='en', shareDirectory=[]))
            elif route == 'ShowLocalStorageList':
                data = {'result': [dict(name='pool', label='Pool', health=1, status=1,
                                        totalCapacity=4096, availableCapacity=3072, uuid='vol',
                                        path='/pool', filesystem='btrfs', virCount=1)]}
            elif route == 'CreateVirtualMachine':
                Path('created').touch()
        body = json.dumps(dict(code=code, msg='scripted', data=data)).encode()
        self.send_response(200)
        if route == 'check':
            self.send_header('x-rsa-token', public)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET


if __name__ == '__main__':
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                    '-subj', '/CN=localhost', '-days', '1', '-keyout', 'key', '-out', 'cert'],
                   check=True, stderr=subprocess.PIPE)
    public = base64.b64encode(subprocess.check_output(
        ['openssl', 'x509', '-in', 'cert', '-pubkey', '-noout'])).decode()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain('cert', 'key')
    with HTTPServer(('127.0.0.1', 0), Handler) as server:
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        print(server.server_port, flush=True)
        server.serve_forever()
