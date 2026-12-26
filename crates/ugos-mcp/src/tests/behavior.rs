//! Exercise the tool adapters against a scripted HTTPS peer, without login.
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::{process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::{Child, Command},
    time::timeout,
};
use ugos_client::{Credentials, Session, TlsPolicy, UgosClient};

mod accounts;
mod docker;
mod storage;

// The session constructor requires HTTPS. Check the complete ordered trace,
// including extra requests after refusals, independently of the tool output.
const SERVER: &str = r"
import http.server, json, socketserver, ssl, subprocess, sys, tempfile, threading
class Peer(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def handle_transport(self):
        # Compare JSON types as well as values (Python considers True == 1).
        def canonical(value):
            return json.dumps(value, sort_keys=True)
        body = self.rfile.read(int(self.headers.get('Content-Length',0)))
        actual = [self.command,self.path,json.loads(body) if body else None]
        expected, data = steps.pop(0) if steps else (None,None)
        if canonical(actual) != canonical(expected):
            errors.append([expected,actual])
        response = json.dumps(dict(code=200,msg='ok',data=data)).encode()
        self.send_response(200)
        self.send_header('Content-Type','application/json')
        self.send_header('Content-Length',str(len(response)))
        self.end_headers()
        self.wfile.write(response)
    do_GET = do_POST = do_PUT = do_DELETE = handle_transport
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
with tempfile.TemporaryDirectory() as folder:
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
        '-subj','/CN=localhost','-keyout','key','-out','cert'],cwd=folder,check=True,stderr=subprocess.PIPE)
    ctx.load_cert_chain(folder+'/cert',folder+'/key')
steps=json.loads(sys.stdin.readline())
errors=[]
with socketserver.TCPServer(('127.0.0.1',0), Peer) as server:
    server.socket=ctx.wrap_socket(server.socket,server_side=True)
    print(server.socket.getsockname()[1],flush=True)
    worker = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
    worker.start()
    sys.stdin.read()
    server.shutdown()
    worker.join()
if errors or steps:
    sys.exit('mismatches: %r; remaining: %r' % (errors,steps))
";

fn get(path: &str, data: Value) -> Value {
    let (base, query) = path
        .split_once('?')
        .map_or((path, String::new()), |(base, q)| (base, format!("&{q}")));
    step(
        "GET",
        format!("/ugreen/v1/{base}?token=test{query}"),
        Value::Null,
        data,
    )
}

fn post(path: &str, body: Value, data: Value) -> Value {
    step("POST", format!("/ugreen/v1/{path}?token=test"), body, data)
}

fn step(method: &str, path: String, body: Value, data: Value) -> Value {
    let request = Value::Array(vec![method.into(), path.into(), body]);
    Value::Array(vec![request, data])
}

fn param<T: DeserializeOwned>(value: Value) -> T {
    serde_json::from_value(value).unwrap()
}

fn parsed(text: &str) -> Value {
    let result = serde_json::from_str(text);
    assert!(result.is_ok(), "{text}");
    result.unwrap()
}

struct Peer {
    client: UgosClient,
    child: Child,
}

impl Peer {
    async fn start(steps: Vec<Value>) -> Self {
        let mut child = Command::new("python3")
            .args(["-I", "-B", "-c", SERVER])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(format!("{}\n", json!(steps)).as_bytes())
            .await
            .unwrap();
        let mut output = BufReader::new(child.stdout.take().unwrap()).lines();
        let port = timeout(Duration::from_secs(10), output.next_line())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .parse()
            .unwrap();
        let client = UgosClient::from_session(
            "127.0.0.1",
            port,
            Credentials {
                username: "test".into(),
                password: String::new(),
                otp: None,
                otp_secret: None,
            },
            Session {
                token: "test".into(),
                public_key: String::new(),
            },
            &TlsPolicy::Insecure,
        )
        .unwrap();
        Self { client, child }
    }

    async fn finish(mut self) {
        drop(self.child.stdin.take());
        assert!(
            timeout(Duration::from_secs(5), self.child.wait())
                .await
                .unwrap()
                .unwrap()
                .success()
        );
    }
}
