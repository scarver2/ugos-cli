"""Loopback-only CLI contract tests. Requires Python 3 and openssl on PATH."""

import base64
import json
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

CLI = sys.argv.pop(1)
HOST = "127.0.0.1"
VM = {"virName": "target-id", "virDisplayName": "Lab"}
INVENTORY = ("kvm/manager/ShowLocalVirtualList", {"result": [
    {"virName": "neighbor", "virDisplayName": "Other"}, VM,
]})


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        self.server.auth.append(self.path)
        if self.path == "/ugreen/v1/verify/check":
            self.reply({}, public_key=self.server.public_key)
        elif self.path == "/ugreen/v1/verify/login":
            self.reply(dict(token="offline-session", enable_otp=False))
        else:
            self.send_error(404)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query, keep_blank_values=True)
        self.server.requests.append((url.path, query))
        if not self.server.responses:
            self.send_error(404)
            return
        data = self.server.responses.pop(0)
        self.reply(data)

    def reply(self, data, public_key=None):
        code = 4321 if data is None else 200
        body = json.dumps({"code": code, "msg": "fixture", "data": data}).encode()
        self.send_response(200)
        if public_key:
            self.send_header("x-rsa-token", public_key)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class Dispatch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if sys.platform not in ("linux", "darwin"):
            raise unittest.SkipTest("cannot isolate CLI configuration on this platform")
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        home = Path(tmp.name)
        key, cert = home / "key", home / "cert"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-subj", "/CN=localhost", "-keyout", key, "-out", cert,
        ], check=True, timeout=15, stderr=subprocess.DEVNULL)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        server = cls.server = HTTPServer((HOST, 0), Handler)
        cls.addClassCleanup(server.server_close)
        pem = subprocess.check_output(["openssl", "pkey", "-in", key, "-pubout"], timeout=10)
        server.public_key = base64.b64encode(pem).decode()
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        cls.addClassCleanup(server.shutdown)
        cls.env = dict(HOME=str(home), XDG_CONFIG_HOME=str(home),
                       UGOS_HOST=HOST, UGOS_PORT=str(server.server_port), NO_PROXY="*",
                       UGOS_USER="fixture", UGOS_PASSWORD="offline-only")
        # Keep the child isolated but let cargo-llvm-cov collect CLI execution.
        if "LLVM_PROFILE_FILE" in os.environ:
            cls.env["LLVM_PROFILE_FILE"] = os.environ["LLVM_PROFILE_FILE"]

    def invoke(self, args, *steps, fmt="json", error=None):
        self.server.auth = []
        self.server.requests = []
        self.server.responses = [data for _, data in steps]
        result = subprocess.run([CLI, "--no-cache", "--tls-insecure", "--output", fmt, *args.split()],
                                env=self.env, capture_output=True, text=True, timeout=10)
        expected = [("/ugreen/v1/" + urlsplit(path).path, dict(parse_qs(urlsplit(path).query),
                                                           token=["offline-session"]))
                    for path, _ in steps]
        self.assertEqual(self.server.auth, ["/ugreen/v1/verify/check", "/ugreen/v1/verify/login"],
                         result.stderr)
        self.assertEqual(self.server.requests, expected, result.stderr)
        for value in ("offline-only", "offline-session"):
            self.assertNotIn(value, result.stdout + result.stderr)
        if error:
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
            self.assertIn(error, result.stderr)
            return
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout) if fmt == "json" else result.stdout

    def test_host_and_overview(self):
        host = {"cores": 12, "memory": 8589934592}
        step = ("kvm/manager/ShowNativeInfo", host)
        self.assertEqual(self.invoke("info", step), host)
        self.assertIn("12", self.invoke("info", step, fmt="table"))
        overview = ("kvm/manager/ShowOverview", {"vmList": [VM]})
        self.assertEqual(self.invoke("overview", overview)["vmList"][0]["virName"], "target-id")
        self.assertIn("Lab", self.invoke("overview", overview, fmt="table"))

    def test_inventory_rows(self):
        for args, path, row, marker in [
            ("vm list", INVENTORY[0], VM, "Lab"),
            ("storage list", "kvm/storage/ShowLocalStorageList",
             dict(name="pool1", label="Archive", health=1, status=1, totalCapacity=300,
                  availableCapacity=100, uuid="p1", path="/pool1", filesystem="btrfs"), "pool1"),
            ("image list", "kvm/image/ShowImageList",
             dict(id=42, fileName="lab.iso", imageName="Rescue", fileSize=1024,
                  progress=100, state="completed", imageType="iso", path="/lab.iso"), "Rescue"),
            ("network list", "kvm/network/ShowNetworkList",
             dict(networkName="vnet1", networkUUID="id1", networkLabel="LAN",
                  networkValid=True, networkType="bridge", networkMode="bridge",
                  interfaceName="eth1", virtualDisplayNames=[], systemNetwork=False), "vnet1"),
            ("fs volumes", "filemgr/getVolumes", dict(name="pool2", path="/pool2"), "pool2"),
            ("passthrough list", "kvm/passthrough/devices", dict(device="sensor"), "sensor"),
        ]:
            with self.subTest(args=args):
                step = (path, {"result": [row]})
                rows = self.invoke(args, step)
                self.assertEqual(len(rows), 1)
                self.assertIn(marker, rows[0].values())
                self.assertIn(marker, self.invoke(args, step, fmt="table"))

    def test_vm_scoped_reads_resolve_display_name(self):
        for args, path, row, marker in [
            ("usb list Lab", "usb/USBList?vmName=target-id",
             dict(vendorID="01", vendorName="Labs", productID="02", productName="Probe",
                  busID=2, deviceID=3, usedBy=""), "Probe"),
            ("vnc list Lab", "vnc/ListAllLink?virName=target-id", dict(link="link-id"), "link-id"),
            ("vm snapshot list Lab", "manager/ShowListSnapshot?name=target-id",
             dict(name="snap1", description="Backup"), "Backup"),
        ]:
            with self.subTest(args=args):
                rows = self.invoke(args, INVENTORY, ("kvm/" + path, {"result": [row]}))
                self.assertIn(marker, rows[0].values())

    def test_network_detail(self):
        network = dict(networkUUID="net-id", networkName="lab+net", networkType="bridge",
                       networkMode="bridge", mappingNetwork="eth0", enableIpv4=True,
                       allocateIpv4=False, ipv4Subnet="192.0.2.0/24", ipv4Gateway="192.0.2.1",
                       ipv4DHCPStartIp="", ipv4DHCPEndIp="", enableIpv6=False,
                       ipv6Subnet="", ipv6Gateway="", ipv6DHCPStartIp="", ipv6DHCPEndIp="",
                       allocateIpv6=False)
        step = ("kvm/network/GetNetworkByName?name=lab%2Bnet", {"result": network})
        self.assertEqual(self.invoke("network show lab+net", step), network)
        self.assertIn("net-id", self.invoke("network show lab+net", step, fmt="table"))

    def test_vm_detail(self):
        detail = dict(virtualMachineName="target-id", virtualMachineDisplayName="Lab",
                      systemType="linux", systemVersion="", core=dict(value=2),
                      memory=dict(value=1048576), images=[], dists=[], networks=[],
                      device=dict(usbController=0, usbDevices=[], graphicsCard="virtio", bootType="uefi"),
                      otherConfig=dict(autoMaticStartUp=False, keyboardLanguage="en-us", shareDirectory=[]),
                      storageName="Lab SSD", storageUUID="")
        step = ("kvm/manager/ShowLocalVirtualMachine?name=target-id", detail)
        guest = self.invoke("vm show Lab", INVENTORY, step)
        self.assertEqual(guest["core"]["value"], 2)
        self.assertIn("Lab SSD", self.invoke("vm show Lab", INVENTORY, step, fmt="table"))

    def test_vm_log_operators(self):
        operators = ("kvm/logs/GetAllOperator", {"result": ["reader", "guest"]})
        self.assertEqual(self.invoke("vm log operators", operators)["message"],
                         "Operators: reader, guest")

    def test_usage_messages(self):
        for args, path, kind in [
            ("image usage lab+iso", "image/CheckImageUsage?name=lab%2Biso", "image"),
            ("storage usage pool1 uid", "storage/CheckStorage?name=pool1&uuid=uid", "storage"),
        ]:
            for users, message in [([], f"No VMs using this {kind}"),
                                   (["One", "Two"], f"VMs using {kind}: One, Two")]:
                with self.subTest(args=args, users=users):
                    reply = self.invoke(args, ("kvm/" + path, {"result": users}))
                    self.assertEqual(reply, {"status": "ok", "message": message})

    def test_system_views(self):
        for args, path, data, marker in [
            ("system info", "sysinfo/machine/common", {"common": {"model": "Box7"}}, "Box7"),
            ("system stat", "taskmgr/stat/overview", {"cpu": [{"temp": 61}]}, "61"),
            ("system services", "taskmgr/services", {"list": [{"name": "IndexSvc"}]}, "IndexSvc"),
            ("storage df", "kvm/storage/ShowLocalStorageUsageList",
             {"result": [{"name": "pool7", "label": "pool7"}]}, "pool7"),
        ]:
            with self.subTest(args=args):
                step = (path, data)
                self.assertIn(marker, json.dumps(self.invoke(args, step)))
                self.assertIn(marker, self.invoke(args, step, fmt="table"))

    def test_process_limit_is_table_only(self):
        args = "system processes --limit 1"
        step = ("taskmgr/processes", {"list": [{"name": "first"}, {"name": "second"}]})
        self.assertEqual(len(self.invoke(args, step)["list"]), 2)
        table = self.invoke(args, step, fmt="table")
        self.assertIn("first", table)
        self.assertNotIn("second", table)

    def test_download_status_requires_both_reads(self):
        path = ("downloadCenter/download/getPath", {"path": "/incoming"})
        speed = "downloadCenter/download/globalSpeed"
        status = self.invoke("download status", path, (speed, {"download_speed": 125}))
        self.assertEqual(status["path"]["path"], "/incoming")
        self.assertEqual(status["speed"]["download_speed"], 125)
        table = self.invoke("download status", path, (speed, {"download_speed": 125}), fmt="table")
        self.assertIn("/incoming", table)
        self.invoke("download status", (path[0], None), error="4321")
        self.invoke("download status", path, (speed, None), error="4321")

    def test_rejections_produce_no_partial_output(self):
        self.invoke("vm show Missing", INVENTORY, error="not found: Missing")
        self.invoke("vm list", (INVENTORY[0], None), error="4321")
        self.invoke("info", ("kvm/manager/ShowNativeInfo", {}), error="cores")


if __name__ == "__main__":
    unittest.main()