"""補助ツール (check_paths / share_server_files) と PowerShell スクリプトのテスト。

PowerShell のテストはスクリプトの関数だけを取り出して実行する (本体のループは動かさない)。
実機のタスク・アダプタ・経路・sing-box には触れない。
"""
import asyncio
import glob
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

import check_paths
import dualproxy
import share_server_files

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = sorted(glob.glob(os.path.join(HERE, "*.ps1")) + glob.glob(os.path.join(HERE, "singbox", "*.ps1")))
POWERSHELLS = [exe for exe in ("powershell.exe", "pwsh.exe") if shutil.which(exe)]


def run_powershell(exe, script, timeout=60):
    result = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-Command", script],
                            capture_output=True, text=True, errors="replace", timeout=timeout)
    return result.returncode, result.stdout.strip(), result.stderr.strip()


def function_loader(path, *names):
    """スクリプトから指定の関数定義だけを読み込む PowerShell コード (本体は実行しない)。"""
    wanted = ",".join(f"'{n}'" for n in names)
    return (
        "function Log([string]$Message) {}\n"
        f"$ast = [System.Management.Automation.Language.Parser]::ParseFile('{path}', [ref]$null, [ref]$null)\n"
        f"$wanted = @({wanted})\n"
        "foreach ($fn in $ast.FindAll({ param($n) $n -is "
        "[System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {\n"
        "    if ($wanted -contains $fn.Name) { . ([scriptblock]::Create($fn.Extent.Text)) }\n"
        "}\n"
    )


class CheckPathsTest(unittest.TestCase):
    def test_refused_connection_means_the_host_is_reachable(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            closed = s.getsockname()[1]
        self.assertTrue(check_paths.rtt("127.0.0.1", ("127.0.0.1", closed)).startswith("OK"))

    def test_unreachable_is_reported_as_failure(self):
        self.assertTrue(check_paths.rtt("127.0.0.1", ("192.0.2.1", 9)).startswith("FAIL"))

    def test_tunnel_and_link_local_addresses_are_not_listed(self):
        text = "\n".join([
            "192.168.3.10|5|Up|Ethernet|Realtek Gaming 2.5GbE",
            "192.168.3.36|14|Up|Wi-Fi|Intel(R) Wi-Fi 6E AX210",
            "172.19.0.1|38|Up|dualproxy-tun|sing-tun Tunnel",
            "169.254.1.1|8|Disconnected|Local Area Connection* 8|Wi-Fi Direct Virtual Adapter",
            "127.0.0.1|1||Loopback Pseudo-Interface 1|",
            "garbage",
        ])
        self.assertEqual(check_paths.parse_interfaces(text),
                         [("Up", "192.168.3.10", "5"), ("Up", "192.168.3.36", "14")])


class ShareServerFilesTest(unittest.TestCase):
    def setUp(self):
        with mock.patch.object(socket, "getfqdn", side_effect=AssertionError("逆引きしない")):
            started = time.monotonic()
            self.httpd = share_server_files.make_server("127.0.0.1", 0)
            self.assertLess(time.monotonic() - started, 2)
        share_server_files.Handler.hashes = {"dualproxy.py": "x"}
        share_server_files.Handler.root = HERE
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.lan = mock.patch.object(share_server_files, "LAN", share_server_files.ipaddress.ip_network("127.0.0.0/8"))
        self.lan.start()

    def tearDown(self):
        self.lan.stop()
        self.httpd.shutdown()
        self.httpd.server_close()

    def status(self, path):
        try:
            with urllib.request.urlopen(self.base + path, timeout=5) as resp:
                return resp.status
        except urllib.error.HTTPError as e:
            return e.code

    def test_serves_only_the_listed_files(self):
        self.assertEqual(self.status("/dualproxy.py"), 200)
        for path in ("/dualproxy.key", "/../dualproxy.key", "/%2e%2e/dualproxy.key", "/dualproxy.py?x=1",
                     "/README.md", "/"):
            self.assertEqual(self.status(path), 404, path)

    def test_refuses_clients_outside_the_lan(self):
        with mock.patch.object(share_server_files, "LAN", share_server_files.ipaddress.ip_network("10.0.0.0/8")):
            self.assertEqual(self.status("/dualproxy.py"), 403)


class PowerShellScriptTest(unittest.TestCase):
    def test_scripts_are_ascii(self):
        # Windows PowerShell 5.1 は BOM の無い UTF-8 を誤読する
        for path in SCRIPTS:
            with open(path, "rb") as f:
                data = f.read()
            self.assertTrue(all(b < 128 for b in data), path)

    def test_scripts_parse_in_every_installed_powershell(self):
        self.assertTrue(POWERSHELLS, "PowerShell が見つかりません")
        for exe in POWERSHELLS:
            for path in SCRIPTS:
                code, out, err = run_powershell(exe, (
                    "$errors = $null; [void][System.Management.Automation.Language.Parser]::ParseFile("
                    f"'{path}', [ref]$null, [ref]$errors); $errors.Count"))
                self.assertEqual((code, out), (0, "0"), f"{exe} {path}: {err}")

    def test_socks_probe_tells_a_live_client_from_a_stuck_one(self):
        loop = asyncio.new_event_loop()
        client = dualproxy.Client("127.0.0.1", b"probe-secret-0123456789", [], listen_port=0)
        ready = threading.Event()

        def serve():
            asyncio.set_event_loop(loop)
            loop.run_until_complete(client.start())
            ready.set()
            loop.run_forever()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        ready.wait(5)
        stuck = socket.socket()  # 受け付けるが応答しない (イベントループが固まった状態)
        stuck.bind(("127.0.0.1", 0))
        stuck.listen(8)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            closed = s.getsockname()[1]
        try:
            script = function_loader(os.path.join(HERE, "start_client.ps1"), "Test-SocksAlive") + (
                f"(Test-SocksAlive {client.listen_port} 2000), (Test-SocksAlive {stuck.getsockname()[1]} 1000), "
                f"(Test-SocksAlive {closed} 1000) -join ','")
            for exe in POWERSHELLS:
                code, out, err = run_powershell(exe, script)
                self.assertEqual(out, "True,False,False", f"{exe}: {err}")
        finally:
            stuck.close()
            asyncio.run_coroutine_threadsafe(client.stop(), loop).result(5)
            loop.call_soon_threadsafe(loop.stop)
            thread.join(5)
            loop.close()

    def test_stray_tun_lookup_matches_only_the_exact_executable(self):
        # 実機の sing-box には触れない: 一時フォルダに置いた別プログラムで試す
        source = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "PING.EXE")
        if not os.path.exists(source):
            self.skipTest("PING.EXE がありません")
        with tempfile.TemporaryDirectory() as ours, tempfile.TemporaryDirectory() as other:
            mine = os.path.join(ours, "sing-box.exe")
            theirs = os.path.join(other, "sing-box.exe")
            shutil.copy(source, mine)
            shutil.copy(source, theirs)
            procs = [subprocess.Popen([exe, "-n", "30", "127.0.0.1"], stdout=subprocess.DEVNULL)
                     for exe in (mine, theirs)]
            try:
                loader = function_loader(os.path.join(HERE, "singbox", "start_tun.ps1"),
                                         "Get-StrayTun", "Stop-StrayTun")
                code, out, err = run_powershell("powershell.exe", loader + (
                    f"(Get-StrayTun '{mine}' | ForEach-Object {{ $_.ProcessId }}) -join ','"))
                self.assertEqual(out, str(procs[0].pid), err)
                code, out, err = run_powershell("powershell.exe", loader + f"Stop-StrayTun '{mine}'")
                self.assertEqual(code, 0, err)
                procs[0].wait(10)
                self.assertIsNone(procs[1].poll(), "別の場所の同名プログラムまで止めました")
            finally:
                for proc in procs:
                    proc.kill()
                    proc.wait(10)


if __name__ == "__main__":
    unittest.main()
