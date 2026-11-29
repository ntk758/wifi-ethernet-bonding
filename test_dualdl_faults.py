"""dualdl の異常系テスト: 規格からずれたサーバー・途中で壊れる経路・中断。

すべてローカルのHTTPサーバー (127.0.0.1 / 127.0.0.2) で完結する。
"""
import hashlib
import http.server
import os
import re
import socket
import tempfile
import threading
import time
import unittest
from unittest import mock

import dualdl

CHUNK = dualdl.CHUNK_SIZE
PAYLOAD = os.urandom(3 * CHUNK + 12345)  # 4範囲
SOURCES = ["127.0.0.1", "127.0.0.2"]


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def finish(self):
        try:
            super().finish()
        except OSError:
            pass  # 途中で切られた接続 (テストの想定内)

    def do_GET(self):
        srv = self.server
        with srv.lock:
            srv.requests += 1
            n = srv.requests
        probe = self.headers["Range"] == "bytes=0-0"
        try:
            srv.behave(self, n, probe)
        except (ConnectionError, OSError):
            pass

    def range(self):
        return tuple(map(int, re.fullmatch(r"bytes=(\d+)-(\d+)", self.headers["Range"]).groups()))

    def send_part(self, body, start, end, total=None, etag='"v1"', length=None):
        self.send_response(206)
        self.send_header("Content-Length", str(len(body) if length is None else length))
        self.send_header("Content-Range", f"bytes {start}-{end}/{len(PAYLOAD) if total is None else total}")
        if etag:
            self.send_header("ETag", etag)
        self.end_headers()
        self.wfile.write(body)

    def send_range(self, content=PAYLOAD, etag='"v1"'):
        start, end = self.range()
        self.send_part(content[start:end + 1], start, end, etag=etag)


class QuickHTTPServer(http.server.ThreadingHTTPServer):
    """HTTPServer.server_bind は自ホスト名を逆引きする (DNS次第で十数秒かかる)。テストでは省く。"""
    daemon_threads = True

    def server_bind(self):
        import socketserver
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = "localhost", self.server_address[1]


class Server(QuickHTTPServer):
    def __init__(self, behave):
        super().__init__(("0.0.0.0", 0), Handler)
        self.lock = threading.Lock()
        self.requests = 0
        self.behave = behave
        self.events = {}


class FaultTest(unittest.TestCase):
    def start(self, behave):
        self.server = Server(behave)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base = f"http://127.0.0.1:{self.server.server_port}"
        return self.server

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.output = os.path.join(self.dir.name, "out.bin")

    def download(self, path="/file", **kwargs):
        return dualdl.download(self.base + path, self.output, SOURCES, **kwargs)

    def assert_complete(self):
        with open(self.output, "rb") as f:
            self.assertEqual(hashlib.sha256(f.read()).digest(), hashlib.sha256(PAYLOAD).digest())
        self.assertFalse(os.path.exists(self.output + ".part"))

    def assert_nothing_left(self):
        self.assertFalse(os.path.exists(self.output))
        self.assertFalse(os.path.exists(self.output + ".part"))

    def run_bounded(self, func, timeout):
        """func を別スレッドで走らせ、timeout 以内に終わったか (と結果/例外) を返す。"""
        outcome = {}

        def target():
            try:
                outcome["value"] = func()
            except BaseException as e:  # 例外も結果として返す
                outcome["error"] = e

        thread = threading.Thread(target=target, daemon=True)
        thread.start()
        thread.join(timeout)
        self.assertFalse(thread.is_alive(), f"{timeout}秒で終わりません")
        return outcome

    def test_short_range_responses_are_completed(self):
        # 要求より短い範囲を返すサーバー (CDNの上限など)。残りを取り直して完全にする。
        def behave(h, n, probe):
            start, end = h.range()
            end = min(end, start + 1024 * 1024 - 1)
            h.send_part(PAYLOAD[start:end + 1], start, end)

        self.start(behave)
        self.download()
        self.assert_complete()

    def test_overlong_body_does_not_overwrite_a_neighbour(self):
        # 範囲より長い本文を返す壊れた応答が、隣の (完了済みの) 範囲を書き潰してはいけない。
        def behave(h, n, probe):
            srv = h.server
            start, end = h.range()
            if probe:
                return h.send_range()
            if start == CHUNK:
                h.send_range()
                srv.events.setdefault("second", threading.Event()).set()
                return
            if start == 0 and not srv.events.get("bad_sent"):
                srv.events["bad_sent"] = True
                srv.events.setdefault("second", threading.Event()).wait(5)
                time.sleep(0.2)
                body = PAYLOAD[start:end + 1] + b"X" * 1000
                return h.send_part(body, start, end)
            h.send_range()

        self.start(behave)
        self.download()
        self.assert_complete()

    def test_other_path_takes_over_a_failing_paths_last_range(self):
        # 最後の範囲を持った経路が壊れても、もう一方の経路が引き継いで完走する。
        def behave(h, n, probe):
            srv = h.server
            if probe:
                return h.send_range()
            if h.client_address[0] == SOURCES[1]:
                srv.events.setdefault("slow_arrived", threading.Event()).set()
                time.sleep(1.5)
                h.send_response(500)
                h.send_header("Content-Length", "0")
                h.end_headers()
                return
            srv.events.setdefault("slow_arrived", threading.Event()).wait(3)
            h.send_range()

        self.start(behave)
        self.download(streams=1)
        self.assert_complete()

    def test_ignored_range_does_not_read_the_whole_body(self):
        # 範囲要求に 200 (全体) で答えるサーバー。巨大な本文を読み切ろうとして止まってはいけない。
        def behave(h, n, probe):
            if probe:
                return h.send_range()
            h.send_response(200)
            h.send_header("Content-Length", str(10 ** 10))
            h.end_headers()
            while True:
                h.wfile.write(bytes(65536))
                time.sleep(0.1)

        self.start(behave)
        outcome = self.run_bounded(lambda: self.download(streams=1), 25)
        self.assertIsInstance(outcome.get("error"), dualdl.DownloadError)
        self.assert_nothing_left()

    def test_file_changed_mid_download_is_detected(self):
        # 途中で中身が変わったファイル。範囲応答にETagを付けないサーバーでも、
        # If-Range で変更を検出し、混ざったファイルを完成扱いにしない。
        changed = os.urandom(len(PAYLOAD))

        def behave(h, n, probe):
            srv = h.server
            with srv.lock:
                version = srv.events.get("version", 1)
                if not probe:
                    srv.events["version"] = 2  # 最初の範囲を返した後に変わる
            content, etag = (PAYLOAD, '"v1"') if version == 1 else (changed, '"v2"')
            if probe:
                return h.send_range(content, etag)
            if h.headers.get("If-Range") not in (None, etag):
                h.send_response(200)
                h.send_header("Content-Length", str(len(content)))
                h.send_header("ETag", etag)
                h.end_headers()
                return h.wfile.write(content)
            h.send_range(content, etag=None)

        self.start(behave)
        with self.assertRaises(dualdl.DownloadError):
            self.download()
        self.assert_nothing_left()

    def test_interrupt_stops_workers_and_removes_the_partial_file(self):
        def behave(h, n, probe):
            if not probe:
                time.sleep(2)
            h.send_range()

        self.start(behave)
        with mock.patch.object(dualdl.Download, "report", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.download()
        self.assert_nothing_left()

    def test_redirect_without_location_is_an_error(self):
        def behave(h, n, probe):
            h.send_response(302)
            h.send_header("Content-Length", "0")
            h.end_headers()

        self.start(behave)
        with self.assertRaises(dualdl.DownloadError):
            self.download()
        self.assert_nothing_left()

    def test_redirect_loop_is_an_error(self):
        def behave(h, n, probe):
            h.send_response(302)
            h.send_header("Location", "/again")
            h.send_header("Content-Length", "0")
            h.end_headers()

        self.start(behave)
        with self.assertRaises(dualdl.DownloadError) as caught:
            self.download()
        self.assertIn("リダイレクト", str(caught.exception))

    def test_garbage_response_is_an_error(self):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        self.addCleanup(listener.close)

        def serve():
            while True:
                try:
                    conn, _ = listener.accept()
                except OSError:
                    return
                conn.recv(65536)
                conn.sendall(b"NOT-HTTP garbage\r\n\r\n")
                conn.close()

        threading.Thread(target=serve, daemon=True).start()
        self.base = f"http://127.0.0.1:{listener.getsockname()[1]}"
        with self.assertRaises(dualdl.DownloadError):
            self.download()
        self.assert_nothing_left()

    def test_wrong_total_size_in_a_range_is_retried_then_fails(self):
        def behave(h, n, probe):
            if probe:
                return h.send_range()
            start, end = h.range()
            h.send_part(PAYLOAD[start:end + 1], start, end, total=len(PAYLOAD) + 1)

        self.start(behave)
        with self.assertRaises(dualdl.DownloadError):
            self.download(streams=1)
        self.assert_nothing_left()

    def test_connection_closed_mid_body_is_retried(self):
        def behave(h, n, probe):
            if probe or n % 3:
                return h.send_range()
            start, end = h.range()
            h.send_response(206)
            h.send_header("Content-Length", str(end - start + 1))
            h.send_header("Content-Range", f"bytes {start}-{end}/{len(PAYLOAD)}")
            h.end_headers()
            h.wfile.write(PAYLOAD[start:start + 1000])
            h.close_connection = True
            h.connection.shutdown(socket.SHUT_RDWR)

        self.start(behave)
        self.download()
        self.assert_complete()

    def test_existing_output_kept_when_forced_download_fails(self):
        with open(self.output, "wb") as f:
            f.write(b"keep")

        def behave(h, n, probe):
            if probe:
                return h.send_range()
            h.send_response(500)
            h.send_header("Content-Length", "0")
            h.end_headers()

        self.start(behave)
        with self.assertRaises(dualdl.DownloadError):
            self.download(force=True, streams=1)
        with open(self.output, "rb") as f:
            self.assertEqual(f.read(), b"keep")
        self.assertFalse(os.path.exists(self.output + ".part"))


if __name__ == "__main__":
    unittest.main()
