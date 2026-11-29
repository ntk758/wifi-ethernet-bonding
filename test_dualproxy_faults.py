"""dualproxy の障害注入テスト。

すべてループバック (127.0.0.1 / 127.0.0.2) で完結し、実機のアダプタ・経路・タスクには触れない。
経路の劣化は ImpairedPath (クライアントとサーバーの間に入る中継) で、送信元IPごとに再現する。
"""
import asyncio
import hashlib
import hmac
import os
import random
import socket
import unittest
from unittest import mock

import dualproxy

SECRET = b"fault-secret-0123456789"
SOURCES = ["127.0.0.1", "127.0.0.2"]
PAYLOAD = os.urandom(16 * 1024 * 1024)


async def socks_connect(port, target_port, host=b"127.0.0.1"):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(b"\x05\x01\x00")
    await writer.drain()
    assert await reader.readexactly(2) == b"\x05\x00"
    writer.write(b"\x05\x01\x00\x03" + bytes([len(host)]) + host + target_port.to_bytes(2, "big"))
    await writer.drain()
    reply = await reader.readexactly(10)
    return reader, writer, reply[1]


async def read_until_closed(reader, timeout):
    """EOF か接続リセットまで読む。どちらで終わったかと、読めたバイトを返す。"""
    chunks = []

    async def run():
        try:
            while data := await reader.read(1 << 20):
                chunks.append(data)
            return "eof"
        except (ConnectionError, OSError):
            return "reset"

    how = await asyncio.wait_for(run(), timeout)
    return how, b"".join(chunks)


def dualproxy_tasks():
    """dualproxy.py のコードを実行中で、まだ終わっていないタスク。"""
    current = asyncio.current_task()
    found = []
    for task in asyncio.all_tasks():
        if task is current or task.done():
            continue
        coro = task.get_coro()
        code = getattr(coro, "cr_code", None)
        if code and code.co_filename.endswith("dualproxy.py"):
            found.append(getattr(coro, "__qualname__", "?"))
    return found


class ImpairedPath:
    """クライアントのリンクとサーバーの間に入り、送信元IPごとに経路の劣化を再現する中継。"""

    def __init__(self, server_port, seed=1):
        self.server_port = server_port
        self.modes = {}  # 送信元IP -> {"delay", "jitter", "blackhole", "refuse", "split"}
        self.conns = []
        self.rng = random.Random(seed)
        self.listener = None
        self.port = 0

    async def start(self):
        self.listener = await asyncio.start_server(self.handle, "127.0.0.1", 0)
        self.port = self.listener.sockets[0].getsockname()[1]

    async def stop(self):
        if self.listener:
            self.listener.close()
        self.cut()

    def cut(self, source=None):
        """張られている中継を強制切断する (アダプタ断の再現)。"""
        for src, a, b in list(self.conns):
            if source in (None, src):
                a.transport.abort()
                b.transport.abort()

    async def handle(self, reader, writer):
        source = writer.get_extra_info("peername")[0]
        if self.modes.get(source, {}).get("refuse"):
            writer.transport.abort()
            return
        try:
            up_reader, up_writer = await asyncio.open_connection("127.0.0.1", self.server_port)
        except OSError:
            writer.transport.abort()
            return
        entry = (source, writer, up_writer)
        self.conns.append(entry)
        try:
            await asyncio.gather(self.pipe(reader, up_writer, source),
                                 self.pipe(up_reader, writer, source), return_exceptions=True)
        finally:
            self.conns.remove(entry)
            writer.transport.abort()
            up_writer.transport.abort()

    async def pipe(self, reader, writer, source):
        while data := await reader.read(65536):
            mode = self.modes.get(source, {})
            while self.modes.get(source, {}).get("blackhole"):
                await asyncio.sleep(0.02)  # 受け取ったまま流さない (TCPは張られたまま止まる)
            delay = mode.get("delay", 0) + mode.get("jitter", 0) * self.rng.random()
            if delay:
                await asyncio.sleep(delay)
            if mode.get("split"):
                for i in range(0, len(data), 7):  # フレームを細切れにして届ける
                    writer.write(data[i:i + 7])
                    await writer.drain()
            else:
                writer.write(data)
                await writer.drain()
        writer.transport.abort()


class Harness(unittest.IsolatedAsyncioTestCase):
    """サーバーとクライアント (2経路 × 2リンク) を、必要なら中継越しに組む。"""

    impaired = False

    async def asyncSetUp(self):
        self.server = dualproxy.Server(SECRET, "127.0.0.1", 0)
        await self.server.start()
        # 中継は常に用意し、impaired のクラスだけリンクを中継越しにする
        self.path = ImpairedPath(self.server.port)
        await self.path.start()
        port = self.path.port if self.impaired else self.server.port
        self.client = dualproxy.Client("127.0.0.1", SECRET, list(SOURCES), server_port=port, listen_port=0)
        await self.client.start()
        await self.wait_for(lambda: len(self.client.active) >= 4, 10, "リンクが4本になりません")
        self.targets = []
        self.blocked = False
        original = self.client.connect_link

        async def connect_link(source):
            if self.blocked:
                raise OSError("経路断 (テスト)")
            return await original(source)

        self.client.connect_link = connect_link

    async def asyncTearDown(self):
        await self.client.stop()
        await self.server.stop()
        await self.path.stop()
        for target in self.targets:
            target.close()

    async def wait_for(self, predicate, timeout, message):
        deadline = asyncio.get_running_loop().time() + timeout
        while not predicate():
            if asyncio.get_running_loop().time() > deadline:
                self.fail(message)
            await asyncio.sleep(0.02)

    async def start_target(self, handler):
        target = await asyncio.start_server(handler, "127.0.0.1", 0)
        self.targets.append(target)
        return target.sockets[0].getsockname()[1]

    def cut_all_links(self):
        for link in list(self.client.active):
            link.writer.transport.abort()

    async def fetch(self, port, timeout=60):
        reader, writer, code = await socks_connect(self.client.listen_port, port)
        self.assertEqual(code, 0)
        how, data = await read_until_closed(reader, timeout)
        writer.close()
        self.assertEqual(how, "eof")
        return data

    def assertIntact(self, data, expected=PAYLOAD):
        self.assertEqual(len(data), len(expected))
        self.assertEqual(hashlib.sha256(data).digest(), hashlib.sha256(expected).digest())

    def assertQuiescent(self):
        """転送が全部終わった後: ストリームもキューも残っていない (資源が漏れていない)。"""
        for name, mux in [("client", self.client.mux)] + [
                ("server", m) for m in self.server.sessions.values()]:
            self.assertEqual(mux.streams, {}, f"{name} にストリームが残っています")
            self.assertEqual(mux.data_bytes, sum(len(f[3]) for f in mux.data), f"{name} のキュー集計が不一致")
            for link in mux.links:
                self.assertEqual(link.inflight_bytes, sum(len(f[3]) for f, _ in link.inflight),
                                 f"{name} のリンク {link.label} の未確認集計が不一致")


async def send_payload(reader, writer):
    writer.write(PAYLOAD)
    await writer.drain()
    writer.close()


async def echo(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except OSError:
        pass
    writer.close()


class StreamLifecycleTest(Harness):
    async def test_half_closed_request_still_receives_whole_response(self):
        # 送信側を閉じた (FIN済み) 接続でも、相手から来る残りのデータとFINは捨ててはいけない。
        # リンクが詰まっていてキューにフレームが残る状況を、未確認の上限を絞って作る。
        port = await self.start_target(send_payload)
        with mock.patch.object(dualproxy, "LINK_INFLIGHT", 64 * 1024):
            reader, writer, code = await socks_connect(self.client.listen_port, port)
            self.assertEqual(code, 0)
            writer.write_eof()
            how, data = await read_until_closed(reader, 30)
            writer.close()
        self.assertEqual(how, "eof")
        self.assertIntact(data)

    async def test_app_half_close_after_target_closed_still_delivers_upload(self):
        # 接続先が先に閉じた後でも、アプリが送った残りのデータとFINは接続先に届く。
        received = asyncio.get_running_loop().create_future()

        async def close_then_collect(reader, writer):
            writer.write_eof()  # 先に自分の送信側を閉じる
            body = bytearray()
            while data := await reader.read(65536):
                body += data
            received.set_result(bytes(body))
            writer.close()

        port = await self.start_target(close_then_collect)
        body = PAYLOAD[:4 * 1024 * 1024]
        with mock.patch.object(dualproxy, "LINK_INFLIGHT", 64 * 1024):
            reader, writer, code = await socks_connect(self.client.listen_port, port)
            self.assertEqual(code, 0)
            self.assertEqual(await asyncio.wait_for(reader.read(), 10), b"")  # 接続先のFIN
            writer.write(body)
            writer.write_eof()
            await writer.drain()
            self.assertIntact(await asyncio.wait_for(received, 30), body)
            writer.close()

    async def test_target_reset_reaches_the_app(self):
        # 接続先がリセットしたら、アプリ側の接続も終わる (RSTが消えて永久に待たない)。
        async def send_then_reset(reader, writer):
            writer.write(PAYLOAD[:4 * 1024 * 1024])
            await asyncio.sleep(0.2)
            writer.transport.abort()

        port = await self.start_target(send_then_reset)
        with mock.patch.object(dualproxy, "LINK_INFLIGHT", 64 * 1024):
            reader, writer, code = await socks_connect(self.client.listen_port, port)
            self.assertEqual(code, 0)
            await read_until_closed(reader, 15)
            writer.close()

    async def test_relay_error_does_not_leak_the_other_pump(self):
        # 片方向がエラーで終わったら、もう片方向 (窓待ちで止まっている) も片付ける。
        async def flood_then_reset(reader, writer):
            await reader.read(65536)
            writer.write(bytes(64 * 1024 * 1024))  # アプリは読まないので窓が尽きる
            await asyncio.sleep(1.0)
            writer.transport.abort()

        port = await self.start_target(flood_then_reset)
        reader, writer, code = await socks_connect(self.client.listen_port, port)
        self.assertEqual(code, 0)

        async def upload():
            try:
                while True:
                    writer.write(bytes(256 * 1024))
                    await writer.drain()
            except OSError:
                pass

        uploader = asyncio.create_task(upload())
        await asyncio.wait_for(uploader, 20)
        writer.close()
        await self.wait_for(lambda: "Stream.pump_out" not in dualproxy_tasks()
                            and "Stream.pump_in" not in dualproxy_tasks(), 5,
                            f"中継のタスクが残っています: {dualproxy_tasks()}")
        await self.wait_for(lambda: not any(m.streams for m in self.server.sessions.values()), 5,
                            "サーバーにストリームが残っています")

    async def test_client_abort_during_download_closes_target(self):
        closed = asyncio.get_running_loop().create_future()

        async def endless(reader, writer):
            try:
                while True:
                    writer.write(bytes(1024 * 1024))
                    await writer.drain()
            except OSError:
                pass
            closed.set_result(True)

        port = await self.start_target(endless)
        reader, writer, code = await socks_connect(self.client.listen_port, port)
        self.assertEqual(code, 0)
        await reader.readexactly(4 * 1024 * 1024)
        writer.transport.abort()  # アプリが異常終了
        await asyncio.wait_for(closed, 10)

    async def test_client_abort_during_upload_closes_target(self):
        closed = asyncio.get_running_loop().create_future()

        async def sink(reader, writer):
            try:
                while await reader.read(65536):
                    pass
            except OSError:
                pass
            closed.set_result(True)
            writer.close()

        port = await self.start_target(sink)
        reader, writer, code = await socks_connect(self.client.listen_port, port)
        self.assertEqual(code, 0)
        writer.write(PAYLOAD[:4 * 1024 * 1024])
        await writer.drain()
        writer.transport.abort()
        await asyncio.wait_for(closed, 10)

    async def test_silent_target_then_app_close_cleans_up(self):
        # 接続を受けたまま何も返さない接続先。アプリが閉じたら両端の資源が残らない。
        async def silent(reader, writer):
            await reader.read()
            writer.close()

        port = await self.start_target(silent)
        _, writer, code = await socks_connect(self.client.listen_port, port)
        self.assertEqual(code, 0)
        await asyncio.sleep(0.3)
        writer.close()
        await self.wait_for(lambda: not self.client.mux.streams and
                            not any(m.streams for m in self.server.sessions.values()), 10,
                            "ストリームが片付きません")

    async def test_many_short_lived_connections_leave_nothing_behind(self):
        port = await self.start_target(echo)

        async def exchange(i):
            reader, writer, code = await socks_connect(self.client.listen_port, port)
            self.assertEqual(code, 0)
            message = f"hello {i}".encode()
            writer.write(message)
            await writer.drain()
            self.assertEqual(await asyncio.wait_for(reader.readexactly(len(message)), 10), message)
            writer.close()

        for batch in range(10):
            await asyncio.gather(*(exchange(batch * 30 + i) for i in range(30)))
        await self.wait_for(lambda: not self.client.mux.streams and
                            not any(m.streams for m in self.server.sessions.values()), 10,
                            "ストリームが片付きません")
        self.assertQuiescent()
        self.assertEqual(len(self.client.handlers), 0)


class SocksTest(Harness):
    async def test_handshake_times_out_when_app_sends_nothing(self):
        with mock.patch.object(dualproxy, "SOCKS_TIMEOUT", 0.3, create=True):
            reader, writer = await asyncio.open_connection("127.0.0.1", self.client.listen_port)
            self.assertEqual(await asyncio.wait_for(reader.read(), 3), b"")
            writer.close()
        self.assertEqual(len(self.client.handlers), 0)

    async def raw_request(self, request):
        reader, writer = await asyncio.open_connection("127.0.0.1", self.client.listen_port)
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        await reader.readexactly(2)
        writer.write(request)
        await writer.drain()
        reply = await asyncio.wait_for(reader.read(10), 5)
        writer.close()
        return reply

    async def test_empty_domain_is_rejected(self):
        reply = await self.raw_request(b"\x05\x01\x00\x03\x00\x00\x50")
        self.assertEqual(reply[1], dualproxy.SOCKS_BAD_ADDRESS)

    async def test_undecodable_domain_is_rejected(self):
        reply = await self.raw_request(b"\x05\x01\x00\x03\x02\xff\xfe\x00\x50")
        self.assertEqual(reply[1], dualproxy.SOCKS_BAD_ADDRESS)

    async def test_unknown_address_type_is_rejected(self):
        reply = await self.raw_request(b"\x05\x01\x00\x09\x00\x50")
        self.assertEqual(reply[1], dualproxy.SOCKS_BAD_ADDRESS)

    async def test_ipv4_and_ipv6_destinations(self):
        port = await self.start_target(echo)
        reply = await self.raw_request(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + port.to_bytes(2, "big"))
        self.assertEqual(reply[1], dualproxy.SOCKS_OK)
        target6 = await asyncio.start_server(echo, "::1", 0)
        self.targets.append(target6)
        port6 = target6.sockets[0].getsockname()[1]
        reply = await self.raw_request(b"\x05\x01\x00\x04" + socket.inet_pton(socket.AF_INET6, "::1")
                                       + port6.to_bytes(2, "big"))
        self.assertEqual(reply[1], dualproxy.SOCKS_OK)

    async def test_no_acceptable_method(self):
        reader, writer = await asyncio.open_connection("127.0.0.1", self.client.listen_port)
        writer.write(b"\x05\x01\x02")  # ユーザー名認証のみ
        await writer.drain()
        self.assertEqual(await asyncio.wait_for(reader.read(), 5), b"\x05\xff")
        writer.close()

    async def test_client_disconnect_mid_handshake_leaves_no_handler(self):
        for partial in (b"\x05", b"\x05\x01\x00\x05\x01", b"\x05\x01\x00\x05\x01\x00\x03\x05ab"):
            reader, writer = await asyncio.open_connection("127.0.0.1", self.client.listen_port)
            writer.write(partial)
            await writer.drain()
            writer.close()
        await self.wait_for(lambda: not self.client.handlers, 5, "ハンドラが残っています")

    async def test_too_many_streams_fails_fast(self):
        async def hold(reader, writer):
            await reader.read()
            writer.close()

        port = await self.start_target(hold)
        writers = []
        with mock.patch.object(dualproxy, "MAX_STREAMS", 2):
            for _ in range(2):
                _, writer, code = await socks_connect(self.client.listen_port, port)
                self.assertEqual(code, 0)
                writers.append(writer)
            started = asyncio.get_running_loop().time()
            _, writer, code = await asyncio.wait_for(socks_connect(self.client.listen_port, port), 5)
            self.assertEqual(code, dualproxy.SOCKS_FAILED)
            self.assertLess(asyncio.get_running_loop().time() - started, 5)
            writers.append(writer)
        for w in writers:
            w.close()


class SessionTest(Harness):
    async def test_server_session_expiry_closes_orphaned_streams(self):
        # サーバーがセッションを捨てた後に戻ってきたクライアントは、古いストリームを閉じる
        # (サーバー側にはもう無いので、待ち続けるとアプリが永久に止まる)。
        port = await self.start_target(echo)
        self.client.session_timeout = 1000
        self.server.session_timeout = 0.3
        with mock.patch.object(dualproxy, "SESSION_TIMEOUT", 0.3), \
                mock.patch.object(dualproxy, "REAP_INTERVAL", 0.1, create=True):
            reader, writer, code = await socks_connect(self.client.listen_port, port)
            self.assertEqual(code, 0)
            self.blocked = True
            self.cut_all_links()
            await self.wait_for(lambda: not self.server.sessions, 15, "サーバーがセッションを捨てません")
            self.blocked = False
            await self.wait_for(lambda: len(self.client.active) >= 2, 20, "リンクが戻りません")
            await read_until_closed(reader, 10)
            writer.close()
            self.assertEqual(await self.fetch(await self.start_target(send_payload)), PAYLOAD)

    async def test_client_gives_up_streams_after_long_outage(self):
        closed = asyncio.get_running_loop().create_future()

        async def hold(reader, writer):
            await reader.read()
            closed.set_result(True)
            writer.close()

        port = await self.start_target(hold)
        self.client.session_timeout = 0.5
        with mock.patch.object(dualproxy, "REAP_INTERVAL", 0.1, create=True):
            reader, writer, code = await socks_connect(self.client.listen_port, port)
            self.assertEqual(code, 0)
            self.blocked = True
            self.cut_all_links()
            await read_until_closed(reader, 5)  # アプリには「切れた」と伝わる
            writer.close()
            self.blocked = False
            # 戻ったリンクでサーバーにも伝わり、接続先の接続も閉じる
            await asyncio.wait_for(closed, 20)

    async def test_auth_status_clears_once_the_key_matches(self):
        bad = dualproxy.Client("127.0.0.1", b"wrong-secret-0123456789", SOURCES[:1],
                               server_port=self.server.port, listen_port=0)
        with mock.patch.object(dualproxy, "AUTH_BACKOFF", 0.5):
            await bad.start()
            try:
                await self.wait_for(lambda: bad.auth_failed, 5, "認証失敗が検出されません")
                bad.secret = SECRET
                await self.wait_for(lambda: bad.active, 15, "鍵を直してもリンクが張れません")
                self.assertFalse(bad.auth_failed)
            finally:
                await bad.stop()

    async def test_stop_leaves_no_running_tasks(self):
        port = await self.start_target(echo)
        _, writer, code = await socks_connect(self.client.listen_port, port)
        self.assertEqual(code, 0)
        writer.write(b"x")
        await writer.drain()
        await asyncio.sleep(0.2)
        await self.client.stop()
        await self.server.stop()
        self.assertEqual(dualproxy_tasks(), [])
        writer.close()
        # tearDown で二度止めても壊れない
        self.client = dualproxy.Client("127.0.0.1", SECRET, [], listen_port=0)
        self.server = dualproxy.Server(SECRET, "127.0.0.1", 0)
        await self.client.start()
        await self.server.start()

    async def test_server_restart_resets_old_streams_and_recovers(self):
        port = await self.start_target(echo)
        reader, writer, code = await socks_connect(self.client.listen_port, port)
        self.assertEqual(code, 0)
        server_port = self.server.port
        await self.server.stop()
        self.server = dualproxy.Server(SECRET, "127.0.0.1", server_port)
        await self.server.start()
        await read_until_closed(reader, 20)  # 古いサーバーのストリームは続けられない
        writer.close()
        await self.wait_for(lambda: len(self.client.active) >= 4, 20, "リンクが戻りません")
        self.assertEqual(await self.fetch(await self.start_target(send_payload)), PAYLOAD)


class PathFaultTest(Harness):
    impaired = True

    async def test_half_dead_path_mid_transfer(self):
        # TCPは張られたまま何も流れなくなった経路 (Wi-Fiの劣化)。別経路で完走し、後で戻る。
        port = await self.start_target(send_payload)
        task = asyncio.create_task(self.fetch(port))
        await asyncio.sleep(0.05)
        self.path.modes[SOURCES[1]] = {"blackhole": True}
        self.assertIntact(await task)
        self.path.modes[SOURCES[1]] = {}
        self.path.cut(SOURCES[1])
        await self.wait_for(lambda: sum(l.label == SOURCES[1] for l in self.client.active) == 2, 20,
                            "劣化から戻った経路にリンクが張り直されません")
        self.assertQuiescent()

    async def test_abort_while_links_are_full_still_reaches_the_server(self):
        # どのリンクも詰まっていてRSTがキューに残る間にアプリが異常終了しても、
        # 経路が戻ればRSTはサーバーに届き、接続先の接続も閉じる。
        closed = asyncio.get_running_loop().create_future()

        async def stream_and_sink(reader, writer):
            async def sink():
                try:
                    while await reader.read(65536):
                        pass
                except OSError:
                    pass

            sinking = asyncio.create_task(sink())
            try:
                while True:  # サーバーが接続を閉じるまで送り続ける
                    writer.write(bytes(256 * 1024))
                    await writer.drain()
            except OSError:
                pass
            closed.set_result(True)
            sinking.cancel()

        port = await self.start_target(stream_and_sink)
        with mock.patch.object(dualproxy, "LINK_INFLIGHT", 64 * 1024):
            reader, writer, code = await socks_connect(self.client.listen_port, port)
            self.assertEqual(code, 0)
            await reader.readexactly(1024 * 1024)  # 以後は読まない: クライアントの書き込みが詰まる
            await asyncio.sleep(0.3)
            for source in SOURCES:
                self.path.modes[source] = {"blackhole": True}
            writer.write(PAYLOAD[:4 * 1024 * 1024])
            await asyncio.sleep(0.4)  # クライアントのキューに上りの残りが溜まる
            writer.transport.abort()  # アプリへの書き込みが失敗し、クライアントがRSTを出す
            await asyncio.sleep(0.3)
            self.path.modes.clear()
            await asyncio.wait_for(closed, 10)

    async def test_slow_jittery_path(self):
        self.path.modes[SOURCES[1]] = {"delay": 0.01, "jitter": 0.03}
        port = await self.start_target(send_payload)
        results = await asyncio.gather(*(self.fetch(port) for _ in range(2)))
        for data in results:
            self.assertIntact(data)

    async def test_fragmented_frames(self):
        self.path.modes[SOURCES[1]] = {"split": True}
        self.path.cut(SOURCES[1])
        await self.wait_for(lambda: sum(l.label == SOURCES[1] for l in self.client.active) == 2, 20,
                            "リンクが戻りません")
        port = await self.start_target(echo)
        reader, writer, code = await socks_connect(self.client.listen_port, port)
        self.assertEqual(code, 0)
        body = PAYLOAD[:1024 * 1024]
        writer.write(body)
        writer.write_eof()
        how, data = await read_until_closed(reader, 60)
        writer.close()
        self.assertIntact(data, body)

    async def test_both_paths_down_then_back(self):
        port = await self.start_target(send_payload)
        task = asyncio.create_task(self.fetch(port))
        await asyncio.sleep(0.05)
        self.blocked = True
        self.path.cut()
        await asyncio.sleep(1.5)
        self.blocked = False
        self.assertIntact(await task)
        await self.wait_for(lambda: len(self.client.active) >= 4, 20, "リンクが戻りません")

    async def test_path_flapping(self):
        port = await self.start_target(send_payload)
        task = asyncio.create_task(self.fetch(port))
        for i in range(6):
            await asyncio.sleep(0.15)
            self.path.cut(SOURCES[i % 2])
        self.assertIntact(await task)

    async def test_delayed_acks(self):
        # 片経路の戻り方向だけ遅い (ACKが遅れる) 間もデータは流れ続ける
        self.path.modes[SOURCES[0]] = {"delay": 0.05}
        port = await self.start_target(echo)
        reader, writer, code = await socks_connect(self.client.listen_port, port)
        self.assertEqual(code, 0)
        body = PAYLOAD[:8 * 1024 * 1024]

        async def upload():
            writer.write(body)
            await writer.drain()
            writer.write_eof()

        up = asyncio.create_task(upload())
        how, data = await read_until_closed(reader, 60)
        await up
        writer.close()
        self.assertIntact(data, body)


class ProtocolTest(Harness):
    async def raw_link(self, session=None):
        reader, writer = await asyncio.open_connection("127.0.0.1", self.server.port)
        nonce = await reader.readexactly(32)
        writer.write(hmac.new(SECRET, nonce, hashlib.sha256).digest() + (session or os.urandom(16)))
        await writer.drain()
        await reader.readexactly(16)
        return reader, writer

    async def next_frame(self, reader, kinds, timeout=5):
        async def run():
            while True:
                kind, stream_id, value, length = dualproxy.HEADER.unpack(
                    await reader.readexactly(dualproxy.HEADER.size))
                payload = await reader.readexactly(length)
                if kind in kinds:
                    return kind, stream_id, value, payload
        return await asyncio.wait_for(run(), timeout)

    async def test_undecodable_target_gets_open_fail(self):
        reader, writer = await self.raw_link()
        writer.write(dualproxy.encode((dualproxy.OPEN, 1, 0, b"\xff\xfe:80")))
        await writer.drain()
        kind, stream_id, _, _ = await self.next_frame(reader, {dualproxy.OPEN_FAIL, dualproxy.OPEN_OK})
        self.assertEqual((kind, stream_id), (dualproxy.OPEN_FAIL, 1))
        writer.close()

    async def test_oversized_frame_drops_only_that_link(self):
        reader, writer = await self.raw_link()
        writer.write(dualproxy.HEADER.pack(dualproxy.DATA, 1, 0, dualproxy.MAX_FRAME + 1))
        await writer.drain()
        self.assertTrue(await asyncio.wait_for(self.drain_to_eof(reader), 5))  # このリンクだけ切られる
        writer.close()
        self.assertEqual(await self.fetch(await self.start_target(send_payload)), PAYLOAD)

    async def drain_to_eof(self, reader):
        try:
            while await reader.read(65536):
                pass
        except OSError:
            pass
        return True

    async def test_unknown_frame_kind_is_ignored(self):
        reader, writer = await self.raw_link()
        writer.write(dualproxy.encode((99, 1, 0, b"junk")))
        await writer.drain()
        kind, _, value, _ = await self.next_frame(reader, {dualproxy.ACK})
        self.assertEqual(value, 1)  # 受け取ってACKは返す (リンクは生きたまま)
        writer.close()

    async def test_truncated_frame_then_eof(self):
        reader, writer = await self.raw_link()
        writer.write(dualproxy.HEADER.pack(dualproxy.DATA, 1, 0, 100) + b"short")
        await writer.drain()
        writer.write_eof()
        self.assertTrue(await asyncio.wait_for(self.drain_to_eof(reader), 5))
        writer.close()
        self.assertEqual(await self.fetch(await self.start_target(send_payload)), PAYLOAD)

    async def test_bad_handshake_is_closed(self):
        reader, writer = await asyncio.open_connection("127.0.0.1", self.server.port)
        await reader.readexactly(32)
        writer.write(os.urandom(48))
        await writer.drain()
        self.assertEqual(await asyncio.wait_for(reader.read(), 5), b"")
        writer.close()


class MuxUnitTest(unittest.IsolatedAsyncioTestCase):
    async def test_rst_before_open_prevents_a_ghost_stream(self):
        # 別リンクを通ったRSTがOPENより先に着いても、後から来たOPENで接続先を開かない
        mux = dualproxy.Mux(accept_streams=True)
        mux.receive((dualproxy.RST, 7, 0, b""))
        mux.receive((dualproxy.OPEN, 7, 0, b"127.0.0.1:9"))
        self.assertNotIn(7, mux.streams)

    async def test_reordered_and_duplicated_frames_are_delivered_exactly_once(self):
        rng = random.Random(42)
        for trial in range(200):
            mux = dualproxy.Mux(accept_streams=False)
            stream = mux.new_stream()
            pieces = [os.urandom(rng.randint(0, 50)) for _ in range(rng.randint(1, 40))]
            frames = [(dualproxy.DATA, i, p) for i, p in enumerate(pieces)]
            frames.append((dualproxy.FIN, len(pieces), b""))
            arrivals = frames + rng.sample(frames, k=min(len(frames), rng.randint(0, 10)))
            rng.shuffle(arrivals)
            for kind, seq, payload in arrivals:
                stream.on_frame(kind, seq, payload)
            out = []
            while (item := stream.out.get_nowait()) is not None:
                out.append(item)
            self.assertEqual(b"".join(out), b"".join(pieces), f"trial {trial}")
            self.assertTrue(stream.out.empty())
            self.assertEqual(stream.rx_buffer, {})


class SourceDetectionTest(unittest.IsolatedAsyncioTestCase):
    async def test_a_single_missed_detection_does_not_drop_a_path(self):
        results = iter([SOURCES, SOURCES[:1], SOURCES, SOURCES[:1], SOURCES[:1], SOURCES[:1]])
        client = dualproxy.Client("127.0.0.1", SECRET, list(SOURCES), server_port=1, listen_port=0,
                                  auto_sources=True)
        client.detect_sources = lambda: next(results, SOURCES[:1])
        with mock.patch.object(dualproxy, "REDETECT", 0.05):
            await client.start()
            try:
                first = client.source_tasks[SOURCES[1]]
                await asyncio.sleep(0.2)  # 1回だけ見えなかった
                self.assertIs(client.source_tasks.get(SOURCES[1]), first)
                await asyncio.sleep(0.4)  # 続けて見えない
                self.assertNotIn(SOURCES[1], client.source_tasks)
            finally:
                await client.stop()

    def test_adapter_listing_excludes_tunnel_and_unusable_addresses(self):
        listing = "\n".join([
            "Ethernet|Realtek Gaming 2.5GbE|192.168.3.10|Preferred",
            "Wi-Fi|Intel(R) Wi-Fi 6E AX210|192.168.3.36|Preferred",
            "dualproxy-tun|sing-tun Tunnel|172.19.0.1|Preferred",
            "vpn0|Wintun Userspace Tunnel|10.8.0.2|Preferred",
            "Wi-Fi 2|Some adapter|169.254.1.5|Preferred",
            "Ethernet 3|Some adapter|192.168.5.9|Tentative",
            "Ethernet|Realtek Gaming 2.5GbE|192.168.3.10|Preferred",
            "garbage line",
        ])
        import dualdl
        self.assertEqual(dualdl.parse_source_listing(listing), ["192.168.3.10", "192.168.3.36"])


if __name__ == "__main__":
    unittest.main()
