"""dualproxy の長時間ストレス試験 (手動で実行する。単体テストには含めない)。

ループバック上でサーバー・クライアント・経路の劣化を再現する中継を立て、
ダウンロード・アップロード・短い接続・途中で捨てる接続を混ぜて流し続ける。
その間、経路をランダムに切る/止める。各転送の中身を検証し、資源 (メモリ・タスク・
ストリーム・キュー) が時間とともに増え続けないかを一定間隔で記録する。

使い方: python stress_dualproxy.py [秒数 (既定 120)] [乱数の種 (既定 1)]
"""
import asyncio
import gc
import hashlib
import os
import random
import sys
import time
import tracemalloc

import dualproxy
from test_dualproxy_faults import ImpairedPath, SECRET, SOURCES, socks_connect

BLOB = os.urandom(8 * 1024 * 1024)


class Stats:
    def __init__(self):
        self.ok = 0
        self.failed_connect = 0
        self.corrupt = 0
        self.interrupted = 0
        self.errors = {}

    def error(self, kind):
        self.errors[kind] = self.errors.get(kind, 0) + 1


async def blob_server(reader, writer):
    """要求された長さだけ BLOB を返す。最初の8バイトが長さ。"""
    try:
        size = int.from_bytes(await reader.readexactly(8), "big")
        sent = 0
        while sent < size:
            piece = BLOB[: min(len(BLOB), size - sent)]
            writer.write(piece)
            await writer.drain()
            sent += len(piece)
        writer.close()
    except (OSError, EOFError):
        writer.transport.abort()


async def hash_server(reader, writer):
    """受け取った全データの SHA256 を返す (アップロードの検証用)。"""
    digest = hashlib.sha256()
    try:
        while data := await reader.read(65536):
            digest.update(data)
        writer.write(digest.digest())
        await writer.drain()
        writer.close()
    except OSError:
        writer.transport.abort()


async def download(port, rng, stats, listen_port):
    size = rng.choice([1, 1000, 200_000, 3_000_000, 12_000_000])
    try:
        reader, writer, code = await socks_connect(listen_port, port)
    except (OSError, EOFError):
        stats.error("socks")
        return
    if code != 0:
        stats.failed_connect += 1
        writer.close()
        return
    try:
        writer.write(size.to_bytes(8, "big"))
        await writer.drain()
        got = bytearray()
        while data := await asyncio.wait_for(reader.read(1 << 20), 30):
            got += data
        expected = (BLOB * (size // len(BLOB) + 1))[:size]
        if bytes(got) == expected:
            stats.ok += 1
        elif expected.startswith(bytes(got)):
            stats.interrupted += 1  # 途中で切られた (リセット) のは許容。欠け・化けは許容しない
        else:
            stats.corrupt += 1
    except (OSError, asyncio.TimeoutError) as e:
        stats.error(type(e).__name__)
    finally:
        writer.transport.abort()


async def upload(port, rng, stats, listen_port):
    body = os.urandom(rng.choice([10, 50_000, 2_000_000, 6_000_000]))
    try:
        reader, writer, code = await socks_connect(listen_port, port)
    except (OSError, EOFError):
        stats.error("socks")
        return
    if code != 0:
        stats.failed_connect += 1
        writer.close()
        return
    try:
        writer.write(body)
        writer.write_eof()
        await writer.drain()
        digest = await asyncio.wait_for(reader.read(32), 30)
        if digest == hashlib.sha256(body).digest():
            stats.ok += 1
        elif not digest:
            stats.interrupted += 1
        else:
            stats.corrupt += 1
    except (OSError, asyncio.TimeoutError) as e:
        stats.error(type(e).__name__)
    finally:
        writer.transport.abort()


async def abandon(port, rng, stats, listen_port):
    """途中でアプリが捨てる接続 (異常終了の掃除を試す)。"""
    try:
        reader, writer, code = await socks_connect(listen_port, port)
        writer.write((50_000_000).to_bytes(8, "big"))
        await writer.drain()
        await reader.read(rng.randint(1, 2_000_000))
        writer.transport.abort()
        stats.ok += 1
    except (OSError, EOFError):
        stats.error("abandon")


def snapshot(client, server, start_mem):
    current, _ = tracemalloc.get_traced_memory()
    server_streams = sum(len(m.streams) for m in server.sessions.values())
    server_closed = sum(len(m.closed) for m in server.sessions.values())
    queue = client.mux.data_bytes + sum(m.data_bytes for m in server.sessions.values())
    retry = len(client.mux.retry) + sum(len(m.retry) for m in server.sessions.values())
    links = list(client.mux.links) + [l for m in server.sessions.values() for l in m.links]
    return {
        "inflight": sum(len(l.inflight) for l in links),
        "mem_mb": round((current - start_mem) / 1e6, 1),
        "tasks": len(asyncio.all_tasks()),
        "links": len(client.active),
        "c_streams": len(client.mux.streams),
        "s_streams": server_streams,
        "s_closed": server_closed,
        "handlers": len(client.handlers),
        "queue_mb": round(queue / 1e6, 1),
        "retry": retry,
        "sessions": len(server.sessions),
    }


async def main(duration, seed):
    rng = random.Random(seed)
    tracemalloc.start()
    server = dualproxy.Server(SECRET, "127.0.0.1", 0)
    await server.start()
    path = ImpairedPath(server.port, seed)
    await path.start()
    client = dualproxy.Client("127.0.0.1", SECRET, list(SOURCES), server_port=path.port, listen_port=0)
    await client.start()
    while len(client.active) < 4:
        await asyncio.sleep(0.05)
    targets = [await asyncio.start_server(h, "127.0.0.1", 0) for h in (blob_server, hash_server)]
    blob_port, hash_port = (t.sockets[0].getsockname()[1] for t in targets)
    stats = Stats()
    start_mem = tracemalloc.get_traced_memory()[0]
    started = time.monotonic()
    running = set()
    samples = []
    next_sample = started
    next_fault = started + 3

    while time.monotonic() - started < duration:
        while len(running) < 24:
            kind = rng.random()
            if kind < 0.45:
                coro = download(blob_port, rng, stats, client.listen_port)
            elif kind < 0.8:
                coro = upload(hash_port, rng, stats, client.listen_port)
            else:
                coro = abandon(blob_port, rng, stats, client.listen_port)
            task = asyncio.create_task(coro)
            running.add(task)
            task.add_done_callback(running.discard)
        now = time.monotonic()
        if now >= next_fault:
            fault = rng.choice(["cut", "blackhole", "slow", "clear", "clear"])
            source = rng.choice(SOURCES)
            if fault == "cut":
                path.cut(source)
            elif fault == "blackhole":
                path.modes[source] = {"blackhole": True}
            elif fault == "slow":
                path.modes[source] = {"delay": 0.005, "jitter": 0.02}
            else:
                path.modes.pop(source, None)
            next_fault = now + rng.uniform(1, 4)
            # 片方は必ず健全に保つ (両方を同時に長く止めるのは別の試験で見る)
            if all(path.modes.get(s, {}).get("blackhole") for s in SOURCES):
                path.modes.pop(rng.choice(SOURCES), None)
        if now >= next_sample:
            sample = snapshot(client, server, start_mem)
            sample["t"] = round(now - started)
            sample["ok"] = stats.ok
            samples.append(sample)
            print(sample, flush=True)
            next_sample = now + 10
        await asyncio.sleep(0.05)

    path.modes.clear()
    await asyncio.wait_for(asyncio.gather(*running, return_exceptions=True), 90)
    await asyncio.sleep(3)
    gc.collect()  # 循環参照で回収待ちのもの (例外とトレースバックなど) を除いて測る
    final = snapshot(client, server, start_mem)
    print("final", final)
    if os.environ.get("STRESS_TRACE"):
        for stat in tracemalloc.take_snapshot().statistics("lineno")[:8]:
            print("  mem:", stat)
    print(f"ok={stats.ok} interrupted={stats.interrupted} connect_failed={stats.failed_connect} "
          f"corrupt={stats.corrupt} errors={stats.errors}")
    await client.stop()
    await server.stop()
    await path.stop()
    for t in targets:
        t.close()
    leftovers = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()
                 and getattr(getattr(t.get_coro(), "cr_code", None), "co_filename", "").endswith("dualproxy.py")]
    print(f"dualproxy tasks after stop: {len(leftovers)}")
    problems = []
    if stats.corrupt:
        problems.append("データ化け/欠落")
    if final["c_streams"] or final["s_streams"] or final["handlers"]:
        problems.append("転送後にストリーム/ハンドラが残っている")
    if final["queue_mb"]:
        problems.append("転送後にキューが残っている")
    if leftovers:
        problems.append("停止後に dualproxy のタスクが残っている")
    print("RESULT:", "OK" if not problems else "NG " + ", ".join(problems))
    return not problems


if __name__ == "__main__":
    seconds = float(sys.argv[1]) if len(sys.argv) > 1 else 120
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    sys.exit(0 if asyncio.run(main(seconds, seed)) else 1)
