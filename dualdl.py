"""有線とWi-Fiを同時に使ってHTTP(S)ファイルをダウンロードする。

ファイルを小さな範囲に分け、各経路のワーカーが空き次第次の範囲を取りに行く。
速い経路ほど多くの範囲を運ぶので、経路の速度差を気にせず合算できる。
"""
import argparse
import collections
import http.client
import os
import re
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse

CHUNK_SIZE = 8 * 1024 * 1024
READ_SIZE = 1024 * 1024  # 1回の読み込み。小さいと Python のループとロックの回数が増える
STATS_STEP = 4 * 1024 * 1024  # 統計の更新間隔 (共有ロックをこのごとにしか掴まない)
TIMEOUT = 30
MAX_REDIRECTS = 5
MAX_CONSECUTIVE_FAILURES = 3
MAX_CHUNK_ATTEMPTS = 3
USER_AGENT = "dualdl/0.1"


class DownloadError(Exception):
    pass


class FileChanged(DownloadError):
    """サーバー上のファイルが途中で変わった。続けると別の版が混ざるので全体を止める。"""


# 束ねに使わないアダプタ (名前か説明に含まれる語)。トンネルやVPNのアドレスから
# LAN のサーバーへリンクを張ると、物理経路ではない経路 (ループを含む) を通ってしまう。
VIRTUAL_ADAPTERS = ("dualproxy-tun", "sing-tun", "wintun", "wireguard", "tap-windows",
                    "tailscale", "zerotier")


def parse_source_listing(text):
    """detect_source_ips の PowerShell 出力 (名前|説明|IPv4|状態) から、束ねに使うIPを選ぶ。"""
    ips = []
    for line in text.splitlines():
        parts = line.strip().split("|")
        if len(parts) != 4:
            continue
        name, description, ip, state = parts
        label = f"{name} {description}".lower()
        if any(word in label for word in VIRTUAL_ADAPTERS):
            continue
        # 重複検出中 (Tentative) や重複 (Duplicate) のアドレスは送信元に使えない
        if state != "Preferred" or ip.startswith(("169.254.", "127.")):
            continue
        ips.append(ip)
    return list(dict.fromkeys(ips))


def detect_source_ips():
    """接続中でデフォルトゲートウェイを持つ物理インターフェースのIPv4アドレスを返す。

    切断直後のアダプターにも経路とIPが残るため、リンク状態で絞り込む。
    """
    script = (
        "Get-NetAdapter | Where-Object Status -eq 'Up' | Where-Object { "
        "Get-NetRoute -InterfaceIndex $_.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue } | "
        "ForEach-Object { $a = $_; Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 "
        "-ErrorAction SilentlyContinue | ForEach-Object { "
        "'{0}|{1}|{2}|{3}' -f $a.Name, $a.InterfaceDescription, $_.IPAddress, $_.AddressState } }"
    )
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-Command", script],
            capture_output=True, text=True, errors="replace", timeout=30,
        ).stdout
    except subprocess.TimeoutExpired:
        print("注意: 経路の検出がタイムアウトしました (--bind で明示してください)", file=sys.stderr)
        return []
    except OSError as e:
        print(f"注意: 経路を検出できません ({e!r})。--bind で明示してください", file=sys.stderr)
        return []
    return parse_source_listing(out or "")


def open_connection(url, source_ip):
    if url.scheme == "https":
        return http.client.HTTPSConnection(
            url.hostname, url.port, timeout=TIMEOUT, source_address=(source_ip, 0),
            context=ssl.create_default_context(),
        )
    return http.client.HTTPConnection(
        url.hostname, url.port, timeout=TIMEOUT, source_address=(source_ip, 0),
    )


def request_target(url):
    return url.path + ("?" + url.query if url.query else "") or "/"


def send_range(conn, url, start, end, if_range=None):
    headers = {"Range": f"bytes={start}-{end}", "User-Agent": USER_AGENT}
    if if_range:
        # 変わっていれば 200 (全体) が返る: 途中で変わったファイルを確実に検出できる
        headers["If-Range"] = if_range
    conn.request("GET", request_target(url), headers=headers)
    return conn.getresponse()


def probe(raw_url, source_ips):
    """リダイレクトを解決し、最終URL・サイズ・ETagを返す。使えた経路を覚えておく。"""
    errors = []
    for source_ip in source_ips:
        url = urllib.parse.urlsplit(raw_url)
        try:
            for _ in range(MAX_REDIRECTS + 1):
                conn = open_connection(url, source_ip)
                try:
                    resp = send_range(conn, url, 0, 0)
                    resp.read(1024)
                    if resp.status in (301, 302, 303, 307, 308):
                        location = resp.getheader("Location")
                        if not location:
                            raise DownloadError(f"HTTP {resp.status} に転送先 (Location) がありません")
                        raw_url = urllib.parse.urljoin(raw_url, location)
                        url = urllib.parse.urlsplit(raw_url)
                        continue
                    if resp.status == 200:
                        raise DownloadError("サーバーが範囲指定に対応していないため分割できません")
                    if resp.status != 206:
                        raise DownloadError(f"HTTP {resp.status} が返りました")
                    total = resp.getheader("Content-Range", "").rpartition("/")[2]
                    if not total.isdigit():
                        raise DownloadError("ファイルサイズを取得できません")
                    return url, int(total), resp.getheader("ETag"), source_ip
                finally:
                    conn.close()
            errors.append(f"{source_ip}: リダイレクトが多すぎます ({MAX_REDIRECTS} 回を超えました)")
        except DownloadError as e:
            errors.append(f"{source_ip}: {e}")
        except (OSError, http.client.HTTPException) as e:
            # その経路が使えないか、HTTPとして読めない応答。別の経路で続けられるので落とさない。
            errors.append(f"{source_ip}: {e!r}")
    raise DownloadError("どの経路でも接続できません: " + "; ".join(errors))


class Download:
    def __init__(self, url, size, etag, part_path, source_ips, streams):
        self.url = url
        self.size = size
        self.etag = etag
        # If-Range には強いETagしか使えない (弱いETagだと常に全体が返る)
        self.if_range = etag if etag and not etag.startswith("W/") else None
        self.part_path = part_path
        self.source_ips = source_ips
        self.streams = streams
        self.pending = collections.deque(
            (start, min(start + CHUNK_SIZE, size) - 1) for start in range(0, size, CHUNK_SIZE))
        self.in_progress = 0
        self.completed = []
        self.cond = threading.Condition()
        self.stopping = threading.Event()
        self.fatal = None
        self.received = dict.fromkeys(source_ips, 0)
        self.lock = threading.Lock()
        self.last_error = None
        # 範囲ごとの失敗回数。ワーカーの連続失敗とは別に数える。
        self.attempts = {}
        self.give_up_chunks = set()

    def next_chunk(self):
        """次に取る範囲。残りが他のワーカーの手元にしか無ければ、その結果を待つ
        (そのワーカーの経路が壊れたら、この経路が引き継ぐ)。全部片付いたら None。"""
        with self.cond:
            while not self.stopping.is_set():
                if self.pending:
                    self.in_progress += 1
                    return self.pending.popleft()
                if not self.in_progress:
                    return None
                self.cond.wait(0.5)
            return None

    def chunk_done(self, chunk, got_end):
        with self.cond:
            self.in_progress -= 1
            self.completed.append((chunk[0], got_end))
            if got_end < chunk[1]:
                # 要求より短い範囲が返った (サーバーの上限など)。残りを取り直す。
                self.pending.append((got_end + 1, chunk[1]))
            self.cond.notify_all()

    def chunk_failed(self, chunk):
        """失敗した範囲を戻す。諦めたなら True (ダウンロード全体が失敗する)。"""
        with self.cond:
            self.in_progress -= 1
            failures = self.attempts.get(chunk, 0)
            if failures >= MAX_CHUNK_ATTEMPTS:
                self.give_up_chunks.add(chunk)
                self.stopping.set()  # 完成しないので、他の経路も止める
            else:
                self.attempts[chunk] = failures + 1
                self.pending.append(chunk)
            self.cond.notify_all()
            return chunk in self.give_up_chunks

    def fetch_chunk(self, conn, out, source_ip, start, end):
        """[start, end] を取って書く。実際に書いた範囲の終わりを返す (end より短いことがある)。
        範囲の外へは決して書かない (隣の範囲を書き潰すと、壊れたファイルが完成扱いになる)。"""
        resp = send_range(conn, self.url, start, end, self.if_range)
        if resp.status == 200 and self.if_range:
            raise FileChanged("ダウンロード中にファイルが変更されました (If-Range が一致しません)")
        if resp.status != 206:
            # 本文は読まない (範囲を無視した 200 だとファイル全体が来る)。接続は呼び出し側が捨てる。
            raise DownloadError(f"HTTP {resp.status}")
        # 範囲の検査は寛容に: 短い範囲や、範囲レスポンスにETagを載せない
        # サーバーがある (厳格に比較すると本来できるダウンロードが失敗していた)。
        content_range = resp.getheader("Content-Range", "")
        span, _, total = content_range.partition("/")
        got = re.fullmatch(r"bytes (\d+)-(\d+)", span.strip())
        if not got or int(got.group(1)) != start or not start <= int(got.group(2)) <= end:
            raise DownloadError("要求と異なる範囲が返りました")
        if not total.isdigit() or int(total) != self.size:
            raise FileChanged("ファイルサイズが変化しました")
        etag = resp.getheader("ETag")
        if self.etag and etag and etag != self.etag:
            raise FileChanged("ダウンロード中にファイルが変更されました")
        got_end = int(got.group(2))
        expected = got_end - start + 1
        length = resp.getheader("Content-Length")
        if length is not None and (not length.isdigit() or int(length) != expected):
            raise DownloadError("範囲と本文の長さが一致しません")
        out.seek(start)
        done = 0
        reported = 0
        try:
            while done < expected:
                if self.stopping.is_set():
                    raise DownloadError("中断しました")
                data = resp.read(min(READ_SIZE, expected - done))
                if not data:
                    raise DownloadError("受信サイズが一致しません")
                out.write(data)
                done += len(data)
                if done - reported >= STATS_STEP:
                    # 共有ロックはまとめて掴む (小さな読み毎にロックすると競合する)
                    with self.lock:
                        self.received[source_ip] += done - reported
                    reported = done
            if length is None and resp.read(1):
                raise DownloadError("範囲より長い本文が返りました")
            with self.lock:
                self.received[source_ip] += done - reported
        except Exception:
            with self.lock:
                self.received[source_ip] -= reported
            raise
        return got_end

    def worker(self, source_ip):
        conn = None
        failures = 0
        with open(self.part_path, "r+b") as out:
            while failures < MAX_CONSECUTIVE_FAILURES:
                chunk = self.next_chunk()
                if chunk is None:
                    break
                try:
                    conn = conn or open_connection(self.url, source_ip)
                    got_end = self.fetch_chunk(conn, out, source_ip, *chunk)
                except FileChanged as e:
                    self.last_error = f"{source_ip}: {e}"
                    self.fatal = str(e)
                    self.stopping.set()
                    self.chunk_failed(chunk)
                    break
                except (OSError, http.client.HTTPException, DownloadError) as e:
                    self.last_error = f"{source_ip}: {e!r}"
                    if conn:
                        conn.close()
                    conn = None
                    if not self.chunk_failed(chunk):
                        # この範囲は他のワーカーも取れる。この経路の連続失敗として数える
                        failures += 1
                    self.stopping.wait(1)
                else:
                    failures = 0
                    self.chunk_done(chunk, got_end)
        if conn:
            conn.close()

    def report(self, previous):
        parts = []
        for ip in self.source_ips:
            parts.append(f"{ip} {(self.received[ip] - previous[ip]) * 8 / 1e6:.0f}Mbps")
        done = sum(self.received.values())
        percent = done / self.size if self.size else 1.0
        print(f"\r{percent:6.1%}  " + "  ".join(parts) + "   ", end="", flush=True)

    def covered(self):
        """書けた範囲が、ファイルの先頭から末尾まで隙間も重なりもなく並んでいるか。"""
        position = 0
        for start, end in sorted(self.completed):
            if start != position:
                return False
            position = end + 1
        return position == self.size

    def run(self):
        # 経路を交互に起動する: 範囲が少ないとき、先に起動した経路が全部取ってしまわないように
        threads = [
            threading.Thread(target=self.worker, args=(ip,), daemon=True)
            for _ in range(self.streams) for ip in self.source_ips
        ]
        started = time.time()
        for t in threads:
            t.start()
        try:
            previous = dict(self.received)
            last_report = time.monotonic()
            while any(t.is_alive() for t in threads):
                time.sleep(0.1)
                if time.monotonic() - last_report >= 1:
                    last_report = time.monotonic()
                    self.report(previous)
                    previous = dict(self.received)
        except BaseException:
            # Ctrl+C など。ワーカーを止めてファイルを手放させてから戻る
            # (開いたままだと部分ファイルを消せない)。
            self.stopping.set()
            with self.cond:
                self.cond.notify_all()
            for t in threads:
                t.join(TIMEOUT + 5)
            raise
        print()
        if self.fatal:
            raise DownloadError(f"{self.fatal} ({self.last_error})")
        if self.give_up_chunks:
            raise DownloadError(
                f"{len(self.give_up_chunks)} 範囲がどの経路でも失敗しました ({self.last_error})")
        if self.pending or self.in_progress:
            raise DownloadError(f"全経路で失敗しました ({self.last_error})")
        if not self.covered():
            raise DownloadError("受信した範囲がファイル全体と一致しません (内部エラー)")
        return time.time() - started


def remove_quietly(path):
    try:
        os.remove(path)
    except FileNotFoundError:
        pass
    except OSError as e:
        print(f"注意: 途中のファイル {path} を消せませんでした ({e})", file=sys.stderr)


def download(raw_url, output, source_ips, streams=4, force=False):
    if os.path.exists(output) and not force:
        raise DownloadError(f"{output} は既に存在します (上書きは --force)")
    url, size, etag, _used_ip = probe(raw_url, source_ips)
    if size == 0:
        # 空のファイルは範囲を作れないので、そのまま書き出す (0で割らない)
        with open(output, "wb"):
            pass
        return 0, 0.0, dict.fromkeys(source_ips, 0)
    part_path = output + ".part"
    with open(part_path, "wb") as f:
        f.truncate(size)
    # probe が使えた経路を覚えているが、他の経路もそのまま参加させる
    # (途中で切れた経路の範囲は、生きている経路が拾う)
    dl = Download(url, size, etag, part_path, source_ips, streams)
    try:
        elapsed = dl.run()
    except BaseException:
        remove_quietly(part_path)
        raise
    os.replace(part_path, output)
    return size, elapsed, dl.received


def main():
    parser = argparse.ArgumentParser(description="有線とWi-Fiを同時に使ってダウンロードする")
    parser.add_argument("url")
    parser.add_argument("-o", "--output", help="保存先 (省略時はURLのファイル名)")
    parser.add_argument("--bind", nargs="+", metavar="IP", help="使う送信元IP (省略時は自動検出)")
    parser.add_argument("--streams", type=int, default=4, help="経路ごとの接続数 (既定: 4)")
    parser.add_argument("--force", action="store_true", help="既存ファイルを上書きする")
    args = parser.parse_args()

    output = args.output or os.path.basename(urllib.parse.urlsplit(args.url).path) or "download.bin"
    source_ips = args.bind or detect_source_ips()
    if not source_ips:
        sys.exit("使えるネットワーク経路がありません")
    if len(source_ips) < 2:
        print(f"注意: 経路が1つだけです ({source_ips[0]})。Wi-Fiが接続されているか確認してください", file=sys.stderr)
    print("経路: " + ", ".join(source_ips))

    try:
        size, elapsed, received = download(args.url, output, source_ips, args.streams, args.force)
    except DownloadError as e:
        sys.exit(f"エラー: {e}")
    except KeyboardInterrupt:
        sys.exit("\n中断しました")
    except OSError as e:
        # 経路が一時的に消えた・IPが変わったなどの場合。tracebackではなく説明を出す。
        sys.exit(f"エラー: 経路が使えませんでした ({e!r})。--bind で使うIPを明示してください")
    if size == 0:
        print(f"完了: {output} (空のファイル)")
        return
    rate = size * 8 / elapsed / 1e6 if elapsed else 0
    print(f"完了: {output} ({size / 1e6:.0f} MB, {elapsed:.1f} 秒, 平均 {rate:.0f} Mbps)")
    for ip, n in received.items():
        print(f"  {ip}: {n / size:.0%}")


if __name__ == "__main__":
    main()
