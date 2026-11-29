"""経路の健全性チェック (SETUP.md §4 用)。

各インターフェースの IPv4 から、ゲートウェイとサーバーへ TCP が張れるかを順に試す。
「Wi-Fi は繋がっているのに link が張れない」ときに、どの経路のどこまで届かないかを一行ずつ示す。
使い方: python check_paths.py [サーバーIP] [ポート]  (既定 192.168.3.22 7443)
"""
import socket
import subprocess
import sys
import time

from dualdl import VIRTUAL_ADAPTERS

SERVER_DEFAULT = ("192.168.3.22", 7443)
GATEWAY_DEFAULT = "192.168.3.1"
TIMEOUT = 3.0


def parse_interfaces(text):
    """PowerShell の出力 (IPv4|インデックス|状態|名前|説明) から (状態, IPv4, インデックス) を返す。
    169.254.x・127.x と、束ねに使わないトンネル/VPN (dualproxy の TUN など) は除く。"""
    found = []
    for line in text.splitlines():
        parts = line.strip().split("|")
        if len(parts) != 5:
            continue
        ip, idx, status, name, description = parts
        if ip.startswith(("169.254.", "127.")):
            continue
        if any(word in f"{name} {description}".lower() for word in VIRTUAL_ADAPTERS):
            continue
        found.append((status or "?", ip, idx))
    return found


def interfaces():
    script = "Get-NetIPAddress -AddressFamily IPv4 | ForEach-Object { " \
        "$a = Get-NetAdapter -InterfaceIndex $_.InterfaceIndex -ErrorAction SilentlyContinue; " \
        "'{0}|{1}|{2}|{3}|{4}' -f $_.IPAddress, $_.InterfaceIndex, $a.Status, $a.Name, $a.InterfaceDescription }"
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-Command", script],
                             capture_output=True, text=True, errors="replace", timeout=30).stdout
    except (subprocess.TimeoutExpired, OSError) as e:
        print(f"インターフェース一覧が取れません ({e!r})。--bind 相当の確認は PowerShell で直接どうぞ")
        return []
    return parse_interfaces(out or "")


def rtt(source_ip, target):
    s = socket.socket()
    s.settimeout(TIMEOUT)
    t0 = time.monotonic()
    try:
        s.bind((source_ip, 0))
        t0 = time.monotonic()
        s.connect(target)
        return f"OK {(time.monotonic() - t0) * 1000:.1f}ms"
    except ConnectionRefusedError:
        # 相手が拒否を返した = その経路で相手まで届いている (ポートが開いていないだけ)
        return f"OK (接続拒否) {(time.monotonic() - t0) * 1000:.1f}ms"
    except OSError as e:
        return f"FAIL {type(e).__name__} {e}"
    finally:
        s.close()


def main():
    server_ip = sys.argv[1] if len(sys.argv) > 1 else SERVER_DEFAULT[0]
    server_port = int(sys.argv[2]) if len(sys.argv) > 2 else SERVER_DEFAULT[1]
    gateway = sys.argv[3] if len(sys.argv) > 3 else GATEWAY_DEFAULT
    rows = interfaces()
    if not rows:
        print("使える IPv がありません (アダプタが見えないか、全部 link-down)")
        return
    for status, ip, idx in rows:
        gw = rtt(ip, (gateway, 80))
        srv = rtt(ip, (server_ip, server_port))
        print(f"{ip:16s} (if#{idx} adapter={status}): gateway {gw} | server {server_ip}:{server_port} {srv}")
        if srv.startswith("OK") and gw.startswith("OK"):
            print("    -> OK: この経路は使えます (束ねに参加します)")
        elif gw.startswith("FAIL"):
            print("    -> ゲートウェイに届きません: AP/ルーターの上りが壊れています "
                  "(DHCP は通っても通信はできません)。AP の LAN 接続/分離設定を確認")


if __name__ == "__main__":
    main()
