#!/usr/bin/env python3
import base64
import csv
import os
import re
import socket
import subprocess
import sys
import time
import urllib.request

API = "http://www.vpngate.net/api/iphone/"
COUNTRY = os.getenv("VPN_COUNTRY", "JP").upper()
MAX_TRY = int(os.getenv("VPN_MAX_TRY", "10"))
VERIFY_URL = "https://api.ipify.org"
OVPN_PATH, LOG_PATH = "/tmp/vpn.ovpn", "/tmp/vpn.log"

# 这些域名以及现有的 443 连接不走 VPN，保证 Runner 能持续上报日志
RUNNER_HOSTS = [
    "github.com",
    "api.github.com",
    "results-receiver.actions.githubusercontent.com",
    "pipelines.actions.githubusercontent.com",
    "broker.actions.githubusercontent.com",
    "run.actions.githubusercontent.com",
]

BLOCKED = re.compile(
    r"^\s*(script-security|up|down|plugin|route-up|route-pre-down|"
    r"ipchange|tls-verify|learn-address|client-connect|"
    r"client-disconnect|auth-user-pass-verify|config)\b",
    re.IGNORECASE,
)


def public_ip() -> str:
    r = subprocess.run(
        ["curl", "-4", "-s", "-f", "--max-time", "8", VERIFY_URL],
        capture_output=True, text=True,
    )
    return r.stdout.strip()


def bypass_args() -> list:
    """必须在启动 openvpn 之前调用"""
    out = subprocess.run(
        ["ss", "-Htn", "state", "established"],
        capture_output=True, text=True,
    ).stdout
    ips = set(re.findall(r"(\d+(?:\.\d+){3})\]?:443\b", out))

    for host in RUNNER_HOSTS:
        try:
            infos = socket.getaddrinfo(host, 443, socket.AF_INET)
            ips.update(info[4][0] for info in infos)
        except OSError:
            print(f"[vpn] 无法解析 {host}，跳过", flush=True)

    print(f"[vpn] 以下 IP 不走 VPN: {sorted(ips)}", flush=True)
    args = []
    for ip in sorted(ips):
        args += ["--route", ip, "255.255.255.255", "net_gateway"]
    return args


def servers() -> list:
    req = urllib.request.Request(API, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        text = resp.read().decode("utf-8", "ignore")

    lines = [l for l in text.splitlines() if l and not l.startswith("*")]
    if not lines:
        sys.exit("VPN Gate API 返回为空")
    lines[0] = lines[0].lstrip("#")

    rows = [
        r for r in csv.DictReader(lines)
        if (r.get("CountryShort") or "").upper() == COUNTRY
        and r.get("OpenVPN_ConfigData_Base64")
    ]
    return sorted(rows, key=lambda r: int(r.get("Score") or 0), reverse=True)


def stop():
    subprocess.run(["pkill", "-x", "openvpn"], capture_output=True)
    time.sleep(2)


def flush_log(pos: int) -> int:
    if not os.path.exists(LOG_PATH):
        return pos
    with open(LOG_PATH, "r", encoding="utf-8", errors="ignore") as f:
        f.seek(pos)
        data = f.read()
        pos = f.tell()
    if data:
        sys.stdout.write(data)
        sys.stdout.flush()
    return pos


def write_output(ip: str, host: str):
    out = os.getenv("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="utf-8") as f:
            f.write(f"ip={ip}\nhost={host}\ncountry={COUNTRY}\n")


def main():
    before = public_ip()
    if not before:
        sys.exit("无法获取原始 IP")

    candidates = servers()[:MAX_TRY]
    if not candidates:
        sys.exit(f"没有找到国家代码为 {COUNTRY} 的节点")

    bypass = bypass_args()

    for s in candidates:
        conf = base64.b64decode(s["OpenVPN_ConfigData_Base64"]).decode("utf-8", "ignore")
        with open(OVPN_PATH, "w", encoding="utf-8") as f:
            f.write("\n".join(l for l in conf.splitlines() if not BLOCKED.match(l)) + "\n")

        for attempt in (1, 2):
            print(f"[vpn] 尝试 {s['HostName']} ({s['IP']}) [{attempt}/2]", flush=True)
            stop()
            open(LOG_PATH, "w").close()
            pos = 0
            subprocess.run([
                "openvpn", "--config", OVPN_PATH,
                "--daemon", "--log", LOG_PATH,
                "--verb", "3",
                "--connect-retry-max", "1",
                "--connect-timeout", "10",
                "--data-ciphers", "AES-256-GCM:AES-128-GCM:AES-128-CBC",
                "--script-security", "1",
                *bypass,
            ], check=False)

            for _ in range(10):
                time.sleep(3)
                pos = flush_log(pos)
                now = public_ip()
                if now and now != before:
                    print(f"[vpn] 连接成功，出口 IP: {now}", flush=True)
                    write_output(now, s["HostName"])
                    return

    stop()
    sys.exit("所有节点都连接失败")


if __name__ == "__main__":
    main()
