#!/usr/bin/env python3
"""从 VPN Gate 拉取节点并自动连接（单节点重试 + 实时日志输出）。"""
import base64
import csv
import os
import re
import subprocess
import sys
import time
import urllib.request

API = os.getenv("VPN_API_URL", "http://www.vpngate.net/api/iphone/")
COUNTRY = os.getenv("VPN_COUNTRY", "JP").upper()
MAX_TRY = int(os.getenv("VPN_MAX_TRY", "10"))
NODE_RETRIES = int(os.getenv("VPN_NODE_RETRIES", "1"))  # 除首次外的重试次数，默认 1 -> 最多 2 次
VERIFY_URL = os.getenv("VPN_VERIFY_URL", "https://api.ipify.org")

OVPN_PATH = "/tmp/vpn.ovpn"
LOG_PATH = "/tmp/vpn.log"

BLOCKED = re.compile(
    r"^\s*(script-security|up|down|plugin|route-up|route-pre-down|"
    r"ipchange|tls-verify|learn-address|client-connect|"
    r"client-disconnect|auth-user-pass-verify|config)\b",
    re.IGNORECASE,
)


def flush_vpn_log(pos: int) -> int:
    if not os.path.exists(LOG_PATH):
        return pos
    try:
        with open(LOG_PATH, "r", encoding="utf-8", errors="ignore") as f:
            f.seek(pos)
            chunk = f.read()
            new_pos = f.tell()
        if chunk:
            for line in chunk.splitlines():
                print(f"[openvpn] {line}", flush=True)
        return new_pos
    except OSError:
        return pos


def write_github_output(pairs: dict[str, str]) -> None:
    out = os.getenv("GITHUB_OUTPUT")
    if not out:
        return
    with open(out, "a", encoding="utf-8") as f:
        for k, v in pairs.items():
            f.write(f"{k}={v}\n")


def public_ip() -> str:
    r = subprocess.run(
        ["curl", "-4", "-s", "--max-time", "8", VERIFY_URL],
        capture_output=True,
        text=True,
    )
    return r.stdout.strip()


def servers() -> list[dict[str, str]]:
    req = urllib.request.Request(API, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        text = resp.read().decode("utf-8", "ignore")
    lines = [l for l in text.splitlines() if l and not l.startswith("*")]
    if not lines:
        return []
    lines[0] = lines[0].lstrip("#")
    rows = [
        r
        for r in csv.DictReader(lines)
        if (r.get("CountryShort") or "").upper() == COUNTRY
        and r.get("OpenVPN_ConfigData_Base64")
    ]
    return sorted(rows, key=lambda r: int(r.get("Score") or 0), reverse=True)


def stop() -> None:
    subprocess.run(["pkill", "-x", "openvpn"], capture_output=True)
    time.sleep(2)


def main() -> None:
    before = public_ip()
    if not before:
        sys.exit("无法获取原始 IP")

    candidates = servers()[:MAX_TRY]
    if not candidates:
        sys.exit(f"未找到国家 {COUNTRY} 的可用节点")

    log_pos = 0
    for s in candidates:
        host = s.get("HostName", "")
        ip = s.get("IP", "")
        conf = base64.b64decode(s["OpenVPN_ConfigData_Base64"]).decode("utf-8", "ignore")
        cleaned = "\n".join(l for l in conf.splitlines() if not BLOCKED.match(l))
        with open(OVPN_PATH, "w", encoding="utf-8") as f:
            f.write(cleaned + "\n")

        total_attempts = 1 + max(0, NODE_RETRIES)
        for attempt in range(1, total_attempts + 1):
            print(f"尝试 {host} ({ip}) [{attempt}/{total_attempts}]", flush=True)
            stop()
            open(LOG_PATH, "w", encoding="utf-8").close()
            log_pos = 0

            subprocess.run(
                [
                    "openvpn",
                    "--config",
                    OVPN_PATH,
                    "--daemon",
                    "--log",
                    LOG_PATH,
                    "--verb",
                    "3",
                    "--connect-retry-max",
                    "1",
                    "--connect-timeout",
                    "10",
                    "--data-ciphers",
                    "AES-256-GCM:AES-128-GCM:AES-128-CBC",
                ],
                check=False,
            )

            for _ in range(10):
                time.sleep(3)
                log_pos = flush_vpn_log(log_pos)
                now = public_ip()
                if now and now != before:
                    print(f"连接成功，出口 IP: {now}", flush=True)
                    write_github_output({"ip": now, "host": host, "country": COUNTRY})
                    return

            print(f"节点 {host} 第 {attempt} 次未生效", flush=True)
            if attempt < total_attempts:
                time.sleep(2)

        stop()

    sys.exit("所有节点都连接失败")


if __name__ == "__main__":
    main()
