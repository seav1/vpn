#!/usr/bin/env python3
"""从 VPN Gate 拉取节点并自动连接（单节点重试 + 独立 tail 实时日志）。"""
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
PROBE_ROUNDS = int(os.getenv("VPN_PROBE_ROUNDS", "10"))
PROBE_INTERVAL = float(os.getenv("VPN_PROBE_INTERVAL", "3.0"))

OVPN_PATH = "/tmp/vpn.ovpn"
LOG_PATH = "/tmp/vpn.log"

BLOCKED = re.compile(
    r"^\s*(script-security|up|down|plugin|route-up|route-pre-down|"
    r"ipchange|tls-verify|learn-address|client-connect|"
    r"client-disconnect|auth-user-pass-verify|config)\b",
    re.IGNORECASE,
)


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


def stop_openvpn() -> None:
    subprocess.run(["pkill", "-x", "openvpn"], capture_output=True)
    time.sleep(2)


def start_tail() -> subprocess.Popen:
    open(LOG_PATH, "a", encoding="utf-8").close()
    return subprocess.Popen(
        ["tail", "-n", "+1", "-F", LOG_PATH],
        stdout=sys.stdout,
        stderr=subprocess.STDOUT,
    )


def stop_tail(proc: subprocess.Popen | None) -> None:
    if proc is None:
        return
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
    # 给最后几行日志留出刷出时间
    time.sleep(0.3)


def main() -> None:
    before = public_ip()
    if not before:
        sys.exit("无法获取原始 IP")

    candidates = servers()[:MAX_TRY]
    if not candidates:
        sys.exit(f"未找到国家 {COUNTRY} 的可用节点")

    for s in candidates:
        host = s.get("HostName", "")
        ip = s.get("IP", "")
        conf = base64.b64decode(s["OpenVPN_ConfigData_Base64"]).decode("utf-8", "ignore")
        cleaned = "\n".join(l for l in conf.splitlines() if not BLOCKED.match(l))
        with open(OVPN_PATH, "w", encoding="utf-8") as f:
            f.write(cleaned + "\n")

        total_attempts = 1 + max(0, NODE_RETRIES)
        for attempt in range(1, total_attempts + 1):
            print(f"[vpn] 尝试 {host} ({ip}) [{attempt}/{total_attempts}]", flush=True)
            stop_openvpn()
            open(LOG_PATH, "w", encoding="utf-8").close()

            subprocess.run(
                [
                    "openvpn",
                    "--config",
                    OVPN_PATH,
                    "--daemon",
                    "--log",
                    LOG_PATH,
                    "--log-flush",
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

            tail_proc = start_tail()
            connected_ip = ""
            try:
                for _ in range(PROBE_ROUNDS):
                    time.sleep(PROBE_INTERVAL)
                    now = public_ip()
                    if now and now != before:
                        connected_ip = now
                        break
            finally:
                stop_tail(tail_proc)

            if connected_ip:
                print(f"[vpn] 连接成功，出口 IP: {connected_ip}", flush=True)
                write_github_output({"ip": connected_ip, "host": host, "country": COUNTRY})
                return

            print(f"[vpn] 节点 {host} 第 {attempt} 次未生效", flush=True)
            if attempt < total_attempts:
                time.sleep(2)

        stop_openvpn()

    sys.exit("所有节点都连接失败")


if __name__ == "__main__":
    main()
