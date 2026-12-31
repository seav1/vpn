#!/usr/bin/env python3
"""从 VPN Gate 拉取节点并管理 OpenVPN 连接（支持单节点重试 + 日志分流）。"""
import argparse
import base64
import csv
import json
import os
import re
import signal
import subprocess
import sys
import time
import urllib.request

API = os.getenv("VPN_API_URL", "http://www.vpngate.net/api/iphone/")
COUNTRY = os.getenv("VPN_COUNTRY", "JP").upper()
MAX_TRY = int(os.getenv("VPN_MAX_TRY", "10"))
NODE_RETRIES = int(os.getenv("VPN_NODE_RETRIES", "1"))  # 除首次外的重试次数，默认 1 -> 最多尝试 2 次
VERIFY_URL = os.getenv("VPN_VERIFY_URL", "https://api.ipify.org")
LOG_MIRROR_PATH = os.getenv("VPN_LOG_MIRROR", "")  # 可选：分流到额外文件路径
LOG_WEBHOOK = os.getenv("VPN_LOG_WEBHOOK", "")  # 可选：分流到 HTTP POST 接收端

OVPN_PATH = "/tmp/vpn.ovpn"
LOG_PATH = "/tmp/vpn.log"
TAIL_PID_PATH = "/tmp/vpn_tail.pid"

BLOCKED = re.compile(
    r"^\s*(script-security|up|down|plugin|route-up|route-pre-down|"
    r"ipchange|tls-verify|learn-address|client-connect|"
    r"client-disconnect|auth-user-pass-verify|config)\b",
    re.IGNORECASE,
)


def log_stdout(msg: str) -> None:
    line = f"[vpn] {msg}"
    print(line, flush=True)
    if LOG_MIRROR_PATH:
        try:
            os.makedirs(os.path.dirname(LOG_MIRROR_PATH) or ".", exist_ok=True)
            with open(LOG_MIRROR_PATH, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError:
            pass
    if LOG_WEBHOOK:
        try:
            req = urllib.request.Request(
                LOG_WEBHOOK,
                data=json.dumps({"msg": line, "country": COUNTRY}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            urllib.request.urlopen(req, timeout=3).close()
        except Exception:
            pass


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


def stop_tail() -> None:
    if os.path.exists(TAIL_PID_PATH):
        try:
            pid = int(open(TAIL_PID_PATH).read().strip())
            os.kill(pid, signal.SIGTERM)
        except Exception:
            pass
        try:
            os.remove(TAIL_PID_PATH)
        except OSError:
            pass


def start_log_tee() -> None:
    """把 /tmp/vpn.log 持续分流到标准输出（及可选镜像文件），避免 VPN 接管后黑盒。"""
    stop_tail()
    open(LOG_PATH, "a", encoding="utf-8").close()
    cmd = [
        "stdbuf",
        "-oL",
        "tail",
        "-n",
        "0",
        "-F",
        LOG_PATH,
    ]
    # 若环境没有 stdbuf，退化为普通 tail -F
    if subprocess.run(["which", "stdbuf"], capture_output=True).returncode != 0:
        cmd = ["tail", "-n", "0", "-F", LOG_PATH]

    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    with open(TAIL_PID_PATH, "w", encoding="utf-8") as f:
        f.write(str(proc.pid))

    import threading

    def _pump() -> None:
        assert proc.stdout is not None
        for raw in proc.stdout:
            line = raw.rstrip("\r\n")
            if line:
                print(f"[openvpn-log] {line}", flush=True)
                if LOG_MIRROR_PATH:
                    try:
                        with open(LOG_MIRROR_PATH, "a", encoding="utf-8") as mf:
                            mf.write(f"[openvpn-log] {line}\n")
                    except OSError:
                        pass

    threading.Thread(target=_pump, daemon=True).start()


def stop_openvpn() -> None:
    subprocess.run(["pkill", "-x", "openvpn"], capture_output=True)
    time.sleep(2)


def probe_ip_change(before: str, rounds: int = 10, interval: float = 3.0) -> str:
    for _ in range(rounds):
        time.sleep(interval)
        now = public_ip()
        if now and now != before:
            return now
    return ""


def cmd_connect() -> None:
    before = public_ip()
    if not before:
        sys.exit("无法获取原始 IP")

    candidates = servers()[:MAX_TRY]
    if not candidates:
        sys.exit(f"未找到国家 {COUNTRY} 的可用节点")

    start_log_tee()

    for s in candidates:
        host = s.get("HostName", "")
        ip = s.get("IP", "")
        conf = base64.b64decode(s["OpenVPN_ConfigData_Base64"]).decode("utf-8", "ignore")
        cleaned = "\n".join(l for l in conf.splitlines() if not BLOCKED.match(l))
        with open(OVPN_PATH, "w", encoding="utf-8") as f:
            f.write(cleaned + "\n")

        total_attempts = 1 + max(0, NODE_RETRIES)
        for attempt in range(1, total_attempts + 1):
            log_stdout(f"尝试 {host} ({ip}) [第 {attempt}/{total_attempts} 次]")
            stop_openvpn()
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

            now = probe_ip_change(before, rounds=10, interval=3.0)
            if now:
                log_stdout(f"连接成功，出口 IP: {now}")
                write_github_output({"ip": now, "host": host, "node_ip": ip, "country": COUNTRY})
                return

            log_stdout(f"节点 {host} 第 {attempt} 次未生效")
            if attempt < total_attempts:
                time.sleep(2)

        stop_openvpn()

    stop_tail()
    sys.exit("所有节点都连接失败")


def cmd_disconnect() -> None:
    stop_openvpn()
    stop_tail()
    for p in (OVPN_PATH, LOG_PATH):
        if os.path.exists(p):
            try:
                os.remove(p)
            except OSError:
                pass
    log_stdout("已断开 VPN 并清理临时文件")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("action", nargs="?", default="connect", choices=["connect", "disconnect"])
    args = parser.parse_args()
    if args.action == "disconnect":
        cmd_disconnect()
    else:
        cmd_connect()


if __name__ == "__main__":
    main()
