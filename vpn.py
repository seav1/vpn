#!/usr/bin/env python3
"""从 VPN Gate 拉取节点并自动连接。用法: sudo python3 vpn_connect.py"""
import base64, csv, os, re, subprocess, sys, time, urllib.request

API = "http://www.vpngate.net/api/iphone/"
COUNTRY = os.getenv("VPN_COUNTRY", "JP")
MAX_TRY = 10
# 节点配置来自陌生人，去掉可能执行程序的指令
BLOCKED = re.compile(r"^\s*(script-security|up|down|plugin|route-up|route-pre-down|"
                     r"ipchange|tls-verify|learn-address|client-connect|"
                     r"client-disconnect|auth-user-pass-verify|config)\b")

def public_ip():
    r = subprocess.run(["curl", "-4", "-s", "--max-time", "8", "https://api.ipify.org"],
                       capture_output=True, text=True)
    return r.stdout.strip()

def servers():
    text = urllib.request.urlopen(API, timeout=30).read().decode("utf-8", "ignore")
    lines = [l for l in text.splitlines() if l and not l.startswith("*")]
    lines[0] = lines[0].lstrip("#")
    rows = [r for r in csv.DictReader(lines)
            if r.get("CountryShort") == COUNTRY and r.get("OpenVPN_ConfigData_Base64")]
    return sorted(rows, key=lambda r: int(r["Score"] or 0), reverse=True)

def stop():
    subprocess.run(["pkill", "-x", "openvpn"])
    time.sleep(3)

def main():
    before = public_ip()
    if not before:
        sys.exit("无法获取原始 IP")
    for s in servers()[:MAX_TRY]:
        conf = base64.b64decode(s["OpenVPN_ConfigData_Base64"]).decode("utf-8", "ignore")
        with open("/tmp/vpn.ovpn", "w") as f:
            f.write("\n".join(l for l in conf.splitlines() if not BLOCKED.match(l)))
        print(f"尝试 {s['HostName']} ({s['IP']})", flush=True)
        subprocess.run(["openvpn", "--config", "/tmp/vpn.ovpn", "--daemon",
                        "--log", "/tmp/vpn.log", "--connect-retry-max", "1",
                        "--connect-timeout", "10", "--data-ciphers",
                        "AES-256-GCM:AES-128-GCM:AES-128-CBC"])
        for _ in range(10):
            time.sleep(3)
            now = public_ip()
            if now and now != before:
                print(f"连接成功，出口 IP: {now}")
                return
        stop()
    sys.exit("所有节点都连接失败")

if __name__ == "__main__":
    main()
