#!/usr/bin/env python3
import base64, csv, os, re, subprocess, sys, time, urllib.request

API = "http://www.vpngate.net/api/iphone/"
COUNTRY = os.getenv("VPN_COUNTRY", "JP").upper()
MAX_TRY = int(os.getenv("VPN_MAX_TRY", "10"))
VERIFY_URL = "https://api.ipify.org"
OVPN_PATH, LOG_PATH = "/tmp/vpn.ovpn", "/tmp/vpn.log"
BLOCKED = re.compile(
    r"^\s*(script-security|up|down|plugin|route-up|route-pre-down|"
    r"ipchange|tls-verify|learn-address|client-connect|"
    r"client-disconnect|auth-user-pass-verify|config)\b",
    re.IGNORECASE,
)

def public_ip() -> str:
    r = subprocess.run(["curl", "-4", "-s", "--max-time", "8", VERIFY_URL], capture_output=True, text=True)
    return r.stdout.strip()

def servers():
    req = urllib.request.Request(API, headers={"User-Agent": "Mozilla/5.0"})
    text = urllib.request.urlopen(req, timeout=30).read().decode("utf-8", "ignore")
    lines = [l for l in text.splitlines() if l and not l.startswith("*")]
    lines[0] = lines[0].lstrip("#")
    rows = [r for r in csv.DictReader(lines) if (r.get("CountryShort") or "").upper() == COUNTRY and r.get("OpenVPN_ConfigData_Base64")]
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
    for s in servers()[:MAX_TRY]:
        conf = base64.b64decode(s["OpenVPN_ConfigData_Base64"]).decode("utf-8", "ignore")
        with open(OVPN_PATH, "w", encoding="utf-8") as f:
            f.write("\n".join(l for l in conf.splitlines() if not BLOCKED.match(l)) + "\n")
        for attempt in (1, 2):
            print(f"[vpn] 尝试 {s['HostName']} ({s['IP']}) [{attempt}/2]", flush=True)
            stop()
            open(LOG_PATH, "w").close()
            pos = 0
            subprocess.run([
                "openvpn", "--config", OVPN_PATH, "--daemon", "--log", LOG_PATH,
                "--verb", "3", "--connect-retry-max", "1", "--connect-timeout", "10",
                "--data-ciphers", "AES-256-GCM:AES-128-GCM:AES-128-CBC",
            ], check=False)
            for _ in range(10):
                time.sleep(3)
                pos = flush_log(pos)
                now = public_ip()
                if now and now != before:
                    print(f"[vpn] 连接成功，出口 IP: {now}", flush=True)
                    write_output(now, s["HostName"])
                    return
    sys.exit("所有节点都连接失败")

if __name__ == "__main__":
    main()
