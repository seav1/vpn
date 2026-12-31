#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse
import os
import re
import signal
import socket
from concurrent.futures import ThreadPoolExecutor
import subprocess
import sys
import time
import urllib.request
from collections import namedtuple

LIST_URL = "https://cleanip.15yu.kdns.fr/homeip.yaml?proto=tcp&p=80"
TEMPLATE_URL = "https://cleanip.15yu.kdns.fr/homeip.ovpn?proto=tcp&p=80"
IP_URL = "https://api.ipify.org"
AUTH_USER = "vpn"
AUTH_PASS = "vpn"
MAX_NODES = 8
WAIT_SECS = 45
CONF_PATH = "/tmp/route-client.conf"
AUTH_PATH = "/tmp/route-auth.txt"
PID_PATH = "/tmp/route.pid"
LOG_PATH = "/tmp/route-client.log"

Node = namedtuple("Node", ["server", "port", "proto", "country", "purity"],
                  defaults=["tcp", "", 0])
COUNTRY_RANK = {"JP": 0, "KR": 1, "TH": 2, "VN": 3}


def mask_ip(ip: str) -> str:
    parts = (ip or "").split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.*.*"
    return "***"


def fetch(url: str, timeout: int = 20) -> str:
    last_err = None
    for _ in range(3):
        try:
            req = urllib.request.Request(
                url, headers={"User-Agent": "service-check/1.0",
                              "Accept-Encoding": "identity"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                try:
                    data = resp.read()
                except Exception as e:  # 分块传输偶发截断,用已读到的部分
                    data = getattr(e, "partial", b"") or b""
                    if not data:
                        raise
            return data.decode("utf-8", "replace")
        except Exception as e:
            last_err = e
            time.sleep(2)
    raise last_err


def exit_ip(timeout: int = 8) -> str:
    try:
        ip = fetch(IP_URL, timeout=timeout).strip()
        return ip if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", ip) else ""
    except Exception:
        return ""


def parse_nodes(yaml_text: str):
    """从无钥匙 yaml 订阅名单里按顺序提取 TCP 节点(回退用)。"""
    nodes = []
    server = None
    for line in yaml_text.splitlines():
        m = re.match(r"\s*server:\s*(\S+)\s*$", line)
        if m:
            server = m.group(1).strip("\"'")
            continue
        m = re.match(r"\s*port:\s*(\d+)\s*$", line)
        if m and server:
            node = Node(server, int(m.group(1)), "tcp", "", 0)
            if node not in nodes:
                nodes.append(node)
            server = None
    return nodes


def sort_nodes(nodes):
    """TCP 优先,其次纯净度降序,再按国家 JP>KR>TH>VN(其他靠后)。"""
    return sorted(nodes, key=lambda n: (
        0 if n.proto == "tcp" else 1,
        -n.purity,
        COUNTRY_RANK.get(n.country.upper(), 9),
    ))


def parse_txt_nodes(txt_text: str):
    """解析带钥匙 txt 名单:每行 IP:PORT 协议 国家 purity=NN grade=X。

    无 purity 字段时用行号负数当分数(越靠前越干净);解析后按
    TCP 优先 / 纯净度降序 / 国家 JP>KR>TH>VN 排序。
    """
    nodes = []
    seen = set()
    for idx, line in enumerate(txt_text.splitlines()):
        m = re.match(r"\s*(\d{1,3}(?:\.\d{1,3}){3}):(\d+)\s+(\w+)\s+(\w+)", line)
        if not m:
            continue
        server, port, proto, country = m.groups()
        proto = proto.lower()
        if proto not in ("tcp", "udp"):
            continue
        pm = re.search(r"purity=(\d+)", line)
        purity = int(pm.group(1)) if pm else -idx
        key = (server, int(port), proto)
        if key in seen:
            continue
        seen.add(key)
        nodes.append(Node(server, int(port), proto, country.upper(), purity))
    return sort_nodes(nodes)


def tcp_alive(node) -> bool:
    if node.proto != "tcp":
        return True  # UDP 不能用 TCP connect 探活,直接保留为兜底候选
    try:
        with socket.create_connection((node.server, node.port), timeout=2):
            return True
    except OSError:
        return False


def prescreen(nodes):
    """并发 TCP 探活预筛(只测 TCP),保持排序后的顺序。"""
    if not nodes:
        return []
    tcp_nodes = [n for n in nodes if n.proto == "tcp"]
    with ThreadPoolExecutor(max_workers=min(16, max(1, len(tcp_nodes)))) as pool:
        alive = list(pool.map(tcp_alive, tcp_nodes))
    alive_set = {n for n, ok in zip(tcp_nodes, alive) if ok}
    passed = [n for n in nodes if n.proto != "tcp" or n in alive_set]
    print(f"🔎 TCP 预筛:{len(alive_set)}/{len(tcp_nodes)} 台 TCP 可达"
          f"(另保留 {len(passed) - len(alive_set)} 台 UDP 兜底)")
    return passed


def parse_template_remote(conf_text: str):
    m = re.search(r"^remote\s+(\S+)\s+(\d+)", conf_text, re.M)
    return Node(m.group(1), int(m.group(2)), "tcp", "", 0) if m else None


def build_config(template: str, server: str, port: int, proto: str = "tcp") -> str:
    """把模板的 remote/proto 换成目标节点,并补齐全局路由与快速失败设置。"""
    conf = re.sub(r"^remote\s+\S+\s+\d+.*$", f"remote {server} {port}",
                  template, count=1, flags=re.M)
    if re.search(r"^proto\s+\S+", conf, re.M):
        conf = re.sub(r"^proto\s+\S+.*$", f"proto {proto}", conf, count=1, flags=re.M)
    else:
        conf += f"\nproto {proto}\n"
    conf = re.sub(r"^auth-user-pass.*$", f"auth-user-pass {AUTH_PATH}",
                  conf, count=1, flags=re.M)
    if "auth-user-pass" not in conf:
        conf += f"\nauth-user-pass {AUTH_PATH}\n"
    # 模板默认无限重试,失败要能快速换下一台
    conf = re.sub(r"^resolv-retry\s+.*$", "resolv-retry 3", conf, flags=re.M)
    for directive in ("redirect-gateway def1", "connect-timeout 15",
                      "mute-replay-warnings"):
        if not re.search(rf"^{re.escape(directive.split()[0])}\b", conf, re.M):
            conf += f"{directive}\n"
    return conf


def client_command():
    return ["openvpn", "--config", CONF_PATH, "--daemon",
            "--writepid", PID_PATH, "--log", LOG_PATH]


def stop_client():
    try:
        with open(PID_PATH) as f:
            pid = int(f.read().strip())
        os.kill(pid, signal.SIGTERM)
        for _ in range(10):
            time.sleep(0.5)
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                break
    except Exception:
        pass
    for path in (PID_PATH,):
        try:
            os.remove(path)
        except OSError:
            pass


def try_node(template: str, server: str, port: int, orig_ip: str,
             proto: str = "tcp") -> bool:
    with open(CONF_PATH, "w") as f:
        f.write(build_config(template, server, port, proto))
    with open(AUTH_PATH, "w") as f:
        f.write(f"{AUTH_USER}\n{AUTH_PASS}\n")
    os.chmod(AUTH_PATH, 0o600)
    print(f"🧭 尝试家宽节点 {mask_ip(server)}:{port}/{proto},启动客户端...")
    result = subprocess.run(client_command(), capture_output=True, text=True)
    if result.returncode != 0:
        print(f"❌ 客户端启动失败(rc={result.returncode})")
        return False
    deadline = time.time() + WAIT_SECS
    while time.time() < deadline:
        time.sleep(5)
        ip = exit_ip()
        if ip and ip != orig_ip:
            print(f"✅ 出口已切换:{mask_ip(orig_ip) if orig_ip else '未知'}"
                  f" -> {mask_ip(ip)}")
            return True
        print("⏳ 等待出口切换...")
    print(f"❌ {WAIT_SECS} 秒内出口未变化,该节点不可用")
    try:
        with open(LOG_PATH) as f:
            tail = f.read().splitlines()[-5:]
        for line in tail:
            print(f"   客户端日志: {line[:160]}")
    except OSError:
        pass
    stop_client()
    return False


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry-run", action="store_true",
                        help="只下载解析并打印计划,不建隧道")
    args = parser.parse_args()

    orig_ip = exit_ip()
    print(f"📍 原始出口:{mask_ip(orig_ip) if orig_ip else '获取失败(不致命)'}")

    try:
        template = fetch(TEMPLATE_URL)
    except Exception as e:
        print(f"❌ 下载客户端配置模板失败:{type(e).__name__}")
        return 1
    if "remote " not in template:
        print("❌ 配置模板里没有 remote 行,接口返回异常")
        return 1

    nodes = []
    homeip_url = (os.environ.get("HOMEIP_URL") or "").strip()
    if homeip_url:
        try:
            nodes = parse_txt_nodes(fetch(homeip_url))
            print(f"📋 带钥匙 txt 名单解析到 {len(nodes)} 台"
                  "(TCP 优先/纯净度降序/JP>KR>TH>VN)")
        except Exception as e:
            print(f"⚠️ 拉取带钥匙 txt 名单失败({type(e).__name__}),回退无钥匙 yaml")
            nodes = []
    else:
        print("ℹ️ 未设置 HOMEIP_URL,回退无钥匙 yaml 名单")
    if not nodes:
        try:
            nodes = parse_nodes(fetch(LIST_URL))
        except Exception as e:
            print(f"⚠️ 拉取家宽名单失败({type(e).__name__}),退回模板自带节点")
    if not nodes:
        fallback = parse_template_remote(template)
        if fallback:
            nodes = [fallback]
    if not nodes:
        print("❌ 没有可用的家宽节点")
        return 1
    nodes = prescreen(nodes)
    # ROUTE_SKIP:跳过排序靠前的 N 台。上一台出口被登录验证拦下时,
    # 工作流带 skip 重跑换下一台,不死磕同一台
    skip = int(os.environ.get("ROUTE_SKIP", "0") or 0)
    if skip:
        print(f"⏭️ 跳过前 {skip} 台候选(换节点重试)")
        nodes = nodes[skip:]
    nodes = nodes[:MAX_NODES]
    if not nodes and not args.dry_run:
        print("❌ 预筛后没有可达的家宽节点,停止本轮(不退回直连)")
        return 1
    print(f"📋 候选节点 {len(nodes)} 台(逐台试,最多 {MAX_NODES} 台):"
          + ", ".join(
              f"{mask_ip(n.server)}:{n.port}/{n.proto}"
              + (f" {n.country}" if n.country else "")
              + (f" purity={n.purity}" if n.purity > 0 else "")
              for n in nodes))

    if args.dry_run:
        if not nodes:
            print("🔎 dry-run:预筛无可达节点,真实运行会在此退出 1")
            return 0
        first = nodes[0]
        conf = build_config(template, first.server, first.port, first.proto)
        print("🔎 dry-run:将写入的配置关键行:")
        for line in conf.splitlines():
            if re.match(r"(remote |auth-user-pass|redirect-gateway|"
                        r"connect-timeout|resolv-retry|proto|dev )", line):
                print("   " + re.sub(r"\d+\.\d+\.\d+\.\d+",
                                      lambda m: mask_ip(m.group(0)), line))
        print("🔎 dry-run:将执行的命令:" + " ".join(client_command()))
        print("🔎 dry-run 完成,未建隧道")
        return 0

    for idx, node in enumerate(nodes, 1):
        print(f"—— 第 {idx}/{len(nodes)} 台 ——")
        if try_node(template, node.server, node.port, orig_ip, node.proto):
            print("✅ 家宽出口就绪,继续登录续期")
            return 0
    print("❌ 候选节点全部失败,出口未切换,停止本轮(不退回直连)")
    return 1


if __name__ == "__main__":
    sys.exit(main())
