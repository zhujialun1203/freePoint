#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
真实代理拨测管线（服务器端）
流程:
  1) 复用 node_pipeline 的抓取/解析，汇总所有节点
  2) TCP 粗筛（能连通即可，不设阈值）
  3) 把候选节点转成 mihomo proxies，生成 config
  4) 启动 mihomo（独立端口），调用 Clash API /proxies/{name}/delay
     经节点实际访问 https://www.google.com/generate_204 和 https://www.youtube.com/generate_204
  5) 两项真实延迟都 < MAX_MS(150ms) 才保留
  6) 输出 Base64 订阅 sub / nodes.txt / report.csv / meta.json / pub/sub
用法:  NODE_MIRROR=1 python3 proxy_test.py
"""
import os, re, sys, json, time, base64, socket, csv, subprocess, signal
import urllib.request, urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse, parse_qs, unquote

from node_pipeline import (SOURCES, fetch_source, host_port, node_key,
                            tcp_latency, _b64d, CONNECT_TIMEOUT)

BASE = os.path.dirname(os.path.abspath(__file__))
OUT_SUB  = os.path.join(BASE, "sub")
OUT_TXT  = os.path.join(BASE, "nodes.txt")
OUT_CSV  = os.path.join(BASE, "report.csv")
OUT_META = os.path.join(BASE, "meta.json")
PUB_DIR  = os.path.join(BASE, "pub")
OUT_PUB  = os.path.join(PUB_DIR, "sub")
MIHOMO_DIR = os.environ.get("MIHOMO_DIR", os.path.join(BASE, "mihomo"))
MIHOMO_EXE = os.environ.get("MIHOMO_BIN", "mihomo")   # 服务器在PATH; 本机传 mihomo.exe 全路径
CONFIG_PATH = os.path.join(MIHOMO_DIR, "config.json")

MAX_MS = int(os.environ.get("MAX_MS", "150"))        # 仅用于旧的延迟档(保留兼容)
TEST_TIMEOUT_MS = int(os.environ.get("TEST_TIMEOUT_MS", "8000"))  # 单次延迟拨测超时
CTRL = "127.0.0.1:19090"     # mihomo external-controller
MIXED_PORT = 7891
API_WORKERS = 40
TCP_WORKERS = 128
MAX_CANDIDATES = int(os.environ.get("MAX_CANDIDATES", "900"))  # TCP 可达后按延迟取最快前 N 进入真实测速，控制时长
SERVE_TOP = int(os.environ.get("SERVE_TOP", "40"))    # 无可测速达标节点时，兜底对外提供最快前 N

# ---- 下载速度测速参数 ----
MIN_MBPS = float(os.environ.get("MIN_MBPS", "2.0"))   # 达标阈值：MB/s（2M = 2 MB/s ≈ 16 Mbps）
LISTEN_BASE = int(os.environ.get("LISTEN_BASE", "21000"))  # 每个节点专属入站端口基址
SPEED_WORKERS = int(os.environ.get("SPEED_WORKERS", "16"))
SPEED_SECONDS = float(os.environ.get("SPEED_SECONDS", "8"))      # 单节点最长测速时长
SPEED_BYTES = int(os.environ.get("SPEED_BYTES", str(10 * 1024 * 1024)))  # 单节点最多下载字节
SPEED_MIN_BYTES = 60000   # 低于此下载量视为失败
SPEED_URLS = [
    "https://speed.cloudflare.com/__down?bytes=%d" % SPEED_BYTES,
    "https://cachefly.cachefly.net/10mb.test",
    "https://proof.ovh.net/files/10Mb.dat",
]

URL_GOOGLE  = "https://www.google.com/generate_204"
URL_YOUTUBE = "https://www.youtube.com/generate_204"

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


# ---------------- URI -> mihomo proxy ----------------
def _qc(q, k, d=None):
    v = q.get(k)
    return v[0] if v else d

def conv_ss(uri, name):
    s = uri[5:].split("#", 1)[0].split("?", 1)[0].strip()
    if "@" in s:
        userinfo, hostpart = s.rsplit("@", 1)
        if ":" not in userinfo:
            userinfo = _b64d(userinfo)
        method, passwd = userinfo.split(":", 1)
        host, port = hostpart.rsplit(":", 1)
    else:
        dec = _b64d(s)
        userinfo, hostpart = dec.rsplit("@", 1)
        method, passwd = userinfo.split(":", 1)
        host, port = hostpart.rsplit(":", 1)
    if "2022" in method:
        try:
            raw = base64.b64decode(passwd + "=" * (-len(passwd) % 4))
        except Exception:
            raise ValueError("ss2022 key")
        need = 16 if "128" in method else 32
        if len(raw) != need:
            raise ValueError("ss2022 keylen")
    return {"name": name, "type": "ss", "server": host.strip("[]"),
            "port": int(port), "cipher": method, "password": passwd, "udp": True}

def conv_ssr(uri, name):
    dec = _b64d(uri[6:], urlsafe=True)
    main, _, qs = dec.partition("/?")
    parts = main.split(":")
    if len(parts) < 6:
        raise ValueError("ssr")
    host, port, protocol, method, obfs, pw_b64 = parts[:6]
    password = _b64d(pw_b64, urlsafe=True)
    q = parse_qs(qs)
    p = {"name": name, "type": "ssr", "server": host, "port": int(port),
         "cipher": method, "password": password, "protocol": protocol,
         "obfs": obfs, "udp": True}
    if _qc(q, "obfsparam"):
        p["obfs-param"] = _b64d(_qc(q, "obfsparam"), urlsafe=True)
    if _qc(q, "protoparam"):
        p["protocol-param"] = _b64d(_qc(q, "protoparam"), urlsafe=True)
    return p

def conv_vmess(uri, name):
    d = json.loads(_b64d(uri[8:]))
    p = {"name": name, "type": "vmess", "server": d["add"],
         "port": int(d["port"]), "uuid": d["id"],
         "alterId": int(d.get("aid", 0) or 0),
         "cipher": d.get("scy") or "auto", "udp": True,
         "skip-cert-verify": True}
    net = (d.get("net") or "tcp").lower()
    tls = str(d.get("tls", "")).lower()
    if tls in ("tls", "reality"):
        p["tls"] = True
    sni = d.get("sni") or d.get("host")
    if sni:
        p["servername"] = sni
    if net == "ws":
        p["network"] = "ws"
        wo = {"path": d.get("path") or "/"}
        if d.get("host"):
            wo["headers"] = {"Host": d["host"]}
        p["ws-opts"] = wo
    elif net == "grpc":
        p["network"] = "grpc"
        p["grpc-opts"] = {"grpc-service-name": d.get("path") or ""}
    elif net in ("h2", "http"):
        p["network"] = net
    return p

def conv_vless(uri, name):
    u = urlparse(uri); q = parse_qs(u.query)
    p = {"name": name, "type": "vless", "server": u.hostname, "port": u.port,
         "uuid": u.username, "udp": True, "skip-cert-verify": True}
    sec = _qc(q, "security", "none")
    if sec in ("tls", "reality"):
        p["tls"] = True
    sni = _qc(q, "sni") or _qc(q, "host")
    if sni:
        p["servername"] = sni
    if _qc(q, "flow"):
        p["flow"] = _qc(q, "flow")
    net = (_qc(q, "type", "tcp") or "tcp").lower()
    if net == "ws":
        p["network"] = "ws"
        wo = {"path": _qc(q, "path", "/")}
        if _qc(q, "host"):
            wo["headers"] = {"Host": _qc(q, "host")}
        p["ws-opts"] = wo
    elif net == "grpc":
        p["network"] = "grpc"
        p["grpc-opts"] = {"grpc-service-name": _qc(q, "serviceName", "")}
    elif net in ("h2", "http"):
        p["network"] = net
    if sec == "reality":
        p["reality-opts"] = {"public-key": _qc(q, "pbk", ""), "short-id": _qc(q, "sid", "")}
        p["client-fingerprint"] = _qc(q, "fp", "chrome")
    return p

def conv_trojan(uri, name):
    u = urlparse(uri); q = parse_qs(u.query)
    p = {"name": name, "type": "trojan", "server": u.hostname, "port": u.port,
         "password": unquote(u.username or ""), "udp": True, "skip-cert-verify": True}
    sni = _qc(q, "sni") or _qc(q, "peer")
    if sni:
        p["sni"] = sni
    net = (_qc(q, "type", "tcp") or "tcp").lower()
    if net == "ws":
        p["network"] = "ws"
        wo = {"path": _qc(q, "path", "/")}
        if _qc(q, "host"):
            wo["headers"] = {"Host": _qc(q, "host")}
        p["ws-opts"] = wo
    elif net == "grpc":
        p["network"] = "grpc"
        p["grpc-opts"] = {"grpc-service-name": _qc(q, "serviceName", "")}
    return p

def conv_hy2(uri, name):
    u = urlparse(uri); q = parse_qs(u.query)
    pw = unquote(u.username or "")
    if u.password:
        pw = pw + ":" + unquote(u.password)
    if not pw:
        pw = _qc(q, "auth", "")
    p = {"name": name, "type": "hysteria2", "server": u.hostname,
         "port": u.port, "password": pw, "skip-cert-verify": True}
    if _qc(q, "sni"):
        p["sni"] = _qc(q, "sni")
    if _qc(q, "obfs"):
        p["obfs"] = _qc(q, "obfs")
    if _qc(q, "obfs-password"):
        p["obfs-password"] = _qc(q, "obfs-password")
    return p

def conv_hy1(uri, name):
    u = urlparse(uri); q = parse_qs(u.query)
    p = {"name": name, "type": "hysteria", "server": u.hostname,
         "port": u.port, "skip-cert-verify": True}
    if _qc(q, "auth"):
        p["auth-str"] = _qc(q, "auth")
    if _qc(q, "peer"):
        p["sni"] = _qc(q, "peer")
    if _qc(q, "upmbps"):
        p["up"] = int(re.sub(r"\D", "", _qc(q, "upmbps")) or 0)
    if _qc(q, "downmbps"):
        p["down"] = int(re.sub(r"\D", "", _qc(q, "downmbps")) or 0)
    return p

def conv_tuic(uri, name):
    u = urlparse(uri); q = parse_qs(u.query)
    p = {"name": name, "type": "tuic", "server": u.hostname, "port": u.port,
         "uuid": unquote(u.username or ""), "password": unquote(u.password or ""),
         "skip-cert-verify": True}
    if _qc(q, "sni"):
        p["sni"] = _qc(q, "sni")
    if _qc(q, "alpn"):
        p["alpn"] = _qc(q, "alpn").split(",")
    return p

CONV = {
    "ss": conv_ss, "ssr": conv_ssr, "vmess": conv_vmess, "vless": conv_vless,
    "trojan": conv_trojan, "hysteria2": conv_hy2, "hy2": conv_hy2,
    "hysteria": conv_hy1, "tuic": conv_tuic,
}

def uri_to_proxy(uri, name):
    scheme = uri.split("://", 1)[0].lower()
    fn = CONV.get(scheme)
    if not fn:
        return None
    return fn(uri, name)


# ---------------- mihomo 控制 ----------------
def _write_cfg(proxies, listeners=None):
    cfg = {
        "mixed-port": MIXED_PORT, "allow-lan": False, "mode": "rule",
        "log-level": "warning", "external-controller": CTRL,
        "proxies": proxies,
        "proxy-groups": [{"name": "AUTO", "type": "select",
                          "proxies": [x["name"] for x in proxies]}],
        "rules": ["MATCH,AUTO"],
    }
    if listeners:
        cfg["listeners"] = listeners
    with open(CONFIG_PATH, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False)


def _spawn_mihomo():
    os.makedirs(MIHOMO_DIR, exist_ok=True)
    try:
        subprocess.run(["pkill", "-f", "mihomo.*%s" % CONFIG_PATH], timeout=5)
    except Exception:
        pass
    logpath = os.path.join(MIHOMO_DIR, "mihomo.log")
    logf = open(logpath, "w")
    proc = subprocess.Popen([MIHOMO_EXE, "-d", MIHOMO_DIR, "-f", CONFIG_PATH],
                            stdout=logf, stderr=subprocess.STDOUT)
    return proc, logpath


def _stop(proc):
    if proc is None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=10)
    except Exception:
        try: proc.kill()
        except Exception: pass


def _wait_ready(proc, tries=60):
    """等待 mihomo 控制端口就绪（最多 tries*0.5 秒，默认 30s，给 geodata 加载留足时间）"""
    for _ in range(tries):
        time.sleep(0.5)
        if proc.poll() is not None:
            return False
        try:
            with urllib.request.urlopen("http://%s/version" % CTRL, timeout=1.5) as r:
                if r.status == 200:
                    time.sleep(1.0)   # 就绪后再稳定 1s
                    return True
        except Exception:
            pass
    return proc.poll() is None

def api_delay(name, url):
    u = "http://%s/proxies/%s/delay?url=%s&timeout=%d" % (
        CTRL, urllib.parse.quote(name, safe=""),
        urllib.parse.quote(url, safe=""), TEST_TIMEOUT_MS)
    try:
        with urllib.request.urlopen(u, timeout=TEST_TIMEOUT_MS / 1000.0 + 4) as r:
            j = json.loads(r.read())
            d = j.get("delay")
            return int(d) if d else None
    except Exception:
        return None


def _start(proxies, listeners=None):
    """写配置并拉起 mihomo，自动剔除不被支持的坏节点，返回 (proc, mapping, proxies)。"""
    proc = None
    for _attempt in range(120):
        _write_cfg(proxies, listeners)
        p, logpath = _spawn_mihomo()
        if _wait_ready(p):
            return p, logpath
        try:
            p.kill()
        except Exception:
            pass
        try:
            txt = open(logpath, encoding="utf-8", errors="ignore").read()
        except Exception:
            txt = ""
        m = re.search(r"proxy (\d+):", txt)
        if m:
            idx = int(m.group(1))
            if 0 <= idx < len(proxies):
                bad = proxies[idx]["name"]
                print("[!] mihomo 不支持该节点，剔除 %s: %s" % (
                    bad, (txt.strip().splitlines()[-1][:120] if txt.strip() else "")))
                del proxies[idx]
                if listeners:
                    listeners = [L for L in listeners if L.get("proxy") != bad]
                if not proxies:
                    return None, logpath
                continue
        print("[!] mihomo 启动失败(未定位到坏节点)")
        return None, logpath
    return None, locals().get("logpath")


def _speed_download(port, url):
    """经 127.0.0.1:port 这个（绑定到某节点的）入站下载，返回 MB/s 或 None。
    用 curl --max-time 硬截止，彻底避免涓流节点把读取卡死。"""
    curl = "curl.exe" if os.name == "nt" else "curl"
    cmd = [curl, "-s", "-o", os.devnull,
           "--proxy", "http://127.0.0.1:%d" % port,
           "--connect-timeout", "5",
           "--max-time", str(int(SPEED_SECONDS)),
           "-w", "%{speed_download} %{size_download}", url]
    try:
        out = subprocess.check_output(cmd, timeout=SPEED_SECONDS + 8,
                                      stderr=subprocess.DEVNULL).decode(errors="ignore").strip()
        sp, size = out.split()
        sp = float(sp); size = int(size)
    except Exception:
        return None
    if size < SPEED_MIN_BYTES:
        return None
    return sp / 1e6   # 字节/秒 -> MB/s


def _speed_one(port):
    for url in SPEED_URLS:
        mbps = _speed_download(port, url)
        if mbps is not None:
            return mbps
    return None


def real_test(cands):
    """cands: list of (uri, host, port, key)。
    返回 [dict(uri,host,port,google_ms,mbps,mbit)]：先 google 拨测判活，再逐节点真实下载测速。"""
    proxies, mapping = [], {}
    for i, (u, h, p, k) in enumerate(cands):
        nm = "p%04d" % i
        try:
            pr = uri_to_proxy(u, nm)
        except Exception:
            pr = None
        if not pr or not pr.get("server") or not pr.get("port"):
            continue
        proxies.append(pr)
        mapping[nm] = (u, h, p)
    print("[*] 成功转成 mihomo 节点: %d / %d" % (len(proxies), len(cands)))
    if not proxies:
        return []

    proc = None
    proc, _ = _start(proxies)
    if proc is None:
        print("[!] mihomo 多次尝试仍未就绪")
        return []

    try:
        # Stage1: Google 判活（记录真实耗时，作为可用性门槛）
        gpass = {}
        def gtask(nm):
            return nm, api_delay(nm, URL_GOOGLE)
        with ThreadPoolExecutor(max_workers=API_WORKERS) as ex:
            futs = [ex.submit(gtask, nm) for nm in mapping]
            done = 0
            for fut in as_completed(futs):
                nm, d = fut.result()
                done += 1
                if done % 100 == 0:
                    print("    google 拨测 %d/%d" % (done, len(mapping)))
                if d is not None and d > 0:
                    gpass[nm] = d
        print("[*] 实测能访问 Google: %d / %d" % (len(gpass), len(mapping)))
        if not gpass:
            return []

        # Stage2: 给每个存活节点绑定一个独立入站端口，直接经它下载测速
        prox_by_name = {p["name"]: p for p in proxies}
        speed_names = list(gpass.keys())
        proxies2 = [prox_by_name[nm] for nm in speed_names]
        listeners, portmap = [], {}
        for i, nm in enumerate(speed_names):
            port = LISTEN_BASE + i
            portmap[nm] = port
            listeners.append({"name": "sp%04d" % i, "type": "mixed",
                              "port": port, "proxy": nm, "udp": False})
        # 重启 mihomo 带上 per-node listeners
        _stop(proc)
        proc = None
        proc, _ = _start(proxies2, listeners)
        if proc is None:
            print("[!] 带 listeners 的 mihomo 启动失败")
            return []

        print("[*] 真实下载测速（%d 个节点，%d 并发）..." % (len(speed_names), SPEED_WORKERS))
        speed = {}

        def stask(nm):
            return nm, _speed_one(portmap[nm])

        with ThreadPoolExecutor(max_workers=SPEED_WORKERS) as ex:
            futs = [ex.submit(stask, nm) for nm in speed_names]
            done = 0
            for fut in as_completed(futs):
                nm, mb = fut.result()
                done += 1
                if done % 20 == 0:
                    print("    测速 %d/%d" % (done, len(speed_names)))
                if mb is not None and mb > 0:
                    speed[nm] = mb
        print("[*] 测速成功(有下载量): %d / %d" % (len(speed), len(speed_names)))

        out = []
        for nm, mb in speed.items():
            u, h, p = mapping[nm]
            out.append({"uri": u, "host": h, "port": p,
                        "google_ms": gpass[nm], "mbps": round(mb, 3),
                        "mbit": round(mb * 8, 1)})
        return out
    finally:
        if proc is not None:
            _stop(proc)



def main():
    t0 = time.time()
    print("[*] 拉取 %d 个源 ..." % len(SOURCES))
    all_uris, src_stat = [], {}
    for name, url in SOURCES:
        uris, st = fetch_source(url)
        src_stat[name] = {"status": st, "count": len(uris)}
        print("    %-30s %-8s %d" % (name, st, len(uris)))
        all_uris.extend(uris)

    parsed, seen = [], set()
    for u in all_uris:
        hp = host_port(u)
        if not hp or not hp[0] or not (0 < hp[1] < 65536):
            continue
        k = node_key(u, hp)
        if k in seen:
            continue
        seen.add(k)
        parsed.append((u, hp[0], hp[1], k))
    print("[*] 解析去重: %d" % len(parsed))

    print("[*] TCP 粗筛 ...")
    reach = []   # (u, h, p, k, ms)
    with ThreadPoolExecutor(max_workers=TCP_WORKERS) as ex:
        futs = {ex.submit(tcp_latency, h, p): (u, h, p, k) for (u, h, p, k) in parsed}
        for fut in as_completed(futs):
            u, h, p, k = futs[fut]
            try:
                ms = fut.result()
                if ms is not None:
                    reach.append((u, h, p, k, ms))
            except Exception:
                pass
    print("[*] TCP 可达: %d" % len(reach))

    # 按 TCP 延迟从小到大取前 MAX_CANDIDATES 个，控制真实测速耗时
    if len(reach) > MAX_CANDIDATES:
        reach.sort(key=lambda x: x[4])
        reach = reach[:MAX_CANDIDATES]
        print("[*] 候选过多，按延迟取最快前 %d 个进入真实测速" % MAX_CANDIDATES)
    reach = [(u, h, p, k) for (u, h, p, k, _ms) in reach]

    print("[*] mihomo 真实下载测速 ...")
    work_all = real_test(reach)          # 能访问 Google 且测到下载速度的节点
    work_all.sort(key=lambda x: x["mbps"], reverse=True)
    strict = [x for x in work_all if x["mbps"] >= MIN_MBPS]

    # 对外提供：达标(≥MIN_MBPS)的全给；若有可用但都不达标，兜底给最快 SERVE_TOP 个
    if strict:
        served, mode = strict, "speed>=%.2fMBps" % MIN_MBPS
    elif work_all:
        served, mode = work_all[:SERVE_TOP], "fallback_top%d_speed_below_%.2fMBps" % (SERVE_TOP, MIN_MBPS)
    else:
        served, mode = [], "empty"

    def write_sub(lst, path):
        blob = "\n".join(x["uri"] for x in lst) + ("\n" if lst else "")
        b64 = base64.b64encode(blob.encode("utf-8")).decode("ascii")
        with open(path, "w", encoding="utf-8") as f:
            f.write(b64)
        return blob

    if served:
        blob = write_sub(served, OUT_SUB)
        os.makedirs(PUB_DIR, exist_ok=True)
        with open(OUT_PUB, "w", encoding="utf-8") as f:
            f.write(base64.b64encode(blob.encode("utf-8")).decode("ascii"))
        with open(OUT_TXT, "w", encoding="utf-8") as f:
            f.write(blob)
    else:
        print("[!] 本轮无任何可用节点，保留旧订阅不覆盖")

    # 达标档单独存一份（可能为空）
    write_sub(strict, os.path.join(BASE, "sub_2mbps"))

    # 报表：所有测速成功的节点
    if work_all:
        with open(OUT_CSV, "w", encoding="utf-8", newline="") as f:
            w = csv.writer(f)
            w.writerow(["uri", "host", "port", "google_ms", "MBps", "Mbps"])
            for x in work_all:
                w.writerow([x["uri"], x["host"], x["port"], x["google_ms"], x["mbps"], x["mbit"]])

    dist = {}
    for th in (0.5, 1, 2, 3, 5, 8, 10):
        dist["ge_%sMBps" % th] = sum(1 for x in work_all if x["mbps"] >= th)

    meta = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "elapsed_sec": round(time.time() - t0, 1),
        "sources": src_stat, "raw_uris": len(all_uris),
        "parsed_unique": len(parsed), "tcp_reachable": len(reach),
        "verified_working_google": len(work_all),
        "speed_threshold_MBps": MIN_MBPS,
        "speed_pass": len(strict),
        "served_count": len(served), "served_mode": mode,
        "criterion": "real download MB/s via mihomo per-node listener (cloudflare/cachefly/ovh)",
        "speed_distribution": dist,
        "best_MBps": work_all[0]["mbps"] if work_all else None,
        "median_MBps": work_all[len(work_all)//2]["mbps"] if work_all else None,
    }
    with open(OUT_META, "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=2)

    print("[✓] 完成: 原始 %d | 去重 %d | TCP可达 %d | google通 %d | 测速达标(MB/s>=%.2f) %d | 对外提供 %d(%s) | 用时 %.1fs"
          % (len(all_uris), len(parsed), len(reach), len(work_all), MIN_MBPS, len(strict), len(served), mode, meta["elapsed_sec"]))


if __name__ == "__main__":
    main()
