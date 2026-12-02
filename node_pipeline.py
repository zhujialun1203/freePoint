#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
免费节点聚合 / 测速 / 过滤管线
- 拉取多个 GitHub 免费订阅源
- 解析 ss/ssr/vmess/vless/trojan/hysteria2/hy2/tuic 节点
- 对每个节点做 TCP 连接延迟测试（取多次最小值）
- 只保留延迟 <= MAX_MS 的可达节点
- 输出通用 Base64 订阅文件 sub / 明文 nodes.txt / 报表 report.csv / meta.json
用法:
  python node_pipeline.py               # 跑一次
  python node_pipeline.py --loop 21600  # 每 6 小时自动刷新
"""
import os, re, sys, json, time, base64, socket, ssl, csv, argparse
import urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor, as_completed

# Windows 控制台可能是 GBK，强制 UTF-8 输出避免 ✓ 等字符崩溃
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

BASE = os.path.dirname(os.path.abspath(__file__))
# 服务器环境设 NODE_MIRROR=1 可让所有 raw.githubusercontent 直接走 jsDelivr 镜像
PREFER_MIRROR = os.environ.get("NODE_MIRROR", "").strip().lower() in ("1", "true", "yes")
OUT_SUB   = os.path.join(BASE, "sub")
OUT_TXT   = os.path.join(BASE, "nodes.txt")
OUT_CSV   = os.path.join(BASE, "report.csv")
OUT_META  = os.path.join(BASE, "meta.json")
PUB_DIR   = os.path.join(BASE, "pub")            # 仅用于对外提供订阅的目录
OUT_PUB   = os.path.join(PUB_DIR, "sub")         # 对外订阅文件（= sub 的副本）

MAX_MS      = 100          # 延迟阈值，超过即丢弃
CONNECT_TIMEOUT = 3.0      # 单次 TCP 连接超时(秒)
ATTEMPTS    = 2            # 每节点尝试次数，取最小值
WORKERS     = 128          # 并发测速线程
FETCH_TIMEOUT = 20

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) NodePipeline/1.0"

# 候选订阅源（死的会自动跳过）
SOURCES = [
    ("Pawdroid/Free-servers",        "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub"),
    ("Pawdroid-cloudflare",          "https://sub.shadowsharing.com/sub"),
    ("aiboboxx/v2rayfree",           "https://raw.githubusercontent.com/aiboboxx/v2rayfree/main/sub"),
    ("ermaozi/get_subscribe-v2ray",  "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt"),
    ("ripaojiedian/freenode",        "https://raw.githubusercontent.com/ripaojiedian/freenode/main/sub"),
    ("mfuu/v2ray",                   "https://raw.githubusercontent.com/mfuu/v2ray/master/sub"),
    ("peasoft/NoMoreWalls",          "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list.txt"),
    ("freefq/free-v2",               "https://raw.githubusercontent.com/freefq/free/master/v2"),
    ("snakem982/proxypool",          "https://raw.githubusercontent.com/snakem982/proxypool/main/source/v2ray-2.txt"),
    ("Barabama/FreeNodes-merged",    "https://raw.githubusercontent.com/Barabama/FreeNodes/main/nodes/merged.txt"),
    ("zhuhaiuk/free-nodes",          "https://raw.githubusercontent.com/zhuhaiuk/free-nodes/main/nodes.txt"),
    ("xyfqzy/free-nodes",            "https://raw.githubusercontent.com/xyfqzy/free-nodes/main/docs/subscriptions/base64.txt"),
    # --- peasoft/NoMoreWalls 补充明文（raw） ---
    ("peasoft/NoMoreWalls-raw",      "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list_raw.txt"),
    # --- 大型每日聚合池（高频更新，量大） ---
    ("barry-far/V2ray-Config",       "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/All_Configs_Sub.txt"),
    ("mahdibland/V2RayAggregator",   "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt"),
]

# Telegram 免费节点频道（走 t.me/s/ 网页预览抓取；频道失效/改名会自动跳过）
# 名字可自行增删——只要该频道开启了网页预览(t.me/s/<name> 能打开)就能抓。
TG_CHANNELS = [
    "freev2ray6",
    "v2ray_configs_pool",
    "v2rayngvpn",
    "clash_node_share",
    "ShadowrocketShareChannel",
    "freenodeshare",
    "ssr_v2ray",
]
for _ch in TG_CHANNELS:
    SOURCES.append(("tg/@" + _ch, "tg:" + _ch))


SCHEMES = r"(?:ss|ssr|vmess|vless|trojan|hysteria2|hy2|tuic|hysteria)"
URI_RE = re.compile(SCHEMES + r"://[^\s\"'<>`\\]+", re.IGNORECASE)

_ssl_ctx = ssl.create_default_context()
_ssl_ctx.check_hostname = False
_ssl_ctx.verify_mode = ssl.CERT_NONE


def http_get(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT, context=_ssl_ctx) as r:
        raw = r.read()
    return raw


def _mirror(url):
    """raw.githubusercontent.com -> cdn.jsdelivr.net 镜像（国内/被墙服务器用）"""
    m = re.match(r"https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/([^/]+)/(.+)", url)
    if m:
        o, r, b, p = m.groups()
        return "https://cdn.jsdelivr.net/gh/%s/%s@%s/%s" % (o, r, b, p)
    return None


def _extract_uris(txt):
    """从任意文本提取节点 URI（含整段 base64 订阅解码），去重返回。"""
    uris = URI_RE.findall(txt)
    if len(uris) < 3:
        compact = re.sub(r"\s+", "", txt)
        try:
            dec = base64.b64decode(compact + "=" * (-len(compact) % 4)).decode("utf-8", "ignore")
            uris += URI_RE.findall(dec)
        except Exception:
            pass
    seen, out = set(), []
    for u in uris:
        if u not in seen:
            seen.add(u); out.append(u)
    return out


_SUB_LINK_RE = re.compile(r'https?://[^\s"\'<>()]+', re.IGNORECASE)
_SUB_HINT = ("sub", "clash", "token=", "v2ray", "vless", "trojan", ".txt",
             ".yaml", ".yml", "subscribe", "nodes", "proxies")


def fetch_telegram(channel, follow_links=10):
    """抓取 Telegram 频道网页预览 (https://t.me/s/<channel>) 并提取节点。
    - 先取消息正文里的直连节点 URI；
    - 再跟进正文里的“订阅链接”(含 sub/clash/token/v2ray 等关键字) 抓取并二次提取，
      以覆盖只发订阅链接、不发原始节点的频道。"""
    url = "https://t.me/s/%s" % channel
    raw = None
    lasterr = "ERR:Unknown"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT) as r:
            raw = r.read()
    except Exception as e:
        return [], "ERR:%s" % type(e).__name__
    txt = raw.decode("utf-8", "ignore")
    blocks = re.findall(r'class="tgme_widget_message_text[^"]*"[^>]*>(.*?)</div>', txt, re.S)
    joined = "\n".join(
        re.sub(r"<[^>]+>", " ",
               b.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"'))
        for b in blocks) if blocks else txt
    uris = _extract_uris(joined)

    # 跟进消息里的订阅链接（跳过 t.me 站内链接）
    cand = []
    for link in _SUB_LINK_RE.findall(joined):
        low = link.lower()
        if "t.me/" in low:
            continue
        if any(h in low for h in _SUB_HINT):
            cand.append(link)
    # 去重、限量
    seenl, links = set(), []
    for l in cand:
        if l not in seenl:
            seenl.add(l); links.append(l)
    for l in links[:follow_links]:
        try:
            req = urllib.request.Request(l, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT) as r:
                body = r.read().decode("utf-8", "ignore")
            uris += _extract_uris(body)
        except Exception:
            continue

    seen, out = set(), []
    for u in uris:
        if u not in seen:
            seen.add(u); out.append(u)
    return out, "OK"


def fetch_source(url):
    """返回该源里提取到的原始 uri 列表"""
    if url.startswith("tg:"):
        return fetch_telegram(url[3:])
    mirror = _mirror(url)
    if PREFER_MIRROR and mirror:
        candidates = [mirror, url]
    elif mirror:
        candidates = [url, mirror]
    else:
        candidates = [url]
    raw = None
    lasterr = "ERR:Unknown"
    for cand in candidates:
        try:
            raw = http_get(cand)
            break
        except Exception as e:
            lasterr = "ERR:%s" % type(e).__name__
            raw = None
    if raw is None:
        return [], lasterr
    txt = raw.decode("utf-8", "ignore")
    # 先直接找 http 里的 uri
    uris = URI_RE.findall(txt)
    # 若几乎没抓到，可能是整段 base64，尝试解码
    if len(uris) < 3:
        compact = re.sub(r"\s+", "", txt)
        try:
            dec = base64.b64decode(compact + "=" * (-len(compact) % 4)).decode("utf-8", "ignore")
            uris += URI_RE.findall(dec)
        except Exception:
            pass
    # 去重
    seen, out = set(), []
    for u in uris:
        if u not in seen:
            seen.add(u); out.append(u)
    return out, "OK"


def _b64d(s, urlsafe=False):
    s = s.strip()
    s += "=" * (-len(s) % 4)
    try:
        if urlsafe:
            return base64.urlsafe_b64decode(s).decode("utf-8", "ignore")
        return base64.b64decode(s).decode("utf-8", "ignore")
    except Exception:
        try:
            return base64.urlsafe_b64decode(s).decode("utf-8", "ignore")
        except Exception:
            return ""


def host_port(uri):
    """从节点 uri 解析 (host, port)，失败返回 None"""
    try:
        low = uri.lower()
        if low.startswith("vmess://"):
            body = uri[8:]
            js = _b64d(body)
            if js.strip().startswith("{"):
                d = json.loads(js)
                host = str(d.get("add") or "").strip()
                port = int(str(d.get("port") or "0").strip() or 0)
                if host and port:
                    return host, port
            # 旧格式 auto:uuid@host:port
            m = re.search(r"@([^:@/]+):(\d+)", body)
            if m:
                return m.group(1), int(m.group(2))
            return None
        if low.startswith("ssr://"):
            dec = _b64d(uri[6:], urlsafe=True)
            head = dec.split("/", 1)[0]
            parts = head.split(":")
            if len(parts) >= 2:
                return parts[0], int(parts[1])
            return None
        if low.startswith("ss://"):
            body = uri[5:]
            body = body.split("#", 1)[0]
            if "@" in body:
                # 优先 SIP002: userinfo@host:port  或  base64(userinfo)@host:port
                hostpart = body.rsplit("@", 1)[1]
                hostpart = hostpart.split("/", 1)[0]
                if ":" in hostpart:
                    h, p = hostpart.rsplit(":", 1)
                    return h.strip("[]"), int(re.sub(r"\D", "", p) or 0)
            else:
                dec = _b64d(body.split("/", 1)[0])
                m = re.search(r"@([^:@/]+):(\d+)", dec)
                if m:
                    return m.group(1), int(m.group(2))
            return None
        # vless / trojan / hysteria2 / hy2 / tuic / hysteria
        from urllib.parse import urlparse
        p = urlparse(uri)
        host = p.hostname
        port = p.port
        if not port:
            # 有些格式 port 在 path/param 里，兜底再找
            m = re.search(r":(\d{2,5})", uri)
            if m:
                port = int(m.group(1))
        if host and port:
            return host, port
    except Exception:
        return None
    return None


def tcp_latency(host, port):
    best = None
    for _ in range(ATTEMPTS):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(CONNECT_TIMEOUT)
        t0 = time.perf_counter()
        try:
            s.connect((host, port))
            ms = (time.perf_counter() - t0) * 1000.0
            if best is None or ms < best:
                best = ms
        except Exception:
            pass
        finally:
            try: s.close()
            except Exception: pass
    return best


def node_key(uri, hp):
    """粗粒度去重键：协议+host+port+身份"""
    low = uri.lower()
    scheme = low.split("://", 1)[0]
    ident = ""
    m = re.search(r"@([^@/]+)", uri)
    if m:
        ident = m.group(1)[:24]
    return "%s|%s|%s|%s" % (scheme, hp[0], hp[1], ident)


def run_once():
    t_start = time.time()
    print("[*] 拉取 %d 个订阅源 ..." % len(SOURCES))
    all_uris = []
    src_stat = {}
    for name, url in SOURCES:
        uris, st = fetch_source(url)
        src_stat[name] = {"status": st, "count": len(uris)}
        print("    %-32s %-6s %d" % (name, st, len(uris)))
        all_uris.extend(uris)

    # 解析 + 去重
    parsed = []      # (uri, host, port, key)
    seen = set()
    for u in all_uris:
        hp = host_port(u)
        if not hp or not hp[0] or not (0 < hp[1] < 65536):
            continue
        k = node_key(u, hp)
        if k in seen:
            continue
        seen.add(k)
        parsed.append((u, hp[0], hp[1], k))
    print("[*] 可解析去重后节点: %d" % len(parsed))

    # 并发测速
    print("[*] TCP 测速中 (workers=%d, timeout=%.1fs) ..." % (WORKERS, CONNECT_TIMEOUT))
    results = []  # (uri, host, port, latency)
    done = 0
    with ThreadPoolExecutor(max_workers=WORKERS) as ex:
        futs = {ex.submit(tcp_latency, h, p): (u, h, p) for (u, h, p, k) in parsed}
        for fut in as_completed(futs):
            u, h, p = futs[fut]
            try:
                ms = fut.result()
            except Exception:
                ms = None
            done += 1
            if done % 100 == 0:
                print("    ... 已测 %d/%d" % (done, len(parsed)))
            if ms is not None:
                results.append((u, h, p, ms))

    reachable = len(results)
    results.sort(key=lambda x: x[3])
    kept = [r for r in results if r[3] <= MAX_MS]

    # 输出
    if kept:
        sub_uris = [r[0] for r in kept]
        sub_blob = "\n".join(sub_uris) + ("\n" if sub_uris else "")
        sub_b64 = base64.b64encode(sub_blob.encode("utf-8")).decode("ascii")
        with open(OUT_SUB, "w", encoding="utf-8") as f:
            f.write(sub_b64)
        os.makedirs(PUB_DIR, exist_ok=True)
        with open(OUT_PUB, "w", encoding="utf-8") as f:
            f.write(sub_b64)
        with open(OUT_TXT, "w", encoding="utf-8") as f:
            f.write(sub_blob)
        with open(OUT_CSV, "w", encoding="utf-8", newline="") as f:
            w = csv.writer(f)
            w.writerow(["uri", "host", "port", "latency_ms"])
            for u, h, p, ms in results:
                w.writerow([u, h, p, round(ms, 1)])
    else:
        print("[!] 本轮无可用节点，保留上一次订阅文件不覆盖")

    meta = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "elapsed_sec": round(time.time() - t_start, 1),
        "sources": src_stat,
        "raw_uris": len(all_uris),
        "parsed_unique": len(parsed),
        "reachable": reachable,
        "kept_under_%dms" % MAX_MS: len(kept),
        "min_ms": round(results[0][3], 1) if results else None,
        "max_kept_ms": round(kept[-1][3], 1) if kept else None,
        "median_kept_ms": round(kept[len(kept)//2][3], 1) if kept else None,
    }
    with open(OUT_META, "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=2)

    print("[✓] 完成: 原始 %d | 去重 %d | 可达 %d | <=%dms 保留 %d | 用时 %.1fs"
          % (len(all_uris), len(parsed), reachable, MAX_MS, len(kept), meta["elapsed_sec"]))
    print("    订阅文件: %s" % OUT_SUB)
    return meta


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--loop", type=int, default=0, help="循环间隔秒数(0=只跑一次)")
    args = ap.parse_args()
    if args.loop and args.loop > 0:
        while True:
            try:
                run_once()
            except Exception as e:
                print("[!] 本轮异常: %r" % e)
            print("[*] 休眠 %d 秒后下一轮 ..." % args.loop)
            sys.stdout.flush()
            time.sleep(args.loop)
    else:
        run_once()


if __name__ == "__main__":
    main()
