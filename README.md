# 免费节点 · GitHub Actions 每 2 小时真实测速

在 **GitHub Actions 的海外 runner** 上定时（每 2 小时）聚合一批免费节点 → 真实下载测速 → 只保留 ≥ 2 MB/s 的节点 → 自动提交到 `docs/`。**无需你本机开机，也无需服务器**，直接用一个订阅链接订阅即可。

> **本仓库地址**：https://github.com/zhujialun1203/freePoint
> **订阅（已可用）**：`https://cdn.jsdelivr.net/gh/zhujialun1203/freePoint@main/docs/sub`
> ⚠️ 首次启用只需一步：把仓库里的 `workflow-speedtest.yml` 复制成 `.github/workflows/speedtest.yml`（网页：Add file → Create new file，文件名填 `.github/workflows/speedtest.yml`，内容粘贴自 `workflow-speedtest.yml`）。提交后 Actions 即按每 2 小时自动运行。

## 目录结构
```
.
├─ .github/workflows/speedtest.yml   # 定时工作流（每2小时）
├─ node_pipeline.py                  # 聚合/抓取/解析（含 Telegram 频道采集）
├─ proxy_test.py                     # mihomo 真实下载测速 + 生成订阅
├─ requirements.txt                  # 无第三方依赖（留空）
├─ .gitignore
└─ docs/                             # 对外订阅（工作流自动更新并提交）
   ├─ sub            # ★ Base64 通用订阅（主用）
   ├─ sub_2mbps      # 仅 ≥ 2MB/s 档（可能为空）
   ├─ nodes.txt      # 明文节点
   ├─ report.csv     # 测速明细 uri,host,port,google_ms,MBps,Mbps
   ├─ meta.json      # 统计
   └─ updated_at.txt # 最后更新时间(UTC)
```

## 一键上线（3 步）
1. 在 GitHub 新建一个 **Public** 仓库（公开仓库 Actions 免费无限，且 raw 可直接访问）。
2. 把本目录全部内容推到仓库 `main` 分支：
   ```bash
   git init -b main
   git add .
   git commit -m "init free-node speedtest"
   git remote add origin https://github.com/<你的用户名>/<仓库名>.git
   git push -u origin main
   ```
   （或用 GitHub CLI：`gh repo create <仓库名> --public --source=. --push`）
3. 打开仓库 **Actions** 页 → 选 `FreeNodeSpeedTest` → 点 **Run workflow** 先手动跑一次。
   约 5–12 分钟后 `docs/sub` 就会生成；之后每 2 小时自动更新。

## 你的订阅地址（把 `<USER>/<REPO>` 换成你的）
- 国内推荐（jsDelivr 加速）：
  `https://cdn.jsdelivr.net/gh/zhujialun1203/freePoint@main/docs/sub`
- GitHub 直连（raw）：
  `https://raw.githubusercontent.com/zhujialun1203/freePoint/main/docs/sub`
- ghproxy 镜像：
  `https://ghproxy.net/https://raw.githubusercontent.com/zhujialun1203/freePoint/main/docs/sub`
- 仅 ≥2MB/s 档：把结尾 `docs/sub` 换成 `docs/sub_2mbps`。

> Clash/Verge/v2rayN/Shadowrocket 直接粘贴 jsDelivr 那个链接即可（通用 Base64）。

## 调参（改 `.github/workflows/speedtest.yml` 的 env）
| 变量 | 默认 | 说明 |
|---|---|---|
| `MIN_MBPS` | `2` | 保留阈值。`2` = 2 MB/s ≈ 16 Mbps；**若“2M”指 2 Mbps，改成 `0.25`** |
| `SPEED_SECONDS` | `8` | 单节点最长测速时长 |
| `SPEED_WORKERS` | `24` | 并发测速数 |
| `TEST_TIMEOUT_MS` | `8000` | 单次拨测（判活）超时 |
| `MAX_CANDIDATES` | `900` | TCP 可达后按延迟取最快前 N 个进入真实测速（防止超大池跑超时） |

想同时产出多条分档订阅（精品/流畅/可用），把阈值跑两三次不同 `MIN_MBPS` 即可；或告诉我，我改成一次输出三档。

## 数据源
- **GitHub 每日聚合池（可靠主力）**：Pawdroid、aiboboxx、ermaozi、ripaojiedian、mfuu、peasoft/NoMoreWalls、freefq、snakem982/proxypool（多分片）、Barabama、zhuhaiuk、xyfqzy 等。
- **Telegram 免费节点频道（补充，best-effort）**：`node_pipeline.py` 里的 `TG_CHANNELS` 列表，通过 `t.me/s/<频道>` 网页预览抓取正文节点，并会**跟进消息里的订阅链接**二次抓取。频道失效/改名/未开预览会自动跳过；可自行增删。
  - 说明：不少 TG 频道只发图片或仓库链接，抓到的量有限，属于锦上添花；主力仍是上面的 GitHub 池。

## 注意
- 免费节点速度/存活波动大，每轮命中数量会变（几到几十个不等），属正常。
- GitHub 的 `schedule` 在高峰期可能延迟几到几十分钟；`workflow_dispatch` 可随时手动补跑。
- **仓库连续 60 天无提交，GitHub 会自动停用定时任务**。本工作流每轮都会提交 `docs/`（内容有更新时），通常自然保活；若长期无更新可用仓库 Settings → Actions 里手动 Enable，或加一个 keepalive 提交。
- 订阅文件是通用 Base64；客户端建议用 `url-test`/`fallback` 策略组自动选最快节点。
