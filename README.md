# gmgn-social-monitor

将 GMGN 的多平台社交监控流与个人关注管理能力，封装为一个仅监听本机回环地址的实时事件总线（SSE / WebSocket / HTTP）与命令行工具。

## 核心特性

- **多平台实时推送**：直连 GMGN WebSocket，默认订阅个人关注基础动态与代币提及流，可选追加全站公共流与实时 AI 翻译流；统一输出结构化 JSON，并通过 **SSE**、**WebSocket** 和 **HTTP 近期回放**向本机多个下游同时扇出。
- **实时 AI 翻译关联**：开启翻译频道后，原帖零延迟先推，异步到达的译文自动按 `internal_id` 关联原事件并回填平台、作者、原帖链接与原序号，同时过滤未命中的全站噪声，下游按 `handles` / `platforms` 过滤时可同步收到原文与译文。
- **关注列表与备注管理**：同时提供 HTTP API 与独立 CLI（`gmgn-following`），支持多平台账号搜索、单个/批量关注与取关、备注增删改、配额查询以及可移植 JSON 备份与差异恢复。
- **服务端自主 DPoP 认证与无损续期**：在服务端生成并持有 ECDSA P-256 密钥对，通过 Telegram 一次性登录链接签发 Hufu OAuth + DPoP 凭据；令牌到期前自动续期，并用双连接重叠切换实现零断档上线与热更新。
- **严格安全边界**：仅绑定 `127.0.0.1`（校验 `Host` 并拒绝跨站浏览器请求），全部输出自动脱敏；**不发帖、不交易、不涉及钱包资产操作**。

## 工作原理

```text
GMGN 上游（X / Truth Social / 币安广场 / 交易所公告 / Instagram）
  ├── 认证中心: Hufu OAuth + DPoP（服务端自持 P-256 私钥，自动续期）
  ├── 推送网关: wss://ws.gmgn.ai/v2/ws（多频道复用 + 应用层 ACK/心跳）
  └── 业务接口: 关注列表 / 备注 / 账号搜索 / 配额
                          │
                          ▼
             gmgn-social-monitor（仅监听 127.0.0.1）
  ├── 连接管理: 双连接重叠热切换 + 文件锁互斥 + 自动脱敏
  ├── 事件处理: 5 平台规范化 + SHA-256 去重 + 2,000 条压缩缓冲 + 翻译关联
  └── 对外接口: SSE (/events) · WebSocket (/ws) · HTTP API · 独立 CLI
                          │
                          ▼
               本机下游机器人 / 告警服务 / 脚本
```

---

## 快速开始

### 环境要求

- Python `>= 3.11`
- 一个已绑定 Telegram 的 GMGN 账号（若尚未绑定，需先在 GMGN 账号中完成绑定）

### 1. 安装

推荐使用 `uv`：

```sh
uv venv --python 3.12
uv pip install --python .venv/bin/python -e '.[dev]'
```

或使用标准 `venv` 与 `pip`：

```sh
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
```

安装完成后，`.venv/bin/` 会提供 `gmgn-bus`、`gmgn-credentials`、`gmgn-following` 与 `gmgn-listener` 四个入口命令（亦可使用 `.venv/bin/python -m gmgn_social_monitor.bus` 等模块方式运行）。

### 2. 登录并签发凭据

无需抓取浏览器 Cookie 或手动复制令牌，按以下步骤即可在服务端签发带自动续期能力的凭据文件（`0600` 权限）：

1. 打开 [GMGN 官网](https://gmgn.ai)，选择 **使用 Telegram 登录**（若尚未绑定 Telegram，请先提前绑定）。
2. 网页会弹出一个用于调起 Telegram 客户端的新标签页，确认跳转后会自动访问 GMGN 的 Telegram 机器人。
3. 机器人会回复一条带有**登录网址按钮**的消息，**右键点击该按钮复制链接**（形如 `https://gmgn.ai/tglogin?user_id=...&code=...`）。该链接为一次性使用，**不要直接点击打开**。
4. 在项目目录执行：

   ```sh
   .venv/bin/gmgn-credentials
   ```

   粘贴刚复制的链接并回车。如果账号开启了 Google 2FA 或邮箱验证码，按提示继续输入即可（输错支持在当前会话直接重输）。

凭据管理辅助命令：

```sh
.venv/bin/gmgn-credentials --status       # 查看认证模式、文件权限、令牌剩余有效期与持锁状态
.venv/bin/gmgn-credentials --refresh      # 服务未运行时，手动测试并写回一次令牌续期
.venv/bin/gmgn-credentials --import-json  # 从标准输入导入凭据 JSON
```

### 3. 启动事件总线并验证

```sh
# 仅订阅个人关注动态与代币流
GMGN_CREDENTIALS_FILE=data/gmgn-credentials.json .venv/bin/gmgn-bus

# 如需同时启用实时中文 AI 翻译
GMGN_CREDENTIALS_FILE=data/gmgn-credentials.json \
GMGN_PUBLIC_CHANNELS=twitter_monitor_translation \
GMGN_TRANSLATION_LANG=zh-CN \
.venv/bin/gmgn-bus
```

另开终端检查健康状态：

```sh
curl -fsS http://127.0.0.1:3785/api/health
```

返回 `"status": "ok"`、`"auth_mode": "dpop"` 且 `"credentials_error": null` 即表示已正常上线。总线也支持在尚无凭据时先行启动（此时 `status` 为 `awaiting_credentials`），后续运行 `gmgn-credentials` 写入凭据后会自动接管并建立连接。

---

## 支持的平台与订阅频道

### 社交平台

事件过滤参数 `platforms`、关注管理 HTTP API 与 `gmgn-following` 的 `--platform` 均同时接受数字编号与名称别名：

| 编号 | 规范名称（`platform_name`） | 可用别名 | 生成的原文链接（`tweet_url`） |
| --- | --- | --- | --- |
| `0` | `twitter` | `x` | `https://x.com/<handle>/status/<id>` |
| `1` | `truth_social` | `truthsocial`、`truth` | `https://truthsocial.com/@<handle>/posts/<id>` |
| `2` | `binance_square` | `binancesquare`、`binance`、`square` | `https://www.binance.com/en-US/square/post/<id>` |
| `3` | `exchange_listing` | `exchangelisting`、`listing` | 沿用上游公告链接（`user.url` / `tweet_url`） |
| `4` | `instagram` | `ig`、`ins` | Stories：`.../stories/<handle>/<id>`；Posts：`.../p/<id>` |

### WebSocket 频道

| 分类 | 频道名 | 说明 |
| --- | --- | --- |
| 默认个人频道 | `twitter_user_monitor_basic` | 个人关注列表内全部 5 个平台的发帖、回复、转推、引用、删帖、关注变动与资料变更。 |
| 默认个人频道 | `twitter_user_monitor_token` | 个人关注账号提及的链上代币与合约地址（CA），附带链、价格与市值快照。 |
| 可选公共频道 | `twitter_monitor_basic` | 全站多平台基础动态流。 |
| 可选公共频道 | `twitter_monitor_token` | 全站代币与 CA 提及流。 |
| 可选公共频道 | `twitter_monitor_express` | 全站快讯流。 |
| 可选公共频道 | `twitter_monitor_translation` | 全站异步 AI 翻译流，目标语言由 `GMGN_TRANSLATION_LANG` 指定（默认 `zh-CN`）。 |

可选公共频道通过 `GMGN_PUBLIC_CHANNELS` 以逗号分隔开启。

### 实时 AI 翻译与关联机制

上游的 AI 翻译通过独立的 `twitter_monitor_translation` 频道异步推送。为保证原帖零延迟，总线保持**原文帧与翻译帧解耦发送**：

1. **原帖先到先推**：外文帖子到达后立即推送原事件（无额外等待延迟）。
2. **译文异步关联**：约 0.5–3 秒后译文帧到达时，总线按共享的 `internal_id` 自动匹配近期已收到的源事件（支持 30 秒乱序缓冲），将原事件的 `platform`、`platform_name`、`author_handle`、`author`、`tweet_id`、`tweet_url` 以及 `source_channel`、`source_action`、`source_seq` 回填到翻译事件中。
3. **默认过滤全站噪声**：在默认的 `GMGN_TRANSLATION_SCOPE=matched` 模式下，未命中总线已收事件的无关全站译文会被直接丢弃，不占用缓冲空间；下游使用 `handles`、`platforms`、`complete=1` 过滤订阅时，会自动同时收到原帖与对应的翻译帧，便于自行编辑消息或合并展示。

---

## HTTP API 参考

服务默认监听 `http://127.0.0.1:3785`（可通过 `GMGN_BUS_PORT` 修改），仅接受本机 `Host` 并拒绝跨站浏览器请求。

### 实时事件流与健康检查

| 方法与路径 | 说明 |
| --- | --- |
| `GET /events` | SSE 实时流，每条事件的 `id` 为单调递增 `seq`；每 15 秒发送注释心跳，支持标准 `Last-Event-ID` 断线续传。 |
| `GET /ws` | WebSocket 实时流，每条文本帧为单个 JSON 事件，带协议级心跳。 |
| `GET /api/recent` | 近期事件查询，返回 `{"events":[...],"oldest_seq":...,"latest_seq":...}`；默认 `limit=50`（上限 `500`），按 `seq` 升序。 |
| `GET /api/health` | 健康与观测状态：包含 `status`（`ok` / `degraded` / `reauth_required` / `awaiting_credentials`）、`credentials_error`、`reauth_required`、`auth_mode`、连接/续期统计、各频道计数（`channel_counts`）、缓冲边界、`replay_gaps`、`dropped_events`、最近事件/续期/错误时间、翻译命中/丢弃计数、内存占用（`rss_mib`）、上游线程活性（`upstream_alive_age_sec`）以及令牌剩余有效期与临期预警（`refresh_token_expiring_soon`）。 |

### 查询过滤与断线回放

以下查询参数通用于 `/events`、`/ws` 与 `/api/recent`：

- `handles`：逗号分隔的作者账号名，忽略大小写与前导 `@`。
- `types`：逗号分隔的细粒度 `action`（如 `tweet`、`reply`、`repost`、`quote`、`follow`、`unfollow`、`delete_post`、`banner`、`description`、`token`、`translation`；`retweet` 等价于 `repost`）。
- `channels`：逗号分隔的上游频道名。
- `platforms`：逗号分隔的平台编号或别名（如 `twitter,binance_square,ig`）。
- `complete=1`：仅保留上游标记为完整版的推送（`complete: true`），过滤前置快速预览帧。
- `after_seq`：游标回放起点。内存环形缓冲保留最近 **2,000** 条事件（可选通过 `GMGN_STATE_FILE` 在优雅退出时原子落盘，重启自动恢复）：
  - 省略时从当前时刻开始接收实时推送；
  - `after_seq=0` 回放当前缓冲内全部事件；
  - `after_seq=<last_seq>` 先回放后续事件再无缝切入实时流；
  - 若游标已落后于缓冲窗口，`/events` / `/ws` / `/api/recent` 在建连时返回 HTTP `409`（附 `oldest_seq` / `latest_seq`）；流式消费过慢跌出缓冲时，SSE 发送 `event: replay_gap`，WebSocket 以 `1013` 关闭。

### 关注列表与备注管理

| 方法与路径 | 说明 |
| --- | --- |
| `GET /api/following` | 获取个人关注列表 `{"users":[...],"count":N}`（60 秒缓存）；`?refresh=1` 强制刷新，`?details=1` 合并昵称、标签与备注。 |
| `POST /api/following` | 新增关注：单个传 `{"handle":"alice","platform":"twitter","chain":"sol","remark":"可选"}`，批量传 `{"handles":["alice","bob"]}`。 |
| `DELETE /api/following/{handle}` | 取消关注（可选 `?platform=twitter&chain=sol&twitter_user_id=...`）。 |
| `GET /api/following/search` | 搜索多平台账号（`?handle=<关键词>&exact=0\|1&limit=20`）。 |
| `GET /api/following/remarks` | 获取全部备注 `{"remarks":[...],"count":N}`。 |
| `PUT /api/following/{handle}/remark` | 设置备注 `{"remark":"...","color":"#F8B951","platform":"twitter"}`；`remark` 为空字符串时删除备注。 |
| `DELETE /api/following/{handle}/remark` | 删除指定账号备注（可选 `?platform=twitter`）。 |
| `GET /api/following/quota` | 查询监控配额 `{"limit":...,"usage":...}`（可选 `?chain=sol`）。 |
| `GET /api/following/export` | 导出全部关注账号与备注为可移植 JSON 备份。 |
| `POST /api/following/restore` | 提交备份 JSON 执行差异恢复（可选 `?dry_run=1&chain=sol`）。 |

写操作成功后会自动失效关注列表缓存；上游业务错误映射为对应 HTTP 状态码（如 `409 already_followed`、`404 invalid_handle`、`403 vip_level_required`、`429 quota_exceeded`）。

### 规范化事件格式

每条事件统一包含以下结构（另附脱敏后的上游原始负载 `raw`）：

```json
{
  "seq": 1797821334609006,
  "event_id": "sha256...",
  "channel": "twitter_user_monitor_basic",
  "platform": 0,
  "platform_name": "twitter",
  "event_type": "quote",
  "action": "quote",
  "complete": true,
  "lang": "zh-CN",
  "internal_id": "f57396bf-...",
  "tweet_id": "2134843554405167145",
  "tweet_url": "https://x.com/alice/status/2134843554405167145",
  "author_handle": "alice",
  "author": {
    "handle": "Alice",
    "name": "Alice",
    "user_id": "1001",
    "verified_type": "blue",
    "followers": 1722,
    "tags": ["kol"]
  },
  "text": "...",
  "content": {"text": "...", "media": []},
  "article": null,
  "reference": {"tweet_id": "...", "type": "quoted", "text": "..."},
  "quoted_reference": null,
  "target_user": null,
  "tokens": [],
  "cas": [],
  "timestamp": 1797821341,
  "created_at": "2026-12-21T02:49:01.502Z",
  "received_at": "2026-12-21T02:49:01.810Z"
}
```

补充说明：

- **X 长文（Articles）**：自动提取到 `article`（`title`、`thumbnail`、`text`），原正文为空时自动回填 `text`。
- **嵌套引用**：转发引用推文时，一级引用置于 `reference`，二级引用置于 `quoted_reference`。
- **预览与完整双阶段**：上游对同一条动态可能先推快速预览（`complete: false`）再补推完整版（`complete: true`）。总线按内容哈希去重，完整版仍会照常送达；不需要预览帧的消费者在订阅时加上 `complete=1` 即可。
- **翻译事件**：`event_type` 与 `action` 均为 `"translation"`，译文位于 `translation` 与 `text` 字段，并附关联字段 `internal_id`、`source_channel`、`source_action`、`source_seq`。

---

## 使用示例

### 使用 `curl` 消费 SSE 与管理关注

```sh
# 仅订阅指定账号的完整版发帖与回复
curl -N -G 'http://127.0.0.1:3785/events' \
  --data-urlencode 'handles=alice,bob' \
  --data-urlencode 'types=tweet,reply' \
  --data-urlencode 'complete=1'

# 查询带详情的关注列表
curl -fsS 'http://127.0.0.1:3785/api/following?details=1'

# 添加关注、设置备注与取消关注
curl -fsS -X POST http://127.0.0.1:3785/api/following \
  -H 'Content-Type: application/json' \
  -d '{"handle":"alice","platform":"twitter","remark":"观察中"}'

curl -fsS -X PUT http://127.0.0.1:3785/api/following/alice/remark \
  -H 'Content-Type: application/json' \
  -d '{"remark":"核心观察","color":"#F8B951"}'

curl -fsS -X DELETE 'http://127.0.0.1:3785/api/following/alice?platform=twitter'
```

### 使用 Python 消费 WebSocket

```python
import json
from urllib.parse import urlencode
from websockets.sync.client import connect

query = urlencode({"types": "tweet,reply,translation", "complete": "1"})  # 断线重连时追加 after_seq
with connect(f"ws://127.0.0.1:3785/ws?{query}", proxy=None) as ws:
    for message in ws:
        event = json.loads(message)
        print(event["seq"], event["platform_name"], event["author_handle"], event["action"], event["text"])
```

### 使用独立 CLI 管理关注列表

`gmgn-following` 只读取凭据文件而不争抢 `<文件>.lock`，总线运行期间可随时并发调用：

```sh
.venv/bin/gmgn-following list --details
.venv/bin/gmgn-following search elonmusk --exact
.venv/bin/gmgn-following add alice --platform twitter --remark "观察中"
.venv/bin/gmgn-following remark alice "核心观察" --color "#F8B951"
.venv/bin/gmgn-following remark alice --delete
.venv/bin/gmgn-following remove alice --platform twitter
.venv/bin/gmgn-following quota
.venv/bin/gmgn-following export -o following-backup.json
.venv/bin/gmgn-following restore following-backup.json --dry-run
.venv/bin/gmgn-following restore following-backup.json
```

---

## 配置与认证机制

### 环境变量

完整模板见 [.env.example](.env.example)：

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `GMGN_CREDENTIALS_FILE` | `data/gmgn-credentials.json` | `0600` 权限的凭据 JSON 文件路径。 |
| `GMGN_BUS_PORT` | `3785` | 事件总线本机监听端口（固定绑定 `127.0.0.1`）。 |
| `GMGN_PUBLIC_CHANNELS` | 空 | 额外订阅的公共频道，逗号分隔（如 `twitter_monitor_translation`）。 |
| `GMGN_TRANSLATION_LANG` | `zh-CN` | 订阅 `twitter_monitor_translation` 时的目标语言代码。 |
| `GMGN_TRANSLATION_SCOPE` | `matched` | 翻译流关联范围：`matched`（仅保留并丰富总线已收事件的译文）、`personal`（仅限个人频道事件的译文）、`all`（关联已知事件并放行全部全站译文）。 |
| `GMGN_STATE_FILE` | 空 | 可选的回放缓冲快照路径；配置后在优雅退出时以 `0600` 原子保存最近 2,000 条压缩记录与 `seq`，启动时自动恢复以支持跨重启无缝续传。 |
| `GMGN_MAX_SUBSCRIBERS` | `64` | 允许同时在线的 SSE / WebSocket 订阅者上限，超限时返回 HTTP `503`。 |
| `GMGN_SUMMARY_INTERVAL` | `300` | 周期性结构化健康摘要日志的输出间隔（秒）；设为 `0` 关闭。 |
| `GMGN_IMPERSONATE` | `safari17_0` | 上游 TLS 指纹模拟配置覆盖项。 |
| `GMGN_CLIENT_ID` | 内置默认值 | 上游 `client_id` 覆盖项（未在凭据文件中指定时生效）。 |

### 凭据存储、续期与零断档切换

- **凭据文件**：必须为 `0600` 权限的 JSON，保存 `access_token`、`refresh_token`、`device_id`、`fp_did`，以及 DPoP 所需的 `client_id` 和服务端自持的 ECDSA P-256 私钥（`dpop_jwk`）。
- **自动续期、失效熔断与锁互斥**：总线在令牌到期前 300 秒自动在后台发起续期（遇时钟偏移自动校准、收到 401 鉴权失败时自动触发受限频提前续期）并原子写回凭据文件。遇到 `refresh_token` 过期或永久失效错误时，总线自动熔断并停止轮询 OAuth 接口，健康状态切换为 `reauth_required`，静默等待新的凭据导入。运行期间独占 `<文件>.lock`，防止共享同一凭据文件的多个监听进程并发轮换令牌。
- **双连接重叠热切换与看门狗**：续期成功或在总线运行期间重新执行 `gmgn-credentials`（新凭据会暂存为 `<文件>.incoming` 并由持锁进程接管）时，总线会先用新凭据并行建立新连接并确认全部订阅 ACK，再平稳排空并关闭旧连接，避免推送空窗。重连退避带随机抖动并在连接稳定存活后归零；配合 `systemd` 的 `Type=notify` 与 `WatchdogSec`，在事件循环或上游线程卡死时可自动触发服务重启。

---

## 开发、测试与部署

### 测试

```sh
# 默认离线单测（含 5 平台黄金样本回归、CLI 管道测试与仓库卫生检查）
.venv/bin/python -m pytest -q

# 可选：只读线上契约与 Schema 漂移探针（不修改账号任何数据）
.venv/bin/python -m pytest -m live -v
```

### 常驻部署

仓库提供通用 `systemd` 服务单元模板：[deploy/gmgn-social-monitor.service.example](deploy/gmgn-social-monitor.service.example)。

#### AI Agent 自动化部署指引

若由 AI Coding Agent 协助完成部署，建议遵循以下流程与安全约定：

1. 创建虚拟环境、安装依赖并跑通 `.venv/bin/python -m pytest -q`。
2. 配置常驻服务运行 `.venv/bin/gmgn-bus`（或 `.venv/bin/python -u -m gmgn_social_monitor.bus`），通过绝对路径设置 `GMGN_CREDENTIALS_FILE`；尚无凭据也可先启动，此时 `/api/health` 返回 `awaiting_credentials`。
3. 一次性 Telegram 登录链接与 2FA 验证码属于敏感凭据，应请用户在服务器终端亲自运行 `gmgn-credentials` 完成签发，避免明文经过对话记录；严禁将其写入命令行参数、仓库文件或日志。
4. 以 `curl -fsS http://127.0.0.1:3785/api/health` 返回 `"status": "ok"` 且 `"credentials_error": null` 作为验收标准。

---

## 安全与免责声明

- 本项目仅监听 `127.0.0.1`，用于订阅个人社交监控流与管理个人关注列表，**不包含任何发帖、评论、交易或资金操作能力**。
- 请妥善保管 `GMGN_CREDENTIALS_FILE` 指向的凭据文件（内置私钥与刷新令牌），切勿提交到版本库或分享给他人。
- 本项目为独立开源工具，与 GMGN 官方无隶属关系；上游未公开接口可能随时调整，请合理控制请求频率并遵守相关平台服务条款。

## 致谢与许可证

- 推送短键映射参考了开源项目 [GmgnTwitterTgAlert](https://github.com/Tech-Melon/GmgnTwitterTgAlert) 的 [parser.py](https://github.com/Tech-Melon/GmgnTwitterTgAlert/blob/main/gmgn_twitter_monitor/parser.py) 与 [models.py](https://github.com/Tech-Melon/GmgnTwitterTgAlert/blob/main/gmgn_twitter_monitor/models.py)。
- 基于 [MIT License](LICENSE) 开源。
