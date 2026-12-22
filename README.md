# Rust Gateway

仿 [New API](https://github.com/QuantumNous/new-api) 模式的轻量 AI API 网关，用 Rust 重写。单二进制 + SQLite，为**有限服务器配置**与**高并发**设计：内存占用极低、SQLite WAL 事务账本、请求体/超时硬上限，面向成千上万并发不炸服务。

![公开首页](docs/public.png)
![模型广场](docs/pricing.png)
![排行榜](docs/rankings.png)
![数据看板](docs/dashboard.png)
![令牌与 API 地址](docs/tokens.png)
![玩家上架与抽成](docs/player-publish.png)
![渠道价格检查](docs/price-check.png)
![玩家市场](docs/market-free.png)
![渠道选模型](docs/channel-picker.png)
![访问分组](docs/groups.png)
![模型档位管理](docs/modeladmin.png)
![玩家市场](docs/market-free.png)
![管理控制台](docs/console.png)
![下载 / 帮助](docs/downloads.png)
![新手攻略：拉取模型提示](docs/guide.png)
![常见问题：402 预授权说明](docs/faq.png)
![官方市场：主题色跟随](docs/official.png)

## 核心特性

- **完整用户体系**：注册（图形验证码）、登录、注销、会话恢复；PBKDF2-HMAC-SHA256（10 万轮 + 随机盐）密码哈希
- **默认管理员**：首次启动内置 `admin / admin`，**首次登录强制修改**为符合规则的密码（8–128 位，含字母+数字，或 ≥12 位；不能为 admin 或与用户名相同）
- **角色分离**：普通用户只见自己的令牌/余额/账单/市场；管理员额外拥有渠道、用户、全部账单、平台统计、系统设置
- **令牌自助管理**：创建 / **查回** / 编辑 / 暂停启用 / 删除自己的 API Key；支持**过期时间、额度上限（美元）、模型白名单**；密钥用 ChaCha20-Poly1305 加密落盘，列表只显示前缀
- **美元余额与账本**：以美元计费（micro-USD 存储），清晰流水（每笔变动有类型/余额/备注），用户间转账（原子事务、防自转/防透支），管理员充值/扣减
- **双 Key 市场（按量中转，非买断）**：官方市场 + 自由市场；调用方按 Token 付美元，自由市场发布者得 80%、平台 20%，官方收益归平台；按用量排行、显示**最近一天请求成功率**；自由市场单模型、30 天有效可续期、上限 1000；**游客无需登录即可浏览市场**
- **中转代理**：`/v1/chat/completions` 流式/非流式转发上游，按模型美元单价扣费，支持缓存命中价与谷时价（详见 v0.9）
- **上游一键同步**：渠道配置 Base URL + Key 后，一键拉取上游 `/v1/models` 模型名入库；并可同步 New API 价格（`/api/pricing` 或 `/api/ratio_config`，倍率换算为美元，并同步缓存命中价）
- **模型广场 / 计费**：公开价格表，按币种最小单位精确计价（CNY/USD/EUR 2 位、JPY 0 位、KWD 3 位）
- **隐私保留**：不记录请求正文；**自动（每小时）+ 手动**清理 **30 天**余额为零的不活跃账户（级联删除其市场上架/密钥/中转日志，账单去关联）；账单/余额流水/中转日志统一保留 **60 天**后删除
- **抛光 UI**：设计系统 + 暗色/亮色主题、侧栏导航、卡片/表格/弹窗/Toast，响应式

## 快速开始

```sh
cargo build --release
GATEWAY_BIND=127.0.0.1:3000 GATEWAY_DATA_DIR="$PWD/data" ./target/release/rust-api-gateway
```

打开 `http://127.0.0.1:3000`，用 `admin / admin` 登录，按提示设置新密码。单文件免安装，数据落在 `GATEWAY_DATA_DIR`（`gateway.db` + `secret.key`）。

预编译二进制（Linux x86_64/ARM64、Windows x86_64、macOS x86_64/ARM64）见 GitHub Actions 的 **Build release artifacts** 产物。

## 公网 HTTPS 部署（内置 ACME 自动签发/续期）

单二进制可直接终结 TLS，不需要外置 certbot。前提：域名 A/AAAA 已指向服务器，80/443 端口可从公网访问（HTTP-01 验证需要 80）。

```sh
# 首次启动会自动向 Let's Encrypt 申请证书，此后后台每 12 小时检查一次，证书超过 60 天自动续期并热重载
GATEWAY_DATA_DIR=/var/lib/rust-gateway \
GATEWAY_TLS=acme \
GATEWAY_TLS_BIND=0.0.0.0:443 \
GATEWAY_ACME_DOMAINS=api.example.com \
GATEWAY_ACME_EMAIL=ops@example.com \
GATEWAY_ACME_HTTP_BIND=0.0.0.0:80 \
./rust-api-gateway
```

- 证书与 ACME 账户保存在 `GATEWAY_DATA_DIR/tls/`（`cert.pem`、`key.pem`、`acme-account.json`，私钥权限 0600）；需要立即重签时可在后台关闭自动续期后点「手动续期」，无需重启
- 调试用 `GATEWAY_ACME_STAGING=1`；自定义 ACME 目录用 `GATEWAY_ACME_DIRECTORY`
- 自动续期与手动续期共用一把续期锁，避免后台定时任务和手动按钮同时向 ACME 下单；手动续期会立即申请新证书并热加载，频繁点击可能触发 Let's Encrypt 速率限制
- 已有证书（例如公司 CA 或反向代理签发）用文件模式：`GATEWAY_TLS=files GATEWAY_TLS_CERT=/path/cert.pem GATEWAY_TLS_KEY=/path/key.pem`，不会自动续期
- 若使用 Nginx/Caddy 终止 TLS，则保持 `GATEWAY_TLS=off` 并只监听 `127.0.0.1`；反向代理必须设置 `X-Forwarded-For`/`X-Real-IP`，并设置 `GATEWAY_TRUST_PROXY=loopback`（默认）或代理的实际 IP
- 公网部署建议：只开放 80/443；数据库目录仅本机可读；设置强密码并立即修改 `admin` 默认密码；`server_key` 只交给可信互通服务器
- 注意：ACME 真实签发需要公网域名与 80/443 可达；本机仅验证了文件证书模式的 HTTPS，未在本地完成 Let's Encrypt 实签

## 用户名、邀请推广与并发

### 用户名规范
- 长度 **2–24 个字符**（按 Unicode 字符数，UTF-8 最长 72 字节）
- 可用：中文（CJK 统一表意文字）、英文字母、数字、`_ - . @`
- 不可用：空格、控制字符/零宽字符、纯数字（避免与用户 ID 混淆）、系统保留名（`admin*`、`root`、`system*`、`official*`、`support*`、`管理员`、`官方`、`客服`、`系统` 等）
- 重名返回 HTTP 409 `user_exists`；数据库 `UNIQUE` 约束兜底并发注册，不会产生重复账号。中文用户名在 SQLite/JSON/登录/转账中均按 UTF-8 正常处理，无需转码；建议使用固定且不易混淆的名称，避免近似字形冒充

### 邀请推广
- 注册时可填写 **邀请人的用户 ID**（邀请码就是用户 ID，也支持 `#123` 写法）；不填则无推广关系
- 管理员在「用户」列表看到每个用户的推广者与邀请人数；用户自己的「我的推广」页显示邀请码、邀请链接、邀请人数、累计奖励和推广人
- 被邀请人每次由管理员充值（正数加款）时，邀请人按 `referral_reward_pct` 比例获得奖励（默认 5%，运营设置可改，0 关闭）；奖励写入 `referral_reward` 账本，充值用户与推广人不能是同一人
- 推广关系只在注册时绑定，注册后不可修改；删除被邀请人不会回滚已发奖励

### 并发与限速
- 已有三层限速：**令牌并发**、**令牌每分钟请求数（RPM）**、**每 IP 每分钟请求数**；令牌级别可在创建/编辑令牌时设置，全局默认在「运营设置」中设置
- 默认全部为 **0 = 不限制**，大客户可以按实际用量放开；需要隔离超大户时给对应令牌或全局设置较高上限即可，不需要硬编码封顶
- 超限返回 HTTP 429（`concurrency_limit` / `rate_limited` / `ip_rate_limited`）

## 技术栈

Rust · Axum · SQLite(WAL, bundled) · ChaCha20-Poly1305 · PBKDF2 · reqwest(rustls)。前端为内嵌多页面 SPA（History API 路由，无独立构建步骤，单文件内联 CSS/JS/SVG）。

## 安全说明

- 密码哈希存储，不可逆；密钥加密存储，仅所有者可查回
- 注册需图形验证码（一次性、5 分钟过期）；管理接口默认拒绝未授权访问
- 余额转账/市场结算为 SQLite 事务，防双花、防透支、防自转
- 会话 7 天过期、注销即失效；请求体上限由 `GATEWAY_MAX_BODY_MB` 控制（默认 128 MB，1–512 MB）、请求 60s 超时上限

## 路线图（尚未实现）

- 上游**价格**同步（New API ratio 兼容）；当前已支持模型名一键同步
- 登录失败限流 / 验证码强度升级
- 多实例共享存储（当前单实例 SQLite；更高写入吞吐迁 PostgreSQL）

## v0.29 新增（SEO 收录基建、AI API 中转站关键词与手动续期）

- **SEO 默认文案改为中转站/大模型关键词**：默认标题、描述、关键词围绕 `AI API 中转站`、`ChatGPT API`、`Gemini API`、`大模型 API 网关`、`OpenAI 兼容`、`DeepSeek API`、`GLM API`、`DSH`、`CC Switch` 组织；SEO 字段不再出现 Rust/单二进制字样，首屏副标题同步改为「生产级 AI API 中转站」。英文 SEO 字段同步更新，后台仍可逐项覆盖。
- **服务端 SEO 基建**：首页 HTML 注入 `robots`、`canonical`、Open Graph、Twitter Card 与 JSON-LD（WebSite + SoftwareApplication）；新增 `/robots.txt` 与 `/sitemap.xml`，站点地图覆盖 `/`、`/pricing`、`/rankings`、`/market/official`、`/market/free`、`/downloads`、`/terms`；`/console`、`/login`、`/register` 等待页返回 `noindex,nofollow`，避免后台页面被搜索引擎收录。
- **无 JS 兜底内容**：`<noscript>` 中保留标题、描述和主要入口链接，便于不执行 JavaScript 的爬虫读取站点主题。
- **HTTPS 手动续期**：后台「HTTPS 证书」新增「手动续期」按钮；ACME 模式可关闭自动续期后按需立即申请，成功后续期并热加载。续期接口 `POST /admin/tls/renew` 仅管理员可用，与 12 小时自动续期循环共用互斥锁，避免并发下单。
- **验证**：`cargo test` 26 项通过；本地临时数据目录启动后验证首页 title/description/keywords、canonical/OG/JSON-LD、`/robots.txt`、`/sitemap.xml` 与 `/console` noindex；手动续期接口未登录返回 401。实际 Let's Encrypt 手动签发未在本地触发，避免占用生产域名速率额度。

## v0.28 新增（帮助中心完善、宽屏居中与安全收敛）

- 下载 / 帮助：DSH 与 CC Switch 指南改为「拉取模型并勾选」，用加粗提示要求不要手动填写模型名；FAQ 新增 402 余额不足说明（预授权 + 50% 安全边界）；移除对普通用户无帮助的 `GATEWAY_DATA_DIR` 部署命令块
- 控制台：宽屏下主内容区基于侧栏剩余宽度居中；官方市场提示条改用主题品牌色，并补全四季暗色下的 brass 变量
- 性能：为 HTML 与 JSON 响应启用 gzip（SSE 按内容类型自动跳过，不影响流式返回）
- 安全：Logo 上传仅允许 PNG / JPG / WebP / GIF；历史 SVG 经 MIME 归一化校验后以 `Content-Security-Policy: sandbox` 提供，全局中间件不再覆盖专用 CSP；SSRF 公网 IP 校验补充 IPv4 映射、CGNAT、benchmarking 与保留段；WorkBuddy 指南不再建议把 API Key 发给对话助手
- 修复：玩家市场预算上限的 `0 = 不限` 语义（未设置时默认 $5）与后台显示一致；公告管理与站点设置页面标题；新建模型重置减免；渠道重复的价格检查入口；定时同步间隔校验提示；验证码错误自动刷新；删除令牌提示；移动端语言入口与 `<html lang>`；公告换行；站点设置保存后顶部即时更新；未登录市场占位列
- 保留：测试期 `mock-model` 等调试数据按约定保留；`localStorage` 会话与首屏架构优化留待后续版本
- 验证：`cargo test` 25/25 通过；Chromium 实测 1366 / 1920 / 2560 宽屏主内容居中、明暗与四季主题下提示条取品牌色、移动端语言切换；线上验证 gzip 与下载页文案

## 修复（请求体上限与 DSH 误压缩）

- `proxy_chat` 的 `Bytes` 提取器此前仍受 Axum 默认 2 MiB 限制，`GATEWAY_MAX_BODY_MB`（线上 128）没有真正作用到 `/v1/chat/completions`；现已用 `DefaultBodyLimit::max(max_body)` 对齐
- 网关 413 错误码由 `request_too_large` 改为 `request_body_too_large`；DSH 的 pi-ai 溢出识别会把 `request_too_large` 当成上下文超限并触发会话压缩，改名后只按普通请求错误处理

## v0.27 新增（HTML 示意图与「下载 / 帮助」合并）

- 三张新手示意图改为纯 HTML/CSS DOM 渲染，不再请求外部 SVG 图片；移除 `/guides/*.svg` 路由与 `web/guides/` 文件，降低全球访问带宽
- 顶部导航把「新手入门」与「下载 / 公告」合并为单一「下载 / 帮助」入口（`/downloads`）；旧 `/guide` 自动重定向到该页
- 页面自上而下固定为：下载入口 → 公告 → 教程攻略（建 Key / DSH / CC Switch / WorkBuddy / 常见问题）；部署命令块在 v0.28 移除
- 示意图支持中英文切换，窄屏隐藏模拟侧栏并保持无横向溢出

## v0.26 新增（新手入门攻略与客户端指引）

- 新增公开页 `/guide`（导航「新手入门」），并在 `/downloads` 下载入口下方嵌入同一份攻略
- 攻略包含：创建 API Key、DSH 配置、CC Switch 配置、WorkBuddy 等其他客户端、常见问题
- 新增 3 张示意（v0.27 起改为纯 HTML/CSS）：建 Key、DSH 五步配置（对应设置 → 模型 → 自定义 → 地址 → 密钥）和 CC Switch 配置
- 下载链接默认项移除 GitHub 仓库卡片；DSH 官方版改为 DeepSeek 官方下载页 `https://www.deepseek.com/download/`；DSH 社区版改为 `https://github.com/anywhere-labs/dsh-desktop/releases`；CC Switch 保留 GitHub Releases
- 新手攻略说明：WorkBuddy 等客户端在设置中手动新增自定义供应商，不通过聊天或官方助手传递 Key（v0.28 收紧）
- `GATEWAY_MAX_BODY_MB` 默认 128MB 保持与 New API 当前文档一致

## v0.25.2 新增（请求体默认上限对齐 New API）

- `GATEWAY_MAX_BODY_MB` 默认值由 64MB 调整为 **128MB**，与 New API 当前文档默认值一致；范围仍为 1–512
- 线上服务器 `/etc/rust-gateway.env` 已设置为 `GATEWAY_MAX_BODY_MB=128`；超限 413 JSON 文案同步更新

## v0.25 新增（冻结余额展示、413 明确化、请求体上限可配）

- **冻结余额**：`/api/me` 与 `/api/user/points` 新增 `frozen`（进行中请求的预留金额）与 `total`（可用+冻结）；「我的余额」新增「冻结中」卡片并说明「结算后按实际用量扣费，多退少补」；总览余额备注也会显示冻结金额
- **413 说明**：网关不设置 token 上下文硬限制（模型档位 `max_context` 仅用于选择计价档位，实际上下文由上游模型决定）；413 `length limit exceeded` 来自 HTTP 请求体大小限制，不是上下文 token 限制。现在超限统一返回 413 JSON（`request_body_too_large`，v0.27 后错误码改名；含通用协议路径），并记录 `request body too large` 告警日志（path、Content-Length）便于定位，不写请求体、不产生账单
- **请求体上限可配**：新增 `GATEWAY_MAX_BODY_MB`（当前默认 128，范围 1–512），替代硬编码 32MB；`proxy_generic` 与 `RequestBodyLimitLayer` 使用同一上限
- **测试**：`cargo test` 23 项通过；本地验证请求进行中 `frozen=2056`、结算后 `frozen=0`；1MB 上限下超限请求返回 JSON 413

## v0.24 新增（后台 HTTPS 证书管理、多协议代理）

- **后台 HTTPS 证书管理**：管理员「站点设置」新增 HTTPS 证书面板，可查看当前模式、域名、证书主体/签发者/到期时间/剩余天数；可开启或关闭 ACME 自动续期；可粘贴 PEM 证书链与私钥在线更换证书，使用 `RustlsConfig::reload_from_pem` 热加载，无需重启；更换自有证书后自动续期自动关闭。ACME 模式默认开启自动续期，文件证书模式关闭开关。
- **多协议代理**：新增通用协议透传层，除 `/v1/chat/completions` 外支持：
  - `/v1/completions`、`/v1/responses`（HTTP）、`/v1/responses/compact`
  - Anthropic 原生 `/v1/messages`（支持 `x-api-key` 认证）
  - Gemini 原生 `/v1beta/models/{model}:generateContent`、`:streamGenerateContent`、`/v1beta/models`
  - `/v1/images/generations`、`/v1/images/edits`、`/v1/audio/speech`、`/v1/audio/transcriptions`、`/v1/audio/translations`
  - `/v1/embeddings`、`/v1/rerank`、`/v1/moderations`
  - `/v1/tasks/{pluginKey}`、`/mj/*` 等通用路径按上游原样透传（请求需带 `model` 或令牌绑定上架模型）
  - 请求体上限提升至 32MB，支持图片/音频上传
- **计费**：统一解析 OpenAI Chat/Completions/Responses、Anthropic Messages、Gemini `usageMetadata` 的输入/输出/缓存 token；流式 SSE 逐事件解析 usage；图片/音频/按次模型按模型 `per_call_price` 计费；无 usage 的接口按请求体估算输入 token 兜底
- **未实现**：WebSocket 升级（`/v1/realtime`、`/v1/responses` WS）返回 501；`/v1/files`、`/v1/fine-tunes`、`/v1/images/variations` 明确返回 501（与 New API 的明确未实现项一致）；异步任务/插件路径只做通用透传，不包含 Midjourney/Sora/可灵等专用任务编排
- **测试**：`cargo test` 23 项通过；本地验证 embeddings/messages/responses/completions/Gemini/images/audio/rerank/moderations 计费与 SSE 流式，及 TLS 文件证书在线更换

## v0.23 新增（CDK 充值、减免语义、批量减免、账单色彩、数据清理修复）

- **删除用户数据清理**：注销/自动清理用户时删除其 ledger、sessions、holds、listing_votes、purchases、cross_quotes，并置空 bills 的 user_id；启动时清理孤儿流水，避免用户 ID 复用后看到旧余额流水
- **CDK 充值**：管理员「平台设置」生成一次性充值兑换码（面额 USD、数量、有效期、备注），可删除未使用码；用户「我的余额」输入 CDK 兑换，写入 `cdk_recharge` 流水并按推广比例奖励邀请人；新增 `/admin/cdk`、`/api/user/cdk/redeem`
- **管理员联系方式**：站点设置新增 `contact_info`，显示在用户充值区域，可按需编辑 QQ/微信/邮箱/Telegram；余额区域保留「按美元结算（USD）」
- **减免语义**：将「折扣（100=原价）」改为「减免（%）」——`0=原价，20=减免20%`；v0.22 的旧数据启动时自动换算（`discount_off_v1` 标记）；模型、玩家上架、价格检查/同步全部使用减免；新增官方模型批量减免
- **账单色彩**：我的账单/管理员账单为首字延迟、TPS、缓存率、状态增加绿/黄/红徽标（阈值：TTFT <500ms 绿、<1500ms 黄；TPS ≥50 绿、≥20 黄；缓存率 ≥50% 绿、≥10% 黄）
- **页面修复**：修复首页页脚把 `siteName` 函数源码当文本输出的问题，页脚显示站点名 + 开源协议；用户控制台异步加载在切页后检查目标元素，避免 `Cannot set properties of null (setting 'innerHTML')`
- **测试**：`cargo test` 23 项通过

## v0.22 新增（官方/玩家折扣、同步折扣、四季主题）

- **官方模型折扣**：后台模型编辑增加「折扣（%，100=原价）」，1–100，80 即 8 折；模型广场、`/api/pricing` 与账单均按折后价；随模型导出/导入
- **玩家商店折扣**：玩家上架时可设置折扣，市场与模型广场显示折后价；账单按折后价计费，卖家分成基于折后实收；列表展示折扣角标
- **同步价格折扣**：渠道「检查价格」增加同步折扣输入，应用价格时写入模型折扣；即使上游价格没变也会更新折扣；价格检查/同步仍支持加价比率
- **四季主题**：新增春/夏/秋/冬四套站点主题（配色、顶栏色带、背景光晕与粒子动画：春花瓣、夏光点、秋落叶、冬雪+圣诞装饰）；后台「站点设置 → 季节主题」可选 自动/春/夏/秋/冬；自动按月份切换（3–5 春、6–8 夏、9–11 秋、12–2 冬）
- **TLS 修复**：显式安装 rustls CryptoProvider，修复 ACME 模式下因同时启用 ring/aws-lc-rs 导致的启动崩溃

## v0.21 新增（用户名规范、邀请推广、HTTPS/ACME、并发说明）

- **用户名**：2–24 字符，支持中文/英文/数字/`_ - . @`；禁止纯数字、空格/控制字符与保留名；重名返回 409 `user_exists`，数据库 UNIQUE 兜底并发注册
- **邀请推广**：注册可填邀请人用户 ID；管理员用户列表显示推广者/邀请人数/累计奖励；用户「我的推广」显示邀请码、链接、统计；被邀请人充值按 `referral_reward_pct`（默认 5%）奖励邀请人，写入 `referral_reward` 账本
- **并发限速**：确认现有三层机制（令牌并发、令牌 RPM、IP RPM），默认 0=不限，适合大客户；可在令牌或运营设置中调整
- **HTTPS/ACME**：内置可选 TLS（`GATEWAY_TLS=acme|files`），HTTP-01 自动申请 Let's Encrypt 证书，后台自动续期并热加载；支持手工证书文件模式；详见上文「公网 HTTPS 部署」
- **安全**：推广奖励在同一事务内入账并防自推；用户名保留名/纯数字校验；注册重名映射为明确 409；未新增外部明文凭据

## v0.20 新增（导入、服务器密钥与开关、圣诞冬季场景、安全加固）

- **导入功能**：管理端「互通与迁移」新增「导入配置」「导入渠道」，与导出文件配套；配置导入按白名单还原站点设置、运营参数、分组、模型、渠道、公告（按标题+创建时间去重）、价格同步计划与互通服务器；服务器自身密钥、名称、接入/转账开关永不从文件导入，避免配置文件覆盖本机信任根。渠道导入支持同名更新、密钥留空保持原值或写入新密钥；完整数据备份仍按页面提示停服后写回 `gateway.db` 与 `secret.key`
- **服务器密钥模型**：按需求移除主服务器/备用服务器概念与后台主备价格同步调度（公开 `/api/pricing` 保留作为上游价格读取接口）；每台服务器拥有自己的密钥（可手动填写或一键生成 64 位随机密钥，ChaCha20-Poly1305 加密存储）；可切换「允许其他服务器接入」「允许跨服转账」，默认均关闭；互通服务器列表填写对方地址与**对方服务器密钥**，互通请求用本服务器密钥签名；轮换密钥后需同步更新对端
- **默认圣诞/冬季场景**：全站默认启用冬季场景：轻量 Canvas 飘雪与金色雪光、顶部红金绿彩带与灯串、首页花环曲线与雪花装饰、标题上方「圣诞快乐 · Merry Christmas」徽标、冬季柔和背景渐变；暗色/亮色主题与中英文均适配，控制台/表格保持可读；遵循 `prefers-reduced-motion`（关闭动画并隐藏画布），无外部资源请求
- **安全加固（审计后修复项）**：
  - 注入：所有 SQL 使用参数化查询（唯一动态 SQL 为迁移中的静态 `pragma_table_info` 表名/列名常量）；登录查询参数化且验证码一次性消费，错误密码不再提前泄露账号停用/封禁状态
  - 登录防护：用户名连续失败 3 次或 IP 连续失败 10 次后强制图形验证码；`GATEWAY_TRUST_PROXY` 决定是否信任 `X-Forwarded-For`/`X-Real-IP`（默认仅信任 loopback 代理，直连请求改用 socket 对端地址，防伪造头绕过 IP 封禁/限流）
  - 会话：改密/管理员重置密码后撤销该用户其他会话；封禁/停用立即失效
  - 响应头：全站 `X-Content-Type-Options`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`、`Permissions-Policy`、`Content-Security-Policy`（仅允许自身资源与内联样式/脚本）
  - SSRF：玩家侧的上游模型拉取、价格预览与上架均校验 URL 解析到公网地址（拒绝 loopback/私网/链路本地/元数据地址），重定向仅允许同主机；本机联调可设 `GATEWAY_ALLOW_PRIVATE_UPSTREAMS=1` 临时放开；管理员配置的渠道/互通地址仍由管理员负责
  - 其他：下载链接仅允许 `http(s)`；导出/导入仅管理员可调用；登录失败计数内存过期清理；CSP 与前端统一 `esc()` 转义
  - 剩余风险（需部署侧配合）：面向公网请置于 HTTPS 反向代理后并设置 `GATEWAY_TRUST_PROXY` 为代理 IP；DNS 重绑定与公网解析后切内网属于残留 SSRF 风险（高敏场景应配合出口防火墙）；互通服务器共享密钥即可代表对方向本机发起入账，请只与可信服务器互通；本仓库未内置 WAF/网关级 DDoS 限流
  - 环境变量：`GATEWAY_BIND`、`GATEWAY_DATA_DIR`、`GATEWAY_DB_READERS`、`GATEWAY_TRUST_PROXY`（默认 `loopback`；支持 `all`、`private`、精确 IP，逗号分隔）、`GATEWAY_ALLOW_PRIVATE_UPSTREAMS=1`

## v0.19 新增（用户批量与 IP、上架收紧、导出迁移、主备同步、互通跨服转账）

- **用户管理批量操作**：勾选后批量启用 / 停用 / 封禁（1 小时 / 1 天 / 7 天 / 30 天 / 永久）/ 解封 / 删除（自动跳过当前管理员、管理员账号及积分非零账号）；表格新增最近 IP 列并支持一键封禁该 IP；登录与 `/v1` 调用记录用户最近 IP（直连时取 socket 地址，代理时取 `X-Forwarded-For` / `X-Real-IP`）
- **令牌创建**：可任选官方市场访问分组或绑定玩家市场上架 ID，二选一即可调用对应模型；不再强制令牌分组跟随用户分组（保留选择器全部启用分组）
- **玩家上架收紧**：必须填写上游 Base URL + Key 并通过后端向上游 `/models` 校验模型真实存在；模型名仅允许字母数字与 `. _ - : / @ +`（拒绝中文与非法字符），上架标题自动取模型名，不再接受自定义中文标题
- **导出与迁移（互通与迁移页）**：管理员可导出配置文件 JSON（站点设置、运营参数、分组、模型、公告、同步计划、渠道与互通服务器，含解密后的密钥）、单独导出渠道 JSON；另可导出完整数据备份 JSON（`gateway.db` 快照 base64 + `secret.key` base64），按提示写回数据目录即可迁移到其他服务器
- **主备服务器价格同步**：新增 New API 兼容 `/api/pricing` 输出；主/备服务器设置（角色、本服务器名、主服务器地址与 API Key、倍率），备用服务器可手动「立即同步」或按间隔自动从主服务器拉取价格并更新/新增模型（含分档与按次计费）；同步结果记录最近时间与状态（该主备同步设置已在 v0.20 按需求移除，`/api/pricing` 保留）
- **互通服务器与跨服转账**：互通服务器共享 ≥32 位密钥，所有内部协议请求用 HMAC-SHA256 签名（时间窗 ±300 秒、nonce 防重放）；管理员在「互通与迁移」页维护服务器列表并可测试连接；用户「我的余额」可跨服转账：先按目标服务器用户 ID 拉取打码用户名（如 `b***v`），展示目标服务器 / 打码用户 / 金额二次确认后扣款，异步调用对方内部入账接口（幂等 txid、失败自动重试、重试 4xx 明确拒绝自动退款）；平台内账单分别记录跨服转出 / 转入 / 退回（v0.20 改为每台服务器自有密钥及接入/转账开关，签名密钥改为目标服务器密钥）
- **安全**：跨服确认单 10 分钟有效且一次性；跨服交易保持 pending 直到对方确认，后台每分钟重试；退款与入账都为原子事务

## v0.18 新增（用户分页搜索、封禁、计费速度指标、市场分组与月用量）

- **英文界面省字不挤压**：恢复原顶栏间距与折叠断点，英文导航把 `Downloads / Notices` 精简为 `Downloads`，1184px 以上完整显示；不再用横向滚动/提前折叠的挤压方案
- **用户管理**：服务端分页（20/50/100）、按创建时间倒序、可按用户名/邮箱/ID 搜索；列表显示封禁状态
- **封禁能力**：管理员可按 1 小时 / 1 天 / 7 天 / 30 天 / 永久封禁用户（`users.banned_until`，到期自动解除），封禁后登录与会话立即失效；新增 IP 封禁（全局 API 与 `/v1` 拦截，支持时长与原因、到期自动清理，封禁管理接口可从被封 IP 访问）；用户编辑里可关闭玩家商店发布权限
- **用量账单**：`bills` 新增 `ttfb_ms` / `duration_ms` / `billing_mode`；用户「我的账单」与管理员「全部账单」显示首字延迟、TPS（输出 tokens / 总耗时）、缓存命中率、按量/按次计费标识；按次计费金额正常显示；用户单次最多查 1000 条，管理员最多 100000 条
- **模型广场**：新增 `/api/plaza`，官方模型与玩家上架混合随机展示，标注「官方 / 玩家」，并显示渠道（官方模型显示所有启用渠道，玩家显示卖家）；新增「访问分组」筛选
- **官方市场**：按访问分组筛选，卡片显示近 30 天用量（tokens 与调用次数）并按用量降序排列；显示来源渠道
- **模型管理**：表格显示访问分组徽标与来源渠道，支持按分组筛选；多渠道同模型可区分；玩家令牌分组强制跟随账号分组
- **玩家市场**：管理员的本人上架不再同时出现「下架」与「管理员下架」两个按钮
- **上游价格**：解析 New API `/api/pricing` 的 `billing_expr`（`p/c/cr/cc/cc12h`），并支持 `cache_ratio` / `create_cache_ratio` 回退补全缓存读取价与缓存写入价；已用真实上游验证缓存读取价正确带出

## v0.17.3 新增（玩家上架从上游拉模型、英文顶栏适配）

- **玩家上架拉取模型**：上架弹窗填写 Base URL 与 API Key 后点击「拉取模型」，模型名从上游 `/models` 获取（新接口 `POST /api/market/upstream-models`，需登录）；上游有价格表时自动带出计费方式与价格，没有则手动填写
- **玩家上架不再限定官方目录**：玩家可上架自己上游的任意模型；代理路由对「不在官方目录但存在有效玩家上架」的模型放行，令牌绑定上架后正常计费
- **英文顶栏防挤压**：导航项间距与字号收紧、超宽可横向滚动，并在 ≤1120px 时提前折叠为汉堡菜单；实测 1121–1440px 英文导航与右侧按钮无重叠、页面无横向溢出

## v0.17.2 修复（登录错误提示）

- **登录失败提示**：用户名/密码错误改为独立错误码 `invalid_credentials`，中英文分别提示「用户名或密码错误」/「Incorrect username or password」，不再误显示「请先登录」
- **账号停用提示**：停用账号登录返回 `account_disabled`（「账号已被停用」）
- **验证码提示**：连续失败触发验证码时返回 `captcha_required`，前端显示对应中英文提示并自动加载验证码

## v0.17.1 修复（会话落库、双语文案、下载页精简）

- **会话持久化**：登录会话从进程内存改存 SQLite `sessions` 表，重启服务不再把所有用户踢回登录页；过期会话每小时清理
- **中文文案修复**：模型广场、分组、档位说明的 4 处中文被英文覆盖的问题已改回；英文界面说明同步改为「按官方分类」表述
- **下载页精简**：移除「Latest release / 5 平台资产 / SHA」模块，只保留公告、下载入口卡片与部署命令
- **下载入口双语**：新增 `download_links_en`，后台可分别维护中文/英文下载链接（名称|URL|说明），英文界面使用英文列表；默认含 DSH 官方版、DSH 社区版、CC Switch（不再含 GitHub 仓库卡片）

## v0.17 新增（下载公告合并、双语站点文案、批量操作、真实上游计费修复）

- **下载 / 公告合并页**：导航只保留一个「下载 / 公告」入口（`/downloads`，`/announcements` 别名指向同页）；页面同时展示公告列表、GitHub 最新 Release 资产（各平台下载与校验）和可编辑的下载入口卡片（默认 DSH 官方版、DSH 社区版、CC Switch；不再含 GitHub 仓库卡片）
- **站点文案双语**：站点名称、首页主标题/副标题、SEO 标题/描述、用户条款均支持中英文两套（后台「站点设置」分别填写），英文界面不再出现中文或占位符；补全全部缺失的 i18n key
- **模型厂商图标修复**：LobeHub 品牌 SVG 改为 CSS mask 渲染（`currentColor` 可控明暗），修复百分比 padding 导致图标尺寸为 0 的问题；识别失败仍回退首字母色块
- **我的上架**：空状态给出明确提示与「去发布上架」入口；修复渠道批量启用/停用读取的返回字段（`changed`）
- **市场管理批量**：支持全选与批量下架 / 批量恢复 / 批量删除（`POST /admin/listings/batch`）
- **全部账单**：单次查询上限提升到 10000 条（后台可选 100 / 1000 / 10000）
- **分组定位澄清**：后台「分组」改名为「访问分组」，只做模型访问控制、不参与定价；官方市场分类由模型管理里的「官方分类」（通用 / 轻量级 / 高性能 / 特惠）决定
- **真实上游实测与计费修复**：导入 New API 上游模型时过滤掉本地不存在的上游分组（避免导入后令牌提示「当前令牌分组不可用」）；结算改为先释放预授权再按实际用量扣费，不再被预授权上限截断；实测 7 个真实模型（按 token 与按次计费、含缓存命中）调用成功且账单金额与单价一致

## v0.16 新增（公告/下载独立页、官方分类、来源标记、厂商识别）

- **公告与下载独立**：首页不再放公告条；新增 `/announcements` 与 `/downloads`，导航可直达。下载页从 GitHub Release 实时读取 5 平台包、大小与 SHA 文件，失败时回退发布页
- **官方市场补内容**：`/market/official` 不再是空的 listings 表，改为官方模型目录：按“全部 / 通用 / 高性能 / 轻量级 / 特惠”分类展示卡片，带官方徽章
- **来源标记**：模型广场卡片标“官方”，玩家市场行标“玩家”；两处都能看到厂商图标
- **官方分类替代公开分组**：模型广场的 chips 改为官方分类（轻量级/高性能/特惠/通用），后台“分组”只保留访问控制；玩家模型不参与分类
- **厂商自动识别**：新增 `detect_vendor()`，模型保存/渠道导入时若 provider 为空或 Other，按模型名识别 OpenAI/Anthropic/Google/DeepSeek/Qwen/Zhipu/Moonshot/Meta/Mistral/xAI/ByteDance/MiniMax/Microsoft 等；前端也按模型名选图标，识别不出用首字母图标
- **玩家模型按上架选择**：创建令牌选“玩家上架”时出现搜索框，按上架编号/模型/卖家过滤；绑定后额度仍受管理员预算上限约束
- **验证**：单测 20/20；API 实测 gpt 模型自动识别为 OpenAI、分类写入并与公开接口一致；浏览器 0 JS 错误（公告/下载/官方市场/分类/搜索/模型分类字段均检查）
- PostgreSQL schema 已重新生成（含 `category`），迁移说明见 `docs/postgres-migration.md`

## v0.15 新增（并发/RPM 限流、玩家市场预算上限、价格审计、保留清理）

- **并发与限速**：令牌级最大并发、每分钟请求（RPM）与 IP RPM，默认 0=不限；令牌可单独覆盖（0=继承）。实测默认 RPM 3 时第 4 次 429；并发 1 时第二个慢请求 429
- **玩家市场小额试跑**：市场页与发布弹窗加警告；绑定玩家上架的令牌额度自动收敛到管理员设定的 `market_budget_cap`（默认 $5，实测 $2 上限生效并返回 `capped=true`）
- **价格变更记录**：新增 `price_audit`，记录手工改价、渠道导入、价格同步、定时计划的原价/新价/来源/操作者；运营页展示最近 50 条
- **保留与清理**：`retention_days` 可配（0=永久，默认 60）；每小时按条数上限裁剪日志、清理过期上架/僵尸预授权，并执行 `PRAGMA optimize` + WAL checkpoint
- **PostgreSQL**：本机无 Postgres 运行环境，**运行时尚未切换**；`deploy/postgres/schema.sql`、`tools/sqlite_to_postgres.py`、`deploy/postgres/reset_sequences.sql` 已在 PostgreSQL 16.2 上实测建表/导入/序列重置，运行时代码改造清单见 [docs/postgres-migration.md](docs/postgres-migration.md)
- **验证**：单测 20/20；v15 live 13/13（RPM、并发、预算上限、价格审计、保留设置）；浏览器 0 JS 错误

## v0.14 新增（预授权守卫、失败计费、玩家店铺、定时同步、日志上限）

- **消费预授权**：请求前按估算费用冻结余额（`holds`），结算只扣实际费用并退回差额；安全边界默认 50%，管理员可在「设置 → 运营与日志」调整；余额不足直接 402。实测 $1 余额调用 $0.0075 后净扣 $0.0075，冻结全额释放
- **失败计费**：上游连接失败/非 2xx/坏 JSON 按输入估算费用的 20%（可配）计费，账单状态 `failed`；实测 502 后扣 $0.000604
- **玩家店铺**：上架可点赞/踩，市场显示好评率；管理员可设保证金（市场显示徽章）、关闭店铺权限（发布 403）、下架单个上架（路由与绑定令牌立即失效）
- **默认加价 20%**：渠道导入与价格同步在未填比率时自动用 `1 + default_markup_pct/100`，可在运营设置修改
- **定时同步计划**：按渠道 + 可选单模型设置间隔（5–1440 分钟）与加价比率，后台每分钟检查并应用；实测 2.0x 计划把 mock-a 从 $1/$1 拉到 $4/$12
- **日志治理**：`log_limit` 条数上限（默认 20 万）每小时裁剪；管理员可一键清空事件/账单/账本；新增账单/事件/账本/上架/计划索引
- **性能**：读连接默认 8（`GATEWAY_DB_READERS`），SQLite `cache_size`/`temp_store`/`mmap_size` 调优；部署、备份、1 万用户与 Postgres 迁移路径见 [docs/scaling.md](docs/scaling.md)
- **验证**：单测 20/20；live 32/33（唯一失败为计划测试的基准价假设错误，专项 2.0x 复测通过）；浏览器 0 JS 错误
- 截图：定时同步计划见 `docs/price-plans.png`

## v0.13 新增（按次计费、令牌绑定上架、取消倍率、安全加固）

- **按次计费**：上游 `quota_type=1` 的 `model_price` 同步为 `per_call_price`；平台模型与玩家上架都支持按次价，结算按次固定扣费（实测 $0.06/次）
- **令牌绑定玩家上架**：创建令牌可选「平台目录」或某个玩家上架（编号 `F{发布时间}-{id}`）；绑定后只允许该上架模型，跨模型 403；上架价直接参与结算（实测 $0.0075 与上架价一致）
- **取消分组倍率**：分组只保留访问控制（模型可见范围）；价格一律以模型/玩家定价为准；令牌创建可选分组，概览与用户页同步调整
- **玩家定价与抽成**：上架自定输入/输出/缓存/按次价，发布弹窗实时显示 20% 抽成与预计到手；上架价发布后不可修改，改价须重新上架（新编号）；每位玩家 5 个、全站 1000 条
- **0 价拦截**：模型启用、批量启用、目录替换、玩家上架均拒绝 0 价；上游 0 价不覆盖现有价；导入模型默认未上架
- **渠道加价与价格检查**：导入可设加价比率；`sync-prices {ratio, dry_run}` 支持只更新已入库模型、0 不覆盖、检查后再应用
- **峰谷/平价**：平台模型与玩家上架均可设 UTC 时段与谷时价；不设置或价 0 即为平价/沿用普通价
- **缓存价显示**：0 价显示「默认（按输入价）/ 默认（同 30 分钟）」
- **隐私与安全**：排行榜用户名打码；登录连续失败 3 次要求图形验证码；注册验证码增加曲线/噪点/旋转/字号抖动
- 商业与风险评估：见 [docs/commercial-audit.md](docs/commercial-audit.md)（含 New API 计费模型对照与上线前清单）
- 验证：单测 20/20；live 25/26（唯一失败为测试预期少算缓存回退，已修正并复测 6/6）；浏览器 0 JS 错误

## v0.12 新增（API 地址、选择性拉模型、玩家定价、真实品牌图标）

- **令牌页 API 地址**：`/console/keys` 顶部展示可复制的 API Base URL；后台站点设置可配置最多 10 个加速地址（`api_base_urls`），留空使用当前域名 `/v1`，多个地址全部展示
- **分组倍率说明**：模型广场分组 chips 旁新增「什么是分组倍率？」弹窗（价格 = 基准价 × 倍率，0.5 = 五折，1 = 原价）；`/api/me` 返回 `group_ratio`，概览页与用户编辑页显示分组与倍率说明
- **渠道选择性拉模型**：`GET /admin/channels/{id}/upstream-models` 返回上游模型与价格，`POST /admin/channels/{id}/import-models {models, replace, update_prices}` 只导入勾选项；新模型默认**未上架**（`enabled=0`），未给价的模型单独提示，不再全量自动上架
- **0 元价来源**：上游 `/api/pricing` 中 `model_ratio=0`、按次计费或缺少价格字段的模型会得到 0 价；旧版全量同步把它们直接上架。现改为选择性导入 + 未上架 + 未定价提示，管理员核对价格后再启用
- **玩家市场定价**：上架时可填输入 / 输出 / 缓存读取价（美元/百万，必填），可一键「从平台目录带入」，也可「从上游拉取价格」（`POST /api/market/price-preview`，由玩家确认后保存）；上架价格直接参与中转结算，平台仍收 20%
- **上架上限**：每位玩家最多 5 个上架，全站最多 1000 条；市场页显示两个上限
- **真实品牌图标**：使用 `@lobehub/icons-static-svg` 1.107.0 的真实开发商 SVG（OpenAI / Anthropic / DeepSeek / Google / Gemini / Qwen / Alibaba / Moonshot / Kimi / Zhipu / Meta / Mistral / xAI / MiniMax / ByteDance / Doubao / Microsoft / New API），由 `/vendor-icons/{name}.svg` 提供
- 验证：单测 20/20；live 20/21（唯一失败为测试预期写错：mock-a 当时不在目录，实际导入 2 个新模型）；浏览器 0 JS 错误（API 地址 2 条、真实图标 12 个、档位标签 5 个、玩家价 $3/$9、上限文案、渠道选模型 3 行）

## v0.11 新增（分组倍率 + 上下文档位 + 缓存写入 30 分钟 / 12 小时）

- **分组倍率**：新增 `groups(name, ratio, description, enabled)`，用户带 `group_name`；后台「分组倍率」页可增删改，默认分组受保护、仍有用户使用的分组拒绝删除；计费时 `费用 = 基础费用 × 分组倍率`
- **上下文档位**：模型支持 `tiers`（JSON 数组），按输入 token 数自动选档（`max_context` 为空表示不限）；模型管理页内置档位编辑器（名称 / 上下文 / 输入 / 输出 / 缓存读取 / 缓存写入 30 分钟 / 缓存写入 12 小时）
- **缓存写入两档价**：`cache_write_price`（30 分钟）+ `cache_write_12h_price`（12 小时）；解析上游 `cache_creation_input_tokens`、`cache_creation.ephemeral_5m/1h_input_tokens`、`cache_creation_12h_*` 字段，账单新增 `cache_write_12h_tokens`，看板与日志统计同步
- **模型分组限制**：`enable_groups` 限定可用分组，空 = 全部；中转时按用户分组校验，不匹配返回 `group_not_allowed`
- **价格同步升级**：解析 New API `billing_expr` DSL（`len <= 272000 ? tier("0_272k", p*2 + cr*0.1 + cc*2.5 + cc12h*5 + c*10) : tier("272k_plus", ...)`），同步分组倍率（`group_ratio` / `usable_group`）与每档五类价格；已在真实 New API 上游实测：同步 18 个模型、9 个分组，`gpt-6.2-sol` 两档价格 $2/$10 与 $4/$15、缓存 0.1/0.2、缓存写入 2.5/5、12 小时 5/10
- **模型广场**：顶部分组 chips（倍率），价格按所选分组倍率换算；阶梯模型显示「阶梯计价」标签，详情弹窗输出 6 列档位表（档位 / 上下文 / 输入 / 输出 / 缓存读取 / 缓存写入 30 分钟 / 缓存写入 12 小时）
- 验证：单测 20/20；live 验证分组创建/分配、0.5 倍率 + 272k_plus 档计费 $5.64、bob 跨分组 403、12h 缓存 token 入账、真实站价格同步；浏览器 0 JS 错误

## v0.10 新增（品牌图标 + 首页密度 + 排行榜修正）

- **品牌 SVG 图标**：模型广场卡片、表格、详情与排行榜按供商或模型名显示品牌风格 SVG 标记（OpenAI / Anthropic / DeepSeek / Google / Qwen / Moonshot / Zhipu / Meta / Mistral / xAI / MiniMax 等）；供商为空或为上游站名时按模型 ID 别名识别（gpt→OpenAI、claude→Anthropic、glm→Zhipu、kimi→Moonshot、qwen→Qwen…），无匹配才回退字母徽标
- **排行榜**：模型行显示品牌图标 + 模型名 + 供商副标题，用户行显示彩色头像；修复 `.phead` 横向 padding 被覆盖导致的标题贴边（改为只设上下内边距，保留 `.wrap` 左右 28px）
- **首页重排（更密、更有色彩）**：能力一览 4 张彩色图标卡 → 三处问题 → 底座 2×2 图标卡（去掉空左栏）→ 优势 5 张卡片（各自图标与色调）→ 适用场景 4 张 SVG 插画卡 → CTA；指标条继续显示真实 TPS / 延迟 / 成功率 / 请求数
- 品牌图形为简化手绘识别标记，非官方商标拷贝
- 验证：浏览器实测模型广场 10/10 卡片显示 SVG 图标、排行榜带图标与头像、首页 4+4+5+4 卡片与 0 JS 错误

## v0.9 新增（美元计费 + 缓存/谷时价 + 站点设置 + 指标 + 批量）

- **取消积分，改美元**：金额统一用 **micro-USD 整数**存储（1 USD = 1,000,000），旧数据启动时自动迁移（1 point = 1 USD）；余额、转账、管理员调整、模型价格、账单、市场、平台统计全部以 `$` 显示
- **缓存命中价与谷时价**：模型新增 `cache_read_price / cache_write_price / offpeak_input_price / offpeak_output_price / offpeak_start / offpeak_end`（UTC 小时，支持跨午夜）；计费按请求时刻自动选用谷时或峰值价格；解析上游 usage 的 `cached_tokens / cache_read_input_tokens / cache_creation_input_tokens`，账单记录缓存 token；看板显示缓存读取/写入
- **真实指标**：`relay_events` 记录 model / latency_ms / duration_ms / tokens；`GET /api/metrics` 返回近 24h 请求数、成功率、平均延迟、**TPS**（输出 tokens/秒）与按模型指标；首页指标条与模型广场卡片直接显示
- **模型批量操作**：`POST /admin/models/batch {ids, action: enable|disable|delete}`；删除受启用渠道与玩家上架引用保护；模型管理页支持勾选与批量上架/暂停/删除
- **站点设置（后台可改）**：`GET/PUT /admin/site` 修改站点名称、首页主标题/副标题、用户条款、SEO 标题/描述/关键词；Logo 上传 `PUT /admin/site/logo`（PNG/JPG/WebP/SVG/GIF，≤512KB）与 `DELETE` 恢复默认闪电图标，`GET /site/logo` 输出图片；服务端把 SEO 标题/描述/关键词注入首页 HTML
- **用户条款**：注册页勾选同意（`agree_terms`）并弹窗阅读条款，`/terms` 独立页面；未勾选注册被拒
- **视觉修正**：白卡片 + 中性暖底、去除噪点纹理、陶土橙 `#d9643f`、衬线展示标题；公告改为左侧细色条 + 白底卡片，不再整块着色；首页文案改为可读的问题/做法/底座叙事
- 价格同步同步 `cache_ratio → cache_read_price`，倍率换算改为 `1 倍率 = 2 美元 / 百万 Token`
- 验证：单测 17/17；live 23 项通过（美元迁移 $985、谷时 $2.80 / 峰时 $5.40、缓存 token、指标、批量、条款/SEO/Logo）；浏览器 0 JS 错误

## v0.8 新增（参考站暖色调 + 模型图标 + 用量看板）

- **暖砂色调（对齐参考站）**：主色陶土橙 `#e37756`，米白底 `#f7f4ed`、暖灰卡片、无衬线字体、16px 大圆角；默认预设「暖砂」，另保留石青 / 松绿，暗色同步调整
- **模型广场图标与筛选**：供商图标（按品牌色生成的字母徽标，纯内联样式，零图片请求）；左侧筛选面板为供商 chips（含图标与计数），顶部显示模型数与工具栏；卡片展示「按量计费」、输入/输出积分价（积分 / 百万），详情弹窗带图标
- **数据看板（新页面）**
  - `GET /api/data/self?start_timestamp&end_timestamp`：按小时 × 模型聚合（`count / quota / prompt_tokens / completion_tokens / token_used`，对齐 New API `QuotaData` 语义，范围上限 90 天）
  - `GET /api/log/self/stat?start_timestamp&end_timestamp`：时间范围总计（请求数 / 消耗积分 / 输入输出 Token）
  - 页面：6 个统计卡 + 按时间堆叠柱状图（纯 CSS 柱，无图表库）+ 按模型汇总表（调用、输入/输出 Token、消耗、占比）；支持 24h / 7d / 30d
- **账单查询增强**：新增模型筛选、时间范围与分页（`model/offset` 参数），返回 `total` 与 `total_amount`；页面顶部显示请求数 / 消耗 / 输入输出 Token 汇总与匹配记录总数；管理员新增 `GET /admin/data` 站点聚合
- 验证：单测 16/16；live 端点验证通过；浏览器实测看板统计值（3 次 / 15 积分 / 4500 Token）与账单汇总一致、模型广场 9 个卡片图标渲染、0 JS 错误

## v0.7 新增（渠道运维 + 上游价格同步）

- **渠道测试**：`POST /admin/channels/{id}/test` 请求上游 `/models`，返回是否连通、延迟(ms)、模型数；失败返回 `ok:false` 与错误
- **渠道复制**：`POST /admin/channels/{id}/copy` 复制配置（名称加「副本」），密钥复用密文
- **批量启停 / 清理**：`POST /admin/channels/status/batch {ids,enabled}`；`DELETE /admin/channels/disabled` 清理全部已暂停渠道
- **上游价格同步**：`POST /admin/channels/{id}/sync-prices`
  - 读取 New API `GET /api/pricing`（`data[]` 的 `model_name / quota_type / model_ratio / completion_ratio`），失败回退 `GET /api/ratio_config`；`base_url` 末尾 `/v1` 自动剥离后定位 `/api/pricing`
  - 换算：`1 倍率 = 2 积分 / 百万 Token`（对齐 New API 的 $2/M），输出价 = 输入价 × `completion_ratio`，四舍五入；`quota_type=1` 按次模型跳过
  - 已存在模型更新价格，新模型以默认停用状态插入（管理员确认后再启用）
- **渠道页 UI**：「清理已暂停」按钮；行内「更多」弹窗含测试连接 / 同步价格 / 复制 / 删除，并显示倍率换算规则
- 验证：单测 15/15；live 18/18（含 `/api/pricing` 与 `/api/ratio_config` 回退、倍率数学、复制、批量停用、清理）；浏览器操作 0 JS 错误

## v0.6 新增（管理模块对齐 New API）

对照 New API `controller/channel.go`、`controller/token.go` 与 `router/channel-router.go` 补齐「编辑 / 暂停 / 删除」：

- **令牌（API 管理）**：状态区分 启用 / 已暂停 / 已过期 / 额度用尽；可编辑名称、过期时间、额度上限、模型白名单；暂停/启用；硬删除。代理强制校验：令牌暂停 403、过期 401、额度用尽 403、模型不在白名单 403、账户停用 403；每次调用累计 `quota_used` 与 `last_used_at`
- **渠道管理**：编辑（API Key 留空则保持不变）、暂停/启用、删除；新增**优先级**（大者优先路由）、**权重**、**标签**、24h 请求数与成功率（`relay_events.channel_id` 记录）
- **模型管理**：编辑、暂停/启用、删除；被启用渠道或玩家市场上架引用时拒绝删除（避免孤儿模型被 0 价路由）
- **用户管理**：编辑邮箱 / 角色 / 重置密码（重置后首次登录强制改密）、暂停/启用、注销；不能停用自己或管理员，至少保留一个管理员
- **公告管理**：编辑、启用/停用、删除
- **市场管理**：管理员可删除任一下架，连该上架的中转记录一并清理
- **迁移**：旧库启动时自动补列（`api_keys`: expired_at/quota_limit/quota_used/model_limits/last_used_at；`channels`: priority/weight/tag），可重复执行
- 验证：单测 14/14（含旧库迁移、令牌状态、渠道优先级）；live 验收 54 项通过；浏览器 6 个管理页操作按钮/弹窗与中英切换 0 JS 错误

## v0.5 新增（独立页面 + 品牌叙事 + 西欧编辑式视觉）

- **独立网页路由**：`/` 首页、`/pricing` 模型广场、`/rankings` 排行榜、`/market/official` 官方市场、`/market/free` 玩家市场、`/login`、`/register`、`/console/*` 控制台，均可用浏览器前进后退与直链访问；服务端对非 `/api`、`/admin`、`/v1` 路径回落首页，未知 API 仍返回 404 JSON
- **首页重构**：项目介绍、要解决的问题（三处）、我们的做法、技术栈、为什么选择我们，配一幅内联 SVG 中继/账本示意图
- **市场细分**：官方市场与玩家市场拆成各自页面；官方标「平台直营」，玩家市场显示排名、积分/百万（入/出）、用量、24h 成功率、到期与续期/下架
- **西欧编辑式视觉**：冷瓷底色、松绿主色、黄铜点缀、衬线标题 + grotesque 界面字体、瑞士网格与清晰层级；背景为极淡 SVG 纹理（约 100 字节），无位图资源；三套配色（松绿/石青/石墨）+ 明暗 + 三种导航布局
- 保持单文件交付：CSS/JS/SVG 全部内联，不增额外请求

## v0.3 新增

- **公告系统**：管理员后台发布/置顶/删除公告，公开首页与_console_概览展示
- **多语言**：中文 / English 一键切换（localStorage 持久化），错误码客户端映射翻译
- **24h 用量统计**：用户与全站近 24 小时请求数 / 输入输出 Token / 积分消耗
- **最近 100 条计费**：用户与管理员账单页默认返回最近 100 条
- **排行榜**：最佳 24 小时用户榜 + 模型调用量榜（24h / 7d 窗口），公开首页展示模型榜
- **双市场**：官方市场（管理员上架、积分买断 Key）+ 自由市场（用户发布**单模型**渠道）
  - 自由市场按**用量(Token)**排行；每条上架 **30 天有效**，可提前续期，到期自动删除；全平台**上限 1000**
  - 发布条件：积分 ≥ 100；模型须在平台目录中
- **中转代理** `POST /v1/chat/completions`：用户 API Key 鉴权 → 路由官方渠道或自由市场（按用量优先）→ 转发上游（含 SSE 流式）→ 按模型价格扣积分
  - 自由市场成交：卖家得 80%、平台收 20%；官方渠道收益归平台
  - 流式请求注入 `stream_options.include_usage` 精确计费；无 usage 时按字符估算并标记 `estimated`
- **读写分离连接池**：1 写 + 3 读 SQLite 连接（WAL），公共/热路径走读池，写事务串行保证账本一致

## v0.4 新增（对齐 New API 源码结构）

- **货币统一积分**：模型单价、账单、转账、市场全部以积分计（1 积分 = 1 计费单位），移除多币种展示
- **供商分类 + 模型详情**：模型广场按供商（vendor）侧栏分类，卡片/表格视图切换、M/K 单位切换、搜索与排序；模型详情弹窗展示供商/描述/输入输出积分单价（参照 New API `features/pricing` 的 vendor sidebar + toolbar + model-details 结构）
- **排行榜增强**：period 今日/本周/本月（对齐 New API `RankingPeriod`），模型榜带供商列，公开首页展示
- **市场改为按量中转**：移除买断；官方/自由市场均按 Token 计费；新增**最近一天请求成功率**（`relay_events` 记录每次中转成败，48h 自动清理）；游客可浏览
- **多布局 + 主题预设**：侧栏/顶部/紧凑三种布局；Anthropic/Default/Underground 三套预设 + 明暗切换（外观菜单，localStorage 持久化）
- **首页精美案例**：4 个内联 SVG 案例卡（智能客服/代码助手/多语翻译/数据摘要），零 raster 资源、省容量
- **模型管理页**：管理员维护供商、积分单价、启用状态

## v0.4.1 审计修复（转账/充值/保留/级联）

- **转账**：用户间原子转账（防自转/防透支/目标须存在且激活），双方账本各记一笔，积分守恒。
- **充值**：管理员发放/扣减写入账本（`admin_grant`/`admin_deduct`），积分页可见充值记录。
- **保留期统一 60 天**：账单、积分账本、中转日志超过 60 天自动删除（原 90 天/48 小时已改）。
- **30 天不活跃清退**：零积分且 30 天未活跃的普通用户**每小时自动**删除（原 365 天手动），级联清除其市场上架、密钥、中转日志，账单去关联。
- **级联漏洞修复**：删除用户（手动/自动）现在同步删除其市场上架与中转日志，杜绝孤儿上架被代理路由导致的「买家不扣费但上游已调用」免费调用漏洞。
- **结算健壮性**：中转结算对已不存在的卖家不再整笔失败，收益归平台。
- 验证：单测 10/10（含 60 天保留/30 天清退/级联）、live HTTP 审计 28/28、浏览器账本显示 0 错误。

## SQLite 在上万用户下会不会卡？

结论：**注册/浏览型上万用户不会卡；瓶颈在并发写，不在用户数。**

- SQLite WAL 模式允许「多读 + 单写」并发。上万注册用户的读请求（模型列表/排行/公告/账单）由 3 个读连接分担，互不阻塞写。
- 写（转账/购买/扣费）串行化在一个写连接上，配合 `busy_timeout=5000` 与事务，保证**不双花、不透支**；NVMe 上每秒可承受数千写事务。
- 真正的上限是**单写连接的写吞吐**与单机磁盘 IO。若并发写持续超过单机能力，迁移 PostgreSQL（账本逻辑不变，仅换存储层）。
- 已做防护：请求体上限 `GATEWAY_MAX_BODY_MB`（默认 128 MB）、API 60s 超时（SSE 中转除外）、连接池隔离读写、索引覆盖账单/账本/密钥哈希/市场排行。

## 许可证

AGPL-3.0。作为网络服务部署并修改时，需按 AGPL 向用户提供对应源码。
