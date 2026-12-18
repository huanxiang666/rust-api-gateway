# Rust Gateway

仿 [New API](https://github.com/QuantumNous/new-api) 模式的轻量 AI API 网关，用 Rust 重写。单二进制 + SQLite，为**有限服务器配置**与**高并发**设计：内存占用极低、SQLite WAL 事务账本、请求体/超时硬上限，面向成千上万并发不炸服务。

![公开首页](docs/public.png)
![模型广场](docs/pricing.png)
![排行榜](docs/rankings.png)
![数据看板](docs/dashboard.png)
![令牌与 API 地址](docs/tokens.png)
![玩家市场](docs/market-free.png)
![渠道选模型](docs/channel-picker.png)
![分组倍率](docs/groups.png)
![模型档位管理](docs/modeladmin.png)
![玩家市场](docs/market-free.png)
![管理控制台](docs/console.png)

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

## 技术栈

Rust · Axum · SQLite(WAL, bundled) · ChaCha20-Poly1305 · PBKDF2 · reqwest(rustls)。前端为内嵌多页面 SPA（History API 路由，无独立构建步骤，单文件内联 CSS/JS/SVG）。

## 安全说明

- 密码哈希存储，不可逆；密钥加密存储，仅所有者可查回
- 注册需图形验证码（一次性、5 分钟过期）；管理接口默认拒绝未授权访问
- 余额转账/市场结算为 SQLite 事务，防双花、防透支、防自转
- 会话 7 天过期、注销即失效；请求体 2 MiB、请求 60s 超时上限

## 路线图（尚未实现）

- 上游**价格**同步（New API ratio 兼容）；当前已支持模型名一键同步
- 登录失败限流 / 验证码强度升级
- 多实例共享存储（当前单实例 SQLite；更高写入吞吐迁 PostgreSQL）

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
- **价格同步升级**：解析 New API `billing_expr` DSL（`len <= 272000 ? tier("0_272k", p*2 + cr*0.1 + cc*2.5 + cc12h*5 + c*10) : tier("272k_plus", ...)`），同步分组倍率（`group_ratio` / `usable_group`）与每档五类价格；已对 `https://api.888425.xyz/api/pricing` 实测：同步 18 个模型、9 个分组，`gpt-6.2-sol` 两档价格 $2/$10 与 $4/$15、缓存 0.1/0.2、缓存写入 2.5/5、12 小时 5/10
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
- 已做防护：请求体 2 MiB、API 60s 超时（SSE 中转除外）、连接池隔离读写、索引覆盖账单/账本/密钥哈希/市场排行。

## 许可证

AGPL-3.0。作为网络服务部署并修改时，需按 AGPL 向用户提供对应源码。
