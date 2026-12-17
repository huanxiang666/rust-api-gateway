# Rust Gateway

仿 [New API](https://github.com/QuantumNous/new-api) 模式的轻量 AI API 网关，用 Rust 重写。单二进制 + SQLite，为**有限服务器配置**与**高并发**设计：内存占用极低、SQLite WAL 事务账本、请求体/超时硬上限，面向成千上万并发不炸服务。

![公开首页](docs/public.png)
![管理控制台](docs/console.png)

## 核心特性

- **完整用户体系**：注册（图形验证码）、登录、注销、会话恢复；PBKDF2-HMAC-SHA256（10 万轮 + 随机盐）密码哈希
- **默认管理员**：首次启动内置 `admin / admin`，**首次登录强制修改**为符合规则的密码（8–128 位，含字母+数字，或 ≥12 位；不能为 admin 或与用户名相同）
- **角色分离**：普通用户只见自己的令牌/积分/账单/市场；管理员额外拥有渠道、用户、全部账单、平台统计、系统设置
- **令牌自助管理**：创建 / **查回** / 撤销自己的 API Key（New API 同款体验）；密钥用 ChaCha20-Poly1305 加密落盘，列表只显示前缀
- **积分制度**：清晰账本（每笔变动有类型/余额/备注），用户间转账（原子事务、防自转/防透支），管理员发放/扣减
- **Key 交易市场**：用户上架自己的 Key + API 地址，他人用积分购买；平台担保结算，**收取 20% 服务费**（卖家得 80%），购买后可查看 Key
- **上游一键同步**：渠道配置 Base URL + Key 后，一键从上游 `/v1/models` 拉取模型名入库（New API 兼容）
- **模型广场 / 计费**：公开价格表，按币种最小单位精确计价（CNY/USD/EUR 2 位、JPY 0 位、KWD 3 位）
- **隐私保留**：不记录请求正文；一键清理 365 天无积分不活跃账户（账单去关联），账单仅保留 90 天
- **抛光 UI**：设计系统 + 暗色/亮色主题、侧栏导航、卡片/表格/弹窗/Toast，响应式

## 快速开始

```sh
cargo build --release
GATEWAY_BIND=127.0.0.1:3000 GATEWAY_DATA_DIR="$PWD/data" ./target/release/rust-api-gateway
```

打开 `http://127.0.0.1:3000`，用 `admin / admin` 登录，按提示设置新密码。单文件免安装，数据落在 `GATEWAY_DATA_DIR`（`gateway.db` + `secret.key`）。

预编译二进制（Linux x86_64/ARM64、Windows x86_64、macOS x86_64/ARM64）见 GitHub Actions 的 **Build release artifacts** 产物。

## 技术栈

Rust · Axum · SQLite(WAL, bundled) · ChaCha20-Poly1305 · PBKDF2 · reqwest(rustls)。前端为内嵌单页应用，无独立构建步骤。

## 安全说明

- 密码哈希存储，不可逆；密钥加密存储，仅所有者可查回
- 注册需图形验证码（一次性、5 分钟过期）；管理接口默认拒绝未授权访问
- 积分转账/市场购买为 SQLite 事务，防双花、防透支、防自转
- 会话 7 天过期、注销即失效；请求体 2 MiB、请求 60s 超时上限

## 路线图（尚未实现）

- 上游请求转发代理（`/v1/chat/completions` 流式中转 + 按量扣积分）
- 上游价格同步（New API ratio 兼容）、登录失败限流
- 多实例共享存储（当前为单实例 SQLite；更高写入吞吐可迁 PostgreSQL）

## 许可证

AGPL-3.0。作为网络服务部署并修改时，需按 AGPL 向用户提供对应源码。
