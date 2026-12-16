# 开源发布准备

## 当前决定

用户选择 AGPL-3.0。当前仓库仍未纳入 Git，且许可证全文下载受本机网络超时阻断；未创建不完整或伪造的 LICENSE 文件。公开前必须从 FSF 正式文本复制完整 AGPL-3.0，并核对 `SPDX-License-Identifier: AGPL-3.0-only` 与依赖许可证清单。

## 项目状态

- 源码目录当前不是 Git 仓库，无远端与提交历史；GitHub CLI 未安装，本次未创建仓库、未推送代码。
- `.github/workflows/ci.yml`：Ubuntu、Windows、macOS 测试并构建 release；PR、main/master push 与手动触发。
- `.github/workflows/release.yml`：手动输入既有 tag，为 Linux x86_64/ARM64、Windows x86_64、macOS x86_64/ARM64 构建 artifact；不自动创建 GitHub Release，不做代码签名。
- 工作流引用 `actions/checkout@v4`、`Swatinem/rust-cache@v2` 和 `dtolnay/rust-toolchain@stable`；启用 `contents: read` 最小权限。
- Cargo.lock 应提交并由 CI `--locked` 强制一致。

## 对外发布前必须完成

1. 将当前源码纳入 Git 并检查完整历史、凭据、测试数据和备份文件；此目录当前不是 Git 仓库。
2. 放入完整正式 AGPL-3.0 文本；评估是否保留 New API 项目可见署名或参考实现归属，避免直接复制原项目的品牌/界面资产。
3. 运行 `cargo test --locked`、`cargo build --release --locked`、许可证审计和 secret 扫描。
4. 独立审查 workflow action 版本并考虑固定到完整 commit SHA；验证 aarch64 runner 对应平台可用、打包文件名和产物清单。
5. 为 tag 发布补签名/校验和、SBOM、源码包和 release notes；签名密钥只用 GitHub Secrets/HSM。
6. 不公开 `data/gateway-store.json`、`data/admin.token`、`.env`、日志、备份和真实账号数据。

GitHub Actions 文件本地 YAML 可解析，但未推送仓库，远端 runner 尚未执行。许可证全文缺失是公开发布阻断项。
