# 灵犀 Rapport

自建的跨洲远程桌面。主要场景：在欧洲用 Windows 电脑，稳定地远程控制中国大陆一台无人值守的电脑。

- **连接稳**：直连优先，打洞失败自动走中继；选路按实测质量决定，针对欧洲 ↔ 大陆线路优化。
- **安全**：密码只在被控端本机验证（PAKE），服务器不经手密码和画面；即使服务器被攻破，也不能借此控制任何电脑。
- **简单**：主流程只有"输入 ID → 连接"。
- **多平台**：先做 Windows，代码从第一天起保持可移植到 macOS、Linux。界面支持多语言（首批简体中文、英文）。

> 状态：**开发中，尚不可用**。阶段 1（局域网技术验证）收尾中，总结见 [docs/stage1-summary.md](docs/stage1-summary.md)。许可证待定。

## 当前进度

| 阶段 | 内容 | 状态 |
|---|---|---|
| 0 | 设计文档、仓库骨架、三平台 CI | ✅ 完成 |
| 1 | 局域网内能看能控（采集、编码、WebRTC、键鼠），选定 WebRTC 库 | 🚧 收尾中（待测端到端延迟） |
| 2 | 跨网 MVP：信令、PAKE 认证、中继、无人值守 | 计划中 |
| 3 | Windows 日常可用：系统服务、登录界面、断线恢复、剪贴板、文件、安装包 | 计划中 |
| 4 | 多地域中继、运维后台 | 计划中 |
| 5 | macOS、Linux | 计划中 |
| 6 | 发布准备：代码签名、安全审查 | 计划中 |

详细任务和验收标准见 [docs/milestones.md](docs/milestones.md)，变更记录见 [CHANGELOG.md](CHANGELOG.md)。

## 架构一览

```
          信令服务（Rust）── 只负责"介绍"双方，看不到密码和画面
              │ wss
   ┌──────────┴──────────┐
控制端 ◀══ P2P 直连 ══▶ 被控端
   └──── 失败时经 coturn 中继（只转发密文）────┘
```

完整设计见 [docs/PROJECT_BRIEF.md](docs/PROJECT_BRIEF.md)、[docs/protocol.md](docs/protocol.md)、[docs/security.md](docs/security.md)。

## 目录

| 路径 | 内容 |
|---|---|
| `crates/` | Rust 代码：`protocol`、`crypto`、`session`、`transport`、`capture`、`encoder`、`decoder`、`input`、`i18n`、`agent`（被控端）、`viewer`（阶段 1 开发用控制端）、`signal-server`（信令） |
| `apps/client/` | 桌面客户端（Tauri 2 + React） |
| `proto/` | Protobuf 协议定义，客户端与服务端的唯一契约 |
| `locales/` | 多语言资源（Fluent `.ftl`），Rust 和界面共用 |
| `docs/` | 设计文档与架构决策记录（`docs/adr/`） |
| `spikes/` | 一次性技术实验，不属于产品代码 |
| `tools/` | 辅助工具，如线路摸底 `netprobe` |

## 开发环境

| 工具 | 说明 |
|---|---|
| Rust | 通过 rustup 安装；版本由 `rust-toolchain.toml` 锁定，首次构建时自动下载 |
| Windows 上 | Visual Studio Build Tools（"使用 C++ 的桌面开发"） |
| Node.js | LTS 版本（控制端界面，阶段 1 起需要） |
| 可选 | `cargo install cargo-deny`（本地跑依赖检查）、GitHub CLI `gh` |

## 常用命令

```powershell
cargo build --workspace
cargo test --workspace
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo deny check
```

CI（GitHub Actions）在 Windows、macOS、Linux 上运行以上检查。

## 参与开发

项目约定（编码规范、安全红线、多语言、提交与分支规则）见 [AGENTS.md](AGENTS.md)，人和 AI 都须遵守。要点：

- 不直接推送 `main`，所有改动走 PR，CI 全绿后 squash 合并；
- 每个 PR 在 [CHANGELOG.md](CHANGELOG.md) 的"未发布"部分记一笔；
- 修改 `proto/` 须负责人确认。

## 许可证

尚未确定，首个可发布版本前决定。仓库公开可见，但在选定许可证之前，未经许可不得复制或分发。
