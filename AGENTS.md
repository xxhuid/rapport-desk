# AGENTS.md · 灵犀 Rapport 项目约定

> 所有参与开发的 AI（Claude Code、Antigravity 等）和人共同遵守本文件。`CLAUDE.md` 只指向本文件。
> 需求与架构背景见 [`docs/PROJECT_BRIEF.md`](docs/PROJECT_BRIEF.md)；正式设计以 `docs/` 下的文档为准。
> 状态：**草案，待负责人确认**。

---

## 1. 项目一句话

自建的跨洲远程桌面：Rust 核心 + Tauri 2 控制端 + Rust 信令 + coturn 中继。服务器被攻破也不能借此控制用户电脑。

**主场景**：欧洲 Windows 电脑（多数时间做控制端）远控中国大陆一台**无人值守**的电脑。设计、测试、选路都优先满足这条路径。

## 2. 平台范围

| 角色 | 首发 | 必须保持可移植 |
|---|---|---|
| 控制端 | Windows | macOS、Linux（X11） |
| 被控端 Agent | Windows | macOS、Linux（X11） |

- 每台电脑装同一个客户端，**既能控制别人、也能被控制**。
- 平台相关代码只允许出现在 `capture`、`encoder`、`decoder`、`input`、`keystore`（机密存储、目录权限）、`ipc`（本机命名管道）、`agent`（服务宿主部分）和 `apps/client` 的平台适配层，用 trait + `#[cfg(target_os = ...)]` 隔离。其他 crate 必须能在三个平台上编译。
- CI 从第一天起在 Windows / macOS / Linux 三平台构建（未实现的平台模块返回 `Unsupported` 错误即可，但必须能编译）。

## 3. 技术栈

| 部分 | 选型 |
|---|---|
| 语言 | Rust（stable，版本由 `rust-toolchain.toml` 锁定，edition 2024）；界面 TypeScript + React |
| 异步 | `tokio` |
| 信令 | `axum` + WebSocket |
| 协议 | Protobuf：Rust 用 `prost`，TS 用 `ts-proto`；`proto/` 是唯一契约 |
| 传输 | WebRTC：**`webrtc-rs`**（ADR 0001），只在 `crates/transport` 中直接使用，其他 crate 不得依赖它 |
| 密码 | 临时密码 `spake2`；长期密码 `opaque-ke`；比较用 `subtle` |
| 签名 | Ed25519（`ed25519-dalek`） |
| 错误 | 库 crate 用 `thiserror`；二进制入口可用 `anyhow` |
| 日志 | `tracing` + `tracing-subscriber` |
| 控制端 | Tauri 2 只做界面外壳；**视频由 Rust 解码并原生显示**（ADR 0002；Windows：Media Foundation + D3D11），不经过 WebView |
| 中继 | coturn（只写配置与部署脚本） |

新增依赖必须在 PR 描述中说明理由；优先选维护活跃、下载量大的库；许可证须通过 `cargo deny`。

## 4. 仓库结构

GitHub 私有仓库 `rapport-desk`。crate、二进制、代码标识符统一用 `rapport` 前缀（如 `rapport-protocol`）。

```
rapport-desk/
├── AGENTS.md / CLAUDE.md
├── proto/               # Protobuf 定义（改动须负责人确认）
├── crates/
│   ├── protocol/        # proto 生成的类型 + 版本协商
│   ├── crypto/          # PAKE、签名、设备密钥、恢复令牌
│   ├── session/         # 会话状态机、心跳、重连
│   ├── transport/       # WebRTC 封装（对上层隐藏具体库）
│   ├── capture/         # 屏幕采集（按平台）
│   ├── encoder/         # 硬件编码 + OpenH264
│   ├── decoder/         # 控制端解码 + 原生显示（ADR 0002）
│   ├── input/           # 键鼠注入（按平台）
│   ├── keystore/        # 本地数据：机密存储 SecretStore（按平台：Windows DPAPI）、数据目录、目录权限、日志文件
│   ├── ipc/             # 本机 IPC：控制端 ↔ 被控端（Windows 命名管道）
│   ├── agent/           # 被控端：系统服务 + 工作进程
│   ├── controller/      # 控制端连接：本机被控端通道、控制端密钥、地址簿、连接流程
│   └── signal-server/   # 信令服务
├── apps/client/         # Tauri 2 桌面客户端
├── admin/               # 后台管理（阶段 4）
├── deploy/              # docker-compose、coturn、chrony、防火墙
├── tools/               # 一次性工具（如 netprobe）
└── docs/                # 协议、安全、里程碑、ADR（docs/adr/NNNN-标题.md）
```

## 5. 编码规范

### Rust

- `cargo fmt` 无差异；`cargo clippy --all-targets -- -D warnings` 无警告。
- 非测试代码**禁止** `unwrap()` / `expect()`，确属不可能失败的地方用 `expect("原因")` 并加注释说明。
- 禁止 `unsafe`，平台 FFI 除外；每个 `unsafe` 块上方写 `// SAFETY:` 说明为何成立。
- 机密类型（密钥、令牌、密码）：实现 `Zeroize`/`ZeroizeOnDrop`，**不实现 `Debug`/`Display`**（或手写成输出 `[REDACTED]`），不得进入日志。
- 机密比对一律 `subtle::ConstantTimeEq`。
- 时间一律 UTC Unix 时间戳（秒或毫秒，字段名带单位后缀，如 `expires_at_s`），只在界面转换时区。
- 所有来自网络的消息先校验长度和格式，再处理。
- **Windows 定时器**：被控端和控制端的进程入口必须调用 `timeBeginPeriod(1)`，并用 `SetProcessInformation` 设置 `PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION`（Windows 11 对无窗口进程会忽略前者；ADR 0001）。
- Release profile：`lto = true`、`codegen-units = 1`、`strip = true`、`panic = "abort"`。**禁止 UPX 等压缩壳。**

### TypeScript

- `strict` 模式；ESLint + Prettier；不用 `any`（确实需要时加注释说明）。
- 界面不接触任何机密：密码输入后立即交给 Rust 侧，不存 `localStorage`。

### 语言

- 代码标识符、代码注释、提交信息、日志：**英文**。
- 设计文档、README、给负责人的说明：**中文**。
- 界面文案：一律走多语言资源（见下），开发时以中文和英文为准。

### 多语言（i18n）

桌面端（控制端界面、托盘、被控端浮窗与提示）、后台管理、信令服务中所有面向用户的文字**从第一天起**都必须支持多语言。

- **单一格式：[Fluent](https://projectfluent.org/)（`.ftl`）**。Rust 侧用 `fluent-bundle`，React 侧用 `@fluent/react`，两边共用同一套资源文件和消息 ID。
- 资源位置：`locales/<BCP 47>/*.ftl`，如 `locales/zh-CN/client.ftl`、`locales/en/client.ftl`。
- 首批语言：**简体中文 `zh-CN`、英文 `en`**（`en` 为回退语言）。新增语言只加资源文件，不改代码。
- 默认跟随操作系统语言，用户可在设置中切换，切换即时生效。
- **禁止在代码里写死给用户看的文字**（包括 Rust 里弹出的系统通知、托盘菜单、安装程序）。ESLint 规则检查 JSX 中的裸字符串；CI 检查各语言的消息 ID 是否齐全（缺失时构建警告，`zh-CN` 和 `en` 缺失时构建失败）。
- 拼接句子用 Fluent 的参数和复数规则，不用字符串拼接。
- 日期、时间、数字按当前语言格式化（`Intl` / `icu` 系列库）；时间按本地时区显示。
- 界面布局不依赖文字长度（德语等语言文字可能长 30%+）；暂不支持从右到左（RTL）的语言，但不写死左右方向，留出余地。
- 协议不传用户可见的文字，只传代码和参数（`docs/protocol.md` 3.5）。
- 服务端：信令本身几乎不产生用户可见文字；将来的公告、邮件按客户端上报的 `locale` 选择语言。后台管理界面同样用资源文件。

## 6. 安全红线（违反即不可合并）

1. 服务器（信令、中继、后台）**永远不经手密码、画面、键盘、剪贴板、文件内容**。
2. SDP 中的 DTLS 指纹必须用 PAKE 共享密钥签名，收到后先验签，失败立即断开。
3. 设备上线必须签名；展示 ID 只是门牌号，身份是公钥。
4. 更新包必须验签。
5. 被控端会话期间始终显示"正在被远程控制"提示，可一键断开（无人值守也不例外）。
6. 日志不得出现密码、令牌、密钥、会话内容。
7. 不复制 AGPL/GPL 代码（RustDesk、Sunshine 只能阅读参考）；Chromium Remote Desktop（BSD）可参考，引用片段须保留版权声明。
8. 安全相关代码（`crypto`、鉴权、签名、更新）的改动必须**单独会话审查**后才能合并。

## 7. 测试要求

- 每个 crate 都要有单元测试；协议编解码、PAKE、签名、令牌必须有测试，包括**错误路径**（篡改、重放、过期、超长消息）。
- 平台相关模块无法在 CI 中测试的部分，在 PR 中写出**真机测试步骤、预期结果、要收集的日志**，由负责人执行。
- CI 必须全绿：`fmt`、`clippy`、`test`（三平台）、`cargo audit`、`cargo deny`、`npm audit`。
- 提交 `Cargo.lock` 和 `package-lock.json`。

## 8. Git 与提交

- **不直接推送 `main`**：在功能分支开发（`feat/…`、`fix/…`、`docs/…`），开 PR，CI 全绿后 squash 合并。`main` 有 GitHub 分支规则（ruleset "main: PR + CI"，2026-12-11 起）：只能经 PR 合并、只允许 squash、不能强推或删除，`rustfmt`、三平台 `clippy + test`、`cargo-deny`、界面检查必须通过。仓库已开启自动合并：PR 可设为 CI 全绿后自动合并；安全相关 PR 仍须审查完成后才能设置。
- 提交信息用 Conventional Commits，英文，如 `feat(signal): add device heartbeat`。
- **每个 PR 都要更新 `CHANGELOG.md`** 的"未发布"部分（中文，写给负责人看：改了什么、对使用有什么影响）；README 中的进度表在阶段完成时更新。
- 版本号：工作区统一一个版本号（根 `Cargo.toml` 的 `workspace.package.version`），每个阶段完成时升次版本号（阶段 1 结束 → 0.2.0），在 `main` 上打标签 `vX.Y.Z`；打标签须负责人确认。
- **提交信息和 PR 中不加任何 AI 署名**（不加 `Co-Authored-By: Claude` 等）。
- 不提交机密：`.env`、私钥、证书、`config.json`（netprobe 等工具的真实配置）。

## 9. 工作方式

1. **先文档，后代码**：每个阶段先出设计/计划，负责人确认后再实现。
2. **小步可运行**：每个里程碑都能实际运行并验收。
3. **`proto/` 是唯一契约**：修改须负责人确认，只做向后兼容的改动（只增字段，不删、不改语义）。
4. **多 AI 协作**：按模块划分负责范围，同一时间一个模块只有一方在改。
5. 重要技术决策写 ADR（`docs/adr/`），包括：WebRTC 库选择、控制端解码方案、选路策略。
6. Windows 上 Claude 桌面应用不读取 PowerShell 配置文件：`cargo`、`node` 等必须在系统环境变量 PATH 中。

## 10. 待定事项（定了就更新本节）

| 事项 | 何时定 | 依据 |
|---|---|---|
| 选路策略、信令与中继放哪里、是否买香港 VPS（ADR 0003） | 阶段 2 部分已定（优化线路 VPS + 直连优先 + TCP/TLS 兜底）；跨境选路阶段 4 定稿 | ADR 0003、`tools/netprobe` 大陆端数据、T2-4/T2-5 |
| 项目许可证（开源还是闭源） | 首个可发布版本前 | 负责人；在此之前依赖只选**与闭源兼容**的许可证（MIT、Apache-2.0、BSD、ISC、Zlib、MPL-2.0 等），禁止 GPL/AGPL/LGPL 静态链接，两条路都不堵死 |
| 后台技术栈（Rust 或 Java/星云） | 阶段 4 前 | 负责人 |
| 大陆访问海外信令的抗干扰方案 | 已定基线（2026-12-04）：`wss` + 443 + 正规域名证书 + 多信令地址；阶段 2 记录连接成功率和断线次数（T2-9、T2-11），不达标再加措施 | `docs/milestones.md` 5.6 |
