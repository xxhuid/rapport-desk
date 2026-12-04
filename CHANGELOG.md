# 变更记录

本文件记录每个版本面向使用者和开发者的重要变更，格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循[语义化版本](https://semver.org/lang/zh-CN/)。

- 每个 PR 在"未发布"下记一笔，按类别归入：**新增**、**变更**、**修复**、**移除**、**安全**、**文档**。
- 发布时把"未发布"改成版本号和日期，并打 Git 标签 `vX.Y.Z`。
- 1.0.0 之前，次版本号（0.**Y**.0）的升级可能包含不兼容变更；协议的兼容性另由 `proto/` 的 `protocol_major/minor` 管理（见 `docs/protocol.md` 第 5 节）。

## [未发布]

### 新增

- **画质模式**（milestones 1.6 / 1.7）：`rapport-client` 工具条新增"画质"按钮，点击在"自动 → 清晰优先 → 流畅优先"之间切换，被控端立即按新模式重选分辨率。自动：带宽估计 ≥ 6 Mbps 时最高 1440p，否则 1080p；清晰优先：≥ 15 Mbps（如局域网）时用原生分辨率（4K 屏就是 4K）；流畅优先：始终 ≤ 1080p。升档要求条件持续 10 秒、降档立即，避免来回切换。被控端不再默认把画面压到 1080p，`--max-height` 改为可选的上限。
- 被控端（开发模式）新参数：`--quality auto|clarity|smooth`（起始画质模式）、`--start-kbps`（起步码率，默认 10000）；`--max-kbps` 默认从 8000 提高到 20000。
- 被控端静止画面自动变清晰：画面停止变化 0.3 秒后，把最后一帧再编码约 10 次（每 0.1 秒一次），逐次补足细节，停下来后小字很快变锐利；码率开销很小。
- 控制端键盘捕获（milestones 1.7）：会话画面有键盘焦点时，`rapport-client` 用低级键盘钩子接管所有按键，Win、Alt+Tab、Ctrl+Esc 等系统快捷键发给对方而不是在本机生效；按 **Ctrl+Alt+Home** 把键盘还给本机，点一下画面或切回窗口重新接管；失去焦点时停止接管并让对方松开所有按键。"仅查看"时不接管键盘。会话开始后工具条显示 8 秒提示。Ctrl+Alt+Del、Win+L 是 Windows 的安全按键，程序无法拦截，仍作用在本机。钩子放在一个辅助进程里（客户端带 `--keyboard-hook` 参数再启动一份自己，会话结束或客户端退出时自动退出）：实测 Windows 在"装了低级键盘钩子的 WebView2 宿主进程"位于前台时，不调用任何低级钩子，放在主进程里会完全失效。2026-12-04 两台电脑实测通过：Win、Alt+Tab 作用在被控端，Ctrl+Alt+Home 后作用在本机，点画面后恢复。排查用：设置环境变量 `RAPPORT_KEYBOARD_SELFTEST=1` 后，每次接管键盘时客户端自测一次钩子并写入日志。
- 开发模式被控端新增 `--no-input`：只给查看权限、拒绝键鼠，用于在同一台电脑上测试控制端而不形成键鼠回环。
- **正式控制端界面首版** `apps/client`（Tauri 2 + React，milestones 1.7 首个任务）：连接页（地址、配对码、仅查看）→ 远端画面 + 顶部工具条（断开、全屏、统计），连接失败或会话结束时显示原因。画面不经过网页：由 Rust 解码后画在叠在网页上方的原生子窗口里，只把工具条所在位置"挖空"露出网页（ADR 0002 风险项验证通过，记录见 ADR）。界面从第一页起支持中文和英文，默认跟随系统，可即时切换；所有界面文字在 `locales/*/client.ftl`，代码里出现裸文字时 ESLint 报错。阶段 1 仍需 `dev-lan` 功能才能连接。本机已测：连接、画面、全屏、缩放、断开、配对失败提示、语言切换；键鼠控制留到两台电脑测试。
- CI：三平台构建前先编译界面，Linux 安装 WebKitGTK；新增界面检查（TypeScript、ESLint、Prettier、`npm audit`）。`apps/client/.npmrc` 固定使用 npm 官方源，保证锁文件与 CI 一致（只影响本项目，其他项目仍用全局配置的镜像）。
- **第一次端到端远控**（阶段 1 局域网开发模式，需 `--features dev-lan`，默认构建与发布构建不含）：被控端 `rapport-agent` 打印一次性配对码并监听 TCP 47600；开发用控制端 `rapport-viewer <IP> <配对码>` 配对后建立 WebRTC 连接（校验 DTLS 指纹），显示远端画面并发送键鼠。被控端按带宽估计调整码率、响应关键帧请求、去重发送光标形状；会话结束（断线、挂断、心跳超时）先释放所有按键再退出。本机自测：连接、指纹校验、推流、RTT 1–7 ms、关闭查看端后 3 秒内被控端检测到并退出。两台电脑的测试说明见 `docs/tests/T1-lan-two-machines.md`，延迟测量页 `tools/latency-clock`。
- 会话层 `rapport-session`：控制端/被控端会话状态机。握手前不接受输入；每条输入按授予的权限检查（无权限丢弃并提示，每秒最多一次）；心跳每秒一次、3 秒无消息判定断线并释放所有按键；对方挂断或收回键鼠权限时同样释放；光标形状去重（相同形状只发一次）；所有收到的消息先校验长度和格式。数据通道枚举 `Channel` 移入 `rapport-protocol`。
- 控制端解码与显示 `rapport-decoder`（ADR 0002）：Media Foundation 硬件解码（DXVA），画面留在 GPU 上直接显示到窗口；窗口大小变化时自动适配并保持比例（留黑边），提供"窗口坐标 → 远端归一化坐标"换算供鼠标使用。本机"采集 → 编码 → 解码 → 显示"中位数 2.4 ms、p99 7.5 ms。工具 `decode-view`。
- 传输层 `rapport-transport`（webrtc-rs）：控制端发起、被控端应答；按协议建立 5 个数据通道（光标通道不可靠，其余可靠有序）；被控端发送 H.264 视频，控制端收到完整帧，丢包时自动请求关键帧，被控端能收到关键帧请求；被控端带拥塞控制（GCC，节奏器 2.5 倍）并向上报告带宽估计；DTLS 指纹导出与常量时间核对；支持 Trickle ICE 与 ICE 重启。本机回环集成测试覆盖协商、指纹、全部通道双向收发和视频。
- Windows 键鼠注入（`SendInput`）：按物理键位（USB HID → 扫描码，覆盖全键盘、小键盘、F13–F24、日韩输入键）、Unicode 文本模式（中文等不受输入法影响）、多显示器绝对坐标（本机 4K/200% 缩放实测 0 像素误差）、滚轮与侧键、Caps/Num/Scroll Lock 同步、断开时释放所有按键防止卡键。
- 测试工具 `input-check` 与真机测试说明 `docs/tests/T1-5-input-local.md`。
- 发现：Windows 拦截向管理员窗口的键鼠注入时不报错（静默丢弃）；已在代码中注明，并把"检测管理员窗口并提示控制端"列入 1.6。
- 修复：Unicode 文本模式在微软拼音输入法启用时出现乱码（T1-5 发现）。三种方式对比实验后改为向焦点控件发送 `WM_CHAR`，中英文模式下 15 个测试字符（含中日韩和 emoji）全部正确，且不动用剪贴板。微信、cmd 不接受这种方式输入的 emoji，因此 emoji 等 BMP 以外字符改为借用剪贴板粘贴，粘贴后恢复原内容、不进入剪贴板历史；剪贴板里有图片、文件或富文本时不借用，以免破坏用户数据。（局限：从浏览器、Word 等复制的富文本也属于此类，此时 emoji 在微信、cmd 中仍会丢失；完整方案随 1.6 剪贴板同步实现。）
- Windows 视频编码：GPU 上完成颜色转换和缩放（BGRA→NV12，BT.709），Media Foundation 硬件编码（本机 NVIDIA NVENC），低延迟、无 B 帧、一进一出、按需关键帧；本机实测每帧编码 1080p 约 2 ms、1440p 约 7.5 ms、4K 约 10 ms。
- 软件编码兜底 OpenH264：只加载思科官方 DLL，并校验 SHA-256；硬件编码失败时自动切换，失败原因逐条记录；使用多线程编码（T1-3 单线程时 1080p 视频场景每帧 40–117 ms）。
- 测试工具 `encode-bench` 与真机测试说明 `docs/tests/T1-2-encode.md`；`capture-bench` 在显示器增减时重新打印显示器列表。
- Windows 屏幕采集（DXGI Desktop Duplication）：画面留在 GPU 上交给编码器，带变化区域、光标位置与形状（彩色 / 单色 / 掩码三种转换为 RGBA）、分辨率或桌面切换后自动重建；本机 4K 实测每帧处理约 0.05–0.08 ms。
- 采集测试工具 `capture-bench` 与真机测试说明 `docs/tests/T1-1-capture.md`。

### 修复

- **局域网画面严重马赛克、长期不消失、工具条显示 1 帧/秒**（两台电脑实测发现）。原因有三，均已修复：
  1. 控制端用的 webrtc-rs 组帧器 `SampleBuilder` 最多缓存 64 个包，超过约 75 KB 的帧（1080p/1440p 的关键帧、大面积变化的帧几乎都超过）开头部分会被**无声丢弃**——没有网络丢包也会发生，所以关键帧永远到不了解码器，丢包检测也看不到。改为自己写的组帧器：只交出完整的帧；缺包时先等重传（NACK，最多 350 ms），等不到就判定丢失，此后丢弃画面直到下一个关键帧并向被控端请求关键帧（每秒重试），**宁可停顿一下也不显示花屏**。
  2. 画面静止时被控端没有新帧可编，收到关键帧请求也发不出关键帧，花屏会一直留到那块区域变化。现在被控端保留最后一帧，收到请求时立即用它编一个关键帧。
  3. 码率从 1 Mbps 起步、每秒只涨约 8%，开头十几秒画面很糊。开发模式改为从 10 Mbps 起步（`--start-kbps`）。
- 丢包重传（NACK）的缓存从 1024 个包加大到 4096 个，控制端每 20 ms 补发一次重传请求（原 100 ms）。
- **需要把两台电脑上的程序都重新编译替换**：被控端 `rapport-agent.exe`（`cargo build --release -p rapport-agent --features rapport-agent/dev-lan`）和控制端（`apps\client` 里 `npm run build:lan`，或 `rapport-viewer`）。测试步骤见 `docs/tests/T1-lan-two-machines.md` 的 T1-9。
- 控制端键盘焦点"死区"：会话中点窗口标题栏、边框或从别的程序切回时，键盘焦点可能落在界面层（WebView）上，按键既不发给被控端也不在本机生效（例如 F1 两边都没反应）。现在规则是：**点画面，键盘归被控端；点标题栏、边框或按 Ctrl+Alt+Home，键盘归本机；切到别的程序再切回来，恢复离开前的状态；点工具条按钮不改变归属。**

### 文档

- ADR 0002（已接受）：控制端视频由 Rust 解码 + 原生显示（Windows：Media Foundation 硬件解码 + D3D11），Tauri 只做界面外壳；附对比实验 `spikes/decode-eval`（两方案延迟都只有几毫秒，WebView 方案 CPU 约为 4 倍，Linux 上 WebCodecs 不保证可用）。
- 确定高分辨率屏幕的编码分辨率策略（自动 / 清晰优先 / 流畅优先，按带宽在 1080p、1440p、原生之间选择），写入 milestones 1.6。
- 新增 README 和本变更记录；AGENTS.md 要求每个 PR 更新变更记录。
- ADR 0001（已接受）：WebRTC 库选定 webrtc-rs，拥塞控制列为阶段 2 专项；附对比实验 `spikes/webrtc-eval`（网络模拟器、合成视频、可显示延迟统计）。
- 实验发现：Windows 11 会忽略无窗口进程的 1 ms 定时器请求，被控端服务必须额外关闭定时器节流，否则延迟约高 10 倍。

### 其他

- CI 减少 GitHub Actions 分钟数消耗（私有仓库按分钟计费，12 月额度已用完）：PR 上只在 Windows 和 Linux 上编译测试，不做 release 构建；macOS 和 release 构建改为合并进 `main` 后或手动触发时运行。每次推送的计费分钟数约从 50 降到 25。

## [0.1.0] - 2026-12-02

阶段 0：设计与骨架。尚无可运行的远程桌面功能。

### 新增

- Cargo 工作区与 10 个 crate 骨架：`protocol`、`crypto`、`session`、`transport`、`capture`、`encoder`、`input`、`i18n`、`agent`、`signal-server`。
- `proto/rapport/v1/`：协议定义（`common`、`signal`、`peer`、`session`），用 protox + prost 生成 Rust 类型，无需安装 `protoc`。
- 设备 ID：Luhn 校验位与 `123 4567 8903` 显示格式。
- 多语言骨架：Fluent 资源 `locales/zh-CN`、`locales/en`，按系统语言自动选择，缺失时回退英文；测试保证各语言消息一致。
- CI：Windows / macOS / Linux 上的 `fmt`、`clippy`、测试、release 构建，以及 `cargo-deny`（安全公告、许可证、来源）。

### 文档

- 项目启动说明、项目约定（AGENTS.md）、协议规范、安全设计、里程碑、ADR 模板。
- 线路摸底工具 `tools/netprobe`。

[未发布]: https://github.com/xxhuid/rapport-desk/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/xxhuid/rapport-desk/releases/tag/v0.1.0
