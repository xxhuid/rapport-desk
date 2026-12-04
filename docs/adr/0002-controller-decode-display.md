# ADR 0002：控制端视频解码与显示方案

- 状态：**已接受**（负责人 2026-12-02 确认）
- 日期：2026-12-02
- 决策人：负责人
- 相关：`docs/milestones.md` 1.4、ADR 0001、实验 [`spikes/decode-eval`](../../spikes/decode-eval/README.md)

## 背景

控制端界面用 Tauri 2（WebView）。远端画面是 H.264 码流，需要决定由谁解码、怎么显示：

- **A：Rust 解码 + 原生显示**：系统硬件解码器解码，GPU 直接显示到原生窗口/图层上；Tauri 的 WebView 只负责工具条、对话框等界面。
- **B：WebView 解码**：Rust 把编码帧交给 WebView，用浏览器的 WebCodecs 硬件解码，画到 canvas。

约束：控制端要能跨 Windows / macOS / Linux；欧洲控制端多为笔记本、会话可能持续数小时；AGENTS.md 已注明"Linux WebKitGTK 的 WebRTC 弱，倾向 Rust 侧解码"。

## 候选方案

### 实测（Windows，RTX 4070 SUPER，实时采集+编码，同一进程计时）

| 输出 | 方案 | 采集→显示 p50 / p95 | CPU（20 秒） |
|---|---|---|---|
| 1080p | A | 4.2 / 14.1 ms | 0.8 s |
| 1080p | B | 9.0 / 21.8 ms | 未计入 WebView2 子进程 |
| 1440p | A | 4.7 / 15.7 ms | **0.9 s** |
| 1440p | B | 7.0 / 12.8 ms | **6.6 s**（主进程 1.3 s + WebView2 子进程 5.3 s） |

- "解码 + 显示"自身开销：A 约 0.3–0.5 ms，B 约 2.5–3 ms；都远小于跨洲网络延迟，**延迟不是决定因素**。
- **CPU：B 每帧约为 A 的 4 倍**（解码与绘制在 WebView2 子进程中）。

### 其他因素

| 因素 | A：Rust 解码 + 原生显示 | B：WebView + WebCodecs |
|---|---|---|
| Windows | ✅ 已实测（MF + DXVA + D3D11） | ✅ 已实测（WebView2） |
| macOS | 需实现：VideoToolbox + Metal | ✅ WKWebView（Safari 16.4+）有 WebCodecs，未实测 |
| Linux | 需实现：VA-API（或 OpenH264 软解）+ wgpu/OpenGL | ⚠️ **不保证**：WebKitGTK 2.44+ 才有，且多数发行版构建关闭（实验特性），硬件解码依赖 GStreamer VA-API |
| CPU / 电量 | 低 | 约 4 倍 |
| 与界面集成 | 难点：原生子窗口/图层嵌入 Tauri 窗口，WebView 工具条叠加在上方；窗口缩放、DPI、焦点需处理 | 简单：画面就是页面里的 canvas |
| 帧经过的边界 | 不离开 Rust 进程 | 每帧经 Tauri IPC 进入 WebView |
| 与协议/安全设计 | 解码在可控的 Rust 代码中 | 依赖 WebView 的 WebCodecs 行为（各平台实现不同） |

## 决定

**选 A：Rust 侧解码 + 原生显示**，Tauri WebView 只做界面外壳（连接页、工具条、设置、对话框）。

- Windows：Media Foundation（DXVA）+ D3D11，本实验代码即为起点。
- macOS / Linux：阶段 5 各自实现解码；显示层优先评估 `wgpu` 统一（D3D11/Metal/Vulkan/GL）。
- **B 的实现保留为备选**（实验代码在仓库中）：若 A 的窗口嵌入在 1.7 遇到无法解决的问题，Windows/macOS 可退回 B。

## 理由

1. **CPU 与电量**：同样画面 B 的 CPU 约为 A 的 4 倍，控制端常是笔记本、会话时间长。
2. **Linux**：B 在 Linux 上不可靠（发行版普遍未启用 WebCodecs），A 只依赖系统解码器或 OpenH264，可控。这与 AGENTS.md 已有的倾向一致。
3. **延迟**：A 略低（约 2 ms），且解码路径完全在我们手里，便于后续做"丢帧即请求关键帧"、低延迟显示（如允许撕裂的立即呈现）等优化。
4. **代价可控**：A 的主要风险是嵌入 Tauri 窗口，而 Tauri 2 支持在同一窗口内放置原生子视图；这一点在 1.7 首先验证（见后果）。

## 后果

- 好处：低 CPU、各平台可控、延迟最低。
- 代价：每个平台各写一套解码 + 显示（Windows 已有原型）；界面与画面分属两层，需处理叠放、缩放、DPI、焦点。
- 跟进（写入 `docs/milestones.md`）：
  1. **1.7 首个任务**：在 Tauri 窗口中嵌入原生 D3D11 子窗口显示画面，WebView 工具条浮在其上；验证缩放、DPI、全屏、焦点与键鼠捕获。失败则按"推翻条件"退回 B。
  2. 新建 `crates/decoder`（或并入 `transport` 下游）：从本实验的 `native` 原型整理出 Windows 解码 + 显示模块，trait 与 `encoder` 对称。
  3. Linux 上 WebKitGTK 的 WebCodecs 实测（虚拟机）仍需补做，结果记入本 ADR（影响 B 作为备选在 Linux 的价值）。

## 验证结果（1.7，2026-12-03）

风险项已在本机验证可行，**不触发推翻条件**：

- 视频是 Tauri 主窗口的原生子窗口（Win32 子窗口 + DXGI 翻转模型交换链），在 z 序上位于 WebView 之上，因此直接收到键鼠消息，不经过 WebView。
- 工具条的矩形从视频窗口的区域（`SetWindowRgn`）中挖去，WebView 在那里照常绘制和响应点击；页面在工具条移动或改变大小时把矩形（物理像素）报给 Rust。翻转模型交换链遵守窗口区域，挖洞处不会被画面覆盖。
- 窗口缩放、最大化、全屏切换时由 Tauri 的窗口事件同步子窗口大小；画面按比例留黑边。
- 已知限制：工具条只能是不透明矩形；窗口重新激活时 WebView2 可能拿走键盘焦点，页面在获得焦点时把焦点交回视频窗口。
- 键鼠经子窗口发往对方的真机验证，随两台电脑测试（T1-5）进行。

## 阶段 1 真机验证（2026-12-04）

两台电脑实测（记录见 [`docs/stage1-summary.md`](../stage1-summary.md)），方案 A 成立，**不触发推翻条件**：

- 键鼠经原生子窗口发往对方：打字、组合键、拖拽、滚轮正常（T1-5）。
- 系统快捷键：Win、Alt+Tab 等由低级键盘钩子发往对方（T1-5b）。实测发现，装了低级键盘钩子的 **WebView2 宿主进程**位于前台时，Windows 不调用任何低级钩子，所以钩子放在一个辅助进程里（`rapport-client.exe --keyboard-hook`）。这是方案 A 特有的代价，方案 B 同样会遇到（钩子同样不能放在 WebView2 宿主进程里）。
- 焦点：WebView2 会在窗口激活时拿走键盘焦点；改由 Rust 统一管理（点画面 → 键盘给对方；点标题栏/边框或按 Ctrl+Alt+Home → 键盘留在本机；切走再切回恢复之前的状态）。
- 画面上方的提示（如 UAC/锁屏提示）作为工具条的第二行显示，沿用"挖洞"做法，没有新问题。
- 仍未做：跟进事项第 3 条（Linux 虚拟机上 WebKitGTK 的 WebCodecs 实测），只影响方案 B 作为备选在 Linux 上的价值，移到阶段 5 Linux 控制端之前。

## 推翻条件

- 1.7 中原生子窗口与 Tauri 界面的叠放/输入无法可靠实现；
- 或在全屏视频等重负载下，A 的端到端延迟或稳定性明显劣于 B。
