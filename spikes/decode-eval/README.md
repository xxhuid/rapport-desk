# decode-eval：控制端解码与显示方案对比（阶段 1.4 → ADR 0002）

一次性实验代码，**不是产品代码**：独立 Cargo 工作区，不进 CI。结论见 [`docs/adr/0002-controller-decode-display.md`](../../docs/adr/0002-controller-decode-display.md)。

## 两个原型

两者用同一个视频源（`source/`）：本机实时**采集 → 硬件编码**（产品里的 `rapport-capture` / `rapport-encoder`），每帧带编号；显示端把帧"交给系统合成器"后报告编号，同一进程内计算"采集 → 显示"延迟，不需要对时。

| 目录 | 方案 | 路径 |
|---|---|---|
| `native/` | **A：Rust 解码 + 原生显示** | Media Foundation H.264 解码器（DXVA 硬件解码，跑在我们的 D3D11 设备上）→ D3D11 Video Processor（NV12→BGRA）→ flip 模型交换链，Win32 窗口 |
| `webcodecs/` | **B：WebView 解码** | Tauri 2 通道把编码帧（原始字节）送进 WebView2 → `VideoDecoder`（硬件，`optimizeForLatency`）→ canvas `drawImage` → 回报编号 |

## 运行

```powershell
cargo build --release
.\target\release\decode-eval-native.exe 20 1440      # [秒数] [最大高度]
.\target\release\decode-eval-webcodecs.exe 20 1440
```

运行时窗口会显示被采集的屏幕（窗口本身也在屏幕里，会出现"画中画"，属正常）。

## 结果（2026-12-02，RTX 4070 SUPER，3840×2160 采集，桌面基本静止）

| 输出 | 方案 | 采集→显示 p50 / p95 / p99 | 15–20 秒 CPU |
|---|---|---|---|
| 1080p | A | 4.2 / 14.1 / 21.3 ms | 0.8 s |
| 1080p | B | 9.0 / 21.8 / 23.8 ms | 0.7 s（仅主进程） |
| 1440p | A | 4.7 / 15.7 / 24.4 ms | **0.9 s** |
| 1440p | B | 6.9–11.8 / 12.8–14.3 / 14.4–21.3 ms（三次） | **1.3 s 主进程 + 5.3 s WebView2 辅助进程 = 6.6 s** |

- 延迟中的大头是**编码**（显卡节能状态下 2–17 ms）；去掉编码后，A 的"解码 + 显示"约 0.3–0.5 ms，B 约 2.5–3 ms。两者与跨洲网络延迟（单程约 110 ms）相比都可忽略。
- **CPU**：B 的解码与绘制在 `msedgewebview2` 子进程中，第一次只统计了主进程，漏掉了大头；按本次运行新建的 6 个 WebView2 进程计入后，B 每帧 CPU 约为 A 的 4 倍。
- A 首次初始化（解码器、窗口）有一次 70–80 ms 的峰值，之后稳定。

## Linux（WebKitGTK）

WebKitGTK 2.44 起支持 WebCodecs，但只在开启实验特性的构建中启用，Ubuntu LTS 等发行版构建关闭了这些特性；解码走 GStreamer，硬件解码依赖系统 VA-API 插件。即方案 B 在 Linux 上**不保证可用**，需在实机/虚拟机验证。

## 局限

- 画面以静止桌面为主（运行时窗口自身形成少量动态内容），未测全屏视频等重负载。
- 只测了 Windows；方案 A 在 macOS（VideoToolbox + Metal）、Linux（VA-API / OpenH264 + wgpu）需分别实现。
- 方案 A 是独立 Win32 窗口；嵌入 Tauri 窗口（原生子窗口 + WebView 界面叠加）的集成未验证。
