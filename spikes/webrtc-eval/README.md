# webrtc-eval：WebRTC 库对比实验（阶段 1.3 → ADR 0001）

一次性实验代码，**不是产品代码**：独立 Cargo 工作区，不进 CI，不受 AGENTS.md 的编码规范约束。结论写在 [`docs/adr/0001-webrtc-library.md`](../../docs/adr/0001-webrtc-library.md)。

## 做了什么

同一个进程里起两个对端：

- **A（被控端角色）**：发一路 H.264 视频（60 fps，码率跟随拥塞控制估计，上限 8 Mbps），外加两个数据通道：
  - `control`：可靠有序，每 100 ms 发一次 ping
  - `input`：无序、不重传，每 16 ms 发一条，模拟键鼠
- **B（控制端角色）**：收视频，按帧统计延迟；回显 ping；统计不可靠通道到达率。

两个对端之间隔着一个**进程内网络模拟器**（`src/netem.rs`）：UDP 转发，每个方向独立加单程延迟、抖动、随机丢包、带宽上限和有限队列（超出即丢）。SDP 里的候选地址被改写成模拟器的地址，所以所有流量都必须经过它。

视频帧是合成的：Annex-B 格式，NAL 内容不含 0 字节，开头 10 位数字是帧序号。B 解析出序号，与 A 记录的发送时刻相减得到端到端延迟（同进程同时钟，不需要时钟同步）。

两个库用完全相同的负载、场景和统计代码；各自的胶水代码在 `src/wrtc.rs`（webrtc-rs 0.21.2）和 `src/s0.rs`（str0m 0.26.0）。

## 场景

| 场景 | 单程延迟 | 抖动 | 丢包 | 带宽 | 代表 |
|---|---|---|---|---|---|
| `clean` | 0 | 0 | 0 | 不限 | 本机回环，看库本身的开销 |
| `eu-cn` | 110 ms | 5 ms | 0.5% | 20 Mbps | 欧洲 ↔ 大陆，平时 |
| `eu-cn-peak` | 130 ms | 15 ms | 3% | 6 Mbps | 大陆晚高峰 |
| `capped-3m` | 40 ms | 0 | 0 | 3 Mbps | 带宽远低于想要的 8 Mbps，看拥塞控制会不会退让 |

另有三个**中途换路径**的场景，只能按名字运行，要跑 60 秒。前 25 秒是局域网，画面基本静止；之后换成下面的路径，画面一直在动（丢包 0.5%、抖动 10 ms、队列最多 5 秒）：

| 场景 | 单程延迟 | 带宽 | 代表 |
|---|---|---|---|
| `to-hotspot` | 60 ms | 1.5 Mbps | 换到手机热点（真机测试 R-7） |
| `to-hotspot-3m` | 60 ms | 3 Mbps | 同上，快一些 |
| `to-far` | 180 ms | 3 Mbps | 换到很远的线路 |

## 运行

```powershell
cargo run --release -- both all 30        # 两个库 × 全部场景 × 30 秒
cargo run --release -- str0m eu-cn 60     # 单个组合
$env:DUMP=1; cargo run --release -- webrtc-rs capped-3m 30   # 逐秒延迟和带宽估计
```

`EST` 选择 webrtc-rs 的估计器做法（`src/estimator.rs`）：`base`（默认，现状）、`reset`（换路径后重新估计）、`guard`（按延迟退让）、`both`；`product` 直接用产品里的代码（`crates/transport/src/bitrate.rs`），`product-same` 同上，但告诉它路径类型没变。2026-12-30 的结果和结论见 [`docs/stage2-congestion-design.md`](../../docs/stage2-congestion-design.md)。

`WRTC_PACING`（默认 2.5）设置 webrtc-rs 节奏器相对带宽估计的倍数，见下方"调参记录"。

## 调参记录（影响结果解读，必须看）

1. **Windows 定时器精度**：默认约 15.6 ms，异步运行时的定时器都会对齐到它，webrtc-rs 的 ping 在干净回环上也要 32 ms。程序启动时调用 `timeBeginPeriod(1)` 后降到 3 ms。
   但**只调用 `timeBeginPeriod` 不够**：Windows 11 对**没有可见窗口**的进程会忽略这个请求（结果时好时坏，取决于别的程序有没有把全局精度调高，比如正在播视频的浏览器）。必须同时用 `SetProcessInformation(ProcessPowerThrottling)` 设置 `PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION`，结果才稳定。**被控端 Agent 是没有窗口的系统服务，必须两步都做**（已记入 ADR 后续事项）。
2. **编码器余量**：帧大小按带宽估计的 85% 生成。若按 100% 生成，节奏器队列永远排不空，webrtc-rs 在干净回环上延迟也有 184 ms。真实编码器同样要留余量。
3. **webrtc-rs 节奏器倍数**：它的节奏器按带宽估计的 1 倍放行（libwebrtc 是 2.5 倍），可以通过包一层 `BandwidthEstimator` 调大。有余量后 1 倍和 2.5 倍差别不大（两组都跑了）。
4. **str0m 事件循环（我自己的 bug）**：最初的循环在 str0m 截止时间已过时仍然阻塞读 socket 至少 1 ms，把发送上限卡在约 500 包/秒，导致 30 秒测试里延迟涨到 8 秒以上。修正为"截止时间已到就立即处理"后恢复正常。**这说明 str0m 的 Sans-I/O 模型把事件循环的正确性完全交给使用者，写错了不会报错，只会悄悄变慢。**
5. str0m 的节奏器倍数是写死的常量 1.1（`pacer/control.rs`），不改源码无法调整；本实验未发现它造成可测量的影响。

## 局限

- 两个对端在同一台机器同一个进程，CPU 数字是两端之和，只能横向对比。
- 合成帧不是真实编码器输出，不能评估画质；只评估传输。
- 没有测 TURN、ICE 重启、IPv6（功能对比见 ADR，依据是源码与示例）。
- 网络模拟器是简化模型（随机丢包、固定带宽），真实链路的突发丢包和带宽波动更复杂；欧洲 ↔ 大陆的真实数据以 netprobe 为准。
