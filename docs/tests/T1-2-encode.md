# 真机测试 T1-2 / T1-3：视频编码

> 对应 `docs/milestones.md` 阶段 1 任务 1.2。由负责人在被测电脑上执行，约 20 分钟。
> 目的：确认硬件编码在真实画面（视频、滚动网页、文字）下的速度，并**用眼睛比较 4K / 1440p / 1080p 三种输出的清晰度**，为"4K 屏幕是否缩小后再编码"做决定。

## 准备

在项目根目录打开**你自己的 PowerShell 窗口**，编译：

```powershell
cargo build -p rapport-encoder --release --example encode-bench
```

工具用法：

```text
.\target\release\examples\encode-bench.exe [秒数] [最大高度] [码率kbps] [帧率] [输出文件.h264]
```

- **最大高度**：`0` = 原生分辨率（本机 3840×2160）；`1440`、`1080` = 先缩小再编码。
- **输出文件**：编码后的视频，可以用 VLC 或 `ffplay` 播放。**里面是你的屏幕内容，请存到项目目录以外**（下例用 `D:\Cache\rapport\`）。
- 环境变量 `RAPPORT_ENCODER=openh264` 强制使用软件编码（T1-3 用）。

每秒输出一行：

| 列 | 含义 | 期望 |
|---|---|---|
| frames in/out | 送进编码器 / 编出来的帧数 | 两个数相等 |
| encode ms | 单帧编码耗时（含颜色转换） | 1080p < 5 ms，4K < 15 ms |
| capture->encoded ms | 从拿到画面到编码完成 | 与上一列接近 |
| Mbps | 实际码率 | 静止时远低于设定值，动态画面接近设定值 |
| kB/frame | 每帧大小（平均/最大） | 关键帧会明显大 |
| keyframes | 关键帧数 | 只有第 1 秒有 1 个 |

## T1-2 硬件编码（必做）

以下三次都用 **8000 kbps、60 帧/秒**，每次 30 秒。运行期间做同样的操作：**前 10 秒在浏览器里滚动一个文字很多的网页，中间 10 秒全屏播放一段视频，最后 10 秒打开记事本打几行字**。

| # | 命令 |
|---|---|
| 1 | `.\target\release\examples\encode-bench.exe 30 0 8000 60 D:\Cache\rapport\enc-4k.h264` |
| 2 | `.\target\release\examples\encode-bench.exe 30 1440 8000 60 D:\Cache\rapport\enc-1440.h264` |
| 3 | `.\target\release\examples\encode-bench.exe 30 1080 8000 60 D:\Cache\rapport\enc-1080.h264` |

然后用 VLC（或 `ffplay`）**全屏**播放这三个 `.h264` 文件，比较：

- 网页小字、记事本文字是否清楚（1080p 缩小后在 4K 屏上会糊一些，关键是"能不能接受"）；
- 滚动和视频时有没有明显马赛克、拖影。

## T1-3 软件编码 OpenH264（拿到思科 DLL 后做）

把思科官方 DLL 放好后（见 PR 说明），运行：

```powershell
$env:RAPPORT_ENCODER="openh264"; .\target\release\examples\encode-bench.exe 30 1080 8000 30 D:\Cache\rapport\enc-sw.h264; Remove-Item Env:RAPPORT_ENCODER
```

期望：开头显示 `encoder: OpenH264 (Cisco binary)`；1080p 每帧编码 < 30 ms。

## 要发回的内容

1. 4 次运行的完整输出（文本）。
2. 三种分辨率的主观感受：**哪个你能接受日常使用**（例如"1440p 文字清楚、1080p 小字发虚"）。
3. `.h264` 文件**不用发**。

## 已知限制

- 画面不变时不编码（与产品一致），所以静止时帧数很少。
- 码率暂时固定；按网络带宽自动调整在 1.6 接入。
