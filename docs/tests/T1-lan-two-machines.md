# 真机测试：两台电脑局域网远控（T1-4 / T1-5 / T1-6 / T1-7）

> 对应 `docs/milestones.md` 阶段 1 的 1.6 验收。需要**两台 Windows 电脑在同一局域网**：
> **A = 被控端**（运行 `rapport-agent`），**C = 控制端**（运行 `rapport-viewer`）。约 60 分钟（其中 30 分钟是稳定性挂机）。
>
> 这是阶段 1 的**开发模式**：靠"IP + 一次性配对码"连接，没有正式的身份认证。只在自己的局域网里用，测完关掉。

## 准备

1. 在开发机项目根目录编译两个程序：

   ```powershell
   cargo build --release -p rapport-agent -p rapport-viewer --features rapport-agent/dev-lan,rapport-viewer/dev-lan
   ```

2. 把 `target\release\rapport-agent.exe` 拷到 **A**，`target\release\rapport-viewer.exe` 拷到 **C**（U 盘或共享文件夹均可；两个程序都不需要安装其他东西）。若开发机就是 A 或 C，直接在原位置运行即可。
3. 把 `tools\latency-clock\index.html` 拷到 **A**。
4. 两台电脑接在同一个路由器下（有线最好）。

### 控制端也可以用新界面 `rapport-client`（1.7）

C 上可以改用正式界面代替 `rapport-viewer`，测试内容相同，另加 T1-8。需要 C 或开发机装有 Node.js 22：

```powershell
cd apps\client
npm ci
npm run build:lan
```

生成 `target\release\rapport-client.exe`，拷到 C 直接运行（Windows 自带 WebView2，无需安装其他东西）。在连接页填 A 的 IP 和配对码，点"连接"。开发机上也可以直接 `npm run dev:lan` 运行。（不要写成 `npm run tauri dev -- --features dev-lan`：Windows PowerShell 会吞掉 `--`，编出来的客户端不含 dev-lan，连接时提示"当前版本无法连接"。）

### 只有一台电脑时：先检查键盘钩子

不需要第二台电脑，约 3 分钟。被控端加 `--no-input` 只给查看权限，所以自己连自己不会形成键鼠回环：

1. 运行 `.\rapport-agent.exe --no-input`（窗口显示 `input disabled (--no-input)`）。
2. 运行 `rapport-client`，地址填 `127.0.0.1`、填配对码，**不要**勾"仅查看"，连接。
3. 点一下画面，按 Win：**本机开始菜单不应弹出**（键被发给了"对方"，对方拒绝执行）。再试 Alt+Tab：本机不应切换窗口。
4. 按 Ctrl+Alt+Home，再按 Win：本机开始菜单**应该**弹出。
5. 点"断开"。之后本机 Win、Alt、Ctrl 都应正常，没有卡住。

任何一步不符合，记下是哪一步。

## 连接

1. **A**：打开 PowerShell，运行 `.\rapport-agent.exe`。第一次运行如果 Windows 防火墙弹窗，选"允许"（专用网络）。窗口显示：
   - `listening on TCP port 47600`
   - `pairing code: XXXXXXXX`（每次运行都不同，只能用一次）
2. **A**：查本机局域网 IP：`ipconfig`，找"IPv4 地址"，例如 `192.168.1.23`。
3. **C**：运行 `.\rapport-viewer.exe 192.168.1.23 XXXXXXXX`（换成 A 的 IP 和配对码）。
4. 预期：C 上弹出窗口显示 A 的屏幕；A 的窗口依次显示 `connected (DTLS fingerprint verified)`、`session started`，之后每 5 秒一行帧率/码率/RTT；C 的窗口标题显示分辨率、帧率、`rtt`、`decode hw`。

连接失败时，把两边窗口的全部文字发回。

## 测试

| 编号 | 测试 | 步骤 | 预期 | 要收集 |
|---|---|---|---|---|
| **T1-4** | 端到端延迟 | A 上用浏览器打开 `latency-clock\index.html`，按 F11 全屏；C 上把 viewer 窗口最大化。**把两台电脑的屏幕摆在一起，用手机同时拍进同一张照片**，拍 5 张 | 每张照片里两个数字之差（A 的数 − C 的数）平均 **< 100 ms** | 5 张照片（或读出的 5 个差值）；C 窗口标题截图 |
| **T1-5** | 键鼠操作 | 在 C 的窗口里操作 A：打开记事本，用 C 的键盘输入英文（A 输入法切英文）、中文（**A 上**切到中文输入法，在 C 上打拼音）；按 Ctrl+C/V、Ctrl+Z、Shift+方向键、Alt+Tab；鼠标拖选、右键菜单、滚轮、拖动窗口 | 字符正确；组合键作用在 A 上；操作跟手；结束后 A 上没有"卡住"的 Shift/Ctrl | 有问题的操作说明或手机录像 |
| **T1-5b** | 系统快捷键（用 `rapport-client` 时） | 在 C 上点一下画面，然后按：Win（单按）、Win+E、Alt+Tab、Ctrl+Esc、Ctrl+Shift+Esc；再按 **Ctrl+Alt+Home**，然后再按 Win；最后点一下画面，再按 Win | Ctrl+Alt+Home 之前：这些键都作用在 A 上（A 的开始菜单、资源管理器、窗口切换、任务管理器），C 本机没有任何反应。Ctrl+Alt+Home 之后：Win 打开 **C** 的开始菜单。再点画面后：Win 又作用在 A 上。全程结束后两边都没有卡住的 Win/Ctrl/Alt | 哪个键作用错了地方；Win+L、Ctrl+Alt+Del 按设计留在 C 本机（Windows 不允许程序拦截），不算失败 |
| **T1-6** | 多显示器与缩放 | （A 有两块显示器时做）重新连接时 A 会推主显示器；在 C 上点 A 屏幕四个角和"开始"按钮 | 点击位置准确 | 有偏差时说明点了哪里、落到哪里 |
| **T1-8** | 多语言（用 `rapport-client` 时） | 把 C 的 Windows 显示语言分别设为中文和英文，启动 `rapport-client`；再在连接页右上角"语言"里手动切换；故意填错配对码连接一次 | 默认跟随系统语言；手动切换后所有文字立即变化，没有残留的另一种语言或消息 ID 原文（如 `connect-title`）；错误提示也是当前语言 | 有问题的界面截图 |
| **T1-9** | 画质（见下节） | 按下节步骤 | 见下节 | 见下节 |
| **T1-7** | 稳定性 | 保持连接 30 分钟：期间 C 上操作 A 播放视频 10 分钟、正常办公；然后**拔掉 A 的网线 5 秒再插回** | 30 分钟内不崩溃、画面不冻结；拔网线后 3 秒左右两边都报告会话结束、A 上没有卡住的键（开发模式不自动重连，需重新运行两个程序） | 两边窗口的全部文字；开始和结束时任务管理器里两个程序的内存截图 |

## T1-9 画质：静止清晰、丢包恢复、起步码率

> 2026-12-04 修复"马赛克长期不消失、1 帧/秒"后新增。**A 上的 `rapport-agent.exe` 和 C 上的控制端都必须用这次的代码重新编译并替换**，只换一边无效。

被控端新参数（都可不填，括号里是默认值）：

- `--quality auto|clarity|smooth`（`auto`）：起始画质模式，会话中可在 `rapport-client` 工具条上点"画质"按钮切换（自动 → 清晰优先 → 流畅优先）。
- `--start-kbps`（10000）：起步码率。局域网直接从 10 Mbps 起步，不再从 1 Mbps 慢慢爬。
- `--max-kbps`（20000）：码率上限。
- `--max-height`（不限）：分辨率上限，由画质模式在其下自动选择；**不必再加 `--max-height 2160`**。

A 运行 `.apport-agent.exe`（不带参数），C 用 `rapport-client` 连接。A 的窗口里每次换分辨率会打印一行 `capture #1 2560x1440 -> 宽x高 via 编码器名 (码率 kbps)`。

| 步骤 | 操作 | 预期 | 要收集 |
|---|---|---|---|
| 1. 起步 | 连接后立即看 A 窗口的 `capture` 行和 C 工具条 | `capture` 行码率约 8500 kbps；A 是 2560×1440 屏时编码 2560×1440（自动模式在带宽 ≥ 6 Mbps 时最高 1440p）；C 工具条分辨率与之一致；**第一屏就清晰，没有马赛克** | A 窗口前 20 行；C 工具条截图 |
| 2. 静止变清晰 | 在 A 上打开一个满屏小字的网页，快速滚动几下后停住，等 2 秒 | 滚动时可能略糊；停下后 **1 秒内文字变得锐利**，之后保持清晰；C 工具条帧率在静止时降到个位数（正常） | 停住 2 秒后 C 的截图（放大看小字） |
| 3. 丢包恢复 | 在 A 上播放一段视频或持续拖动窗口，**拔掉 A 的网线约 1 秒再插回**（不超过 2 秒，否则会话按设计断开） | 拔线期间画面停住；插回后约 1 秒内画面恢复，**不出现马赛克/花屏**，也不会长期残留色块 | A 窗口全部文字；如有花屏，手机录像 |
| 4. 画质模式 | C 上点工具条"画质"按钮，依次切到"清晰优先""流畅优先"，每次等 3 秒 | 清晰优先：A 窗口出现 `quality mode: QUALITY_CLARITY`，带宽 ≥ 15 Mbps 时编码原生分辨率（2560×1440 屏保持 2560×1440，4K 屏为 3840×2160）；流畅优先：`capture` 行变为 1920×1080；每次切换画面只闪一下（重建编码器 + 关键帧），没有马赛克 | A 窗口全部文字；C 工具条截图 |
| 5. 码率爬升 | 保持连接 1 分钟，期间在 A 上播放视频 | A 每 5 秒一行的 `estimate` 在 20 秒内到达 20 Mbps 附近（局域网），`Mbps sent` 随画面变化 | A 窗口 1 分钟的全部输出 |

不符合预期时，被控端可加环境变量 `$env:RUST_LOG="rapport_agent=debug"` 再运行，日志里会出现 `keyframe requested by the controller`（说明控制端检测到丢包并请求了关键帧）。

## 已知限制（阶段 1）

- **断线不会自动恢复**（ICE 重启、恢复令牌在阶段 2/3）。
- 用 `rapport-viewer` 时，Win 键、Alt+Tab 会被 C 本机先截走；`rapport-client` 用低级键盘钩子把它们发给 A（T1-5b），Ctrl+Alt+Home 把键盘还给 C。
- Ctrl+Alt+Del、Win+L 总是作用在 C 本机（Windows 的安全按键，程序无法拦截）。
- 分辨率按画质模式和带宽估计自动选择（1.6 策略）；升档需条件持续 10 秒，降档立即。阈值 6 / 15 Mbps 待实测校准。
- 无剪贴板、文件传输。
- 被控端以普通程序运行：锁屏、UAC、管理员窗口无法操作（阶段 3）。
