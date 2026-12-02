# 线路摸底（netprobe）

阶段 1 之前的一次性实测：用 48 小时的数据回答三个问题——

1. 欧洲 ↔ 中国大陆**直连**（打洞）能不能成功？质量如何？
2. 经**美国优化线路**中继、经**美国普通线路**中继，延迟和丢包各是多少？
3. 国内**晚高峰**（北京时间 20–23 点 = 欧洲下午）差多少？

结论直接决定 Rapport 的选路策略，以及要不要买香港 VPS。

## 测什么

两台 Windows 电脑：**A = 欧洲控制端**（发起并记录），**B = 大陆被控端**（反射）。每 30 分钟一轮，两端按 UTC 时间自动对齐：

| 时间 | 测试 | 说明 |
|---|---|---|
| T+0 | `echo-<服务器>-light/load` | 本机 → 每台服务器单程往返（两端各自记录） |
| T+3 分钟 | `direct-light/load` | A ↔ B 打洞直连 |
| | `relay-<服务器>-light/load` | A → 服务器 → B 往返，模拟 TURN 中继 |
| 每 6 小时 | tracert | Windows → 各服务器的路由 |
| 每小时（服务器端） | mtr | 服务器 → 客户端的**回程**路由（看是否走 CN2 GIA AS4809 / CMI AS58453 / 联通 AS9929、AS10099） |

- `light`：50 包/秒 × 200 字节，20 秒，相当于键鼠和心跳
- `load`：417 包/秒 × 1200 字节，10 秒，约 4 Mbps，相当于一路远控画面

**流量**：每台服务器约 2 GB/天（进 + 出），48 小时约 4 GB。

## 一、部署服务器（两台美国 VPS 都要做）

在本机 PowerShell 里，进入项目根目录（`D:\Projects\Claude\Rapport`），把 `server` 目录传上去（把 IP 换成你的）：

```powershell
scp -r .\tools\netprobe\server root@<优化线路VPS的IP>:/root/netprobe-server
```

SSH 登录后运行：

```bash
cd /root/netprobe-server && chmod +x *.sh && ./install.sh
```

最后会打印一个 **token**，复制下来。第二台用**同一个 token**：

```bash
cd /root/netprobe-server && chmod +x *.sh && TOKEN='<第一台打印的token>' ./install.sh
```

- 默认使用 UDP 9000 端口（`PORT=xxxx ./install.sh` 可以改）。脚本会自动在 ufw/firewalld 中放行；**云厂商控制台里的安全组需要你手动放行 UDP 9000**。
- 运行检查：`systemctl status netprobe`，日志：`journalctl -u netprobe -f`。

## 二、配置两台 Windows

把 `client` 目录复制到两台电脑上（任意位置），在目录里把 `config.example.json` 复制为 `config.json` 并修改：

| 字段 | 欧洲电脑 | 大陆电脑 |
|---|---|---|
| `label` | `eu` | `cn` |
| `role` | `A` | `B` |
| `token` | install.sh 打印的 token | 同左 |
| `session` | 任意字符串，两端相同 | 同左 |
| `servers` | 两台 VPS 的 IP；**优化线路那台放第一个**（打洞时用它做介绍人） | 同左，顺序也相同 |

## 三、先跑一次冒烟测试

两台电脑在 **1 分钟内先后**运行（在 client 目录里打开 PowerShell）：

```powershell
powershell -ExecutionPolicy Bypass -File .\netprobe.ps1 -Once
```

- 首次运行时如果 Windows 防火墙弹窗，点"允许"（建议勾选"专用网络"和"公用网络"）。
- A 端应该看到 `echo-*`、`direct-*`（或"打洞失败"）、`relay-*` 每行都有数字。`direct` 失败本身也是有效数据。
- 有报错就把窗口内容发给我。

## 四、正式测试（48 小时）

两台都运行：

```powershell
powershell -ExecutionPolicy Bypass -File .\netprobe.ps1
```

- 窗口保持开着即可。运行期间脚本会阻止系统睡眠；笔记本不要合盖，或者先把"合盖不休眠"设置好。
- 两端时间要准（Windows 默认会自动同步；偏差在 1 分钟以内即可）。
- **至少覆盖两个北京时间晚上**。

## 五、结果收集

把下面这些发给我分析：

- 两台 Windows 上的 `client\results\` 整个文件夹（CSV + tracert）
- 两台服务器上的 `/var/log/netprobe/mtr-*.log`：

```powershell
scp -r root@<VPS的IP>:/var/log/netprobe .\netprobe-logs-<服务器名>
```

## 测完卸载（服务器）

```bash
systemctl disable --now netprobe && rm -f /etc/systemd/system/netprobe.service /etc/cron.d/netprobe /etc/netprobe.env && rm -rf /opt/netprobe && systemctl daemon-reload
```

再到 ufw 或安全组里删掉 UDP 9000 的放行规则。

## 安全说明

- 所有包都带 token 派生的密钥，不知道 token 的人无法使用中继功能，避免服务器变成公共中继。
- 服务以 systemd `DynamicUser` 非 root 身份运行；回程 mtr 由 root 的 cron 执行。
- 测试包内容是序号、时间戳和填充数据，不含任何个人数据。`config.json`（含 token）和 `results\`（含 IP）已在 `.gitignore` 中排除。
