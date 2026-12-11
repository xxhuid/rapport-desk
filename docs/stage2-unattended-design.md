# 阶段 2 任务 2.7 设计：无人值守设置（被控端本机界面）

> 状态：**已确认**（负责人 2026-12-11，第 10 节全部按建议）。
> 上游：`docs/milestones.md` 2.7；`docs/security.md` 4.2、4.4、4.5、5.2；`docs/stage2-ipc-design.md` 第 5 节、第 9 节决定 3。

## 1. 要解决什么

现在被控端（A）的长期密码和验证码（TOTP）只能用调试构建里的 `rapport-agent dev-setup` 命令行设置。正式版没有任何办法设置，所以正式版的被控端**谁也连不上**。2.7 要提供一个正式的本机设置界面：

- 设置、修改长期密码（含强度检查）；
- 开启验证码：本机显示二维码，验证一次才生效，显示 10 个恢复码；关闭验证码；重新生成恢复码；
- 查看本机被控状态：是否已设密码、验证码是否开启、恢复码还剩几个。

只能在 A 本机操作（经本机 IPC），不接受远程命令。

**不在本任务内**（见第 10 节决定 4、5）：

- 访问白名单、"允许控制端自助加入受信任设备"开关：移到 2.9，和受信任设备列表一起做；
- 临时密码（SPAKE2）：2.20，有人值守场景；
- UAC 提权后的"管理"级：阶段 3（第 4 节说明原因）。

## 2. 用户怎么用

### 2.1 入口

设置界面做在控制端程序 `rapport-client.exe` 里，作为一个新页面"**本机被控设置**"。不在 agent 里另做一套界面：界面技术栈、多语言资源、"密码只在 Rust 侧处理"的做法都和控制端一样，只维护一套。

进入方式：

- 控制端首页"本机"卡片上新增一行状态和"设置"按钮（见 2.2）；
- 被控端托盘菜单新增"**被控设置…**"：启动同目录的 `rapport-client.exe --page unattended`（已经在运行的控制端则切到这个页面）；
- 本机还没设密码时，托盘第一次上线后弹一次通知："还没有设置连接密码，别人无法远程控制这台电脑"，点击打开设置页。只弹一次，记在 `settings.toml`（实现时从 `state.toml` 改到这里：和本机设置的其他状态放在一起）。

### 2.2 首页"本机"卡片

在现有的"本机 ID + 在线状态"下面加一行：

| 状态 | 显示 |
|---|---|
| 未设密码 | ⚠ 未设置连接密码，别人无法控制本机 ［设置］ |
| 已设密码，验证码关闭 | 已设置连接密码 · 建议开启验证码 ［设置］ |
| 已设密码，验证码开启 | 已设置连接密码和验证码 ［设置］ |
| 恢复码少于 3 个 | 上一行后面加"恢复码只剩 N 个" |

### 2.3 设置页

```
本机被控设置

连接密码       已设置（2026-12-11）                 ［修改密码］
验证码         已开启 · 恢复码剩 8 个        ［重新生成恢复码］［关闭验证码］
               未开启（无人值守的电脑强烈建议开启）            ［开启验证码］
```

**设置 / 修改密码**（对话框）：

- 字段：当前密码（仅修改时）、新密码、再输一次。
- 规则提示常驻显示："至少 12 个字符；不要用常见密码、生日、设备 ID"。
- 点"保存"后才检查强度（不在每次按键时把密码交给 Rust，见第 6 节）。不合格时显示原因和 `zxcvbn` 给出的建议（翻译成本地化文案）。
- 保存时 A 本机生成 OPAQUE 记录，需要几秒钟（Argon2id 64 MiB），显示进度。
- 成功后提示"新密码从下一次连接开始生效；正在进行的远程控制不受影响"。

**开启验证码**（向导，三步）：

1. 输入当前密码 → A 生成 TOTP 密钥（**暂不生效**），界面显示二维码和可手动输入的密钥文本；
2. 用户用手机验证器扫码，输入当前显示的 6 位数 → A 核对通过才真正启用；
3. 显示 10 个恢复码，提供"复制""保存为文本文件"；必须勾选"我已经把恢复码保存在别处"才能完成。关掉之后再也看不到这批恢复码。

第 1 步之后 10 分钟内没完成第 2 步，或者用户取消，暂存的密钥作废并清零。

**关闭验证码 / 重新生成恢复码**：都要输入当前密码。重新生成后旧恢复码立即失效，新恢复码的显示方式同上面第 3 步。

**邀请码**（第 10 节决定 5）：本机状态是"需要邀请码"或"邀请码无效"时，设置页顶部显示一个输入框。填入后 agent 立即用它重新注册，效果与写进 `agent.toml` 的 `invite_code` 相同（用过即丢，不保存）。托盘的"需要邀请码"通知改为点击打开设置页。

### 2.4 忘记密码

修改密码、关闭验证码都要求当前密码，防止在被控端跟前的其他人（无人值守电脑通常自动登录、不锁屏，见 milestones 5.6）随手改掉。

忘了密码的话：在设置页点"忘记密码"，按提示**以管理员身份**重新打开控制端（Windows 弹 UAC），这时不要求当前密码就能设新密码。原因见第 4 节；UAC 需要有人在 A 跟前操作。

## 3. 安全要点

- **密码只出现在 Rust 侧**：界面输入框的值点"保存"后立即交给 Tauri 命令，界面清空字段，和连接表单相同（AGENTS.md TypeScript 一节）。控制端 Rust 侧用 `Zeroizing` 包装，经 IPC 发给 agent 后清零。
- **经 IPC 传的机密**：新密码、当前密码、TOTP 密钥（`otpauth://` URI）、恢复码。IPC 两端已经互相核对程序路径和用户（IPC 设计 2.3，当时就是为 2.7 准备的）。解码后的 Protobuf 消息里的这些字段放进 `Zeroizing`，原始帧缓冲用完清零；**日志、`Debug` 输出、错误参数都不能带这些字段**（错误只带原因代码）。
- **强度检查以 agent 为准**：控制端只做"两次输入一致""长度"这类即时提示；真正的检查在 agent 里，界面绕不过。
- **当前密码的核对**：agent 用已存的 OPAQUE 记录在本机走一遍登录（同时扮演两端），不另存密码哈希。核对失败计入一个**本机设置专用**的计数：连续 5 次失败锁 15 分钟（不影响远程连接的计数），锁定写日志，审计日志（2.10）做好后同时写审计。
- **TOTP 启用前必须验证一次**：避免用户没扫成功就启用，结果把自己锁在外面。暂存的密钥只在 agent 内存里，作废或成功后清零。
- **修改的后果**（security.md 4.2）：改密码后旧密码立即失效（下一次连接起）；受信任设备保留；恢复令牌作废（阶段 3 才有恢复令牌，届时接上）。正在进行的会话不断开。
- 和现在一样，每次连接都重新读取密码记录和验证码设置，设置改了不用重启 agent。

## 4. 权限级别：阶段 2 用什么

IPC 设计第 5 节把"无人值守设置"放在"管理"级，阶段 2 的具体条件留给本设计定。

| 方案 | 条件 | 优点 | 缺点 |
|---|---|---|---|
| A. 管理级 = 提权（UAC） | 客户端进程令牌是提权的 | 和 security.md 5.2 的最终形态一致 | 阶段 2 的 agent 以普通用户运行，数据文件和 DPAPI 用户级密钥同一用户的任何程序都能改，提权挡不住什么；而远程会话里 UAC 弹在安全桌面上操作不了（2.6 真机测试刚遇到），**远程改密码就做不到**，大陆那台电脑每次改密码都要有人在跟前 |
| **B. 本机确认级 + 当前密码（建议）** | 客户端与 agent 在同一个 Windows 会话（现有的 `IPC_TIER_LOCAL_CONFIRM`）；修改类操作要求当前密码；忘记密码时走提权（UAC） | 远程控制 A 时可以直接在 A 上改密码（能连进来本来就已经知道密码）；在 A 跟前的旁人不知道当前密码就改不了 | 首次设置不要求任何密码：A 上第一个打开设置页的人就能设。这和现在"装好就用 dev-setup 设"相同，可以接受 |

**建议 B**。阶段 3 被控端改成 SYSTEM 服务、数据目录收紧权限之后，提权才真正成为边界，届时"管理"级改为"提权的客户端"（IPC 设计第 5 节表格已写），远程修改再另想办法（例如"当前密码 + 验证码"）。

为实现"忘记密码走提权"，agent 鉴别客户端时额外读取令牌的提权状态（`GetTokenInformation(TokenElevation)`），记在连接上；只有这一个命令用到它。

## 5. IPC 消息（`proto/rapport/v1/ipc.proto` 新增，须负责人确认）

只增不改。`IpcMessage.body` 新增：

```proto
    // Unattended settings (task 2.7): this computer is controlled (A).
    GetAuthSettings get_auth_settings = 50;       // C → A
    AuthSettings auth_settings = 51;              // A → C: reply, and event while watching status
    SetPassword set_password = 52;                // C → A → IpcOk / Error
    TotpBegin totp_begin = 53;                    // C → A
    TotpPending totp_pending = 54;                // A → C
    TotpConfirm totp_confirm = 55;                // C → A
    RecoveryCodes recovery_codes = 56;            // A → C, reply to totp_confirm / regenerate
    TotpDisable totp_disable = 57;                // C → A → IpcOk / Error
    RegenerateRecoveryCodes regenerate_recovery_codes = 58; // C → A
    TotpCancel totp_cancel = 59;                  // C → A → IpcOk
    SetInviteCode set_invite_code = 60;           // C → A → IpcOk / Error (decision 5)
```

```proto
message GetAuthSettings {}

message AuthSettings {
  bool password_set = 1;
  uint64 password_set_at_s = 2;                   // 0 if unknown (set before this field existed)
  bool totp_enabled = 3;
  uint32 recovery_codes_left = 4;
  bool settings_locked = 5;                       // too many wrong current passwords
  uint64 settings_locked_until_s = 6;
  bool client_elevated = 7;                       // this connection may reset without the current password
}

// Secrets: kept in Zeroizing on both sides, never logged.
message SetPassword {
  string current_password = 1;                    // empty when none is set yet, or when resetting elevated
  string new_password = 2;
}

message TotpBegin { string current_password = 1; }
message TotpPending {
  bytes pending_id = 1;                           // 16 random bytes
  string otpauth_uri = 2;                         // secret; rendered as QR on C
  uint64 expires_at_s = 3;
}
message TotpConfirm { bytes pending_id = 1; string code = 2; }
message TotpCancel { bytes pending_id = 1; }
message RecoveryCodes { repeated string codes = 1; } // secret; shown once
message TotpDisable { string current_password = 1; }
message RegenerateRecoveryCodes { string current_password = 1; }
// Used once for the first registration, like agent.toml's invite_code; the agent
// retries signaling at once. Not a long-term secret, but still never logged.
message SetInviteCode { string invite_code = 1; }
```

`AgentStatus` 不变；`watch_status` 开着的连接在设置变化时额外收到一条 `AuthSettings`（首页卡片据此刷新）。

**权限**：`get_auth_settings` 普通级；其余本机确认级（第 4 节）。不满足 → `PERMISSION_DENIED`。

**新增错误码**（`common.proto` 的"本机"一类，`docs/protocol.md` 错误码表同步）：

| 码 | 名称 | 何时 | `args` |
|---|---|---|---|
| 71 | `PASSWORD_REJECTED` | 新密码不合规则 | `rule`：`too_short` / `too_long` / `too_weak` / `contains_device_id`；`too_weak` 时另有 `warning`、`suggestions`（`zxcvbn` 的代码，逗号分隔，界面翻译） |
| 72 | `CURRENT_PASSWORD_WRONG` | 当前密码不对，或需要当前密码却没给 | `attempts_left` |
| 73 | `SETTINGS_LOCKED` | 本机设置被锁定 | `retry_after_s` |
| 74 | `TOTP_CODE_WRONG` | 开启验证码时输入的 6 位数不对 | — |
| 75 | `TOTP_SETUP_EXPIRED` | `pending_id` 不存在或超过 10 分钟 | — |

`args` 只放代码和数字，不放用户可见文字（协议 3.5）。

## 6. 密码规则

按 security.md 4.2：

- 长度 12–128 个字符（按 Unicode 字符计；上限防止过大的输入拖慢 Argon2 之前的处理）；
- `zxcvbn` 评分 ≥ 3；`zxcvbn` 自带常见密码、常见单词、姓名、键盘序列等词表，即"拒绝常见密码"；
- 额外的"用户相关词"交给 `zxcvbn`：本机设备 ID（含分组写法）、`rapport`、`灵犀`、Windows 用户名、计算机名；
- 密码作为 UTF-8 字节进入 OPAQUE，先做 Unicode NFC 规范化，防止同一密码在不同输入法下字节不同而连不上（**协议 6.3.1 需补一句**；控制端连接时同样规范化，`rapport-controller` 跟着改）。

规则检查做成 `rapport-crypto` 里的纯函数 `password_policy::check(password, user_inputs) -> Result<(), Rejection>`：agent 用它做最终检查，三平台单元测试。为什么不在每次按键时检查：那样密码会随每次按键反复进 Rust、反复复制；点"保存"时检查一次，失败了界面显示原因，用户改了再提交。

## 7. 代码改动

| 位置 | 改动 |
|---|---|
| `proto/rapport/v1/ipc.proto`、`common.proto` | 第 5 节 |
| `crates/crypto` | `password_policy`（新依赖 `zxcvbn`、`unicode-normalization`）；OPAQUE 新增"本机核对密码"辅助函数（本地同时扮演两端，复用现有登录代码） |
| `crates/ipc` | 新消息的方向和权限表；客户端令牌的提权状态（Windows） |
| `crates/agent` | 新模块 `settings`：处理第 5 节命令，复用 `auth_store` 的 `set_password` / `enable_totp` / `disable_totp`；TOTP 暂存表（内存，10 分钟，最多 1 个）；本机设置失败计数（持久化在 `settings.toml`，重启不清零；文件损坏时按未锁定处理）；托盘"被控设置…"菜单和首次提示 |
| `crates/agent/src/auth_store.rs` | `enable_totp` 拆成"生成"和"确认后写入"两步；新增"只重新生成恢复码"；记录密码设置时间 |
| `apps/client` Rust 侧 | Tauri 命令：`auth_settings`、`set_password`、`totp_begin`、`totp_confirm`、`totp_cancel`、`totp_disable`、`regenerate_recovery_codes`；把 `otpauth://` URI 画成二维码 SVG（新依赖 `qrcode`，只用纯 Rust 的 SVG 输出）；`--page unattended` 启动参数；以管理员身份重启自己（`ShellExecuteW` + `runas`） |
| `apps/client` 界面 | 首页"本机"卡片的状态行；设置页、修改密码对话框、开启验证码向导、恢复码展示；中英文资源 |
| `locales/*/client.ftl`、`agent.ftl` | 新文案；错误码 71–75 和 `zxcvbn` 提示的翻译 |
| `dev-setup` | 保留（调试构建）。第 2 步实现时**未改**：密码规则已与 `settings` 共用 `rapport_crypto::password::check`；`dev-setup` 本来就是绕过当前密码的开发重置工具，只在调试构建里存在 |

新增依赖（理由写进 PR）：

| crate | 用途 | 许可证 |
|---|---|---|
| `zxcvbn` | 密码强度评估（security.md 4.2 指定） | MIT |
| `unicode-normalization` | 密码 NFC 规范化 | MIT / Apache-2.0 |
| `qrcode`（关闭默认的图像功能，只用 SVG） | TOTP 二维码 | MIT / Apache-2.0 |

## 8. 测试

**单元测试（三平台）**

- 密码规则：长度边界（11 / 12 / 128 / 129 个字符，含中文和表情符号）、常见密码、键盘序列、含设备 ID、评分 2 和 3 的边界、NFC 与 NFD 写法得到同一字节。
- agent `settings`：首次设置不要求当前密码；已设置后缺少或给错当前密码被拒且计数；5 次后锁定、锁定期间正确密码也被拒、15 分钟后解锁、重启后锁定仍在；提权连接可不给当前密码重设；TOTP 向导：确认码错误不启用、超时作废、取消清零、同一 `pending_id` 不能确认两次、确认成功后旧恢复码失效；关闭验证码、重新生成恢复码要求当前密码。
- 权限：普通级连接调用设置命令得到 `PERMISSION_DENIED`。
- 日志：用捕获日志的测试确认新密码、当前密码、`otpauth` URI、恢复码都不出现在日志和 `Debug` 输出里。

**端到端（内存通道）**

- 经 IPC 设置密码 → 另一个控制端用新密码连接成功、用旧密码失败；
- 经 IPC 开启验证码 → 连接时需要验证码，恢复码能用一次。

**真机测试（负责人执行，写在 PR 里）**

1. 正式版（release）被控端首次启动：托盘弹"还没有设置连接密码"，点击打开设置页。
2. 先试弱密码（如 `password1234`）被拒并说明原因，再设强密码（T2-2 前半）。
3. 开启验证码：扫码、故意输错一次、再输对；恢复码只显示一次（T2-2 后半）。
4. 另一台电脑用新密码 + 验证码连接成功；用恢复码连接一次成功、同一个恢复码第二次失败。
5. 从远程会话里修改密码（不需要在 A 跟前）；连续 5 次输错当前密码后设置被锁定。
6. "忘记密码"：以管理员身份重新打开，弹 UAC，确认后不需要当前密码就能重设。
7. 中英文各看一遍。

## 9. 实现顺序（每步一个 PR）

1. `proto/` 新消息和错误码 + `crates/crypto` 的密码规则和本机核对 + `crates/ipc` 权限表与提权状态 + agent `settings` 模块和测试。**安全审查**（第 10 节决定 6）。
2. 控制端 Rust 侧命令和二维码 + 界面 + 多语言 + 托盘入口和首次提示 + `dev-setup` 改用 `settings`。

## 10. 决定（负责人 2026-12-11 确认，全部按建议）

| # | 事项 | 建议 | 理由 |
|---|---|---|---|
| 1 | 设置界面放在控制端程序里，托盘菜单打开它 | 采用 | 只维护一套界面技术栈和多语言资源；密码处理方式与连接表单相同 |
| 2 | 阶段 2 的权限：本机确认级 + 修改时要求当前密码；忘记密码走 UAC 提权（第 4 节方案 B） | 采用 | 阶段 2 提权挡不住同一用户的程序，却会让远程修改密码完全做不到；当前密码挡住在 A 跟前的旁人 |
| 3 | `proto/` 新增第 5 节的消息和错误码 71–75 | 采用 | 2.5 决定 3 约定 2.7 时再定；只增不改 |
| 4 | 访问白名单、"允许控制端自助加入受信任设备"开关移到 2.9 | 采用 | 两者都是"控制端名单"，和受信任设备列表放在一起设计；白名单要按控制端公钥记录，只有 2.9 才有可靠来源（按设备 ID 记录在信令不可信时没有意义） |
| 5 | 邀请码输入框（2.3 遗留：托盘里输入邀请码的弹窗未做）放进设置页 | 采用 | 正式版第一次上线需要邀请码，现在只能改 `agent.toml`；放在同一个页面，用户一次设置完 |
| 6 | 2.7 第 1 步 PR 加入 2.18 安全审查名单 | 采用 | 经 IPC 传长期密码、TOTP 密钥和恢复码，并改动密码核对和锁定逻辑 |
| 7 | 密码先做 Unicode NFC 规范化再进入 OPAQUE（协议 6.3.1 补一句，控制端连接时同样处理） | 采用 | 中文、带重音字符的密码在不同输入法下字节可能不同；现在改代价最小（还没有正式用户） |
| 8 | 新增依赖 `zxcvbn`、`unicode-normalization`、`qrcode` | 采用 | 见第 7 节；许可证都在 `deny.toml` 允许范围内 |
