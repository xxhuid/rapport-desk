# 阶段 2 任务 2.9 设计：受信任设备与 DEVICE 认证

> 状态：**已确认**（负责人 2026-12-12，第 12 节全部按建议）。
> 上游：`docs/milestones.md` 2.9；`docs/protocol.md` 6.2、6.3、6.3.3、6.4、7；`docs/security.md` 2.3、3.4、4.2、4.6、5.3、5.4、5.5；`docs/stage2-ratelimit-design.md` 2.4、3.3；`docs/stage2-audit-design.md` 2.1；`docs/stage2-unattended-design.md` 第 4 节、决定 4。
> 本文管三件事：DEVICE 认证（不输密码的握手）、A 端的"控制端名单"（受信任设备 + 访问白名单）、控制端怎么申请和使用免密连接。恢复令牌（协议 9.2）仍在阶段 3，但会复用这里的 DEVICE 握手。

## 1. 现状与要补的

- 协议已经定义了 `DeviceAuth1/2/3`（`peer.proto`），信令会原样转发；`rapport-crypto` 已有 `DEVICE_AUTH_AGENT` / `DEVICE_AUTH_CONTROLLER` 两个签名标签和测试向量。
- 握手状态机（`crates/session/src/establish.rs`）只支持 OPAQUE：A 总是选 `AUTH_OPAQUE`，C 收到其他方式就报 `AUTH_METHOD_UNAVAILABLE`。
- agent 的 `TrustedDevices`、`AccessPolicy` 两个接口还是空实现（列表为空、全部允许）。
- 限流器已经按 `AuthKind::Device` 留好了口子：DEVICE 只受每 IP 限额，不受每公钥、全局、TOTP 锁定（`stage2-ratelimit-design.md` 2.4，决定 5）。2.9 接上之后，**全局锁定和 TOTP 锁定期间主人的受信任设备能连上**，这是 2.8 留下的验收项。
- 审计里 `trusted_device_added` / `trusted_device_removed` 已预留（`stage2-audit-design.md` 2.1）。
- 控制端地址簿有 `agent_pk`（公钥固定），但没有"这台电脑信任我"的标记。

要补的：

| # | 要求 | 出处 |
|---|---|---|
| D1 | DEVICE 认证：SIGMA-I 签名 + 临时 X25519；A 用本地保存的公钥验签，C 用地址簿里固定的 `agent_pk` 验签 | 协议 6.3.3 |
| D2 | 只能在已通过密码（+ TOTP）认证的会话中加入；默认要 A 端本机有人确认；可选"自助加入"，默认关 | 协议 6.4、`security.md` 4.6 |
| D3 | 每条记录：公钥、名称、加入时间、最后使用时间、权限上限；90 天未用自动移除 | `security.md` 4.6 |
| D4 | 列表用设备私钥签名，加载时验签，防止普通程序或离线改文件加信任 | `security.md` 5.3 |
| D5 | A 端界面和 C 端都能移除；移除立即生效，进行中的会话不受影响 | 协议 6.4 |
| D6 | 访问白名单（按控制端公钥，可选，默认关） | milestones 2.9（从 2.7 移来） |
| D7 | A 端界面和审计日志清楚列出"谁可以不输密码连我" | `security.md` 4.6 |
| D8 | 信令不知道谁信任谁 | 协议 6.4 |

## 2. DEVICE 握手

### 2.1 消息与计算（协议 6.3.3 的细化）

```
C → A: DeviceAuth1{ eC }
A → C: DeviceAuth2{ eA, sigA, macA }
C → A: DeviceAuth3{ sigC, macC }，紧接着 Sealed{Offer}
```

1. 双方先有 `TH0`（协议 7.1）。C 生成临时 X25519 密钥对，发 `DeviceAuth1`；`DeviceAuth1.ephemeral_pk` 进入转录。
2. A 生成自己的临时密钥对，`eA` 进入转录，得到 `TH`。`K = X25519(a, eC)`。
   - **拒绝非贡献性结果**：`K` 全为 0（对方给了低阶点）→ 失败（`FailureKind::Protocol`）。用 `x25519-dalek` 的 `was_contributory()`。
   - 按协议 7.2 用 `K` 和 `TH` 派生会话密钥（现有的 `SessionKeys::derive`，与 OPAQUE 同一套）。
   - `sigA = Sign(agent_sk, "rapport/v1/device-auth/A" ‖ TH)`；`macA` = A 的确认 MAC（7.2）。
3. C 收到后：`ConnectAccept.agent_pk` 必须等于地址簿里固定的公钥（现有检查）；用**地址簿里的** `agent_pk` 验 `sigA`，验 `macA`。任一失败 → `Hangup{AUTH_FAILED}`，提示"无法确认对方身份"，**不回退到密码**（见 2.3）。
4. C 发 `sigC = Sign(controller_sk, "rapport/v1/device-auth/C" ‖ TH)`、`macC`，然后发第一条密封消息 `Offer`。DEVICE 不带 `ControllerProof`（`sigC` 已证明持有私钥）、不带 `TotpProof`（受信任设备本身就是第二因素，协议 6.3）。
5. A 用**名单里保存的**公钥验 `sigC`（选 DEVICE 的前提就是 `controller_pk` 在名单里，见 3.4；取的是本地那份字节，不是请求里的），验 `macC`，再解密并检查 `Offer`。全部通过才算认证成功。

两端的临时私钥用 `x25519-dalek` 的 `EphemeralSecret`（只能用一次，drop 时清零）。

### 2.2 状态机改动（`crates/session/src/establish.rs`）

- A：`AgentEstablish::accept` 增加参数 `method`（由 agent 按 3.4 选出），`ConnectAccept.auth_method` 填它。新增状态 `AwaitDeviceAuth1` → `AwaitDeviceAuth3` → `AwaitOffer`（复用现有）。`preferred_auth` 非空且不含所选方式 → `AUTH_METHOD_UNAVAILABLE`（现有规则不变）。
- C：`ControllerEstablish` 的 `preferred_auth` 由调用方给（受信任时 `[DEVICE, OPAQUE]`，否则 `[OPAQUE]`）。`on_accept` 返回所选方式：`DEVICE` → 立即产出 `DeviceAuth1`；`OPAQUE` → 现有流程（要密码）。
- 计数时机：A 在**收到 `DeviceAuth1`、处理之前**开始一次尝试（`Attempt`，`AuthKind::Device`），全部通过后撤销——与 OPAQUE 一致。DEVICE 的失败只计入全局统计和每 IP 限额，不计入那把公钥（2.8 已实现）。
- 超时：沿用现有的认证总超时。

### 2.3 降级与冒用（给审查用）

- **S 把 `auth_method` 从 DEVICE 改成 OPAQUE**：`ConnectAccept` 的字节在 `TH0` 里，两端转录不同，C 弹出密码框后 OPAQUE 一定失败。S 能做的只是让主人多输一次密码。C 在这种情况下的提示见 5.2。
- **S 冒用主人的 `controller_pk` 发请求**：A 选 DEVICE，S 不知道 `controller_sk`，签不出 `sigC`，失败。因为 DEVICE 失败不计入那把公钥，S 不能借此把主人锁在外面（2.8 决定 5）。
- **重放旧的 `DeviceAuth3`**：`TH` 里有新的 `session_id`、新的双方临时公钥，旧签名对不上。
- **S 换掉 `agent_pk`**：C 用固定的公钥验 `sigA`，失败；C **不回退到密码**：对方可能是冒充的被控端，OPAQUE 虽然不会泄露密码，但没有理由让用户对一个身份可疑的对端输入密码；只提示身份异常（现有 `IDENTITY_CHANGED` 流程）。
- **DEVICE 失败时 C 是否自动改用密码**：只有 A 自己选了 OPAQUE（5.2）才要密码；DEVICE 握手中途失败不自动改用密码，提示"连接失败"，用户可以重试。

## 3. A 端：控制端名单

### 3.1 一个名单，两种级别

受信任设备和访问白名单都是"按控制端公钥记录的名单"，放在同一个文件、同一个界面（`stage2-unattended-design.md` 决定 4 的思路）：

| 级别 | 含义 | 怎么进名单 |
|---|---|---|
| `trusted`（受信任） | 可以用 DEVICE 认证，不输密码 | 3.3：会话中申请 + 本机确认，或自助加入 |
| `allowed`（允许） | 白名单开启时允许连接，**仍要密码**（+ TOTP） | 3.6：在 A 的设置页从"最近连接过的控制端"里添加 |

两个开关，都默认关：

- **只允许名单中的控制端连接**（访问白名单）：开启后，`controller_pk` 不在名单里（两种级别都算在内）的请求在协议 6.2 第 3 步被拒（`NOT_ALLOWED`），不处理任何密码消息，也不计失败。
- **允许控制端自助加入受信任设备**：开启后，会话中的申请不需要本机确认（3.3）。

每条记录：

| 字段 | 说明 |
|---|---|
| `controller_pk` | 32 字节，身份 |
| `level` | `trusted` / `allowed` |
| `name` | 显示名：申请时 C 给的计算机名（3.3），主人可改；最多 64 个字符 |
| `device_id` | 加入时信令给的控制端设备 ID，**只用于显示**，不参与判断 |
| `added_at_s`、`added_how` | `local_confirm` / `self_join` / `local_add` |
| `last_used_at_s` | 这把公钥最近一次**认证成功**的时间（不论用的哪种方式） |
| `max_permissions` | 权限上限。阶段 2 只有"完全控制"，字段先存、界面不显示，阶段 3 有分级权限后再用 |

上限 32 条，满了拒绝新加入（`TRUST_LIST_FULL`），不自动挤掉旧的。

### 3.2 存储与防篡改（D4）

- 文件：数据目录下 `controllers.json`，与其他 agent 数据同样的目录权限（阶段 2 是当前用户；阶段 3 收紧到 SYSTEM）。
- 格式：`{ "body": <base64 的 JSON 字节>, "sig": <base64> }`。`body` 含 `format_version`、`agent_pk`、`counter`、两个开关和全部记录。
- 签名：`Sign(agent_sk, "rapport/v1/controller-list" ‖ body 字节)`，用设备私钥（新增一个签名标签，与现有标签同样做域分隔）。
- **防回滚**：每次写入 `counter` 加 1，同时把最新的 `counter` 存进 `SecretStore`（新的 `SecretName::ControllerListCounter`，DPAPI 加密）。加载时要求：签名有效、`agent_pk` 是本机的、`counter` 等于存的值。否则拿一份旧文件盖回来就能恢复已经被移除的受信任设备。
- 写入顺序：先写新文件（临时文件 + 改名），再更新计数。中途断电：文件比计数新 1 → 接受并补写计数；其他不一致都按损坏处理。
- **损坏或验不过时**（建议，决定 4）：所有 `trusted` 记录不生效（谁也不能免密）；白名单按**关闭**处理（否则主人会被整个锁在外面，而无人值守的电脑没有人能去修）；托盘警告"控制端名单损坏或被改动，已停用免密连接"，写审计 `controller_list_invalid`。主人在设置页点"重置名单"后才会写新文件（不自动覆盖，留着现场）。
- **能防什么、不能防什么**：能防同一用户下的普通程序或离线改文件"加一个受信任设备"——它拿不到设备私钥就签不出合法文件（阶段 2 设备私钥是 DPAPI 用户级，同一用户的程序**可以**调 DPAPI 解出来，所以阶段 2 实际只防离线改文件和不懂这个格式的程序；阶段 3 改成 SYSTEM 服务、私钥机器级 + ACL 之后才真正防住普通程序）。这与 `security.md` 2.3 一致：已经拿到 A 管理员/SYSTEM 权限的程序本来就能做任何事。

### 3.3 加入受信任设备（D2）

**C 发起**：会话中，控制端工具栏的菜单里有"以后不输密码连接这台电脑"。点击后经 `control` 通道发 `TrustRequest{name}`（`name` 是 C 的计算机名）。

**A 的检查**（任一不满足 → `TrustResult{NOT_ALLOWED}`，不弹窗）：

1. 本次会话是用**密码**认证的（OPAQUE；以后的 SPAKE2 也算）。DEVICE 会话不能申请（已经受信任了；恢复令牌会话同理）。
2. 本次会话持有输入权，且是当前的活动会话（协议 6.9）。
3. 本会话没有正在等待的申请；每个会话最多申请 3 次。
4. `name` 先校验：去掉控制字符和首尾空白，最多 64 个字符，空的改用设备 ID。

**自助加入关闭（默认）**：A 弹出确认窗口（agent 自己的原生窗口，和"正在被远程控制"浮窗同一套界面代码），内容：

> 允许"{name}"（ID {device_id}，指纹 {fp}）以后**不输密码**直接控制这台电脑？
> [ 拒绝 ]（默认按钮） [ 允许 ]

- 60 秒没人点 → `TrustResult{TIMEOUT}`。拒绝 → `DECLINED`。
- **窗口显示期间，A 丢弃这个会话的所有远程键鼠输入**（照常抬起已按下的键），C 显示"正在等待对方电脑上的人确认"。理由：远程控制端能看见并点击 A 的桌面，如果它能点"允许"，本机确认就没有意义。阶段 2 还区分不了物理输入和注入输入（`security.md` 5.4，阶段 3 才有低级钩子），但 A 能确定"自己的注入器此刻不注入任何东西"。同一用户的其他程序仍可能模拟点击，这属于 `security.md` 2.3 不防的范围。
- 这正是 `IPC_TIER_LOCAL_CONFIRM` 原本预留的"接受/拒绝"用途，但窗口放在 agent 里而不是控制端界面里：只有 agent 知道并控制远程输入。

**自助加入开启**：跳过窗口，直接加入，同时托盘通知"{name} 已加入受信任设备，可以不输密码连接这台电脑"（无论有没有人看到，都写审计）。

加入成功 → 写名单（`level = trusted`；原来是 `allowed` 的升级），审计 `trusted_device_added`（`how`：`local_confirm` / `self_join`），回 `TrustResult{GRANTED}`。写名单失败 → `TrustResult{UNAVAILABLE}`，不算加入。

### 3.4 选认证方式（协议 6.3 规则 2）

A 收到 `ConnectRequest` 后，在限流检查之前判断：`controller_pk` 在名单里、级别为 `trusted`、记录生效（3.2）、且 `preferred_auth` 含 `DEVICE` → `AuthKind::Device`，选 `DEVICE`；否则按现有规则选 `OPAQUE`。限流器拿到的 `kind` 和最终选的方式一致。

白名单检查在这之前（协议 6.2 第 3 步）。被白名单拒绝的请求写审计 `auth_failed{kind: not_allowed}`（已有），并记入"最近连接过的控制端"（3.6），以便主人之后把它加进名单。

### 3.5 移除、过期、改密码（D3、D5）

- **A 端设置页**移除一条：立即写名单，审计 `trusted_device_removed{how: removed_by_user}`。进行中的会话不受影响。
- **C 端在会话中**点"取消免密连接"：发 `TrustRemoveSelf`，A 删掉**本会话的** `controller_pk` 那条（只能删自己），回 `TrustResult{REMOVED}`，审计 `how: removed_by_controller`。
- **90 天未用**：agent 启动时和之后每天检查一次，`last_used_at_s` 超过期限的 `trusted` 记录删除，审计 `how: expired`。期限可在 `agent.toml` 的 `[trust] expire_days` 改，范围 7–365，默认 90。`allowed` 记录不过期（它不给任何免密能力）。
- **最后使用时间**：这把公钥每次认证成功都更新（每次连接写一次文件，频率很低）。
- **改密码**（`security.md` 4.2 写的是受信任设备保留）：保留不变，但改密码的对话框加一个勾选项"同时移除所有受信任设备"（默认不勾）。原因：怀疑密码泄露时，用泄露的密码加进来的受信任设备不会因为改密码而失效，主人需要一个顺手的入口一起清掉。

### 3.6 白名单的 `allowed` 记录从哪来

主人人在欧洲，A 在大陆，所以添加不能要求在 A 跟前。做法：

- agent 记住"最近连接过的控制端"：最近 20 个不同的公钥，包括认证成功、失败、被白名单拒绝的，带设备 ID、最后一次时间和结果。存 `recent-controllers.json`（不签名：它只是候选，添加还要主人确认和当前密码）。
- A 的设置页列出它们，每项有"加入名单"按钮（加入为 `allowed`），需要当前密码（和 2.7 的修改类操作一样）。
- 换了新电脑的流程：白名单开启时，新电脑连接被拒 → 主人用已在名单里的设备远程连上 A → 打开设置页 → 在"最近连接过的控制端"里找到被拒的那台 → 加入。

### 3.7 改开关的规则（防"偷了密码就开后门"）

| 操作 | 要求 | 理由 |
|---|---|---|
| 开启"自助加入" | 本机确认级 IPC + 当前密码 + **已开启 TOTP** + **此刻没有远程会话** | 否则偷了密码的人远程连上，打开设置页就能开启自助加入，再给自己加信任——而受信任设备在改密码后仍然有效，等于留了一个永久后门。要求"没有远程会话"意味着必须有人在 A 跟前操作；要求 TOTP 是因为开启后，只凭密码 + 验证码就能拿到永久免密 |
| 关闭"自助加入"、开启白名单、移除记录 | 本机确认级 + 当前密码 | 只会更严，远程也该能做（主人在外面发现异常要能立即收紧） |
| 关闭白名单、加入 `allowed` | 本机确认级 + 当前密码 | 放宽，但仍要密码才能连；远程会话中可做（3.6 的流程需要） |
| 关闭 TOTP | 现有规则；另外**自动关闭自助加入** | 维持"自助加入必须有 TOTP"的前提 |
| 本机确认窗口 | 3.3 | — |

不满足"没有远程会话" → 新错误码 `REMOTE_SESSION_ACTIVE`；不满足 TOTP → `TOTP_REQUIRED_FOR_SELF_JOIN`（都只用于本机 IPC，见第 6 节）。

每次改开关、加入、移除都写审计（`controller_list_changed`，带操作、对象指纹、级别）。

## 4. A 端界面

在控制端应用的"无人值守"设置页（2.7 已有）加一节"控制端名单"：

- 两个开关和说明文字（白名单开启时醒目提示"不在名单中的控制端将无法连接这台电脑"）。
- 名单表格：名称、级别（"免密" / "允许"）、设备 ID、指纹前 8 组、加入时间和方式、最后使用；每行"移除"、"改名"。顶部一句话总结："{n} 台设备可以不输密码连接这台电脑"（D7）。
- "最近连接过的控制端"（3.6）。
- 名单损坏时（3.2）显示原因和"重置名单"按钮。
- 当前会话来自受信任设备时，"正在被远程控制"浮窗写明"（受信任设备，未输密码）"。

全部文案走 Fluent，`zh-CN` 和 `en` 齐全；时间按本地时区显示。

## 5. 控制端（C）

### 5.1 地址簿

`Entry` 加 `trusted_by_agent: bool` 和 `trusted_at_s`（`#[serde(default)]`，旧文件可读）。`TrustResult{GRANTED}` → 置位；`REMOVED` → 清除。首页列表里受信任的设备显示"免密"标记，这就是里程碑写的"我的设备"（不另做一个页面）。

### 5.2 连接

- `trusted_by_agent` → `preferred_auth = [DEVICE, OPAQUE]`；否则 `[OPAQUE]`（现状）。
- A 选 `DEVICE` → 不弹密码框，直接握手；工具栏显示"免密连接"。
- 我们以为受信任、A 却选了 `OPAQUE`：清除本地标记，弹密码框，框上写"这台电脑已不再信任本机（可能被移除或已过期），请输入密码"。S 篡改 `auth_method` 也走到这里，结果是 OPAQUE 失败（2.3），不会多泄露什么。
- 控制端密钥重新生成（`stage2-client-design.md` 决定 8）后清除所有 `trusted_by_agent`。

### 5.3 会话中的菜单

- 未受信任、本次用密码登录：显示"以后不输密码连接这台电脑"。点击后显示等待状态（3.3），收到结果后提示：已允许 / 对方拒绝 / 无人确认（超时）/ 对方不允许申请 / 名单已满 / 对方出错。
- 已受信任：显示"取消免密连接"（3.5）。
- 申请需要对方在场确认时，提示里说明"需要对方电脑前有人点击允许；如果对方电脑无人值守，请在对方设置中开启自助加入"。

## 6. `proto/` 改动（须负责人确认，只增不改）

`session.proto`，`ControlMessage` 新增：

```proto
TrustRequest trust_request = 17;          // C → A
TrustResult trust_result = 18;            // A → C
TrustRemoveSelf trust_remove_self = 19;   // C → A

message TrustRequest { string name = 1; } // C 的计算机名，A 校验长度并清理
message TrustRemoveSelf {}
message TrustResult { TrustOutcome outcome = 1; }
enum TrustOutcome {
  TRUST_OUTCOME_UNSPECIFIED = 0;
  TRUST_GRANTED = 1;
  TRUST_DECLINED = 2;        // A 端的人点了拒绝
  TRUST_TIMEOUT = 3;         // 60 秒无人确认
  TRUST_NOT_ALLOWED = 4;     // 不满足 3.3 的检查
  TRUST_LIST_FULL = 5;
  TRUST_UNAVAILABLE = 6;     // A 本机故障（写不进名单）
  TRUST_REMOVED = 7;         // 回复 TrustRemoveSelf
}
```

特性字符串：`auth.device`（支持 DEVICE 认证）、`trust.request`（支持申请）。C 只在对方声明 `trust.request` 时显示菜单项。

`ipc.proto` 新增（编号 80 起）：

```proto
GetControllerList get_controller_list = 80;         // C → A，普通级
ControllerList controller_list = 81;                // A → C：回复；名单变化时在 watch_status 下推送
SetControllerOptions set_controller_options = 82;   // C → A，本机确认级 + 当前密码
RemoveController remove_controller = 83;            // 同上
AddAllowedController add_allowed_controller = 84;   // 同上
RenameController rename_controller = 85;            // 同上
ResetControllerList reset_controller_list = 86;     // 同上，只在名单损坏时可用
```

（字段在实现第 3 步的 PR 里给出完整定义，含 `ControllerEntry`、`RecentController`、`list_invalid`；不含任何机密。）`SetPassword` 加 `bool remove_trusted = 3`（3.5）。

`common.proto`，`ErrorCode` 新增（只用于本机 IPC）：

```proto
REMOTE_SESSION_ACTIVE = 76;            // 有远程会话时不能开启自助加入
TOTP_REQUIRED_FOR_SELF_JOIN = 77;      // 开启自助加入前要先开启验证码
```

审计新增事件（不是 proto，是审计 JSON）：`trusted_device_added` / `trusted_device_removed`（已预留，`how` 增加 `removed_by_controller`、`password_changed`）、`controller_list_changed`、`controller_list_invalid`；`session_started.auth` 的 `device` 接上。

## 7. 新增依赖

- `x25519-dalek`（2.x，`zeroize` 特性）：DEVICE 握手的临时 Diffie-Hellman。与已用的 `ed25519-dalek` 同一维护方，BSD-3-Clause，下载量大。只在 `rapport-crypto` 中使用。

## 8. 信令（第二道门）

- 信令不知道谁受信任（D8），本任务不改信令的认证逻辑。DEVICE 会话失败同样算一次"被接受但没完成认证"，计入每对、每目标统计（现状）。
- PR #59 审查留下的 L3：信令的每目标锁定（每分钟 30 次失败后 10 分钟）只放行 **24 小时内**完成过认证的控制端。主人的受信任设备如果超过 24 小时没连过，锁定期间仍被信令挡住（A 那边会放行，但请求到不了 A）。建议（决定 6）：把这条豁免的窗口从 24 小时改成 **90 天**（与受信任设备过期一致），只改配置默认值和文档，不让信令知道信任关系。代价是 90 天内认证成功过的控制端都豁免——它们都曾经证明过知道密码。
- 每目标锁定仍不翻倍（`stage2-ratelimit-design.md` 3.3 的待评估项）：有了受信任设备和上面的豁免，翻倍对主人的影响变小，但收益也有限；建议阶段 4 结合真实数据再定。

## 9. 安全检查点（给审查用）

1. A 验 `sigC` 用的是名单里的公钥字节；名单验签失败时不存在任何 `trusted` 记录。
2. `K` 非贡献性被拒；临时私钥只用一次并清零；会话密钥派生与 OPAQUE 走同一个 `SessionKeys::derive`。
3. DEVICE 失败不计入那把公钥；全局、TOTP 锁定期间受信任设备能连上（2.8 遗留验收项）。
4. C 在 DEVICE 失败或 `agent_pk` 不符时不自动回退到密码。
5. `TrustRequest` 只在密码认证的活动会话中处理；本机确认窗口显示期间不注入该会话的任何远程输入。
6. 开启自助加入需要 TOTP + 当前密码 + 没有远程会话；关闭 TOTP 自动关闭自助加入。
7. 名单防回滚：计数存在 `SecretStore`，旧文件被拒。
8. `TrustRemoveSelf` 只能删除本会话的公钥。
9. `name` 来自网络：校验长度、清理控制字符，只作显示，不进任何判断；日志里只出现公钥指纹，不出现会话密钥或签名以外的机密（没有密码类机密经手）。
10. `controllers.json` 与 `recent-controllers.json` 的读取先校验大小（上限 256 KB）再解析。

## 10. 测试

**自动测试**

- `crypto`：DEVICE 的固定测试向量（两端签名、`K`、派生密钥）；低阶点被拒。
- `session`：完整 DEVICE 握手成功；篡改 `sigA` / `sigC` / `macA` / `macC`、换 `agent_pk`、用另一把控制端密钥签名、重放上一会话的 `DeviceAuth3`、S 改 `auth_method`（DEVICE ↔ OPAQUE）、消息顺序错乱、超时——全部失败且失败种类正确。
- `agent`：名单签名、验签失败、`agent_pk` 不符、计数回滚、断电中间态（文件新 1）、超过 256 KB、超过 32 条；过期清理；方式选择（3.4）的各种组合；`TrustRequest` 在 DEVICE 会话、非活动会话、第 4 次申请时被拒；确认窗口期间远程输入被丢弃（用假的确认界面和注入器）；开关规则（3.7）每一行；全局锁定和 TOTP 锁定期间 DEVICE 成功。
- `controller`：地址簿新字段读旧文件；受信任时的 `preferred_auth`；A 选 OPAQUE 时清除标记；控制端密钥重新生成清除标记。
- 2.16 的恶意信令替身会再加 DEVICE 相关用例（冒用公钥、改方式）。

**真机测试（负责人）**

| # | 步骤 | 预期 | 收集 |
|---|---|---|---|
| T-1 | 欧洲电脑用密码连 A，点"以后不输密码连接"，A 前有人点允许 | 提示已允许；断开后重连不弹密码框，连接耗时不比密码方式长 | 两端日志、审计 |
| T-2 | 同 T-1，确认窗口出现后在控制端移动鼠标去点"允许" | 控制端的输入没有作用，控制端显示"等待对方确认" | 录屏 |
| T-3 | A 开启 TOTP 和自助加入（在 A 跟前），再从另一台控制端申请 | 直接加入，A 托盘有通知 | 审计 |
| T-4 | 远程会话中尝试开启自助加入 | 被拒，提示需要在这台电脑前操作 | 截图 |
| T-5 | A 设置页移除欧洲电脑，再连接 | 弹出密码框并写明"已不再信任本机" | 截图 |
| T-6 | 用错误密码触发 A 的全局锁定，然后用受信任设备连接 | 受信任设备能连上；陌生控制端被拒 | 两端日志 |
| T-7 | 退出 agent，用记事本改 `controllers.json` 一个字符；再试一次：把一份旧的 `controllers.json` 盖回去 | 都显示"名单损坏或被改动"，免密失效，密码仍可用 | 托盘截图、审计 |
| T-8 | 开启白名单，用不在名单里的电脑连接；再按 3.6 远程把它加进名单 | 先被拒；加入后能用密码连上 | 截图 |
| T-9 | 改密码时勾选"同时移除所有受信任设备" | 受信任设备都要重新输密码 | 审计 |
| T-10 | 大陆 A 与欧洲 C 跨境各做一次 T-1 | 免密连接成功，记录耗时 | 日志 |

## 11. 实现顺序（每步一个 PR；第 1、2 步须单独会话安全审查）

1. **`crypto` + `session`**：`x25519-dalek`、DEVICE 握手两端状态机、方式选择接口（`accept` 带 `method`，C 的 `preferred_auth` 由调用方给）、测试向量和错误路径测试。agent 暂时仍只选 OPAQUE，行为不变。
2. **`agent`**：名单文件（签名、防回滚、损坏处理）、方式选择接上限流器、`TrustRequest` / `TrustRemoveSelf` 和本机确认窗口（含暂停远程输入）、自助加入、过期、最近连接过的控制端、开关规则、审计、托盘通知、中英文文案；`proto/` 的 `session.proto` 与 `common.proto` 改动。
3. **控制端 + 界面**：地址簿字段、DEVICE 连接、会话菜单、"控制端名单"设置页、IPC 消息（`ipc.proto` 改动）、中英文文案；`controller` 部分一起审查（公钥固定、不回退到密码）。
4. **信令**（若决定 6 采用）：豁免窗口默认值改为 90 天、文档。很小，可并进第 3 步。

## 12. 决定（负责人 2026-12-12 确认，全部按建议）

| # | 事项 | 建议 | 理由 |
|---|---|---|---|
| 1 | 受信任设备和访问白名单合成一个"控制端名单"，两种级别（`trusted` 免密 / `allowed` 仍要密码） | 采用 | 3.1：两者都是按公钥的名单，一个文件、一次签名、一个界面 |
| 2 | 本机确认窗口放在 agent 里，显示期间丢弃该会话的远程输入 | 采用 | 3.3：否则远程控制端能自己点"允许"，本机确认形同虚设 |
| 3 | 开启"自助加入"要求：当前密码 + 已开启 TOTP + 此刻没有远程会话；关闭 TOTP 时自动关闭自助加入 | 采用 | 3.7：受信任设备在改密码后仍有效，自助加入不加限制就等于"偷了密码 = 永久后门" |
| 4 | 名单损坏或验不过：免密全部失效，白名单按关闭处理，托盘警告，等主人手动重置 | 采用 | 3.2：白名单按开启处理会把无人值守的电脑整个锁死；免密失效则是安全的一侧 |
| 5 | 名单防回滚：计数存 DPAPI（`SecretStore`） | 采用 | 3.2：只签名挡不住"拿旧文件盖回来"恢复已移除的设备 |
| 6 | 信令每目标锁定的豁免窗口从 24 小时改为 90 天 | 采用 | 第 8 节：否则主人一段时间没用的受信任设备在攻击期间仍被信令挡住；信令不需要知道信任关系 |
| 7 | 改密码对话框加"同时移除所有受信任设备"（默认不勾） | 采用 | 3.5：`security.md` 4.2 规定改密码保留受信任设备，但怀疑泄露时要有顺手的入口一起清掉 |
| 8 | C 端只在会话中"取消免密连接"（发 `TrustRemoveSelf`）；不在会话外单独连一次去删 | 采用 | 会话外删除需要一种"只认证不推流"的会话，阶段 2 不值得；A 端设置页随时能删，90 天也会过期 |
| 9 | 白名单的 `allowed` 记录从"最近连接过的控制端"（含被拒的）里添加，需当前密码，远程会话中可做 | 采用 | 3.6：主人和 A 不在一个地方，必须能远程加新电脑 |
| 10 | `max_permissions` 阶段 2 只存不用 | 采用 | 阶段 2 只有完全控制；字段先占好，阶段 3 分级权限时不用改文件格式 |
| 11 | 90 天过期可在 `agent.toml` `[trust] expire_days` 改（7–365） | 采用 | `security.md` 4.6 写了"可配置"；设上下限防止误配 |
| 12 | `proto/` 改动按第 6 节；新增依赖 `x25519-dalek` | 采用 | 第 6、7 节 |
