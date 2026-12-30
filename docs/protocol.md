# 灵犀 Rapport · 协议规范（protocol.md）

> 状态：**草案 v0.1，待负责人确认**。确认后，第 12 节的 Protobuf 草案落地为 `proto/` 下的正式文件，之后 `proto/` 是唯一契约。
> 安全论证（威胁模型、为什么这样设计）放在 `docs/security.md`；本文只规定"发什么、什么顺序、怎么校验"。
> 标 **【待定】** 的条目等阶段 1 技术验证或 netprobe 实测后再定。

---

## 1. 范围与分层

```
┌──────────── 控制端 C ────────────┐                    ┌──────────── 被控端 A ────────────┐
│ 会话层：control/input/clipboard… │◀══ WebRTC（DTLS/SRTP，P2P 或 TURN）══▶│ 会话层                          │
│ 对端层：PAKE、密封消息（SDP/ICE）│◀─ ─ ─ 经信令转发，信令看不懂 ─ ─ ─▶│ 对端层                          │
│ 信令层：上线、心跳、转发、凭证   │◀── wss ──▶ 信令服务 S ◀── wss ──▶│ 信令层                          │
└──────────────────────────────────┘                    └──────────────────────────────────┘
```

| 层 | 两端 | 承载 | 信令能看到什么 |
|---|---|---|---|
| **信令层** | 设备 ↔ 信令 | WebSocket（`wss://`） | 全部（设备 ID、公钥、IP、会话 ID、消息类型） |
| **对端层** | C ↔ A，经信令转发 | 信令层的 `PeerEnvelope` | 只看到 PAKE 公开消息和密文；**看不到 SDP、ICE 候选（含双方 IP）、TOTP** |
| **会话层** | C ↔ A | WebRTC 数据通道 + 视频轨道 | 看不到（走 P2P 或 TURN，TURN 只转发 DTLS 密文） |

角色记号：**C** = 控制端（Controller），**A** = 被控端（Agent），**S** = 信令服务。

## 2. 标识与密钥

### 2.1 设备密钥

- 每台设备首次启动生成 **Ed25519 设备密钥对**，私钥按 `security.md` 的机密存储要求保存（Windows：DPAPI 机器级）。
- **设备的身份是公钥**。设备 ID 只是方便人记的"门牌号"。
- 设备密钥由被控端系统服务持有，用于**上线信令**和**作为被控端**的身份（`agent_pk`）。
- **控制端密钥**单独一把：每个操作系统用户首次使用控制端时生成 Ed25519 密钥对（`controller_pk`），用该用户级的保护存储（Windows：DPAPI 用户级）。理由见 `security.md` 3.3：同一台电脑上的其他用户或普通程序不能借用系统服务的设备密钥冒充"受信任控制端"。
- 控制端经本机系统服务的信令连接收发消息（IPC，见 `security.md` 5.2），不单独登录信令。

### 2.2 设备 ID

- **格式**：10 位随机数字（首位 1–9）+ 1 位 Luhn 校验码，共 11 位。界面显示为 `3-4-4` 分组，如 `123 4567 8903`；输入时忽略空格和 `-`。
- **分配**：信令在设备注册时分配：
  1. 用 CSPRNG 生成 10 位数字，首位不为 0；
  2. 跳过保留号：全同数字、整体升序或降序（如 `1234567890`）、两位以内的周期重复（如 `1212121212`）；
  3. 追加 Luhn 校验位，插入数据库，**唯一索引**冲突则重试，最多 8 次，仍失败返回 `ID_EXHAUSTED`（并报警）。
- **容量**：号码空间 9×10⁹，占用率控制在 1% 以下（约 9000 万台）；超过后新 ID 扩为 11 位随机 + 1 位校验，旧 ID 不变。客户端按"10 位或更多数字 + 校验位"解析，不写死长度。
- 注销的 ID 不复用。设备可申请换 ID（公钥不变，旧 ID 作废）。
- 客户端在发出连接请求前先做 Luhn 校验，输错一位直接提示，不打扰服务器。

### 2.3 会话 ID

- 控制端为每次连接生成 **16 字节随机数**作为 `session_id`。
- 会话 ID 贯穿：连接请求、PAKE 转录、密封消息、TURN 凭证用户名、恢复令牌、审计日志。

### 2.4 公钥固定（TOFU）

- 控制端的地址簿记录"设备 ID → 被控端公钥"。第一次认证成功时记录；之后若信令给出的公钥与记录不同，**停止连接并明确提示**"对方设备身份已变更"，用户确认后才能继续（仍需走密码认证）。
- 被控端同样记录"受信任控制端"的公钥（见 6.4）。

## 3. 编码与传输约定

### 3.1 信令连接

- 地址：`wss://<信令域名>/v1/ws`，WebSocket 子协议 `rapport.v1`。客户端持有信令地址列表，按顺序尝试，断线后指数退避重连（1s、2s、4s…上限 30s，加 ±20% 随机抖动）。
- **有会话正在恢复时**（9.1）客户端连得更快：第一个地址 1 秒没连上就同时试第二个，每次尝试最多 4 秒（注册除外），失败后固定等 1 秒。只有先建立好 WebSocket 的那条连接才注册或登录，其余直接关闭。凡是到达过服务器的尝试，两轮开始时间至少相隔 4 秒，避免触发按 IP 的连接限制。
- **只用二进制帧**，每帧恰好一条 `SignalMessage`（Protobuf）。收到文本帧立即断开。
- 单帧上限 **64 KiB**；超过即断开并计入滥用计数。
- TLS 1.2+（优先 1.3），校验证书；证书公钥固定为可选项。
- 应用层心跳见 4.3；不依赖 WebSocket ping。

### 3.2 数据通道

- 每个数据通道承载一种消息类型（见第 8 节），一条数据通道消息恰好是一条 Protobuf 消息。
- 单条消息上限 **64 KiB**（文件块另见 8.6）。

### 3.3 时间与数字

- 所有时间字段为 **UTC Unix 时间**，字段名带单位后缀：`_s`（秒）或 `_ms`（毫秒）。
- 过期判断容差 ±30 秒。
- 所有随机数用 CSPRNG（Rust：`rand::rngs::OsRng`）。

### 3.4 Protobuf 演进规则

- 只增字段，不删、不改编号、不改语义；删掉的字段用 `reserved` 占住编号和名字。
- 每个 `oneof` 都要处理"未知分支"：**忽略并记录日志，不报错断开**（除非该消息在当前状态下必须被理解，见各节）。
- 枚举第 0 值一律为 `*_UNSPECIFIED`，收到 0 视为缺失。
- 触摸事件、音频等扩展通过新增 `oneof` 分支实现，已预留编号段（第 12 节）。

### 3.5 多语言

- **协议里不传给用户看的文字。** 凡是要显示给用户的内容，协议只传**代码 + 参数**（`ErrorCode`、`NoticeKind`、`args`），由接收方用自己的界面语言生成文案。这样控制端和被控端可以使用不同语言，服务器也不需要知道文案。
- 例外：用户自己输入的内容（设备备注名、文件名、剪贴板、`TextInput`）原样传输，一律 UTF-8。
- `debug` 一类诊断字段固定用英文，只写日志。
- 国家、语言等用标准代码传输（ISO 3166-1、BCP 47），显示时本地化。
- 时间只传 UTC 时间戳（3.3），显示时按本地语言和时区格式化。

## 4. 信令层

### 4.1 握手：`ServerHello` → `ClientHello`

连接建立后：

1. **S → 设备**：`ServerHello{server_time_s, nonce(32 字节), min_protocol_major, max_protocol_major, protocol_minor, min_client_version, server_id}`
2. **设备 → S**：`ClientHello{protocol_major, protocol_minor, client_version, platform, features, locale}`，紧接着发 `Register` 或 `Login`。`locale` 是界面语言（BCP 47，如 `zh-CN`、`en`），服务器只用于将来需要服务器生成文字的场合（公告、邮件），见 3.5。
3. 版本检查见第 5 节。不通过时 S 回 `Error{UPGRADE_REQUIRED 或 PROTOCOL_UNSUPPORTED}` 后关闭。
4. 未在 **10 秒**内完成注册或登录的连接直接关闭。

客户端用 `server_time_s` 估算本机时钟偏差，偏差超过 5 分钟时在界面提示"系统时间不准"（会导致 TURN 凭证和令牌校验失败）。

### 4.2 注册与登录

**签名格式**（所有签名都带域分隔前缀，防止一种签名被挪作他用）：

```
register_sig = Ed25519.sign(device_sk, "rapport/v1/register" ‖ server_nonce ‖ device_pk)
login_sig    = Ed25519.sign(device_sk, "rapport/v1/login"    ‖ server_nonce ‖ LP(device_id_utf8) ‖ device_pk)
```

`‖` 表示按字节拼接；变长字段前加 4 字节大端长度（第 7.1 节的 `LP()` 规则，下同）。

**首次注册**（本机还没有设备 ID）

| 方向 | 消息 | 校验 |
|---|---|---|
| 设备 → S | `Register{device_pk, register_sig, invite_code}` | S 验签；校验邀请码；同一 IP 每小时最多 5 次注册（含邀请码错误） |
| S → 设备 | `Registered{device_id}` | 设备持久化 ID；**之后的连接一律走登录** |

注册成功即视为已上线，不需要再发 `Login`。

**邀请码**（ADR 0004 第一部分，负责人 2026-12-08 确认；`proto/` 已加入，信令和客户端在 milestones 2.3 补做）：

- 信令配置 `registration = invite | open`，默认 `invite`。`invite` 模式下没有有效邀请码不能注册：缺少 → `INVITE_REQUIRED`；无效、过期或次数用完 → `INVITE_INVALID`（不区分）。`open` 模式忽略该字段。
- 格式：16 个字符，字符集同临时密码（`security.md` 4.3），显示为 `XXXX-XXXX-XXXX-XXXX`；客户端发送前去掉空格和 `-` 并转大写。
- S 只存 SHA-256（常量时间比较）、剩余次数、过期时间 `expires_at_s`；验证通过后剩余次数减一，并记录"哪个邀请码注册了哪台设备"。
- 已注册的公钥再次 `Register` 时直接返回原 ID（注册按公钥幂等），不需要也不消耗邀请码；该设备已被吊销时回 `DEVICE_REVOKED`。只有新公钥才校验邀请码；扣次数与写入设备在同一事务内完成，一次性邀请码不会被两台设备同时用掉。
- 管理员预先放行的公钥（`allow-key`，ADR 0004"服务器丢了设备记录时"）重新注册时不需要邀请码。
- 邀请码不参与签名，也不代表任何控制权，只是防止陌生人使用信令和中继。按机密对待：不进日志。
- 客户端收到 `INVITE_REQUIRED` 后提示用户输入邀请码，然后重连并重新注册；不自动重试（包括"设备未知时自动重新注册"的路径）。

**上线（登录）**

| 方向 | 消息 | 校验 |
|---|---|---|
| 设备 → S | `Login{device_id, device_pk, login_sig}` | S 查库：ID 存在、公钥一致、未吊销；验签 |
| S → 设备 | `LoggedIn{device_id, heartbeat_interval_s, session_ttl_s}` | |

- 同一设备 ID 重复登录：**踢掉旧连接**（给旧连接发 `Error{REPLACED_BY_NEW_LOGIN}` 后关闭）。
- 连接关闭时只删除"本连接"的在线记录（用连接自身的随机 `conn_id` 比对），避免误删重连后的新记录。
- 设备被吊销：回 `Error{DEVICE_REVOKED}` 并关闭；客户端提示用户，不再自动重连。

### 4.3 心跳与在线状态

- 设备每 `heartbeat_interval_s`（默认 30）发 `Heartbeat{}`，S 回 `HeartbeatAck{server_time_s}`。
- S 在 `session_ttl_s`（默认 90）内没收到任何消息即判离线并关闭连接。WebSocket 的 Ping/Pong 不算消息，不能代替 `Heartbeat`。
- 客户端 2 个周期没收到 `HeartbeatAck` 即认为信令断开，开始重连。
- 这套心跳**只管在线状态**，与会话心跳（8.2）无关，不得混用。

### 4.4 上线通知订阅

用于"被控端重启后控制端自动重连"（第 9.3 节）。

- C → S：`WatchPresence{device_id}`；S 立即回一次 `Presence{device_id, online}`，之后对方每次上线/下线都推送。
- **限制**：只允许订阅"过去 24 小时内与自己**完成过认证**的设备"，每个设备最多同时订阅 20 个；订阅随信令连接断开自动取消，也在 24 小时期满时自动失效（之后不再推送，要继续订阅须再完成一次认证）。目的是不让人用它探测任意 ID 是否在线。
- "完成过认证"以 A 发出的 `SessionEstablished`（4.5）为准，**不是** `ConnectAccept`：A 在验证密码之前就会回接受，如果以接受为准，任何人发一次连接请求、即使密码全错，也能取得订阅资格（负责人 2026-12-04 确认）。这条记录由 S 持久化保存（不因 S 重启丢失，否则 9.3 的自动重连在 S 重启后失效）。不满足条件时回 `Error{NOT_ALLOWED}`。
- 取消：`UnwatchPresence{device_id}`。

### 4.5 对端消息转发

C 和 A 之间的所有消息都包在 `PeerEnvelope` 里经信令转发：

```
PeerEnvelope{ session_id, from_device_id, to_device_id, body(oneof) }
```

- **发送方**填写 `session_id`、`to_device_id`、`body`；`from_device_id` 由 **S 覆盖填写**（发送方填了也会被覆盖）。
- S 只转发"已存在的会话"中、发给会话另一方的消息；会话由 `ConnectRequest` 创建（`session_id` 已存在则拒绝），按下面的规则销毁（负责人 2026-12-04 确认）：
  - A 尚未回 `ConnectAccept`/`ConnectReject`：这一阶段只接受 A 的应答和任一方的 `Hangup`，其他消息回 `UNEXPECTED_MESSAGE`、不转发；从请求起最多保留 **60 秒**，期间发什么都不延长；收到 `ConnectReject` 后 10 秒销毁。
  - A 已接受：会话保留到以下任一情况——任一方发出 `Hangup`（之后再保留 **10 秒**，让双方最后的消息送达）；任一方离线连续 **10 分钟**；会话总时长满 **24 小时**。远控期间画面走 WebRTC、可能长时间不经过信令，所以接受之后不按"无进展"销毁，这样中途的 ICE 重启和 `TurnRefresh` 仍能用同一个会话。
  - 每台设备（作为任一方）同时最多 **16** 个会话；其中 A 尚未应答的，每个目标最多 **8** 个，同一控制端对同一目标最多 **2** 个。超出回 `Error{RATE_LIMITED}`。过去 24 小时内与目标完成过认证的控制端，不受"每目标 8 个"和"每目标每分钟连接请求数"的限制（`security.md` 6.1），这样陌生人怎么刷，主人自己的控制端都还能连上。
  - 目标离线时先回 `PEER_OFFLINE`，再检查会话数，不让人借 `RATE_LIMITED` 判断一个离线 ID 是否存在。
- S 收到 `connect_request` 时解码其中的 `target_device_id`，必须与信封的 `to_device_id` 一致，否则回 `MALFORMED_MESSAGE`；转发仍用原始字节。
- S 只读 `body` 的**分支类型**（用于状态跟踪和限流），不解释内容；`Sealed` 分支对它来说就是密文。
- 目标离线：回 `Error{PEER_OFFLINE, session_id}`。
- **`SessionEstablished{}`**（A → S，只有类型、没有内容）：A 在认证**全部**通过（密钥确认、TOTP 或恢复码、持有证明，6.3）后发一次。S 据此记录这对设备"完成过认证"（4.4），**不转发**给 C。只接受 A 在接受之后、挂断之前发的第一条，其他情况回 `UNEXPECTED_MESSAGE`。S 无法验证它真的认证过，但发它的是目标设备本身，它只能给对方订阅自己的资格。
- A 回了 `ConnectAccept` 但对方迟迟不完成认证时，A 应在本地超时（建议 60 秒，要留出用户输入密码和 TOTP 的时间；控制端最好在发请求前就收集好）后发 `Hangup`，不让半开的会话占着名额。S 另有兜底：接受后 **90 秒**内没收到 `SessionEstablished` 即销毁会话。
- **认证前流量上限**：收到 `SessionEstablished` 之前，会话每个方向经 S 转发的数据合计最多 **64 KiB**（按信封编码长度计；认证消息、随 KE3 捎带的 Offer 和早期 ICE 候选只需几 KiB），超出的消息回 `Error{RATE_LIMITED, session_id}`、不转发；`Hangup` 不受限。客户端收到带 `session_id` 的 `RATE_LIMITED` 应视为该会话失败（记日志后发 `Hangup`），不要干等。
- `piggyback_sealed` 只允许跟在认证消息（OPAQUE、SPAKE2、DEVICE 各步）和 `Sealed` 后面；其他分支（如 `Hangup`、`ConnectRequest`、`ConnectAccept`）带的捎带内容由 S 丢弃后再转发，否则可以借不受限的 `Hangup` 绕过上面的上限。目的是不让没通过认证的一方把对方的待发缓冲塞满、把对方挤下线（`security.md` 6.1）。
- 信封的 `body` 为空或是 S 不认识的新分支时，S 忽略它、不报错不断开（3.4）。因为 S 不认识就无法原样转发，**新增 C↔A 之间的 `PeerEnvelope` 分支时，必须先升级信令**。

## 5. 版本协商

### 5.1 三个版本号

| 名称 | 例子 | 含义 |
|---|---|---|
| `protocol_major` | `1` | 不兼容变更才加 1。双方 major 不同 → 不能互通 |
| `protocol_minor` | `0` | 兼容新增（新字段、新消息），可以互通 |
| `client_version` | `0.3.2` | 客户端软件版本（SemVer），用于"最低版本"紧急停用 |

另外每端声明一组**特性标记**（`features`，字符串），例如 `video.h264`、`video.av1`、`input.text`、`clipboard.text`、`file.v1`、`auth.opaque`、`auth.spake2`、`auth.device`、`input.resync`（9.1）。特性名的格式为 `类别.名称`，只增不改。

### 5.2 与信令协商

- S 支持一个 major 区间 `[min_major, max_major]`。客户端 major 不在区间 → `PROTOCOL_UNSUPPORTED`。
- `client_version < min_client_version` → `UPGRADE_REQUIRED`（应急停用，见 PROJECT_BRIEF 7.7），`Error.args` 带 `download_url`。
- 以下按角色、平台的门槛按 ADR 0004 第三部分（已接受；`proto/` 改动随签名更新在阶段 3 加入）：
  - 最低版本按角色（控制端 / 被控端）和平台分别设置。`ServerHello.min_client_version` 保留为全局下限，按角色、平台的门槛由 S 在登录时判断。
  - **控制端**低于门槛：允许登录，发起连接时回 `UPGRADE_REQUIRED`，`Error.args` 带 `download_url`。
  - **被控端**低于门槛：**仍允许登录**（否则无人值守设备更新失败后就无法再被修复），`LoggedIn.update_required = true` 并带 `latest_version`；S 不向它转发连接请求，向发起方回 `PEER_UPDATE_REQUIRED`。被控端收到后立即检查更新。
    - 防止泄露"这台设备是有漏洞的旧版本"：只有发起方近 30 天与该设备成功建立过会话、或与它同属一个账号时才回 `PEER_UPDATE_REQUIRED`，否则统一回 `PEER_OFFLINE`（同第 10 节对 `PEER_NOT_FOUND` 的处理）。
  - 更新检查不依赖信令：客户端自己从镜像获取离线签名的发布清单（`security.md` 7.2）。

### 5.3 两端之间协商

- `ConnectRequest` 和 `ConnectAccept` 各自带上 `protocol_major/minor`、`client_version`、`features`。
- major 不同 → A 回 `ConnectReject{PROTOCOL_UNSUPPORTED}`，C 提示"对方版本过旧/过新，请升级"并说明是哪一方。
- 会话使用的能力 = **双方 features 的交集**；编码格式取交集中优先级最高的（AV1 > H.265 > H.264，H.264 必须支持）。
- **防降级**：`ConnectRequest`、`ConnectAccept` 的完整字节进入 PAKE 转录哈希（7.1），信令篡改任何一方的版本或特性都会导致密钥确认失败。
- **安全底线**（ADR 0004 第三部分，已接受；阶段 3 随签名更新实现）：双方各自保存已验证的发布清单中最大的 `min_safe_version`（`security.md` 7.2）。对方 `client_version` 低于它 → 拒绝会话，回 `PEER_VERSION_UNSAFE`。版本号在转录哈希里，信令无法伪造。本机自己低于底线时不发起也不接受会话。
- **安全策略不参与协商**：要不要密码、要不要 TOTP、是否允许受信任设备，全由 A 本地配置决定，与对方声明的特性无关。

## 6. 建立连接

### 6.1 总体时序（长期密码 + OPAQUE，无人值守的主流程）

```
 C                         S                          A
 │ ConnectRequest ───────▶ │ ─── ConnectRequest ────▶ │ A 检查：白名单、限流、是否需要用户确认
 │                         │ ◀── ConnectAccept ────── │ 选定认证方式 method
 │ ◀─ ConnectAccept ────── │                          │
 │ ◀─ TurnCredentials ──── │ ─── TurnCredentials ───▶ │ 双方开始收集 ICE 候选（与 PAKE 并行）
 │ OpaqueKe1 ────────────▶ │ ───────────────────────▶ │
 │ ◀───────────────────────│ ◀────────── OpaqueKe2 ── │
 │ 得到会话密钥            │                          │
 │ OpaqueKe3 + Sealed{Offer, [Totp]} ───────────────▶ │ 验 KE3 → 得到会话密钥；解密；验 TOTP
 │                         │ ◀── SessionEstablished ─ │ 认证全部通过（4.4、4.5；信令消费，不转发）
 │ ◀───────────────────────────────── Sealed{Answer}─ │
 │ ◀────── Sealed{IceCandidate}（双向，Trickle）────▶ │
 │ ════════════ ICE 连通，DTLS 握手，校验指纹（6.6） ═══════════ │
 │ ── control: SessionHello ───────────────────────▶ │ 开始推流
```

**性能目标**：点击"连接"到出画面 2–4 秒。约 2.5 个信令往返 + ICE + DTLS。

### 6.2 发起与接受

**`ConnectRequest`**（C → A，经 S）

| 字段 | 说明 |
|---|---|
| `target_device_id` | 目标设备 ID |
| `session_id` | 2.3 |
| `controller_pk` | C 的控制端公钥（2.1）。S 无法也不需要验证它；A 通过 DEVICE 签名，或密码认证后的持有证明（6.3.4），确认对方确实持有对应私钥 |
| `protocol_major/minor`、`client_version`、`features` | 第 5 节 |
| `preferred_auth` | C 想用的认证方式（可多个，按偏好排序） |
| `resume` | 可选：断线恢复时带上旧会话 ID（9.2） |

S 转发给 A 时附加 `PeerContext{controller_device_id, controller_ip, controller_country}`（供 A 的审计、陌生人提示和限流）。

**A 的检查顺序**

1. 版本：major 不同 → `ConnectReject{PROTOCOL_UNSUPPORTED}`。
2. **目标 ID**：`target_device_id` 不是本机的设备 ID → `ConnectReject{NOT_ALLOWED}`。S 按这个 ID 转发，但 S 不可信，A 自己再核对一次（纵深防御）。
3. **访问白名单**（若开启）：`controller_pk` 不在白名单 → `ConnectReject{NOT_ALLOWED}`。
4. 限流与锁定（6.7）：命中 → `ConnectReject{RATE_LIMITED, retry_after_s}`。
5. 选认证方式（6.3）。`preferred_auth` 非空、但不包含 A 按 6.3 选出的方式 → `ConnectReject{AUTH_METHOD_UNAVAILABLE}`（C 用不了这种方式，接受了也只会让它等到超时）；`preferred_auth` 为空表示 C 接受任何方式。若本地设置为"需要用户确认"，先弹窗，超时 30 秒 → `ConnectReject{USER_DECLINED}`。
   - 这里**不检查**是否已有活动会话；多个控制端的处理见 6.9（认证通过后才判断）。
6. 回 **`ConnectAccept`**：`session_id`、`agent_pk`、版本与特性、`auth_method`（选定的一种）。

**C 收到 `ConnectAccept`**：核对 `agent_pk` 与地址簿记录（2.4）。

**TURN 凭证**：S 在转发 `ConnectAccept` 的同时，给双方各发一份 `TurnCredentials`（6.5）。

### 6.3 认证方式

| `auth_method` | 适用 | 机制 | A 端需要的配置 |
|---|---|---|---|
| `OPAQUE` | **无人值守**（主流程） | `opaque-ke`，长期密码 | 已设置长期密码 |
| `SPAKE2` | 有人在场的临时协助 | `spake2`，临时密码 | 界面上显示的临时密码（仅内存，每次会话后刷新） |
| `DEVICE` | 受信任的控制端、断线恢复 | 双方设备密钥签名 + 临时 X25519 | 该控制端已被加入"受信任设备"，或持有有效恢复令牌 |

A 的选择规则：

1. 请求带 `resume` 且 A 持有对应恢复令牌 → `DEVICE`（恢复）。
2. `controller_pk` 在受信任设备列表中、且 C 的 `preferred_auth` 含 `DEVICE` → `DEVICE`。
3. 已设置长期密码 → `OPAQUE`。
4. 否则 → `SPAKE2`（若 A 端没有人能看到临时密码，C 会一直等到超时，所以无人值守设备必须设置长期密码）。

**TOTP**：A 开启 TOTP 后，`OPAQUE` 和 `SPAKE2` 都要求 C 在第一条密封消息中带上 6 位验证码；`DEVICE` 方式不要求（受信任设备本身就是第二因素）。

#### 6.3.1 OPAQUE（长期密码）

- 密码套件：OPRF = ristretto255，KE = TripleDH（ristretto255 + SHA-512），KSF = **Argon2id**（参数在 `security.md` 定，初值 m=64 MiB、t=3、p=1）。
- **注册在 A 本机完成**：用户在 A 的界面设置密码时，A 在本地同时扮演 OPAQUE 的客户端和服务端，只保存服务端的注册记录（`ServerRegistration`）和 OPAQUE 服务端密钥。密码本身不落盘，也不出本机。
- **密码的字节**：先做 Unicode NFC 规范化，再按 UTF-8 编码送入 OPAQUE；注册（A 本机）和登录（C）都这样处理，否则同一个密码在不同输入法下可能得到不同的字节（`docs/stage2-unattended-design.md` 第 6 节）。
- 登录：C 是 OPAQUE 客户端，A 是 OPAQUE 服务端。
  - `client_identifier` = `"rapport-controller"`（固定值，因为注册不针对某个控制端）；`server_identifier` = A 的 `agent_pk`。
  - **`context` = `TH0`**（7.1 的初始转录哈希），把会话 ID、双方公钥、版本、特性绑进认证。
- 消息：`OpaqueKe1`（C→A）、`OpaqueKe2`（A→C）、`OpaqueKe3`（C→A）。
- C 处理 KE2 失败（密码错误）→ 提示密码错误，发 `Hangup{AUTH_FAILED}`。
- A **收到 KE1、处理之前就先记一次失败**（6.7；KE1 格式错误也算），KE3、TOTP 和持有证明全部通过后再撤销这一次。原因：C 处理 KE2 时就已知道密码对不对，猜错的攻击者可以不发 KE3 直接断开；只在"验证 KE3 失败"时计数，在线猜密码就完全不受限。A 验证 KE3 失败 → 发 `Hangup{AUTH_FAILED}`（失败已记过）。
- 双方得到的 `session_key`（64 字节）作为 7.2 的输入 `K`。

#### 6.3.2 SPAKE2（临时密码）

- 群：Ed25519；C 为 A 侧角色（`start_a`），A 为 B 侧角色（`start_b`）；`idA` = `controller_pk`，`idB` = `agent_pk`。
- 密码输入 = 临时密码的 UTF-8 字节（临时密码 8 位，字母数字混合、去掉易混字符，熵约 40 位；配合限流，见 `security.md`）。
- 消息：`Spake2Msg`（C→A，`msgA`）、`Spake2Msg`（A→C，`msgB` + `a_confirm`）、`Spake2Confirm`（C→A，`c_confirm`，同一条消息里附第一条密封消息）。
- `spake2` 库不自带密钥确认，按 7.2 用 `confirm` 密钥计算 MAC 补上。任何一方确认失败 → `Hangup{AUTH_FAILED}`。与 OPAQUE 相同，A 发出 `msgB` 时就先记一次失败，认证全部通过后再撤销（6.7）。

#### 6.3.3 DEVICE（受信任设备 / 断线恢复）

基于 SIGMA-I 的签名 + 临时 Diffie-Hellman：

```
C → A: DeviceAuth1{ eC }                                   eC = C 的临时 X25519 公钥
A → C: DeviceAuth2{ eA, sigA, macA }                       sigA = Sign(agent_sk, "rapport/v1/device-auth/A" ‖ TH)
C → A: DeviceAuth3{ sigC, macC } + Sealed{Offer, [ResumeProof]}
                                                           sigC = Sign(controller_sk, "rapport/v1/device-auth/C" ‖ TH)
```

- `K` = X25519(eC, eA)；`TH` 为当时的转录哈希（7.1）。`macA`/`macC` 用 7.2 的确认密钥。
- A 验证 `sigC` 时用的是**本地保存的受信任设备公钥**，不是信令给的；C 验证 `sigA` 用地址簿里固定的 `agent_pk`。
- 断线恢复时，第一条密封消息带 `ResumeProof{token}`，A 按 9.2 校验恢复令牌。

#### 6.3.4 控制端密钥持有证明

PAKE 只证明"对方知道密码"，不证明对方持有 `controller_pk` 的私钥。而恢复令牌（9.2）和受信任设备（6.4）都绑定在 `controller_pk` 上，所以 `OPAQUE` 和 `SPAKE2` 方式下，C 的**第一条密封消息**必须带：

```
ControllerProof{ signature = Sign(controller_sk, "rapport/v1/controller-pop" ‖ TH) }
```

A 验签失败 → `Hangup{AUTH_FAILED}`。`DEVICE` 方式中 `sigC` 已起到同样作用，不需要再带。

### 6.4 受信任设备

- 只能在一次**已通过密码认证**的会话中，由 A 端（或 C 请求、A 端确认）把当前控制端加入受信任列表；无人值守时，A 的设置里可以开启"允许控制端自助加入受信任设备"，默认**关闭**。
- 受信任列表在 A 本地保存（控制端公钥、名称、加入时间、权限），并用设备私钥签名防篡改（`security.md` 5.3）；90 天未使用自动移除。A 的界面和 C 的界面都能移除；移除立即生效，进行中的会话不受影响。
- 信令不知道谁信任谁。

### 6.5 TURN 凭证

- coturn `use-auth-secret` 模式（REST API 凭证）：
  - `username = "<expires_at_s>:<session_id 的 base64url>:<C 或 A>"`
  - `password = base64(HMAC-SHA1(turn_secret, username))`（coturn 规定的算法）
  - 有效期 **10 分钟**；只用于分配中继，已建立的中继在会话期间不会因凭证过期而断开。
- `TurnCredentials{username, password, expires_at_s, servers[]}`；`servers` 列出 2–3 个推荐节点，每个含地域、`turn:`/`turns:` URL（UDP 3478、TCP 3478、TLS 443）。
- 节点推荐算法在信令内部实现，协议不规定。**【待定】**：权重等 netprobe 结果。
- 会话需要 ICE 重启而凭证已过期时，任一方发 `TurnRefresh{session_id}`，S 重新签发给双方（每会话每分钟最多 2 次，两端合计）。只对已接受、未挂断的会话有效。

### 6.6 SDP、ICE 与 DTLS 指纹

- 认证成功后，C 和 A 之间经信令传的 SDP 和 ICE 候选**全部在 `Sealed` 里**（7.3）：信令看不到双方 IP，也无法篡改。
- `Offer{sdp, dtls_fingerprint}`（C→A）、`Answer{sdp, dtls_fingerprint}`（A→C）、`IceCandidate{candidate, sdp_mid, sdp_mline_index}`、`IceEndOfCandidates{}`。
- `dtls_fingerprint` 显式给出（`sha-256` + 32 字节），**与 SDP 里的 `a=fingerprint` 必须一致**，否则断开。
- **DTLS 握手完成后，双方必须在代码中显式取出对方证书，计算 SHA-256，并与密封消息中的 `dtls_fingerprint` 常量时间比较**；不一致立即断开（`FINGERPRINT_MISMATCH`），并写安全日志。不能只依赖 WebRTC 库内部的校验。
- 由于 SDP 已被密封，这一步等价于 PROJECT_BRIEF 5.1 要求的"DTLS 指纹用共享密钥签名"，且更强。
- ICE 候选在收到 `TurnCredentials` 后即开始收集（host、srflx 不需要凭证，可以更早），在密钥就绪前**缓存在本地**，就绪后再密封发送。

**ICE 选路** **【待定】**：

- 候选类型：局域网直连、IPv6 直连、IPv4 打洞、TURN UDP、TURN TCP、TURN TLS 443。
- 默认策略写在 ADR 里，等 netprobe 数据；主场景（欧洲 ↔ 大陆）下可能是"直连和香港中继并行建立，按实测 RTT 和丢包择优，会话中可切换"，而不是 ICE 默认的"直连优先"。
- 协议层预留：`SessionHello.path_policy`（C 告诉 A 本次采用的策略）和 `PathReport`（会话中周期上报各路径质量，见 8.2）。
- 界面显示当前路径："直连 · IPv6""直连 · IPv4""中继 · 香港"。

### 6.7 拒绝、限流与锁定

A 本地执行，与信令的限流是两道独立的防线。

| 维度 | 规则（初值，`security.md` 定稿） |
|---|---|
| 同一控制端公钥 | 连续 5 次认证失败 → 锁 15 分钟；每次锁定时间翻倍，上限 24 小时 |
| 同一来源 IP | 每分钟最多 10 次连接请求 |
| 全局（本设备） | 每分钟最多 30 次认证失败，超过后 10 分钟内只接受受信任设备 |
| TOTP / 恢复码（本设备） | 24 小时内累计 5 次错误（不分控制端）→ 24 小时内只接受受信任设备 |
| 通知 | 每次锁定都写审计日志，并在 A 的托盘和 C 端（若是主人自己的其他设备）提示 |

**怎样算一次失败**：一次认证**开始了但没有成功完成**就是一次失败。A 收到对方的第一条认证消息（OPAQUE 的 KE1、SPAKE2 的 `msgA`）、处理之前先把失败计数加 1，最晚不迟于发出能让对方检验密码的消息（KE2、`msgB`），等密钥确认、TOTP（或恢复码）、持有证明全部通过后再撤销；超时、断开、报文格式错误、任一步验证失败都保留这次计数。除本地故障（如 A 自己的记录损坏）外，所有认证错误一律回 `Hangup{AUTH_FAILED}`，不告诉对方具体原因。

信令对每个来源 IP、每个目标 ID 也做连接请求频率限制（防扫描、防骚扰），超限回 `RATE_LIMITED`。

### 6.8 结束

- 主动结束：在 `control` 通道发 `Hangup{reason}`（经 DTLS，对方可信），同时经信令发 `PeerEnvelope.hangup` 通知 S 清理会话。
- 只经信令收到的 `Hangup` **只表示"信令认为会话结束"**，不能据此作废恢复令牌（防信令伪造）；作废令牌只认 `control` 通道里的 `Hangup`。
- A 写审计日志：会话 ID、控制端公钥与 ID、来源 IP、开始/结束时间、认证方式、路径类型、使用过的权限、传输的文件名与哈希。

### 6.9 控制权（多个控制端）

一台 A 同一时间可能收到多个控制端的连接。规则由 **A 本地执行**；信令的"每设备 16 个会话"（第 11 节）只是防滥用的上限，不是控制权规则——信令不可信（`security.md` 2.2），不能由它决定谁在控制。

**总原则（负责人 2026-12-04 确认）**：

1. **被控端本机优先**：本机有人操作时，远程只能看。
2. **谁在操作，输入权归谁**：同一时间只有一个控制端能操作；它停下（空闲超时、主动释放或断开）之后，其他控制端才能取得输入权。**正在操作的人不会被抢走控制**。

**1. 名词**

- **活动会话**：已完成认证（6.3 全部步骤，含 TOTP 和持有证明）、尚未结束的会话，包括正在做 ICE 重启或断线恢复（第 9 节）的会话。
- **建立中的会话**：已回 `ConnectAccept`、认证还没完成。可以同时有多个（受 6.7 限流和信令的未应答上限约束），它们**不影响**活动会话：不推画面、不处理输入、不改浮窗。
- **输入权**：A 只注入持有输入权的那个会话发来的键鼠输入。输入权由 A 的一个独立组件（输入仲裁）管理。
- **操作中**：持有输入权的会话在最近 **5 秒**（`REMOTE_IDLE_RELEASE`，初值，真机调）内发来过键鼠输入，**或者**它仍有按住未松开的键或鼠标按钮（拖动中）。算作输入的消息：`KeyEvent`、`TextInput`、`MouseMove`、`MouseButton`、`MouseWheel`（8.3）。
- **空闲**：不是"操作中"。断线、正在恢复的会话发不来输入，也算空闲。

**2. 输入权规则**

- 输入权没人持有时，**第一个发来输入的活动会话**取得它。
- 持有者空闲满 `REMOTE_IDLE_RELEASE`、断开、或权限被收回时，输入权释放；A 对它执行 `ReleaseAll`（8.3）。
- 非持有者发来的输入一律丢弃；A 回 `Notice{kind = INPUT_HELD_BY_OTHER, args = {peer = 持有者设备 ID}}`（每 5 秒最多一次），C 提示"<设备>正在操作"。
- 剪贴板（8.5）和文件（8.6）只对**持有输入权**的会话开放，旁观者拿不到剪贴板内容。
- 本机优先（第 5 条）高于以上所有规则。

**3. 阶段 2：同一时间只保留一个活动会话**

多人同时观看要求 A 给每个控制端各编码、发送一份画面（端到端加密，服务器不能代为分发），属于后期功能（第 6 条）。在那之前，A 同一时间只保留一个活动会话，新会话按下面处理。

是否已有活动会话，**只在新会话认证全部通过之后**才判断。这样未认证的一方无法探测"A 现在有没有人在用"，认证失败照常计入 6.7。

| 现有活动会话的状态 | 新会话（认证已通过） | 现有会话 |
|---|---|---|
| 没有 | 成为活动会话 | — |
| **操作中** | 收到 `Hangup{IN_USE_BY_OTHER}`，C 提示"对方正在被其他设备操作，请稍后再试"，可以手动重试 | 不受影响 |
| **空闲**（含断线、恢复中） | 成为活动会话 | 被替换：按第 4 条结束 |
| 与新会话是同一个 `controller_pk` | 成为活动会话（控制端重开程序等，不算别人来抢） | 被替换 |

- 本机正在操作（第 5 条）不影响这个判断：新会话照常连上，只是暂时只能看。
- 替换只换人，不提升权限：新会话的权限按它自己的认证方式和 A 的设置重新授予（8.2）。
- 这条规则同时解决"旧会话卡住"的问题：卡住、合盖、断网的会话发不来输入，必然是空闲，换一台电脑总能连上。

**4. 替换的执行顺序（A 端）**

1. 旧会话：执行 `ReleaseAll`；在 `control` 通道发 `Notice{kind = CONTROL_TAKEN_OVER, args = {peer = 新控制端设备 ID}}`，再发 `Hangup{TAKEN_OVER}`，然后关闭连接。旧会话的恢复令牌随 `Hangup` 作废（9.2）；它若在断线中收不到这两条消息，令牌同样由 A 本地作废。旧控制端只能重新认证，重新认证后同样按本节规则处理。
2. 新会话：照常推流；输入权按第 2 条取得。
3. 浮窗（`security.md` 5.4）立即换成新控制端的信息，并在本机短暂提示"远程控制已由 <旧> 切换为 <新>"。
4. 审计日志记一条"控制权切换"：新旧会话 ID、双方控制端公钥指纹与 ID、替换原因（空闲 / 同一控制端）、时间。

旧控制端收到 `Hangup{TAKEN_OVER}` 后：提示"连接空闲，已被其他设备（<ID>）接替"，**不自动重连**（否则两台控制端会来回互换）。`args.peer` 来自信令附带的 `PeerContext`，只用于显示，不作安全判断。同一控制端用恢复令牌重连（9.2）替换的是它自己的旧会话，不经过本条。

**5. 本机输入优先**

- 工作进程区分物理输入和注入输入（Windows：低级钩子，注入事件带 `LLMHF_INJECTED` / `LLKHF_INJECTED` 标记，`security.md` 5.4）。
- 本机最后一次**物理**输入后 **3 秒**（`LOCAL_IDLE_RELEASE`，初值，真机调）内，丢弃所有远程键鼠输入；**远程按键/按钮的松开照常执行**，开始让路时对持有者执行 `ReleaseAll`，避免卡键。
- 让路期间向所有活动会话发 `Notice{kind = LOCAL_INPUT_ACTIVE}`（每 5 秒最多一次），C 提示"对方本机正在操作，你现在只能看"。
- 本机让路不会让远程会话失去输入权以外的任何东西：画面照常，本机停下 3 秒后持有者可以继续操作。
- 无人值守时如果本机有"假的物理输入"（鼠标漂移、旁人误碰），远程会被持续挡住。后期提供可选项"会话期间锁定本机键鼠"，默认关；锁定期间浮窗的"断开"按钮仍必须可用。

**6. 后期：多人同时观看**

- 第 3 条的"只保留一个活动会话"取消：新会话认证通过后直接加入，所有活动会话都能看画面；输入权仍按第 2 条，**不再需要替换和踢人**。同时观看的人数设上限（初值 3）。
- 浮窗列出**所有**正在看的控制端，本机可以单独断开任何一个。
- 画面：采集只做一份；起步共用一个编码器、码率按最差的观看者调整、关键帧请求限频；需要时再改为每人一个编码器。A 的上行带宽按人数增加。
- 协议只需新增 `Notice` 种类，不改已有消息。

## 7. 密钥派生与密封消息

### 7.1 转录哈希

```
LP(x)  = u32_be(len(x)) ‖ x
TH0    = SHA-256("rapport/v1/transcript" ‖ LP(session_id) ‖ LP(ConnectRequest 的序列化字节) ‖ LP(ConnectAccept 的序列化字节))
TH_n   = SHA-256(TH_{n-1} ‖ LP(第 n 条认证消息的序列化字节))
```

- "序列化字节"指**发送方发出的原始字节**，接收方用收到的原始字节计算，不能重新序列化（Protobuf 序列化不保证唯一）。因此 `PeerEnvelope.body` 中的 `ConnectRequest`、`ConnectAccept` 和认证消息都以 `bytes` 形式嵌套（见第 12 节）；信令转发时**原样转发这段字节**，不得解码后重新编码（否则不认识的新字段会被丢掉，两端算出的转录哈希不同）。
- 进入转录的只有**密钥交换的公开值**，不含 MAC 和签名（否则会循环依赖）：
  - OPAQUE：`opaque_ke1`、`opaque_ke2` 的完整字节（KE3 本身就是确认 MAC，不进入）；
  - SPAKE2：`Spake2Msg.message`（C 的 msgA、A 的 msgB）；
  - DEVICE：`DeviceAuth1.ephemeral_pk`、`DeviceAuth2.ephemeral_pk`。
- `TH` = 上述公开值全部进入后的转录哈希。签名、确认 MAC、密钥派生都基于这个 `TH`。各方式的测试向量在实现时固定。

### 7.2 密钥派生

```
PRK      = HKDF-Extract(salt = TH, IKM = K)
k_c2a    = HKDF-Expand(PRK, "rapport/v1/seal c2a", 32)
k_a2c    = HKDF-Expand(PRK, "rapport/v1/seal a2c", 32)
k_conf_c = HKDF-Expand(PRK, "rapport/v1/confirm c", 32)
k_conf_a = HKDF-Expand(PRK, "rapport/v1/confirm a", 32)
k_export = HKDF-Expand(PRK, "rapport/v1/exporter", 32)   # 恢复令牌绑定等后续用途
```

- HKDF 用 SHA-256。`K` 为 6.3 中各方式的输出。
- 确认 MAC：`HMAC-SHA256(k_conf_x, "rapport/v1/confirm" ‖ TH)`，常量时间比较。
- 会话密钥只在内存中，会话结束清零。

### 7.3 密封消息 `Sealed`

```
Sealed{ seq(u64), ciphertext }
nonce      = 4 字节 0 ‖ u64_be(seq)
aad        = "rapport/v1/sealed" ‖ session_id ‖ 方向字节(0x01=C→A, 0x02=A→C) ‖ u64_be(seq)
ciphertext = ChaCha20-Poly1305(k_dir, nonce, aad, SealedPayload 的序列化字节)
```

- 每个方向 `seq` 从 0 开始，**每条加 1，必须连续**：接收方只接受"上一条 + 1"（第一条必须是 0）。信令走可靠、有序的 wss，正常情况下不会重复、乱序或跳号；出现任何一种都说明消息被重放、调换或删除（负责人 2026-12-04 确认，原为"只要大于已处理的最大值即可"）。
- `seq` 不符或解密失败 → **立即断开**（`SEALED_DECRYPT_FAILED`），之后该方向不再接受任何密封消息。
- **连上之后放宽**（负责人 2026-12-12 确认，PR #68 安全审查发现 1）：DTLS 证书验证通过之后，断线恢复要经信令收发 `ice_restart` 和候选，而这正是信令可能真丢消息的时候（对方连接已断但还没发现、`PEER_OFFLINE`、本机 IPC 重连、限速）。从这时起：
  - 接受任何**大于上一条已接受序号**的 `seq`（允许跳号，不允许倒退，重放仍被拒绝）；
  - `seq` 不符或解密失败的消息**丢弃并写 `security:` 警告日志，不断开**，通道照常接受之后的真消息（被拒的消息不改变已接受的序号）；
  - 这样信令能做的仍然只有丢弃或乱发会被丢弃的消息，不能结束一个正常的会话。验证之前（认证和建立连接阶段）仍按上面的严格规则。
- `SealedPayload` 是一个 `oneof`：`Offer`、`Answer`、`IceCandidate`、`IceEndOfCandidates`、`TotpProof`、`ResumeProof`、`IceRestart`、`ControllerProof`。一个 `Sealed` 只装一条；C 的"第一条密封消息"实际是连续几条（`ControllerProof`、可选 `TotpProof`、`Offer`），A 全部验过才处理 `Offer`。
- 密封消息在整个会话期间可用（ICE 重启、断线后重新协商都走它）。

## 8. 会话层

### 8.1 通道

| 通道标签 | 消息类型 | 可靠性 | 说明 |
|---|---|---|---|
| 视频轨道 | RTP（H.264 起步） | SRTP，允许丢包 | **【待定】**：控制端若在 Rust 侧解码，阶段 1 评估是否改为数据通道承载 |
| `control` | `ControlMessage` | 可靠、有序 | 心跳、能力、显示器、画质、权限、令牌、重启 |
| `input` | `InputMessage` | 可靠、有序 | 键盘、鼠标 |
| `cursor` | `CursorMessage` | 不可靠（`maxRetransmits=0`）、无序 | 光标位置；形状走 `control` |
| `clipboard` | `ClipboardMessage` | 可靠、有序 | |
| `file` | `FileMessage` | 可靠、有序 | 限速，见 8.6 |

- 通道由 C 创建（A 收到未知标签的通道直接关闭）。
- A 在收到 C 的 `SessionHello` 之前不发送画面、不处理输入。

### 8.2 `control` 通道

**会话开始**

1. C → A：`SessionHello{features, path_policy, requested_permissions, display_preference}`
2. A → C：`SessionHelloAck{features, granted_permissions, displays[], active_display_id, restore_token}`

**会话心跳**：双方每 1 秒发 `Ping{seq, sent_at_ms}`，对方立即回 `Pong{seq, echo_sent_at_ms}`。

**中断判断**：`control` 可靠、有序，丢包时会停住好几秒，所以不能只凭它没有消息就算断线。两端各自看本端的计数，满足任一条即判定会话中断，进入第 9 节的恢复流程：

| 谁 | 条件 |
|---|---|
| C、A | 当前路径上 3 秒没有收到任何字节 |
| C | 6 秒没收到自己 `Ping` 的 `Pong`，并且 6 秒没有 ICE 连通性检查的应答（只有 C → A 不通时，C 只能这样发现） |
| C | 有字节，但 16 秒没收到自己 `Ping` 的 `Pong` |
| A | 有字节，但 16 秒没收到任何 `control` 消息 |
| C、A | ICE 报告 `Failed`：立即中断 |

收到的字节不含 ICE 连通性检查（STUN）。它们没有经过认证，只能用来推迟判断，最多 16 秒。

**暂停输入**：C 有 3 秒没收到自己 `Ping` 的 `Pong` 时，发一次 `ReleaseAll`，之后不发按键、鼠标按键和滚轮，直到收到 `Pong`。这时 A 已经或即将抬起所有按键（8.3），再发的输入会迟到，还可能缺少修饰键。

**其他消息**

| 消息 | 方向 | 用途 |
|---|---|---|
| `DisplayList{displays[]}` | A→C | 显示器变化时推送（插拔、分辨率、DPI） |
| `SelectDisplay{display_id}` | C→A | 切换显示器（`0` = 所有显示器合成，后期） |
| `QualitySettings{mode, max_fps, max_bitrate_kbps}` | C→A | `mode`：自动 / 清晰优先 / 流畅优先 |
| `CursorShape{shape_id, width, height, hotspot_x, hotspot_y, rgba}` | A→C | 光标形状，按 `shape_id` 缓存，上限 256×256 |
| `PermissionsUpdate{granted}` | A→C | A 端用户随时收回或授予权限 |
| `RestoreTokenIssue{token, expires_after_disconnect_s}` | A→C | 发放或轮换恢复令牌（9.2） |
| `RebootRequest{}` / `RebootAck{accepted}` | C→A / A→C | 需要 `REBOOT` 权限 |
| `SendSas{}` | C→A | 发送 Ctrl+Alt+Del（Windows） |
| `PathReport{path, rtt_ms, loss_permille, bitrate_kbps}` | 双向 | 每 5 秒，供界面显示和选路 |
| `Notice{level, kind, args}` | A→C | 提示（如"对方用户已锁屏"）；C 按 `kind` 显示本地语言文案 |
| `Hangup{reason}` | 双向 | 主动结束（6.8） |

**权限**：`VIEW`、`INPUT`、`CLIPBOARD`、`FILE`、`REBOOT`，各自独立；A 收到无权限的消息 → 丢弃并回 `Notice{kind = PERMISSION_DENIED_NOTICE}`，不断开。

### 8.3 `input` 通道

**键盘**：默认传**物理键位**，用 **USB HID 用法码**（Usage Page 0x07）表示，各平台在两端各自换算（Windows 扫描码、macOS keycode、X11 keycode）。选 HID 而不是 Windows 扫描码，是为了 Mac/Linux 互控时不需要两两换算。

```
KeyEvent{ hid_usage(u32), down(bool), lock_state(caps/num/scroll) }
TextInput{ text }                         # 文本输入模式（中文等），A 端用 Unicode 注入
```

- `Cmd ↔ Ctrl` 映射在 **C 端**按用户设置完成，A 端只按收到的键位注入。
- `lock_state` 用于纠正两端大写锁定状态不一致。

**鼠标**

```
MouseMove{ display_id, x, y }              # 归一化坐标 0–65535，相对显示器左上角，与 DPI 无关
MouseMoveRelative{ dx, dy }                # 游戏/3D 场景，后期
MouseButton{ button, down }                # LEFT/RIGHT/MIDDLE/BACK/FORWARD
MouseWheel{ delta_x, delta_y }             # 单位 1/120 格（Windows WHEEL_DELTA），支持高精度触控板
```

**释放所有键**：`ReleaseAll{}`。C 在窗口失焦时发送；A 在**会话中断、通道关闭、权限收回**时，以及 **3 秒没收到任何 `control` 或 `input` 消息**时自动执行，不等 C 发送（防止 Ctrl/Shift 卡住）。后一种情况可能只是丢包，画面不停，也不进入恢复。

**扩展**：`TouchEvent`、`PenEvent` 预留 `oneof` 编号 20–29。

### 8.4 `cursor` 通道

`CursorPosition{display_id, x, y, shape_id, visible}`，归一化坐标同 8.3。只保留最新，丢了不重传。

### 8.5 `clipboard` 通道

- `ClipboardUpdate{formats[]}`：起步只支持 `TEXT`（UTF-8，上限 1 MiB）；图片、文件列表后期加。
- 方向由双方设置控制（双向 / 只 C→A / 只 A→C / 关闭）；需要 `CLIPBOARD` 权限。
- 超过 60 KiB 的内容分块：`ClipboardChunk{update_id, index, total, data}`。

### 8.6 `file` 通道

```
FileOffer{ transfer_id, name, size, sha256, direction }
FileAccept{ transfer_id, resume_offset }      # 断点续传：从已有部分之后开始
FileReject{ transfer_id, reason }
FileChunk{ transfer_id, offset, data }        # 每块 ≤ 16 KiB
FileComplete{ transfer_id }                   # 接收方校验 SHA-256 后回 FileVerified 或 FileReject
FileVerified{ transfer_id }
FileCancel{ transfer_id, reason }
```

- 需要 `FILE` 权限；文件名只取基本名，过滤路径分隔符和保留名（防路径穿越）。
- 发送方按数据通道 `bufferedAmount` 控制节奏，并限制为当前视频码率之外剩余带宽的 70%（具体算法在实现中定），保证画面优先。
- 断点续传：接收方保存 `.rapport-part` 临时文件和已接收偏移；`resume_offset` 之前的部分在完成时一并参与哈希校验。

## 9. 断线恢复

| 等级 | 场景 | 协议动作 |
|---|---|---|
| 1 | 抖动 | WebRTC 自身（重传、拥塞控制、降码率） |
| 2 | 网络切换、IP 变化 | **ICE 重启**（9.1），沿用会话和会话密钥 |
| 3 | 彻底断开、程序崩溃 | **恢复令牌**重建（9.2） |
| 4 | 被控端重启 | 恢复令牌 + 上线通知（9.3） |

### 9.1 ICE 重启

- 会话中断（8.2）后，C 查对方在信令上的状态：
  - 对方在线 → C 发 `Sealed{IceRestart{sdp, dtls_fingerprint}}`，A 回 `Sealed{Answer}`，交换新候选；DTLS 证书不变时指纹不变。
  - 对方离线 → 等 `Presence{online}` 后走 9.2。
  - 自己连不上信令 → 本机断网，界面提示，信令恢复后再判断。
- 重启期间 A 保持会话状态（显示器、画质、权限），**已执行 `ReleaseAll`**。
- **重试**：C 发出重启后 4 秒没收到应答就再发一次；收到应答后等 8 秒，没连上再发。一次恢复中若发现应答迟到（对不上最新的请求），之后改为 8 秒没收到应答才重发。A 每会话每分钟最多接受 12 次，多的丢弃。
- **何时算恢复**：重启之后 ICE 重新连上，两端各自立即恢复。没有重启、自己接上的情况：C 收到中断**之后**发出的 `Ping` 的 `Pong`；A 收到任何 `control` 消息，或因完全没有字节而中断后又收到字节（距最后一条 `control` 消息不到 16 秒时）。
- **恢复时抬起按键**：C 每次恢复都在 `input` 通道发一条 `ReleaseAll`，因为恢复期间松开的键没有发送。
- **恢复之后**：8.2 的各项时间从头计算。`control` 可能还要等 SCTP 重传才通，由 8.2 的 16 秒覆盖。
- **空恢复**：重启恢复之后，还没收到对方的消息（C 看 `Pong`，A 看任何 `control` 消息）就又中断，算一次空恢复；收到就清零。同一次重启恢复最多算一次。连续 3 次空恢复后再中断，直接结束会话。A 因 C 发起重启而进入的中断不计入。
- **过时的输入**（特性 `input.resync`，C 在 `SessionHello.features` 里声明）：C 在一次用过 ICE 重启的恢复之后，先在 `input` 通道发一条 `ReleaseAll`，再发新的输入；A 接受重启后，丢弃 `input` 通道上的消息，直到收到 `ReleaseAll`。C 没有声明时 A 不丢弃。
- C 在 30 秒内没恢复 → 转 9.2。A 等 40 秒：两端发现中断的时间可能差几秒，而只有 C 能发起重启。

### 9.2 恢复令牌

- **发放**：`SessionHelloAck.restore_token` 和 `RestoreTokenIssue` 发放 32 字节随机令牌。A 只保存 `SHA-256(token)`、绑定的 `controller_pk`、`session_id`、过期策略、会话设置；**加密落盘**，重启后仍有效。
- **有效期**：断线后 10 分钟内可用；会话进行中每 10 分钟轮换一次（发新令牌、旧令牌作废）。
- **一次性**：每次成功恢复后立即作废并发放新令牌。
- **作废**：任一方经 `control` 通道发 `Hangup`；A 端用户点"断开"；A 端移除该控制端的权限。
- **使用**：C 发 `ConnectRequest{resume = 旧 session_id}`（**新的** `session_id`），A 选 `DEVICE` 认证（6.3.3），C 在第一条密封消息中带 `ResumeProof{token}`。A 检查：`controller_pk` 与令牌绑定一致、未过期、`SHA-256(token)` 常量时间比较一致。任一不符 → `Hangup{RESUME_REJECTED}`，C 回退到密码认证。
- 恢复后还原：显示器选择、画质、权限。A 照常显示"正在被远程控制"提示。

### 9.3 被控端重启

1. C 发 `RebootRequest`，A 落盘恢复令牌后回 `RebootAck{accepted=true}`，然后重启。
2. C 显示"等待对方重启…"，发 `WatchPresence{A 的 ID}`。
3. A 的系统服务在用户登录前上线；S 推送 `Presence{online=true}`。
4. C 立即按 9.2 恢复，看到登录界面；必要时发 `SendSas`。
5. 等待超过 10 分钟（令牌过期）→ 提示用户手动连接。

## 10. 错误码

`ErrorCode` 是一个枚举，`Error{code, args, retry_after_s, session_id, debug}`。客户端按 `code` 选本地语言文案，`args` 填入文案中的参数（如 `download_url`、`peer`）；`debug` 是英文诊断信息，**只写日志，不显示给用户**（3.5）。

| 范围 | 码 | 名称 | 含义 / 客户端处理 |
|---|---|---|---|
| 通用 | 1 | `INTERNAL` | 服务器内部错误，稍后重试 |
| | 2 | `MALFORMED_MESSAGE` | 消息格式或长度不合法，连接被关闭 |
| | 3 | `RATE_LIMITED` | 按 `retry_after_s` 等待 |
| | 4 | `UNEXPECTED_MESSAGE` | 当前状态不该收到这条消息 |
| 版本 | 10 | `PROTOCOL_UNSUPPORTED` | major 不兼容，提示升级（说明哪一方） |
| | 11 | `UPGRADE_REQUIRED` | 低于最低版本，提示升级，`args.download_url` 带下载地址 |
| 设备 | 20 | `INVALID_SIGNATURE` | 注册/登录签名错误 |
| | 21 | `DEVICE_UNKNOWN` | 设备 ID 不存在（本地 ID 失效，需重新注册） |
| | 22 | `DEVICE_KEY_MISMATCH` | ID 与公钥不匹配（与 21 区分会让人用 `Login` 探测哪些 ID 存在，**信令对外统一返回 21**，22 只在内部日志使用） |
| | 23 | `DEVICE_REVOKED` | 设备已吊销，不再自动重连 |
| | 24 | `REPLACED_BY_NEW_LOGIN` | 同一 ID 在别处登录 |
| | 25 | `ID_EXHAUSTED` | 分配 ID 失败 |
| | 26 | `REGISTRATION_TIMEOUT` | 握手未在 10 秒内完成 |
| | 27 | `INVITE_REQUIRED` | 注册需要邀请码，提示用户输入（ADR 0004） |
| | 28 | `INVITE_INVALID` | 邀请码无效、过期或已用完（不区分；ADR 0004） |
| 连接 | 30 | `PEER_OFFLINE` | 目标不在线 |
| | 31 | `PEER_NOT_FOUND` | 目标 ID 不存在（与 30 区分会泄露"该 ID 存在"，**信令对外统一返回 30**，31 只在内部使用） |
| | 32 | `NOT_ALLOWED` | 不在对方白名单 |
| | 33 | `USER_DECLINED` | 对方用户拒绝或超时未确认 |
| | 34 | `PEER_BUSY` | 对方已达最大并发会话数（信令） |
| | 35 | `SESSION_UNKNOWN` | 会话不存在或已过期 |
| | 36 | `CONNECT_TIMEOUT` | 建立阶段超时 |
| | 37 | `IN_USE_BY_OTHER` | 对方正在被其他控制端操作（6.9 第 3 条），稍后手动重试 |
| | 38 | `PEER_UPDATE_REQUIRED` | 对方版本低于门槛，正在等待升级（ADR 0004；`proto/` 阶段 3 加入） |
| | 39 | `PEER_VERSION_UNSAFE` | 对方版本低于安全底线（发布清单），拒绝会话；提示哪一方需要升级（ADR 0004；`proto/` 阶段 3 加入） |
| 认证 | 40 | `AUTH_FAILED` | 密码错误（不区分"密码错"和"没有设置密码"） |
| | 41 | `AUTH_LOCKED` | 已锁定，带 `retry_after_s` |
| | 42 | `TOTP_REQUIRED` | 需要二次验证码 |
| | 43 | `TOTP_INVALID` | 验证码错误（计入失败次数） |
| | 44 | `AUTH_METHOD_UNAVAILABLE` | C 不支持 A 选定的方式 |
| | 45 | `IDENTITY_CHANGED` | 对方公钥与地址簿不一致（C 本地产生） |
| | 46 | `RESUME_REJECTED` | 恢复令牌无效，回退到密码认证 |
| 传输 | 50 | `SEALED_DECRYPT_FAILED` | 密封消息解密或顺序校验失败 |
| | 51 | `FINGERPRINT_MISMATCH` | DTLS 指纹不一致（**安全事件**） |
| | 52 | `ICE_FAILED` | 所有路径都失败 |
| | 53 | `TURN_CREDENTIALS_EXPIRED` | 需要 `TurnRefresh` |
| 会话 | 60 | `PERMISSION_DENIED` | 无权限，消息被丢弃 |
| | 61 | `SESSION_TIMEOUT` | 会话心跳超时 |
| | 62 | `ENDED_BY_PEER` | 对方主动断开 |
| | 63 | `ENDED_BY_LOCAL_USER` | A 端用户点了断开 |
| | 64 | `TAKEN_OVER` | 会话空闲，已被其他控制端接替（6.9 第 4 条），不自动重连 |
| 本机 | 70 | `SIGNAL_OFFLINE` | 本机与信令的连接断开，消息没有发出（只用于本机 IPC，`docs/stage2-ipc-design.md`） |
| 本机 | 71 | `PASSWORD_REJECTED` | 新密码不合规则；`args.rule` = `too_short` / `too_long` / `too_weak` / `contains_device_id`（只用于本机 IPC，`docs/stage2-unattended-design.md`） |
| 本机 | 72 | `CURRENT_PASSWORD_WRONG` | 修改设置时当前密码不对或缺少；`args.attempts_left`（只用于本机 IPC） |
| 本机 | 73 | `SETTINGS_LOCKED` | 本机设置因当前密码输错太多次被锁定；`args.retry_after_s`（只用于本机 IPC） |
| 本机 | 74 | `TOTP_CODE_WRONG` | 开启验证码时输入的验证码不对（只用于本机 IPC） |
| 本机 | 75 | `TOTP_SETUP_EXPIRED` | 开启验证码的暂存已过期或不存在（只用于本机 IPC） |

新增错误码只能追加；客户端遇到不认识的码显示本地语言的"未知错误（代码 N）"，并把 `debug` 写入日志。

## 11. 限制汇总

| 项目 | 值 |
|---|---|
| 信令单帧 | 64 KiB |
| 数据通道单条消息 | 64 KiB（文件块 16 KiB） |
| 握手完成时限 | 10 秒 |
| 建立阶段无进展 | 60 秒销毁会话 |
| 设备 ↔ 信令心跳 / TTL | 30 秒 / 90 秒 |
| 会话心跳 | 1 秒 |
| 会话中断判断（8.2） | 没有字节 3 秒；C 没有 `Pong` 和检查应答 6 秒；有字节没有消息 16 秒 |
| A 没有消息时抬起按键（8.3），C 没有 `Pong` 时暂停输入（8.2） | 3 秒 |
| 空恢复上限（9.1） | 连续 3 次 |
| 断线恢复 | C 30 秒，A 40 秒 |
| TURN 凭证有效期 | 10 分钟 |
| 恢复令牌 | 断线后 10 分钟，进行中每 10 分钟轮换 |
| 用户确认弹窗 | 30 秒 |
| 剪贴板文本 | 1 MiB |
| 光标形状 | 256×256 |
| 上线订阅 | 每设备 20 个，仅限 24 小时内完成过认证的设备，期满自动失效 |
| 邀请码 | 16 个字符；默认 1 次、7 天有效 |
| 每设备会话 / 每目标未应答 / 每对未应答 | 16 / 8 / 2（信令防滥用上限） |
| A 的活动会话（6.9） | 1 |
| 远程输入权空闲释放 `REMOTE_IDLE_RELEASE`（6.9） | 5 秒 |
| 本机输入优先 `LOCAL_IDLE_RELEASE`（6.9） | 3 秒 |
| 同时观看人数（后期，6.9 第 6 条） | 3 |
| 信令发送超时 / 每连接待发缓冲 | 10 秒 / 1 MiB，超出即断开 |
| 认证完成前 | 接受后 90 秒内须收到 `SessionEstablished`；每方向最多转发 64 KiB |

## 12. Protobuf 草案

确认后拆成 `proto/rapport/v1/` 下的 `common.proto`、`signal.proto`、`peer.proto`、`session.proto`。包名 `rapport.v1`。编号约定：每个 `oneof` 中 1–99 为当前使用，**100–199 预留给扩展**（触摸、音频等），各消息自身字段编号同样只增不改。

```protobuf
syntax = "proto3";
package rapport.v1;

// ───────────── common.proto ─────────────

enum Platform {
  PLATFORM_UNSPECIFIED = 0;
  PLATFORM_WINDOWS = 1;
  PLATFORM_MACOS = 2;
  PLATFORM_LINUX = 3;
}

message VersionInfo {
  uint32 protocol_major = 1;
  uint32 protocol_minor = 2;
  string client_version = 3;      // SemVer
  Platform platform = 4;
  repeated string features = 5;   // "video.h264", "auth.opaque", ...
}

enum ErrorCode {
  ERROR_CODE_UNSPECIFIED = 0;
  INTERNAL = 1;
  MALFORMED_MESSAGE = 2;
  RATE_LIMITED = 3;
  UNEXPECTED_MESSAGE = 4;
  PROTOCOL_UNSUPPORTED = 10;
  UPGRADE_REQUIRED = 11;
  INVALID_SIGNATURE = 20;
  DEVICE_UNKNOWN = 21;
  DEVICE_KEY_MISMATCH = 22;
  DEVICE_REVOKED = 23;
  REPLACED_BY_NEW_LOGIN = 24;
  ID_EXHAUSTED = 25;
  REGISTRATION_TIMEOUT = 26;
  INVITE_REQUIRED = 27;           // 注册需要邀请码（ADR 0004）
  INVITE_INVALID = 28;            // 邀请码无效、过期或已用完（不区分）
  PEER_OFFLINE = 30;
  PEER_NOT_FOUND = 31;
  NOT_ALLOWED = 32;
  USER_DECLINED = 33;
  PEER_BUSY = 34;
  SESSION_UNKNOWN = 35;
  CONNECT_TIMEOUT = 36;
  IN_USE_BY_OTHER = 37;
  PEER_UPDATE_REQUIRED = 38;      // ADR 0004；proto/ 阶段 3 加入
  PEER_VERSION_UNSAFE = 39;       // ADR 0004；proto/ 阶段 3 加入
  AUTH_FAILED = 40;
  AUTH_LOCKED = 41;
  TOTP_REQUIRED = 42;
  TOTP_INVALID = 43;
  AUTH_METHOD_UNAVAILABLE = 44;
  IDENTITY_CHANGED = 45;
  RESUME_REJECTED = 46;
  SEALED_DECRYPT_FAILED = 50;
  FINGERPRINT_MISMATCH = 51;
  ICE_FAILED = 52;
  TURN_CREDENTIALS_EXPIRED = 53;
  PERMISSION_DENIED = 60;
  SESSION_TIMEOUT = 61;
  ENDED_BY_PEER = 62;
  ENDED_BY_LOCAL_USER = 63;
  TAKEN_OVER = 64;
}

message Error {
  ErrorCode code = 1;
  reserved 2;                     // 原 detail，改为 args + debug
  map<string, string> args = 5;   // 文案参数，键名在 locales 中定义
  string debug = 6;               // 英文诊断信息，只进日志
  uint32 retry_after_s = 3;
  bytes session_id = 4;           // 与会话相关时填写
}

// ───────────── signal.proto ─────────────

message SignalMessage {
  oneof body {
    ServerHello server_hello = 1;
    ClientHello client_hello = 2;
    Register register = 3;
    Registered registered = 4;
    Login login = 5;
    LoggedIn logged_in = 6;
    Heartbeat heartbeat = 7;
    HeartbeatAck heartbeat_ack = 8;
    WatchPresence watch_presence = 9;
    UnwatchPresence unwatch_presence = 10;
    Presence presence = 11;
    PeerEnvelope peer = 12;
    TurnCredentials turn_credentials = 13;
    TurnRefresh turn_refresh = 14;
    Error error = 15;
  }
}

message ServerHello {
  uint64 server_time_s = 1;
  bytes nonce = 2;                // 32 字节
  uint32 min_protocol_major = 3;
  uint32 max_protocol_major = 4;
  uint32 protocol_minor = 5;
  string min_client_version = 6;
  string server_id = 7;
}

message ClientHello {
  VersionInfo version = 1;
  string locale = 2;              // BCP 47，如 "zh-CN"
}

message Register {
  bytes device_pk = 1;            // Ed25519，32 字节
  bytes signature = 2;            // register_sig
  string invite_code = 3;         // 邀请码（4.2，ADR 0004）；机密，不得进日志；open 模式下可为空
}
message Registered { string device_id = 1; }

message Login {
  string device_id = 1;
  bytes device_pk = 2;
  bytes signature = 3;            // login_sig
}
message LoggedIn {
  string device_id = 1;
  uint32 heartbeat_interval_s = 2;
  uint32 session_ttl_s = 3;
  bool update_required = 4;       // 阶段 3 加入（5.2，ADR 0004）：被控端低于门槛，只能升级，S 不转发连接请求
  string latest_version = 5;      // 阶段 3 加入：仅提示用；是否安装只认离线签名的发布清单
}

message Heartbeat {}
message HeartbeatAck { uint64 server_time_s = 1; }

message WatchPresence { string device_id = 1; }
message UnwatchPresence { string device_id = 1; }
message Presence { string device_id = 1; bool online = 2; }

message TurnServer {
  string region = 1;              // "hk", "fra", "usw"
  repeated string urls = 2;       // turn:/turns: URL
}
message TurnCredentials {
  bytes session_id = 1;
  string username = 2;
  string password = 3;
  uint64 expires_at_s = 4;
  repeated TurnServer servers = 5;
}
message TurnRefresh { bytes session_id = 1; }

// ───────────── peer.proto ─────────────

message PeerEnvelope {
  bytes session_id = 1;           // 16 字节
  string from_device_id = 2;      // 由信令覆盖填写
  string to_device_id = 3;
  oneof body {
    // ConnectRequest / ConnectAccept 与认证消息一样以发送方原始字节嵌套，便于计算
    // 转录哈希（7.1）。原为嵌套消息类型；bytes 与嵌套消息的线上编码相同（wire type 2），
    // 改动向后兼容（负责人 2026-12-04 确认）。信令可以解码读取，但必须原样转发这段字节。
    bytes connect_request = 10;     // ConnectRequest
    bytes connect_accept = 12;      // ConnectAccept
    ConnectReject connect_reject = 13;
    // 认证消息：以发送方原始字节嵌套，便于计算转录哈希（7.1）
    bytes opaque_ke1 = 20;
    bytes opaque_ke2 = 21;
    bytes opaque_ke3 = 22;
    bytes spake2_msg = 23;          // Spake2Msg
    bytes spake2_confirm = 24;      // Spake2Confirm
    bytes device_auth1 = 25;        // DeviceAuth1
    bytes device_auth2 = 26;        // DeviceAuth2
    bytes device_auth3 = 27;        // DeviceAuth3
    Sealed sealed = 30;
    Hangup hangup = 31;
    // A → S：认证全部通过后发一次，信令据此记录"连过"（4.4）；信令消费，不转发。
    // 负责人 2026-12-04 确认新增（只增分支，向后兼容）。
    SessionEstablished session_established = 32;
  }
  // 认证消息的最后一条可以与随后的几条密封消息同包发送（按 seq 顺序）
  repeated Sealed piggyback_sealed = 40;
  // 仅 S→A，随 connect_request 一起；客户端发送时填写会被信令丢弃
  PeerContext peer_context = 41;
}

enum AuthMethod {
  AUTH_METHOD_UNSPECIFIED = 0;
  AUTH_OPAQUE = 1;
  AUTH_SPAKE2 = 2;
  AUTH_DEVICE = 3;
}

message ConnectRequest {
  string target_device_id = 1;
  bytes controller_pk = 2;
  VersionInfo version = 3;
  repeated AuthMethod preferred_auth = 4;
  bytes resume_session_id = 5;    // 断线恢复时填写
}

message PeerContext {
  string controller_device_id = 1;
  string controller_ip = 2;
  string controller_country = 3;  // ISO 3166-1 alpha-2，可能为空
}

message ConnectAccept {
  bytes agent_pk = 1;
  VersionInfo version = 2;
  AuthMethod auth_method = 3;
}

message ConnectReject {
  ErrorCode code = 1;
  uint32 retry_after_s = 2;
}

message Spake2Msg {
  bytes message = 1;
  bytes confirm_mac = 2;          // 仅 A→C 时填写
}
message Spake2Confirm { bytes confirm_mac = 1; }

message DeviceAuth1 { bytes ephemeral_pk = 1; }          // X25519
message DeviceAuth2 { bytes ephemeral_pk = 1; bytes signature = 2; bytes confirm_mac = 3; }
message DeviceAuth3 { bytes signature = 1; bytes confirm_mac = 2; }

message Sealed {
  uint64 seq = 1;
  bytes ciphertext = 2;
}

// 解密后的内容
message SealedPayload {
  oneof body {
    SessionDescription offer = 1;
    SessionDescription answer = 2;
    IceCandidate ice_candidate = 3;
    IceEndOfCandidates ice_end = 4;
    TotpProof totp = 5;
    ResumeProof resume = 6;
    SessionDescription ice_restart = 7;
    ControllerProof controller_proof = 8;
  }
}

message ControllerProof { bytes signature = 1; }   // 6.3.4

message SessionDescription {
  string sdp = 1;
  bytes dtls_fingerprint_sha256 = 2;  // 32 字节
}
message IceCandidate {
  string candidate = 1;
  string sdp_mid = 2;
  uint32 sdp_mline_index = 3;
}
message IceEndOfCandidates {}
message TotpProof { string code = 1; }
message ResumeProof { bytes token = 1; }  // 32 字节

message Hangup { ErrorCode reason = 1; }
message SessionEstablished {}

// ───────────── session.proto ─────────────

enum Permission {
  PERMISSION_UNSPECIFIED = 0;
  PERMISSION_VIEW = 1;
  PERMISSION_INPUT = 2;
  PERMISSION_CLIPBOARD = 3;
  PERMISSION_FILE = 4;
  PERMISSION_REBOOT = 5;
}

message DisplayInfo {
  uint32 display_id = 1;
  string name = 2;
  int32 x = 3;                    // 虚拟桌面中的位置（物理像素）
  int32 y = 4;
  uint32 width = 5;               // 物理像素
  uint32 height = 6;
  uint32 scale_percent = 7;       // 100 / 125 / 150 ...
  bool primary = 8;
}

enum QualityMode {
  QUALITY_MODE_UNSPECIFIED = 0;
  QUALITY_AUTO = 1;
  QUALITY_CLARITY = 2;
  QUALITY_SMOOTH = 3;
}

enum PathPolicy {
  PATH_POLICY_UNSPECIFIED = 0;
  PATH_DIRECT_FIRST = 1;          // ICE 默认
  PATH_BEST_MEASURED = 2;         // 并行建立、按实测择优【待定】
}

enum PathType {
  PATH_TYPE_UNSPECIFIED = 0;
  PATH_LAN = 1;
  PATH_DIRECT_V6 = 2;
  PATH_DIRECT_V4 = 3;
  PATH_RELAY_UDP = 4;
  PATH_RELAY_TCP = 5;
  PATH_RELAY_TLS = 6;
}

message ControlMessage {
  oneof body {
    SessionHello session_hello = 1;
    SessionHelloAck session_hello_ack = 2;
    Ping ping = 3;
    Pong pong = 4;
    DisplayList display_list = 5;
    SelectDisplay select_display = 6;
    QualitySettings quality = 7;
    CursorShape cursor_shape = 8;
    PermissionsUpdate permissions = 9;
    RestoreTokenIssue restore_token = 10;
    RebootRequest reboot_request = 11;
    RebootAck reboot_ack = 12;
    SendSas send_sas = 13;
    PathReport path_report = 14;
    Notice notice = 15;
    Hangup hangup = 16;
  }
}

message SessionHello {
  repeated string features = 1;
  PathPolicy path_policy = 2;
  repeated Permission requested_permissions = 3;
  uint32 preferred_display_id = 4;
}
message SessionHelloAck {
  repeated string features = 1;
  repeated Permission granted_permissions = 2;
  repeated DisplayInfo displays = 3;
  uint32 active_display_id = 4;
  bytes restore_token = 5;
  uint32 restore_token_ttl_after_disconnect_s = 6;
}
message Ping { uint64 seq = 1; uint64 sent_at_ms = 2; }
message Pong { uint64 seq = 1; uint64 echo_sent_at_ms = 2; }
message DisplayList { repeated DisplayInfo displays = 1; uint32 active_display_id = 2; }
message SelectDisplay { uint32 display_id = 1; }
message QualitySettings { QualityMode mode = 1; uint32 max_fps = 2; uint32 max_bitrate_kbps = 3; }
message CursorShape {
  uint32 shape_id = 1;
  uint32 width = 2;
  uint32 height = 3;
  uint32 hotspot_x = 4;
  uint32 hotspot_y = 5;
  bytes rgba = 6;                 // width*height*4
}
message PermissionsUpdate { repeated Permission granted = 1; }
message RestoreTokenIssue { bytes token = 1; uint32 ttl_after_disconnect_s = 2; }
message RebootRequest {}
message RebootAck { bool accepted = 1; }
message SendSas {}
message PathReport {
  PathType path = 1;
  string relay_region = 2;
  uint32 rtt_ms = 3;
  uint32 loss_permille = 4;
  uint32 bitrate_kbps = 5;
}
enum NoticeLevel { NOTICE_LEVEL_UNSPECIFIED = 0; NOTICE_INFO = 1; NOTICE_WARNING = 2; }
enum NoticeKind {
  NOTICE_KIND_UNSPECIFIED = 0;
  PERMISSION_DENIED_NOTICE = 1;   // 无权限，消息被丢弃
  PEER_SCREEN_LOCKED = 2;         // 对方已锁屏
  PEER_SECURE_DESKTOP = 3;        // 对方处于登录界面 / UAC
  PEER_USER_CHANGED_PERMISSIONS = 4;
  PEER_DISPLAY_CHANGED = 5;
  CONTROL_TAKEN_OVER = 6;
  LOCAL_INPUT_ACTIVE = 7;
  INPUT_HELD_BY_OTHER = 8;
}
message Notice { NoticeLevel level = 1; NoticeKind kind = 2; map<string, string> args = 3; }

message InputMessage {
  oneof body {
    KeyEvent key = 1;
    TextInput text = 2;
    MouseMove mouse_move = 3;
    MouseMoveRelative mouse_move_relative = 4;
    MouseButtonEvent mouse_button = 5;
    MouseWheel mouse_wheel = 6;
    ReleaseAll release_all = 7;
    // 100–199 预留：TouchEvent、PenEvent ...
  }
}
message LockState { bool caps = 1; bool num = 2; bool scroll = 3; }
message KeyEvent { uint32 hid_usage = 1; bool down = 2; LockState lock_state = 3; }
message TextInput { string text = 1; }
message MouseMove { uint32 display_id = 1; uint32 x = 2; uint32 y = 3; }   // 0–65535
message MouseMoveRelative { int32 dx = 1; int32 dy = 2; }
enum MouseButton {
  MOUSE_BUTTON_UNSPECIFIED = 0;
  MOUSE_LEFT = 1;
  MOUSE_RIGHT = 2;
  MOUSE_MIDDLE = 3;
  MOUSE_BACK = 4;
  MOUSE_FORWARD = 5;
}
message MouseButtonEvent { MouseButton button = 1; bool down = 2; }
message MouseWheel { int32 delta_x = 1; int32 delta_y = 2; }              // 1/120 格
message ReleaseAll {}

message CursorMessage {
  oneof body { CursorPosition position = 1; }
}
message CursorPosition { uint32 display_id = 1; uint32 x = 2; uint32 y = 3; uint32 shape_id = 4; bool visible = 5; }

message ClipboardMessage {
  oneof body {
    ClipboardUpdate update = 1;
    ClipboardChunk chunk = 2;
  }
}
message ClipboardUpdate { uint64 update_id = 1; string text = 2; uint32 total_chunks = 3; }  // total_chunks > 0 表示后续分块
message ClipboardChunk { uint64 update_id = 1; uint32 index = 2; bytes data = 3; }

message FileMessage {
  oneof body {
    FileOffer offer = 1;
    FileAccept accept = 2;
    FileReject reject = 3;
    FileChunk chunk = 4;
    FileComplete complete = 5;
    FileVerified verified = 6;
    FileCancel cancel = 7;
  }
}
enum FileDirection { FILE_DIRECTION_UNSPECIFIED = 0; FILE_C_TO_A = 1; FILE_A_TO_C = 2; }
message FileOffer { uint64 transfer_id = 1; string name = 2; uint64 size = 3; bytes sha256 = 4; FileDirection direction = 5; }
message FileAccept { uint64 transfer_id = 1; uint64 resume_offset = 2; }
message FileReject { uint64 transfer_id = 1; ErrorCode reason = 2; }
message FileChunk { uint64 transfer_id = 1; uint64 offset = 2; bytes data = 3; }
message FileComplete { uint64 transfer_id = 1; }
message FileVerified { uint64 transfer_id = 1; }
message FileCancel { uint64 transfer_id = 1; ErrorCode reason = 2; }
```

## 13. 决策记录与待定

第 1–4、7 条负责人已于 2026-12-01 确认；第 5、6 条仍待定。

| # | 问题 | 结论 / 建议 |
|---|---|---|
| 1 | 是否引入 `DEVICE` 认证（受信任设备免密码） | 引入。无人值守下每次都输长期密码很烦，而受信任设备的前提是"控制端私钥没泄露"，信令被攻破也拿不到私钥。默认需要 A 端手动加入 |
| 2 | 键盘用 USB HID 用法码而不是 Windows 扫描码 | 采用 HID，Mac/Linux 互控不必两两换算 |
| 3 | SDP 和 ICE 候选整体加密（而不只是给指纹签名） | 采用。额外好处是信令看不到双方真实 IP |
| 4 | TURN 凭证在 `ConnectAccept` 时就签发（认证完成之前） | 采用，换取 ICE 与 PAKE 并行；代价是凭证可能被拿去滥用 10 分钟，靠 coturn 单用户限速和信令限流兜底 |
| 5 | 选路策略 `PATH_BEST_MEASURED` | 等 netprobe 数据后写 ADR |
| 6 | 视频走 RTP 轨道还是数据通道 | 阶段 1 与"控制端解码位置"一起定 |
| 7 | 临时密码 8 位字母数字 | 够用（配合限流），`security.md` 里给计算 |
| 8 | 多个控制端同时连接同一台 A | 2026-12-04 负责人确认（6.9）：**被控端本机优先**，本机有人操作时远程只能看；**谁在操作输入权归谁**，持有者空闲 5 秒后才释放，正在操作的人不会被抢。阶段 2 只保留一个活动会话：现有会话操作中 → 新会话被拒（`IN_USE_BY_OTHER`）；空闲 → 被新会话接替（`TAKEN_OVER`）。早先草拟的"接管策略（允许 / 本机确认 / 拒绝）"作废。多人同时观看放到后期，届时取消"只保留一个"，不再踢人。**已加入 `proto/`（2026-12-04 负责人确认）**：`ErrorCode.IN_USE_BY_OTHER = 37`、`ErrorCode.TAKEN_OVER = 64`；`NoticeKind.CONTROL_TAKEN_OVER = 6`、`LOCAL_INPUT_ACTIVE = 7`、`INPUT_HELD_BY_OTHER = 8` |
| 9 | 设备注册需要邀请码；账号体系的方向 | 2026-12-08 负责人确认，见 ADR 0004：阶段 2 补做邀请码；账号做成产品时实现，信任来自用户设备上的账号密钥，服务器不能借账号控制电脑 |
