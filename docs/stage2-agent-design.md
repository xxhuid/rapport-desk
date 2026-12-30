# 阶段 2 任务 2.4 设计：被控端常驻进程与信令客户端

> 状态：**负责人 2026-12-04 确认**（第 10 节的决定全部按建议采用）。
> 依据：`docs/milestones.md` 5.2、2.4；协议第 2、4、6、7、9 节和 6.9；`security.md` 第 5 节。
> 本文只管被控端 A（`crates/agent`）以及它要用到的公共部分。控制端（2.6）、IPC（2.5）、无人值守设置界面（2.7）、限流（2.8）、受信任设备（2.9）、审计（2.10）、ICE 选路（2.14）、断线恢复（2.15）各有任务，本文只写 2.4 给它们留的接口。

## 1. 目标

做完 2.4 后：

1. `rapport-agent` 随用户登录自动启动，在托盘常驻，显示设备 ID 和在线状态。
2. 第一次启动时生成设备密钥并注册，之后每次启动登录；断网、信令重启后能自己重连。
3. 控制端用"设备 ID + 长期密码（+ TOTP）"连上来：A 按协议 6.2 检查请求，用 OPAQUE 认证，经密封消息交换 SDP 和候选，WebRTC 连通后核对 DTLS 指纹，然后推画面、收键鼠。
4. 第二个控制端连上来时按协议 6.9 处理：现有会话操作中就拒绝新会话，空闲就由新会话接替。
5. 会话期间始终显示"正在被远程控制：<对方 ID>"的提示，带"断开"按钮。

2.4 **不做**的事：
- 系统服务、锁屏和 UAC（阶段 3）。
- SPAKE2 临时密码（2.20）。
- 恢复令牌（阶段 3）。
- "需要本机确认"的弹窗：阶段 2 只有无人值守场景，这个设置还不存在。
- 浮窗防关闭、从采集画面里排除（阶段 3）。

## 2. 进程结构

阶段 2 只有一个进程。代码按阶段 3 的"服务 + 工作进程"（`security.md` 5.1）划分，两部分之间只经过窄接口通信（第 6、7 节）。阶段 3 把接口换成跨进程通道即可，不改会话逻辑。

```
rapport-agent（当前用户，阶段 2）
├─ 将来的服务部分（不碰屏幕和键鼠）
│   ├─ 存储：设备密钥、密码记录、TOTP（SecretStore），设置与设备 ID（普通文件）
│   ├─ 信令客户端：连接、注册/登录、心跳、重连
│   ├─ 路由：按 session_id 把信令消息交给"被控会话"或"本机控制端"（2.5）
│   ├─ 会话管理：会话表、控制权策略、认证握手、WebRTC（DTLS 在这一侧终结）
│   └─ 输入仲裁：决定谁的键鼠可以注入
└─ 将来的工作进程部分（拿不到任何密钥）
    ├─ 画面管线：采集 + 编码，按订阅分发编码后的帧和光标
    ├─ 注入线程：SendInput
    └─ 界面：托盘图标、"正在被远程控制"提示窗
```

**线程**：
- 一个 tokio 多线程运行时，承载信令、路由、会话管理和每个会话的任务。
- 采集编码线程：COM 对象留在这个线程上，沿用阶段 1。
- 注入线程：沿用阶段 1。
- 界面线程：Win32 消息循环。

**平台隔离**：会话管理、握手、控制权、输入仲裁、信令客户端都不含平台代码，在三个平台的 CI 上都能测。平台相关的只有：
- 画面源（`capture` + `encoder`）
- 注入（`input`）
- `SecretStore` 的 Windows 实现
- 托盘与提示窗
- 自启动

## 3. 代码位置

| 内容 | 位置 | 说明 |
|---|---|---|
| 认证握手状态机（A 端和 C 端各一个） | `crates/session` 新模块 `establish` | 无 I/O，喂消息、出动作，和现有的 `AgentSession` 写法一致。2.6 直接用 C 端那个 |
| `SecretStore` 接口 + Windows DPAPI 实现 | **新 crate `crates/keystore`（`rapport-keystore`）**（第 10 节 1） | A 和控制端（2.6、2.11）都要用 |
| 信令客户端 | `crates/agent/src/signal/` | 阶段 2 只有 agent 连信令，控制端经 IPC 借用这条连接（协议 2.1） |
| 会话管理、控制权、输入仲裁 | `crates/agent/src/sessions/` | 控制权和仲裁写成纯逻辑，单独测试 |
| 画面管线 | `crates/agent/src/media/` | 从 `lan.rs` 拆出来；`dev-lan` 改为也用它，直到 2.19 删除 |
| 托盘、提示窗、自启动 | `crates/agent/src/ui/`、`crates/agent/src/autostart.rs` | Windows 实现；其他平台先返回 `Unsupported` |
| 界面文字 | `locales/{zh-CN,en}/agent.ftl` | 经 `rapport-i18n` |

## 4. 本地存储

### 4.1 位置与格式

存储位置跟随安装目录（`security.md` 5.3.1，负责人 2026-12-08 确认）：

- **第 1–4 步**：默认 `%LOCALAPPDATA%\Rapport\agent\`，可用 `--data-dir` 指定。
- **第 5 步起**：release 构建默认改为 `<程序所在目录>\data\machine\`（目录结构与阶段 3 相同，只是还用 DPAPI 用户级，5.2）。目录由 `GetModuleFileNameW` 推出，不看工作目录。程序目录不可写时报错退出并提示用 `--data-dir`，**不回退到 C 盘**。
  - 调试构建仍默认 `%LOCALAPPDATA%\Rapport\agent\`：调试版的程序在 `target\debug\` 下，`cargo clean` 会把设备身份一起删掉。
  - 创建 `data\` 时把权限设为**仅当前用户和 SYSTEM**。D 盘等非系统盘上新建的文件夹默认允许所有登录用户修改，同一台电脑的其他用户可能改掉 `agent.toml`（如信令地址）或换掉程序。机密本身有 DPAPI 用户级保护，别的用户解不开。阶段 3 由安装程序按 `security.md` 5.3.1 统一设置。
  - 一次性迁移：新位置没有 `state.toml`、旧位置 `%LOCALAPPDATA%\Rapport\agent\` 有数据时，把旧数据整体搬过来（同一用户、DPAPI 用户级，文件直接移动即可解开；附加熵只与机密名称有关，与路径无关）。新旧位置可能不在同一个盘，所以按"复制 → 在新位置解开设备密钥确认无误 → 删除旧目录"的顺序做，中途断电最多留下两份，不会丢；日志记一条。设备密钥不变，设备 ID 不变。
    - 实现细节：先复制到目标旁边的 `machine.migrating\`，核对设备密钥后在里面写一个 `.verified` 标记，再逐项移入目标。下次启动看到带标记的暂存目录，就接着把剩下的移完（目标里此时可能只有一部分，不能凭"已有设备密钥"判定迁移完成）；没有标记的暂存目录说明复制没做完，删掉重来。数据移好后旧目录删不掉（文件被占用）只记警告，不影响启动。
  - `--data-dir` 继续保留，供一台电脑跑多个被控端做测试。

下表的相对路径以数据目录为准。

| 文件 | 内容 | 保护 |
|---|---|---|
| `secrets/device-key.bin` | Ed25519 设备私钥（32 字节） | SecretStore |
| `secrets/password.bin` | OPAQUE 注册记录与服务端密钥（`PasswordRecord`） | SecretStore |
| `secrets/totp.bin` | TOTP 密钥、最近用过的时间步、恢复码哈希（一条记录，整体原子替换，密钥和状态不会对不上） | SecretStore |
| `agent.toml` | 信令地址列表、自启动开关等设置 | 普通文件 |
| `state.toml` | 设备 ID、它对应的设备公钥 | 普通文件 |
| `logs\agent-YYYY-MM-DD.log` | 运行日志，保留 14 天且总量不超过 50 MB | 普通文件，不含机密（AGENTS 第 6 条） |

### 4.2 SecretStore

```rust
pub trait SecretStore: Send + Sync {
    fn load(&self, name: SecretName) -> Result<Option<Zeroizing<Vec<u8>>>, KeystoreError>;
    fn store(&self, name: SecretName, value: &[u8]) -> Result<(), KeystoreError>;
    fn delete(&self, name: SecretName) -> Result<(), KeystoreError>;
}
```

- `SecretName` 是枚举，不接受任意字符串，防止路径穿越。
- **Windows 实现**：
  - 用 `CryptProtectData`（用户级、`CRYPTPROTECT_UI_FORBIDDEN`）。
  - 附加熵 = `"rapport/v1/secret/" ‖ 名称`：把一个文件的密文拷到另一个文件名下会解不开。
  - 文件头 `RPS1` + 格式版本 + 保护范围（用户级 / 机器级），阶段 3 迁移时据此识别旧格式。
  - 写入方式：先写临时文件，`FlushFileBuffers`，再用 `MoveFileExW(REPLACE_EXISTING | WRITE_THROUGH)` 原子替换。断电不会留下半个文件。
- **其他平台**：返回 `Unsupported`，能编译即可（AGENTS 第 2 节）。
- **测试**：用内存实现。

**阶段 3 迁移**：服务以 SYSTEM 运行，解不开用户级 DPAPI。所以迁移由安装程序以**该用户身份提权**运行一次：
1. 读出用户级数据；
2. 改用机器级 DPAPI 写入 `<安装目录>\data\machine\secrets\`（仅 SYSTEM 可读，`security.md` 5.3.1）；
3. 成功后删除旧文件。

设备密钥不变，所以设备 ID 不变，控制端地址簿里固定的公钥也不变。

### 4.3 写入顺序

凡是"用过即作废"的状态（TOTP 时间步、恢复码），**先落盘成功，再判定认证通过**。落盘失败按本地故障处理，回 `Hangup{INTERNAL}`。这样崩溃或断电后，同一个验证码不能再用一次。

每次校验都**从存储重新读取**状态，并在进程内加锁完成"读取 → 校验 → 落盘"，不信任内存里的旧副本。否则两个同时进行的会话各持一份旧状态，同一个验证码能被用两次，已用过的恢复码也会被另一份旧列表写回而"复活"（PR #34 安全审查 H1）。

进程内的锁管不到另一个进程：`dev-setup` 和正在运行的 agent 同时改 TOTP 时，agent 可能把旧记录写回去，撤销刚做的"重新生成"（复审 R1）。第 4 步起，进程内的锁之外再加一把**文件锁**：凡是读写 TOTP 记录的进程，都先对 `secrets\totp.lock` 加独占锁（`std::fs::File::lock`，进程退出或崩溃时由系统自动释放），agent 和 `dev-setup` 因此互斥，`dev-setup` 也不再要求先停掉 agent。密码和 TOTP 设置每次连接都重新读取，改完不用重启 agent。2.7 的设置界面经 IPC 交给 agent 进程完成，走的是同一套锁。

## 5. 信令客户端

### 5.1 地址与连接

- `agent.toml` 里的 `signal_urls` 是一个列表，**按顺序尝试**（协议 3.1；`milestones.md` 5.6 第 2 条：多信令地址）。
- 只接受 `wss://`。例外：主机是回环地址（`127.0.0.1`、`::1`、`localhost`）时允许 `ws://`，供本机开发和测试（第 10 节 5）。
- TLS：rustls，证书按操作系统的信任库校验（`rustls-platform-verifier`）。证书公钥固定留作以后的可选项。
- WebSocket：`tokio-tungstenite`；子协议 `rapport.v1`；只收发二进制帧；单帧 ≤ 64 KiB，超过就断开。

### 5.2 状态机

```
Disconnected ──连接──▶ Handshaking ──ServerHello/ClientHello──▶ Registering 或 LoggingIn ──▶ Online
      ▲                                                                                      │
      └──────────── 断开、2 次心跳没回应、出错（退避后重连）◀─────────────────────────────────┘
```

**握手**
- 收到 `ServerHello` 后，用 `server_time_s` 算本机时钟偏差。超过 5 分钟时，托盘提示"系统时间不准"：TOTP 校验用的是 A 的时钟，时间不准会导致 TOTP 失败。
- 发 `ClientHello`：`locale` 用界面语言，`features` 列出 A 支持的特性。

**注册与登录**
- `state.toml` 里没有设备 ID → `Register`，收到 `Registered` 后写入 `state.toml`。
- 有设备 ID → `Login`。
- 登录被拒（`DEVICE_UNKNOWN`，协议 10：ID 不存在和公钥不匹配对外是同一个码）：**用同一把设备密钥自动重新注册**（第 10 节 6）。
  - 信令按公钥识别设备，库还在就会还回原来的 ID（2.3 已实现）；库丢了就分配新 ID。
  - ID 变了时，在托盘和日志里提示。身份是公钥，ID 只是门牌号，所以这样做不影响安全。
- `DEVICE_REVOKED`：停止重连，托盘提示。
- `UPGRADE_REQUIRED` / `PROTOCOL_UNSUPPORTED`：托盘提示更新，之后每 30 分钟才重试一次。
- `REPLACED_BY_NEW_LOGIN`：有另一个进程用同一把密钥登录了。单实例检查（第 8.3 节）正常情况下能防住这种事，所以按普通断线处理，用最长退避，避免两边来回挤掉对方。例外：刚放弃过一次没有应答的登录时，第一次被顶掉很可能是自己迟到的登录，按平时的退避重连（`stage2-ice-recovery-design.md` 13.12）。

**心跳**
- 每 `heartbeat_interval_s` 发一次 `Heartbeat`；连续 2 个周期没收到 `HeartbeatAck` 就判定断开（协议 4.3）。

**重连**
- 地址列表从头到尾轮一遍都失败后才退避：1s、2s、4s…，上限 30s，加 ±20% 随机抖动。
- 连接保持 60 秒以上后，退避时间清零。
- 有会话正在恢复时改用更快的方式：两个地址并行、固定等 1 秒（`stage2-ice-recovery-design.md` 13.5）。

**统计**
- 记录连接成功和断开的次数与原因，写日志，供 T2-9、T2-11 统计。

### 5.3 对外接口

```rust
pub struct SignalHandle { /* send(PeerEnvelope)、状态订阅 */ }
pub enum SignalEvent {
    Online { device_id: String },
    Offline { reason: OfflineReason },
    Envelope(PeerEnvelope),           // 已校验长度和格式
    TurnCredentials(TurnCredentials),
    Presence(Presence),               // 2.12 用
    Error(Error),                     // 带 session_id 的错误，交给对应会话
}
```

- 信令离线时，发消息直接返回错误，**不排队**。会话自己决定是等待还是放弃，以免信令恢复后发出过期的消息。
- 信令断开**不会**结束已经建立的 WebRTC 会话：画面不走信令。

### 5.4 路由

每条 `PeerEnvelope` 按 `session_id` 分给两类接收方之一：

| 接收方 | 什么会话 | 来源 |
|---|---|---|
| 会话管理（本机是 A） | 对方发来 `ConnectRequest` 建立的会话 | 本任务 |
| 本机控制端（本机是 C） | 本机控制端经 IPC 发出 `ConnectRequest` 时登记的会话 | 2.5 接上命名管道；2.4 先定接口，测试用内存实现 |

- 不属于任何已知会话、又不是 `ConnectRequest` 的信封：丢弃，记 debug 日志。
- `ConnectRequest` 的 `session_id` 和已有会话（任一类）重复：丢弃。
- 已建立的会话里，`from_device_id` 必须等于这个会话的对端 ID，否则丢弃。信令会覆盖这个字段，这一步是防信令出错的第二道检查；真正的安全保证来自密封消息。
- `TurnCredentials` 和带 `session_id` 的 `Error` 也按同样的规则路由。

## 6. 会话管理

### 6.1 会话表

```rust
struct Sessions {
    establishing: HashMap<SessionId, Establishing>, // 已回 ConnectAccept、认证未完成
    active: HashMap<SessionId, Active>,             // 认证全部通过
}
```

- 不用"当前会话"这种全局单例（2.4 多会话结构约束第 2 条）。"同一时间只有一个活动会话"是 `ControlPolicy` 的一条检查，不是代码结构的假设。
- 每个会话是一个独立的 tokio 任务，持有：
  - 握手状态机（第 6.3 节）；
  - 认证完成后的 `Peer`（transport）、`AgentSession`（现有的数据通道状态机）、画面订阅（第 7.1 节）。
- 会话任务和管理器之间用消息通信，不共享可变状态。
- 建立中的会话上限 8 个（和信令的"每目标未应答 8 个"一致），超过就回 `ConnectReject{RATE_LIMITED}`。

### 6.2 收到 `ConnectRequest`（协议 6.2）

按协议规定的顺序处理：

1. **长度和格式**：解码失败就丢弃（无法回复，因为不知道发给谁）。
2. **版本**：major 不同 → `ConnectReject{PROTOCOL_UNSUPPORTED}`。
3. **白名单**：调用 `AccessPolicy`（2.7 实现；2.4 默认全部允许）→ `NOT_ALLOWED`。
4. **限流**：调用 `AuthLimiter::check(controller_pk)`（2.8 实现，见第 6.4 节）→ `RATE_LIMITED{retry_after_s}`。信令转发的 `PeerEnvelope` 里没有对方 IP，被控端拿不到 `controller_ip`；按 IP 限流由信令服务做（2.3 已有），2.8 若需要在被控端按 IP 计数，要先改协议。
5. **选认证方式**：
   - 有恢复令牌 → 阶段 3 的事。
   - 受信任设备 → 2.9 的事。
   - 设置了长期密码 → `OPAQUE`。
   - 否则 → `ConnectReject{AUTH_METHOD_UNAVAILABLE}`：SPAKE2 在 2.20 才做，没设置密码的 A 不能被连接。
6. **回 `ConnectAccept`**：`agent_pk`、版本、`auth_method`；会话进入"建立中"，启动 60 秒认证超时（协议 4.5）。

这一步**不检查**有没有活动会话（协议 6.9：认证通过之后才判断）。

### 6.3 认证握手（`rapport_session::establish`）

A 端状态机按协议 6.1、6.3.1、6.3.4、7 定义。输入是信封里的原始字节，输出是要执行的动作。

```
AwaitKe1 ──KE1──▶ [AuthLimiter 先记一次失败] ──▶ 发 KE2 ──▶ AwaitKe3
AwaitKe3 ──KE3 + 密封消息──▶ 验 KE3 → 依次打开密封消息：
          ControllerProof（必须是第一条）→ TotpProof（开启 TOTP 时必须有）→ Offer
          ──全部通过──▶ [撤销那次失败] ──▶ 输出 Authenticated{offer, keys, controller_pk}
任何一步失败 ──▶ Hangup{AUTH_FAILED}（失败计数保留），清零密钥
```

**转录哈希**
- `TH0` 用信封里 `ConnectRequest`、`ConnectAccept` 的**原始字节**计算（协议 7.1）。
- `ConnectAccept` 用 A 自己发出的那份字节。

**顺序约束**（`security.md` 10.1："验证通过前不处理后续消息"）
- 认证完成前到达的 `Offer`、候选：拒绝。
- 不认识的密封消息：拒绝。
- 密封消息序号不连续：`SEALED_DECRYPT_FAILED`，之后不再接受任何密封消息（2.1 已实现）。

**TOTP**
- `TotpProof.code` 是 6 位数字时按 TOTP 校验；格式为 `XXXXX-XXXXX` 时按恢复码校验。
- 落盘顺序见第 4.3 节。

**认证通过后**
- 经信令发 `SessionEstablished{}`（协议 4.5），再交给 `ControlPolicy`（第 6.5 节）。

**C 端状态机**
- 同一模块，镜像实现：发 KE1、处理 KE2、发 KE3 + 持有证明 + TOTP + Offer。
- 2.4 用它做端到端测试，2.6 直接使用。

**WebRTC**
- 通过 `ControlPolicy` 后：
  1. 用 `TurnCredentials` 配置 ICE 服务器；
  2. `accept_offer`，回 `Sealed{Answer{sdp, dtls_fingerprint}}`；
  3. 候选经密封消息双向 trickle（协议 6.6）。
- 指纹要做三处核对：
  - `Offer.dtls_fingerprint` 必须等于 SDP 里的 `a=fingerprint`；
  - DTLS 连通后，从证书算出的指纹必须等于密封消息里的值（常量时间比较，`transport::verify_remote_fingerprint`）；
  - 任何一处不一致 → `FINGERPRINT_MISMATCH`，断开并写安全日志。
- 2.4 只用 ICE 默认的直连优先。中继种类、路径显示、`PathReport` 归 2.14。

### 6.4 留给其他任务的接口

| 接口 | 用途 | 2.4 的默认实现 | 正式实现 |
|---|---|---|---|
| `AccessPolicy` | 白名单 | 全部允许 | 2.7 |
| `AuthLimiter` | `check`、`begin_attempt`（锁定中返回错误，不处理 KE1；否则返回一个凭据，`succeed()` 撤销失败；凭据被丢弃时失败保留） | 内存版：同一 `controller_pk` 连续 5 次失败锁 15 分钟，期满后再错 1 次立即重锁；**全局**每分钟 30 次失败 → 10 分钟内拒绝所有密码登录（控制端公钥由对方自选，只按公钥计数挡不住换钥猜密码，PR #38 审查 H1）；成功只撤销自己造成的锁定 | 2.8（翻倍、落盘、受信任设备豁免；另加 24 小时失败预算，如累计 200 次 → 只接受受信任设备：信令每目标每分钟 20 次的限制低于这里的 30 次，信令正常时全局限制不会触发，每天仍可试约 2.9 万次，复审 R2-1；2.7 落实密码强度规则） |
| `TrustedDevices` | DEVICE 认证 | 空列表 | 2.9 |
| `AuditSink` | 审计日志 | 只写运行日志（只记元数据） | 2.10 |
| `LocalController` | 本机控制端的信令收发 | 内存实现（测试用） | 2.5 |
| `LocalInputMonitor` | 本机物理输入优先（协议 6.9 第 5 条） | 始终"本机无输入" | 阶段 3 |

### 6.5 控制权（协议 6.9）

`ControlPolicy` 是纯函数：输入新会话的 `controller_pk` 和现有活动会话的状态，输出决定。

| 现有活动会话 | 决定 |
|---|---|
| 没有 | `Admit` |
| 与新会话同一个 `controller_pk` | `Replace(old)` |
| 操作中（向 `InputArbiter` 查询） | `Reject(IN_USE_BY_OTHER)`：新会话收到 `Hangup{IN_USE_BY_OTHER}`，现有会话不受影响 |
| 空闲（含断线、ICE 重启中） | `Replace(old)` |

`Replace` 的执行顺序（协议 6.9 第 4 条）：
1. 旧会话：`ReleaseAll` → `control` 通道发 `Notice{CONTROL_TAKEN_OVER, peer}` → 发 `Hangup{TAKEN_OVER}` → 关闭连接。
2. 新会话进入活动表，开始推流。
3. 提示窗换成新控制端的 ID，并短暂提示"远程控制已由 <旧> 切换为 <新>"。
4. 调用 `AuditSink` 记一条"控制权切换"。

阶段 2 没有恢复令牌，所以"作废旧会话的恢复令牌"这一步暂时什么也不做，在代码里留注释。

### 6.6 输入仲裁 `InputArbiter`

纯逻辑，时间由调用方传入：

```rust
fn on_remote_input(&mut self, session: SessionId, cmd: &InputCommand, now: Instant) -> Verdict; // Inject / Drop{notify}
fn is_operating(&self, now: Instant) -> bool;
fn release(&mut self, session: SessionId) -> Option<ReleaseAll>;   // 断开、被替换、收回权限
fn on_local_input(&mut self, now: Instant);                       // 阶段 3 接入低级钩子
```

**规则**（协议 6.9 第 2 条）
- 输入权没人持有时，第一个发来输入的活动会话取得它。
- 持有者最近一次输入超过 5 秒（`REMOTE_IDLE_RELEASE`），**并且**没有按住未松开的键或鼠标按钮，就释放输入权。
- 非持有者的输入一律丢弃，并回 `Notice{INPUT_HELD_BY_OTHER}`（每 5 秒最多一次）。

**按住的键**
- 仲裁器自己维护按下的键和按钮集合：键盘看 `Key{down}`，鼠标看 `MouseButton`。
- `TextInput` 不改变这个集合。

**数据流**
- 所有注入都经过仲裁器，阶段 2 只有一个会话也一样。
- 路径：`AgentSession` 的权限检查 → `InputArbiter` → 注入线程。

## 7. 画面管线

### 7.1 订阅模型（2.4 多会话结构约束第 1 条）

```rust
pub struct MediaPipeline { /* 采集编码线程 + 订阅者表 */ }
impl MediaPipeline {
    pub fn subscribe(&self, display_id: u32, limits: StreamLimits) -> Subscription;
}
pub struct Subscription {
    pub video: mpsc::Receiver<EncodedFrame>,     // 有界，容量 4
    pub cursor_shape: watch::Receiver<Option<CursorShape>>,
    pub cursor_pos: watch::Receiver<CursorPos>,  // 只保留最新值
    pub desktop: watch::Receiver<DesktopState>,  // 可采集 / 安全桌面
    // request_keyframe()、set_target_kbps()、select_display()、set_quality()
}
```

**生命周期**
- 第一个订阅者到来时启动采集编码线程。
- 最后一个订阅被丢弃时停止线程，释放 DXGI 和编码器。

**分发**
- 每个订阅者一个有界通道。
- 通道满了就丢掉这一帧，并标记"该订阅者需要关键帧"。下一帧强制编码为关键帧：丢了 P 帧之后，在下一个关键帧之前，后面的帧都解不出来。

**码率和画质**
- 关键帧请求、目标码率、画质模式都经订阅提出，不直接操作编码器。
- 管线取所有订阅者目标码率的**最小值**。阶段 2 只有一个订阅者，等价于阶段 1 的行为。
- `ResolutionPolicy`（`quality.rs`）移到管线内部。

**画面不出进程**：分发用进程内的 tokio 通道，不引入外部消息队列（安全红线第 1 条）。

### 7.2 可测试性

管线依赖 `FrameSource` trait（采集 + 编码）。
- Windows：用现有的 `capture` + `encoder`。
- 测试：用合成帧源，在三个平台上验证订阅、丢帧后补关键帧、取最小码率、没有订阅者时停止。

### 7.3 `dev-lan`

`lan.rs` 改为使用 `MediaPipeline` 和 `InputArbiter`，阶段 1 的局域网测试照常可用，正好提前在真机上验证拆出来的管线。2.19 删除 `dev-lan` 时一起删掉。

## 8. 界面与系统集成（Windows）

### 8.1 托盘

直接用 Win32（`Shell_NotifyIconW`，经 `windows-sys`），不引入 `tray-icon` crate（第 10 节决定 4 的调整，第 5 步实现时定）：只有一个图标、一个菜单，`windows-sys` 已经在用，少一个依赖；macOS / Linux 的托盘到阶段 3 再选。界面文字和状态判断写在平台无关的 `shell.rs`，三平台都测；`ui/windows.rs` 只负责画。

**图标三种状态**：在线（绿）、离线或正在连接（灰）、正在被控制（橙，带白心）。资源管理器重启后自动重新添加图标。

**菜单**
- 设备 ID（`3-4-4` 分组；点击复制）
- 状态
- 结束远程控制（只在会话中显示）
- 打开日志文件夹
- 登录时自动启动（勾选项；用 `--data-dir` 启动或调试构建时变灰，见 8.3）
- 退出

**提示气泡**：时钟偏差、设备被吊销、需要升级、设备 ID 变更。

### 8.2 "正在被远程控制"提示（安全红线第 5 条）

- 置顶小窗，用 Win32 自绘（`windows-sys`），显示：
  - "正在被远程控制"和对方设备 ID；
  - "断开"按钮：点击后对该会话执行 `ReleaseAll` → `Hangup{ENDED_BY_LOCAL_USER}`。
    - 管理器先在仲裁器里撤销该会话的输入权（之后到达的键鼠一律丢弃），再通知会话任务经 DTLS 道别；会话任务 2 秒内没有结束，就和"接替"一样由管理器中止任务、代为松开按键，并经信令补发 `Hangup{ENDED_BY_LOCAL_USER}`。会话任务卡住时按钮照样有效。
- 有活动会话就显示；会话被替换时换成新的对方 ID。
- 托盘线程和 agent 之间只有两条通道：agent → 界面是 `watch` 里的整份状态（界面每 200 ms 看一次有没有变化），界面 → agent 是命令（结束会话、退出）。界面没能创建时 agent 也随之退出：没有提示窗就不接受远程控制。
- 设置 `WDA_EXCLUDEFROMCAPTURE`，不进入采集画面，以免挡住控制端的视野。这一行代价很小，提前到阶段 2 做。
- 防关闭、只响应本机物理输入（`security.md` 5.4）在阶段 3 和低级钩子一起做。

### 8.3 单实例、自启动、日志

**单实例**
- 命名互斥体 `Local\rapport-agent`。第二个实例启动时直接退出，并提示"已在运行"。
- 用 `--data-dir` 启动时，互斥体名后面加上数据目录的哈希（`Local\rapport-agent-<16 位十六进制>`）：同一个数据目录只能有一个 agent，不同目录可以并存（4.1 的多被控端测试）。
- 在打开数据目录、做迁移之前检查，两个实例不会同时迁移或写同一批文件。

**自启动**
- 写入 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`，值名 `Rapport Agent`，值为带引号的当前程序路径加 `--autostart`。
- 由 `agent.toml` 的 `autostart`（默认开）控制，每次启动时校正路径，托盘菜单可以关闭（同时改写 `agent.toml` 里那一行，其他内容和注释不动）。
- 只有 release 构建、且没用 `--data-dir` 时才管理这个值：Run 里的命令不带 `--data-dir`，调试版的程序在 `target\` 下，都不该写进去。

**无控制台窗口**
- release 构建使用 `windows_subsystem = "windows"`，不弹控制台；启动失败、"已在运行"用消息框提示。
- `--console` 参数：附加到启动它的控制台（没有就新开一个），日志同时输出到那里。调试构建始终有控制台。

**日志**
- 自己写一个按天分文件的写入器（`logging.rs`，2.6 起与控制端共用，移到 `crates/keystore`），不引入 `tracing-appender`（第 10 节决定 4 的调整）：要同时限制天数和总量，`tracing-appender` 只能按个数保留。
- 文件 `logs\agent-YYYY-MM-DD.log`（UTC 日期，行内时间也是 UTC），在数据目录下（4.1；默认 `<程序所在目录>\data\machine\logs\`）。保留 14 天且总量不超过 50 MB：当天的文件最多 10 MB，写满后记一行说明并停写；换天时删掉超出天数的旧文件，再从最旧的删起，直到之前各天合计不超过 40 MB。磁盘写满等错误不影响 agent 运行。
- 真机测试时把这个目录打包发回。
- 只记元数据：设备 ID、会话 ID、消息类型、结果码、耗时。

**定时器**
- 进程入口保留 `timeBeginPeriod(1)` 和关闭定时器节流（现有的 `process::init`）。

### 8.4 开发用的密码设置（2.7 之前）

长期密码和 TOTP 的设置界面在 2.7。在那之前提供命令行子命令，只在 `dev-setup` feature 下编译，release 不带（第 10 节 3）：

```
rapport-agent dev-setup password    # 从控制台读两遍密码（不回显），OPAQUE 本机注册
rapport-agent dev-setup totp        # 生成 TOTP 密钥，打印 otpauth URI 和恢复码
rapport-agent dev-setup show-id
```

密码规则（至少 12 个字符、`zxcvbn` 评分）在 2.7 实现，这里只检查不为空。

## 9. 测试

### 9.1 单元测试（三平台）

**握手**（`rapport_session::establish`）
- 成功路径：C 端、A 端状态机互相对接。
- 密码错误；KE3 被篡改；KE1 格式错误（失败已经记过一次）。
- 收到 KE1 后对方断开：失败计数保留。
- 缺少 `ControllerProof`；`ControllerProof` 用别的私钥签名；`ControllerProof` 不是第一条密封消息。
- 开启 TOTP 时缺少 `TotpProof`；TOTP 错误；同一个 TOTP 用两次；恢复码用两次。
- `Offer` 早于认证到达；密封消息序号跳号或重放。
- `ConnectAccept` 字节被改动（两端 `TH0` 不同，所以失败）。
- 60 秒认证超时。
- 任何失败之后，状态机不再接受任何消息。

**`ControlPolicy`**：第 6.5 节表格的每一行。

**`InputArbiter`**
- 先到先得；空闲满 5 秒释放。
- 按住鼠标拖动超过 5 秒不释放。
- 非持有者的输入被丢弃，`Notice` 限频生效。
- `release` 时产生 `ReleaseAll`。
- `TextInput` 不影响按住集合。

**信令客户端**（连接进程内的 `rapport-signal-server`）
- 注册后登录。
- 依次尝试地址列表。
- 退避时间在规定范围内（固定随机种子）。
- 心跳无回应时重连。
- 时钟偏差检测。
- `DEVICE_REVOKED` 后停止重连。
- 服务端换库后自动重新注册。
- 拒绝文本帧和超长帧。
- 拒绝非回环地址的 `ws://`。

**路由**
- 未知会话的消息被丢弃；`session_id` 重复的请求被丢弃；`from_device_id` 不符的消息被丢弃。
- 本机控制端的会话和本机被控的会话互不串线。

**画面管线**（合成帧源）
- 订阅者跟不上时丢帧，之后补发关键帧。
- 取各订阅者码率的最小值；没有订阅者时停止。

**SecretStore**
- 内存实现的读写删除。
- Windows：文件互换后解不开（CI 的 Windows 机器上跑）。

### 9.2 端到端测试（三平台）

进程内依次启动信令服务、A 的会话核心（合成帧源 + 假注入器）、C 端握手状态机加 transport 回环：
- 连接成功，C 收到视频帧，键鼠到达假注入器。
- 里程碑 2.4 列出的控制权用例：
  - 操作中（含按住拖动、5 秒内有输入）新会话被拒，旧会话不受影响；
  - 空闲满 5 秒后被接替，旧会话收到 `TAKEN_OVER`；
  - 断线中的会话可被接替；
  - 同一个 `controller_pk` 直接替换；
  - 建立中的会话认证失败不影响活动会话。
- 恶意信令的完整用例在 2.16。

### 9.3 真机测试（写在 PR 里，由负责人执行）

- 自启动：重启、登录后托盘出现，显示设备 ID。
- 拔网线 30 秒再插回：托盘状态从离线变回在线，日志里有重连记录。
- 单实例：重复启动第二个实例时提示"已在运行"。
- 提示窗：会话中一直显示，点"断开"后控制端收到"对方已断开"；提示窗不出现在控制端画面里。
- 本机信令 + 两台电脑跑通一次完整连接。正式的 T2-x 测试要等 2.6、2.13 完成后才能做。

## 10. 决定（负责人 2026-12-04 确认，全部按建议）

| # | 事项 | 决定 | 理由 |
|---|---|---|---|
| 1 | `SecretStore` 放在新 crate `crates/keystore`（`rapport-keystore`） | 采用；AGENTS.md 第 2 节（允许放平台代码的 crate）和第 4 节（目录结构）已同步更新 | A 和控制端都要用 DPAPI；放进 `agent` 的话，控制端就得依赖整个 agent |
| 2 | 认证握手状态机放在 `crates/session` 的 `establish` 模块，A、C 两端都在 2.4 实现 | 采用 | `session` 本来就负责"会话状态机"；C 端写一次，2.4 的测试和 2.6 共用 |
| 3 | 2.7 之前用 `dev-setup` 命令行设置密码和 TOTP，release 构建不带 | 采用 | 2.4 要能独立测试认证，不必等界面 |
| 4 | 新增依赖：`tokio-tungstenite`（客户端 + rustls）、`rustls-platform-verifier`、`tray-icon`、`tracing-appender`；`windows-sys` 加 DPAPI、注册表、窗口相关的 feature | 采用；第 5 步实现时 `tray-icon`、`tracing-appender` 改为不引入（8.1、8.3），只用 `windows-sys` 的相应 feature | 都是 MIT/Apache-2.0，维护活跃；实现时由 `cargo deny` 复核 |
| 5 | 明文 `ws://` 只允许回环地址 | 采用 | 开发测试需要；正式连接一律 `wss` |
| 6 | 登录收到"设备未知"时，用同一把密钥自动重新注册 | 采用 | 信令换库后无需人工处理；身份是公钥，ID 变化不影响安全，只提示用户 |
| 7 | **2.4 加入 2.18 的安全审查名单** | 采用 | 2.4 实现了 A 端认证流程（失败计数时机、TOTP、持有证明、指纹核对），属于 AGENTS 第 6 条第 8 项的"鉴权"；原名单（2.1、2.2、2.5、2.8、2.9）里没有它 |
| 8 | 提示窗的 `WDA_EXCLUDEFROMCAPTURE` 提前到阶段 2 | 采用 | 只需一行调用，否则提示窗会挡住控制端的画面 |

## 11. 实现顺序（每步一个 PR，每步都能运行）

1. **`keystore` crate + 本地存储 + 信令客户端 + 路由框架**：agent 能注册、登录、重连，托盘先不做，用日志观察。
2. **`establish` 握手状态机（两端）+ `dev-setup`**：纯逻辑，测试覆盖第 9.1 节的握手用例。**单独会话安全审查。**
3. **画面管线拆分 + `InputArbiter` + `ControlPolicy` + `dev-lan` 改用新管线**：局域网模式回归测试。
4. **会话管理接入（握手 → WebRTC → 推流）+ 端到端测试**：第 9.2 节。**单独会话安全审查。**
   实现位置：`crates/agent/src/sessions/`：`manager.rs`（会话表、第 6.2 节、控制权）、`incoming.rs`（每个会话一个任务：认证 → 准入 → WebRTC → 推流）、`hooks.rs`（第 6.4 节接口的默认实现）、`host.rs`（画面管线、显示器列表、注入线程；平台代码只在这里）。
   认证中的会话（PR #38 审查 M1、M3）：同时最多 8 个，其中 2 个只留给 24 小时内在本机登录成功过的控制端；同一控制端（设备 ID + 公钥，只知道公钥不能占别人的名额，复审 R2-4）最多 2 个；`ConnectAccept` 后 10 秒内没收到 KE1 就结束（回 `SESSION_TIMEOUT`，不算失败）。超出回 `RATE_LIMITED`。
   管理器发给会话的"接替""关闭"走独立的无界通道，不和信令消息挤同一个有界队列；会话 2 秒内没有响应就由管理器中止任务、代为松开按键并清理，并经信令补发 `Hangup{TAKEN_OVER}`，免得控制端以为只是断线而自动重连抢回控制权（审查 M2、复审 R2-2）。控制权判定和"撤销被替换会话的输入权"在同一把仲裁器锁内完成（L2）。认证最后一步再读一次 TOTP 开关，接受请求后才打开的也必须验证（L3）。DTLS 验证前到达的数据通道消息先暂存（最多 16 条 / 64 KiB），验证通过后再处理（L4）。
5. **托盘、提示窗、自启动、文件日志、`agent.ftl`、默认数据目录改为程序所在目录（4.1，含从 `%LOCALAPPDATA%` 的一次性迁移）**：真机测试步骤写在这个 PR 里。

第 1、2 步互不依赖，可以并行；第 3 步只依赖现有代码。
