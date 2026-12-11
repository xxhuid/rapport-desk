# 阶段 2 任务 2.6 设计：控制端连接流程

> 状态：**已确认**（2026-12-10，负责人确认第 12 节全部按建议采用）。
> 依据：`docs/milestones.md` 2.6（含多会话结构约束）、2.11；协议第 2、6、7 节和 6.9、第 10 节；`security.md` 3.3、3.4、5.3.1；`docs/stage2-agent-design.md`（下称"agent 设计"）6.3；`docs/stage2-ipc-design.md`（下称"IPC 设计"）。
> 本文只管控制端 C（`apps/client`）怎样借本机 agent 的信令连接，用"设备 ID + 长期密码（+ TOTP）"连上另一台电脑的 agent。地址簿界面（2.11）、在线状态（2.12）、选路与路径显示（2.14）、断线恢复（2.15）各有任务，本文只写 2.6 给它们留的接口。

## 1. 目标

做完 2.6 后：

1. 控制端首页输入对方的设备 ID、长期密码和（如果对方开了）验证码，点"连接"，看到对方的画面并能操作。输入设备 ID 时按 `3-4-4` 分组显示，输错一位立即提示。
2. 首页显示本机的设备 ID 和信令状态（来自本机 agent），本机 agent 没运行或信令离线时说明原因。
3. 第一次连上一台设备时记住它的公钥；以后公钥变了，停下并提示"对方设备身份已变更"，用户确认后才继续（仍要输密码）。
4. 所有失败都显示本地化的原因：密码错误、验证码错误、已锁定（还要等多久）、对方离线、身份已变更、对方正在被其他设备操作、连接空闲已被其他设备接替……
5. 代码结构按"一个控制端可以同时控制多台设备"来写（2.6 多会话结构约束），界面仍一次连一台。

2.6 **不做**的事：

- 地址簿界面（列表、备注名、删除）：2.11。2.6 只建地址簿的存储，存公钥固定需要的最少信息（第 4.3 节）。
- 上线订阅、在线状态：2.12。
- 选路策略、路径显示、`PathReport`：2.14。2.6 用 ICE 默认的直连优先，TURN 凭证到了就配上。
- 断线恢复、ICE 重启：2.15。2.6 的会话断了就是断了，提示后回首页。
- 受信任设备、DEVICE 认证：2.9。
- SPAKE2 临时密码：2.20。
- 删除 `dev-lan`：2.19（第 9 节）。

## 2. 结构

```
rapport-client（当前用户）
├─ 界面（WebView，React）：输入、提示、工具条；不接触视频、密码以外的机密
├─ Tauri 命令层：界面 ↔ Rust 的契约（api.ts ↔ commands.rs）
├─ 控制端核心（平台无关，新 crate rapport-controller，第 3 节）
│   ├─ AgentLink：一条 IPC 连接，按 session_id 分发
│   ├─ 控制端密钥、地址簿（SecretStore）
│   └─ 每个会话一个任务：ConnectRequest → OPAQUE → WebRTC → 会话层
└─ 平台层（Windows）：视频窗口、解码显示、键鼠采集
```

**进程与线程**（沿用阶段 1）：

- tokio 运行时（Tauri 自带）：`AgentLink`、每个会话的任务。
- 渲染线程：每个会话一个，解码 + 显示（ADR 0002）。
- 主线程（UI）：视频窗口和它的输入处理。
- 键盘钩子辅助进程：全进程只有一个（第 8.2 节）。

**画面、密钥、密码都留在控制端进程里**：agent 只转发信令消息，看到的是信令本来就能看到的东西（IPC 设计第 1 节、`security.md` 3.3）。DTLS 在控制端进程里终结，进程退出时连接一起断开。

## 3. 代码位置

| 内容 | 位置 | 说明 |
|---|---|---|
| 连接流程、会话任务、`AgentLink`、控制端密钥、地址簿 | **新 crate `crates/controller`（`rapport-controller`）**（第 12 节决定 1） | 平台无关；可以在 `crates/agent` 的端到端测试里当真正的 C 端用 |
| 认证握手（C 端） | `crates/session` 的 `establish::ControllerEstablish`（2.4 已实现） | 直接使用，不改 |
| 会话层（数据通道） | `crates/session` 的 `ControllerSession`（阶段 1 已有） | 从 `apps/client/src-tauri/src/session.rs` 的 `net_loop` 里拆出"连上之后"的部分，`dev-lan` 和正式流程共用 |
| 数据目录、日志文件、目录权限 | 从 `crates/agent` 的 `paths.rs`、`logging.rs`、`acl.rs` 移到 **`crates/keystore`**，按角色参数化（第 12 节决定 2） | agent 和控制端规则相同，只是目录和文件名前缀不同 |
| 视频窗口、键盘钩子、Tauri 命令 | `apps/client/src-tauri/src/` | 按第 8 节改成每个会话一份 |
| 界面 | `apps/client/src/` | 首页、身份变更提示、错误页 |
| 界面文字 | `locales/{zh-CN,en}/client.ftl` | |

`rapport-controller` 依赖 `rapport-ipc`（`IpcClient`）、`rapport-session`、`rapport-transport`、`rapport-crypto`、`rapport-keystore`、`rapport-protocol`，不含平台代码，三平台编译和测试。需要同步更新 AGENTS.md 第 4 节（目录结构）。

## 4. 本地数据

### 4.1 位置

按 `security.md` 5.3.1，控制端的数据是"每个系统用户一份"：

| 构建 | 位置 |
|---|---|
| release | `<程序所在目录>\data\users\<用户 SID>\` |
| 调试 | `%LOCALAPPDATA%\Rapport\client\`（理由同 agent 设计 4.1：`cargo clean` 不能删掉身份） |
| 开发测试 | `--data-dir <目录>`（只在调试构建和 `dev-*` feature 下有效） |

- 阶段 3 这个目录由服务创建（`security.md` 5.3.1：防止一个用户抢先建好另一个用户的目录）。阶段 2 agent 和控制端都以当前用户运行，由控制端自己创建，权限设为**仅当前用户和 SYSTEM**，和 agent 设计 4.1 的 `data\machine\` 做法相同。
- 程序目录不可写时报错并提示用 `--data-dir`，不回退到 C 盘。
- WebView2 的缓存目录指定为同目录下的 `webview\`（`security.md` 5.3.1），不写 `%LOCALAPPDATA%`。

| 文件 | 内容 | 保护 |
|---|---|---|
| `secrets/controller-key.bin` | 控制端 Ed25519 私钥（`SecretName::ControllerKey`，2.4 已预留） | SecretStore（DPAPI 用户级） |
| `secrets/address-book.bin` | 地址簿（第 4.3 节）；新增 `SecretName::AddressBook` | SecretStore（DPAPI 用户级） |
| `client.toml` | 设置：界面语言等 | 普通文件 |
| `logs\client-YYYY-MM-DD.log` | 运行日志，保留 14 天且总量不超过 50 MB（与 agent 相同） | 普通文件，不含机密 |

### 4.2 控制端密钥

- 第一次需要时（第一次连接）生成，存入 `SecretStore`；之后每次读取。
- 每个系统用户一把（协议 2.1、`security.md` 3.3），和 agent 的设备密钥无关，agent 进程碰不到它。
- 读取失败（文件损坏、DPAPI 解不开）：**不自动重新生成**，提示"控制端身份损坏"，界面提供"重新生成"按钮。理由：换了控制端密钥，之后的受信任设备（2.9）都要重新加，用户应该知道。2.6 阶段没有受信任设备，影响只是 A 的锁定计数按新公钥重新算，所以"重新生成"不需要额外确认。

### 4.3 地址簿（2.6 只做存储）

```rust
struct AddressBook { entries: Vec<Entry> }   // 最多 1000 条
struct Entry {
    device_id: String,        // 规范形式（11 位数字）
    agent_pk: [u8; 32],       // 第一次认证成功后记录（协议 2.4）
    totp: bool,               // 上次连接用了验证码：界面默认展开验证码输入框
    last_connected_at_s: u64,
    note: String,             // 备注名，2.11 用；2.6 不写
}
```

- 整个地址簿是**一条**机密记录（Protobuf 编码后交给 `SecretStore`），原子替换，读取时整体解开。放进 DPAPI 不是因为公钥机密，而是要**完整性**：同一台电脑的其他用户改不了它；改坏了会解不开，而不是被悄悄换掉一个公钥。阶段 2 不防同一用户下的恶意程序（IPC 设计第 1 节）。
- 编码用一个**只在本地使用**的消息，定义在 `rapport-controller` 里（`prost` 派生），不进 `proto/`：它不经过网络，不是协议契约。
- **只在认证成功后写入公钥**：`ControllerAuthenticated::agent_pk`，不用 `ConnectAccept` 里还没证明的那一份（`establish.rs` 的注释已说明，否则中间人能污染地址簿）。
- 读写在进程内加锁；`dev-lan` 不读写地址簿。
- 2.11 在这个结构上加界面；格式留了版本号，以后加字段向后兼容。

## 5. 与本机 agent 的连接：`AgentLink`

- 启动时连接本机 agent 的管道（IPC 设计 2.1 的名字规则），握手，订阅状态（`WatchStatus{on}`），首页据此显示本机 ID 和信令状态。
- **只有一条 IPC 连接**，所有会话共用（多会话结构约束第 3 条）。`AgentLink` 持有 `IpcClient`，收到的 `peer_in`、`turn_credentials`、带 `session_id` 的 `Error` 按 `session_id` 交给对应会话任务的收件箱（有界，64 条；满了就结束那个会话，不阻塞其他会话）。
- 连不上或管道断开：首页显示"本机服务未运行"，每 2 秒重试一次（指数退避到 10 秒）。正在进行的会话不受影响：WebRTC 已经建好时，画面和输入不经过 agent；还在认证中的会话失败，提示"本机服务已断开"。
- agent 鉴别失败（IPC 设计 2.3：对面不是同目录下的 `rapport-agent.exe`）：显示"本机服务异常"，不重试同一个连接，日志记录对方的程序路径。
- IPC 返回的错误：
  - `SIGNAL_OFFLINE` → 提示"本机未连上服务器"（会话失败，用户手动重试）；
  - `RATE_LIMITED` → 按 `retry_after_s` 提示；
  - 其他 → 按第 6.8 节显示。

## 6. 连接流程

### 6.1 时序（C 端视角）

```
界面：设备 ID + 密码 + [验证码] ──▶ 校验 ID（Luhn）
  │
  ▼
OpenLocalSession{target} ──▶ agent 生成 session_id
ConnectRequest（ControllerEstablish::with_session_id）──▶ peer_out
  │                                   ◀── ConnectAccept / ConnectReject / Error
  ▼
on_accept：核对 agent_pk 与地址簿 ──不一致──▶ 停下，界面提示"身份已变更"（6.3）
  │
  ├─ start_password ──▶ KE1 ──▶ peer_out
  ├─ 同时：等到 TurnCredentials → 建 Peer，create_offer，开始收集候选（暂存）
  │                                   ◀── KE2
  ▼
on_ke2（Argon2id，放到 spawn_blocking）
  ├─ 失败 ──▶ "密码错误"，peer_out Hangup{AUTH_FAILED}
  └─ 成功 ──▶ KE3 + Sealed{ControllerProof, [Totp], Offer} ──▶ peer_out
              清零密码和验证码；暂存的候选密封后发出
                                      ◀── Sealed{Answer} / Hangup
  ▼
核对 Answer 指纹 = SDP 指纹 ──▶ accept_answer ──▶ 候选双向 trickle
  ▼
ICE 连通、DTLS 完成 ──▶ verify_remote_fingerprint（与密封的 Answer 比较）
  ▼
写入地址簿（第一次连接：记录公钥）──▶ 会话层：SessionHello，出画面
```

### 6.2 输入在连接之前收齐

密码和验证码**在点"连接"之前**就收齐，不在流程中途弹框：

- A 回 `ConnectAccept` 后 10 秒内收不到 KE1 就结束这个会话（agent 设计第 11 节第 4 步，审查 M3）；整个认证 60 秒（协议 4.5）。中途让用户输入很容易超时。
- C 只有在第一条密封消息里才能带验证码，之后没有机会补发（协议 6.3）。

验证码输入框：

- 地址簿里这台设备 `totp = true` 时默认展开，否则折叠（"对方开启了二次验证？"）。
- C **事先不知道** A 是否要求验证码：A 对所有认证失败都只回 `AUTH_FAILED`，不说原因（协议 6.7）。但 C 自己知道密码对不对：本地 `on_ke2` 成功就说明密码正确。所以：
  - 本地 `on_ke2` 失败 → "密码错误"；
  - 本地 `on_ke2` 成功、随后收到 `Hangup{AUTH_FAILED}` → "需要验证码，或验证码错误"，并展开验证码输入框（没填验证码时提示"需要验证码"，填了提示"验证码错误或已用过"）。
  - 这一推断只在 C 本地做，不改协议；A 的计数照常（缺验证码也算一次失败，协议 6.7）。界面提醒用户：连续失败会被锁定。
- 验证码格式：6 位数字，或恢复码 `XXXXX-XXXXX`（agent 设计 6.3），C 只做格式检查，原样（去掉空格）放进 `TotpProof`。

### 6.3 身份核对（协议 2.4）

- `on_accept(raw, pinned, …)`：`pinned` 取地址簿里这个设备 ID 的公钥。
- 返回 `IdentityChanged{offered}`：
  1. 发 `Hangup{IDENTITY_CHANGED}`（经 IPC），关闭本地会话；**密码不使用**（KE1 还没发）。
  2. 界面显示"对方设备身份已变更"：说明可能的原因（对方重装了系统、换了电脑，或者有人冒充），显示新旧公钥的指纹（SHA-256 前 8 字节，分组显示），默认按钮是"取消"。
  3. 用户选"仍要连接" → 用**同一份**已输入的密码重新发起一次连接，这次 `pinned` 换成 `offered`：如果公钥又变了，再提示一次。认证成功后才用新公钥替换地址簿里的旧公钥。
- 密码在等待确认期间留在 Rust 侧（`Zeroizing`），用户取消或 60 秒没有选择就清零。
- 第一次连接（地址簿里没有）：`pinned = None`，不提示；认证成功后记录。首次连接时被冒充不构成风险：冒充者不知道密码，OPAQUE 把 `agent_pk` 绑在转录里，认证一定失败（`security.md` 3.4）。

### 6.4 OPAQUE 与 TOTP

- 用 `ControllerEstablish`（2.4 实现、已审查），`preferred_auth = [OPAQUE]`。A 选别的方式 → `AUTH_METHOD_UNAVAILABLE`（2.6 只支持 OPAQUE）。
- `on_ke2` 里有 Argon2id（64 MiB，几百毫秒），放进 `spawn_blocking`，不卡运行时。
- 密码：界面把输入框的值交给 Tauri 命令后立即清空输入框；Rust 侧收到后放进 `Zeroizing<String>`，`on_ke2` 结束（成功或失败）就丢弃。验证码同样。密码和验证码**不进日志、不进错误详情**，`Debug` 不输出它们（AGENTS.md 第 5、6 节）。
- KE3 和三条密封消息一起发：`PeerEnvelope{opaque_ke3, piggyback_sealed}`（agent 端 `on_ke3` 按这个形式接收）。

### 6.5 WebRTC 与 DTLS 指纹

**Offer 要在 KE2 之前准备好**（`on_ke2` 需要它）：

- 收到 `ConnectAccept` 后，等 `TurnCredentials`（信令和 `ConnectAccept` 同时发出），到了就建 `Peer`（`Role::Controller`，ICE 服务器取自凭证）并 `create_offer`。和 KE1/KE2 往返并行，不增加连接耗时。
- KE2 到了还没有 TURN 凭证：不再等，不带中继建 `Peer`，日志记一条警告（2.14 再细化）。
- 本地候选在密钥就绪前**暂存**，`on_ke2` 成功后依次密封发出；之后的候选直接密封发出（协议 6.6）。

**指纹三处核对**（与 agent 设计 6.3 对称）：

1. 发出的 `Offer.dtls_fingerprint` 取 `local_fingerprint()`，发出前确认它等于 `sdp_fingerprint(offer.sdp)`（`check_description` 只查长度；不一致说明本地出错，按 `INTERNAL` 结束）。
2. 收到 `Answer`：`dtls_fingerprint` 必须是 32 字节，且与 `sdp_fingerprint(answer.sdp)` 常量时间相等，否则 `FINGERPRINT_MISMATCH`。
3. DTLS 完成后 `verify_remote_fingerprint(claimed)`：从对方证书算出的指纹必须等于密封 `Answer` 里的值。

任何一处不一致：发 `Hangup{FINGERPRINT_MISMATCH}`，关闭 `Peer`，日志记一条 `security:` 警告（会话 ID、对方设备 ID，不记 SDP），界面显示"安全检查失败"。**验证通过前**到达的数据通道消息先暂存（最多 16 条 / 64 KiB，与 agent 端 L4 相同），超出即断开；验证通过后再交给会话层。

**顺序约束**：

- `Answer` 之前到达的候选：在密封通道里按序号解开，先暂存，收到 `Answer` 后再加入。
- 不认识的、方向不对的密封消息（如 A 发来 `Offer`、`ControllerProof`）→ `UNEXPECTED_MESSAGE`，断开。
- 密封通道出错（序号不连续、解密失败）→ `SEALED_DECRYPT_FAILED`，断开（2.1 已实现）。

### 6.6 会话中与结束

- 连通后用 `ControllerSession`（阶段 1 已有）：`SessionHello`、视频、光标、键鼠、心跳、画质切换，和 `dev-lan` 的行为一致。
- 用户点"断开"：`control` 通道发 `Hangup{ENDED_BY_PEER}`，同时经 IPC 发 `PeerEnvelope.hangup` 让信令清理（协议 6.8），然后 `CloseLocalSession`、关闭 `Peer`。
- 对方经 `control` 通道发来的 `Hangup`：按第 6.8 节显示原因。只经信令收到的 `Hangup`（认证完成之后）只说明"信令认为会话结束"：如果 WebRTC 还连着，以 `control` 通道为准，不据此断开（协议 6.8）；认证完成之前，信令转来的 `Hangup` 就是结束。
- 收到 `TAKEN_OVER`：提示"连接空闲，已被其他设备（<ID>）接替"，**不自动重连**（协议 6.9）。`<ID>` 来自之前收到的 `Notice{CONTROL_TAKEN_OVER}.args.peer`，只用于显示。
- 收到 `IN_USE_BY_OTHER`：提示"对方正在被其他设备操作"，提供"重试"按钮（重试要重新输入密码，因为密码已清零；界面说明这一点）。**不自动轮询**。
- 收到 `Notice{INPUT_HELD_BY_OTHER}`、`Notice{LOCAL_INPUT_ACTIVE}`：工具条下方显示短暂提示（阶段 2 A 端还不会发后者，先把界面接好）。

### 6.7 超时

| 阶段 | 时限 | 超时后 |
|---|---|---|
| `OpenLocalSession` 的回复 | 10 秒（`IpcClient` 已有） | "本机服务没有响应" |
| `ConnectAccept`（或拒绝） | 15 秒 | `CONNECT_TIMEOUT`：发 `Hangup`，"对方没有响应" |
| `ConnectAccept` 之后到认证完成 | 60 秒（协议 4.5，与 A 端一致） | `CONNECT_TIMEOUT` |
| 认证完成之后到 DTLS 验证通过 | 30 秒（与 A 端 `connect_timeout` 一致） | `ICE_FAILED`："无法建立连接" |

### 6.8 错误与文案

界面只拿到原因代码（kebab-case）和可选的英文技术细节（只在"详细信息"里显示），文案全在 `client.ftl`（AGENTS.md 第 5 节 i18n）。

| 来源 | 代码 | 显示 | 界面操作 |
|---|---|---|---|
| 本地 | ID 校验失败 | 输入框下方："设备 ID 有误，请检查"（不发请求） | — |
| 本地 | `on_ke2` 失败 | 密码错误 | 回到输入页，焦点在密码框 |
| 本地推断（6.2） | KE2 成功后 `AUTH_FAILED` | 需要验证码 / 验证码错误或已用过 | 展开验证码框 |
| 本地 | `IdentityChanged` | 对方设备身份已变更（6.3） | 取消 / 仍要连接 |
| 本地 | 指纹不一致 | 安全检查失败 | — |
| IPC | agent 未运行 / 鉴别失败 / `SIGNAL_OFFLINE` | 本机服务未运行 / 本机服务异常 / 本机未连上服务器 | 重试 |
| 信令 | `PEER_OFFLINE` | 对方不在线 | 重试 |
| 信令 | `PEER_BUSY` | 对方当前连接太多 | 重试 |
| A：`ConnectReject` | `RATE_LIMITED` + `retry_after_s` | 尝试次数过多，已锁定，请 N 分钟后再试 | — |
| A：`ConnectReject` | `NOT_ALLOWED`、`AUTH_METHOD_UNAVAILABLE`、`PROTOCOL_UNSUPPORTED` | 对方不允许这台电脑连接 / 对方没有设置密码（无人值守未开启） / 版本不兼容，请升级（说明哪一方） | — |
| A：`Hangup` | `IN_USE_BY_OTHER` | 对方正在被其他设备操作，请稍后再试 | 重试 |
| A：`Hangup` | `TAKEN_OVER` | 连接空闲，已被其他设备（<ID>）接替 | 不自动重连 |
| A：`Hangup` | `ENDED_BY_LOCAL_USER` | 对方电脑上的人断开了连接 | — |
| 会话层 | `SESSION_TIMEOUT`、连接断开 | 沿用阶段 1 的文案 | — |
| 任意 | 不认识的码 | 未知错误（代码 N）；`debug` 只写日志（协议第 10 节） | — |

`AUTH_METHOD_UNAVAILABLE` 在阶段 2 的含义就是"A 没设置长期密码"（agent 设计 6.2 第 5 步），文案直接这么说，用户才知道该去 A 上做什么。

## 7. 界面

### 7.1 首页

- 顶部：本机设备 ID（`3-4-4` 分组，可复制）和状态点（在线 / 连接中 / 离线 + 原因；agent 未运行时显示提示）。
- 表单：设备 ID、密码、验证码（可折叠）、"仅查看"复选框（沿用阶段 1）、"连接"按钮。
- 设备 ID 输入：
  - 允许空格和 `-`，输入时自动按 `3-4-4` 分组显示；
  - 输够 11 位就做 Luhn 校验，错了立即在框下提示，"连接"按钮不可用；
  - 校验在 TS 里做一份（即时反馈），提交后 Rust 用 `DeviceId::parse` 再做一次（权威）。两边用同一组测试向量。
- 地址簿里有的设备：设备 ID 输入框给出下拉建议（只用 2.6 已有的数据：ID 和上次连接时间），完整的地址簿界面在 2.11。
- 连接过程中显示进度：联系对方 → 验证密码 → 建立连接；可以取消（取消 = 断开当前会话）。

### 7.2 契约（`api.ts` ↔ `commands.rs`）

按会话 ID 组织，为多会话留余地：

```ts
connect(req: { deviceId: string; password: string; totp: string | null; viewOnly: boolean;
               acceptKey: string | null /* 身份变更时用户确认的新公钥，hex */ }): Promise<SessionId>
disconnect(session: SessionId): Promise<void>
agentStatus(): Promise<AgentStatus>                // 本机 ID、信令状态
onAgentStatus(f): UnlistenFn
onProgress(f: (session, stage) => void)            // contacting / authenticating / connecting
onIdentityChanged(f: (session, { old, new }) => void)  // 指纹，供提示页显示
onEnded(f: (session, failure) => void)
setOverlay(session, rects) / focusVideo(session) / setQuality(session, mode)
```

- `SessionId` 在界面里是不透明的字符串（16 字节的 hex），只用来对应事件。
- 事件都带会话 ID；界面阶段 2 只显示一个会话，但不假定只有一个。
- 身份变更后用户选"仍要连接"：界面调 `confirm_identity(session)`，用 6.3 暂存的密码重新连接，不经过界面再传一次密码。

实现时（第 4 步）的调整，作用不变：

- 连接前还没有会话 ID，所以身份变更用一次性的**尝试 ID**（`attempt`）对应：`connect` 失败时 `Failure.identity` 带上 `{ attempt, deviceId, oldFingerprint, newFingerprint }`，界面弹框；"仍要连接"调 `confirmIdentity(attempt)`，"取消"调 `cancelIdentity(attempt)`。新公钥、密码和验证码都留在 Rust 侧（最多 60 秒，过期报 `identity-expired`），界面不传 `acceptKey`。因此没有单独的 `onIdentityChanged` 事件。
- 正在进行的尝试可以 `cancelConnect()`，`connect` 随即以 `cancelled` 失败。
- 另加 `knownDevices()`（地址簿里的设备 ID、上次是否需要验证码，供输入建议）、`regenerateKey()`（决定 8）、`buildInfo()`（是否 `dev-lan` 构建）。
- 指纹格式：公钥 SHA-256 的前 8 字节，大写 hex 每 4 位一组（`rapport_controller::key_fingerprint`）。

## 8. 多会话结构（2.6 多会话结构约束）

### 8.1 视频窗口与渲染

- `video.rs` 的线程局部 `VIDEO: Option<VideoWindow>` 改为 `HashMap<SessionId, VideoWindow>`（仍是主线程的线程局部：窗口只在主线程操作）。所有函数带会话 ID。窗口过程从窗口的 `GWLP_USERDATA` 取会话 ID，不靠全局变量。
- 每个会话一个渲染线程、一个解码器、一个 `ToNet` 发送端。
- 阶段 2 视频窗口仍是 Tauri 主窗口的子窗口；以后多会话时改为每个会话一个顶层窗口，结构不用变。

### 8.2 键盘

- 低级键盘钩子**全进程只有一个**（辅助进程，阶段 1 的做法和原因不变：WebView2 进程里的钩子收不到事件）。
- 主进程侧的 `ROOT`/`VIDEO`/`ACTIVE`/`PRESSED` 改为一个 `KeyboardRouter`：
  ```rust
  struct KeyboardRouter {
      focused: Option<SessionId>,                 // 当前有键盘焦点的会话
      sinks: HashMap<SessionId, mpsc::UnboundedSender<ToNet>>,
      pressed: HashMap<SessionId, HashSet<u32>>,  // 每个会话各自按下的键
  }
  ```
  - 钩子送来的按键交给 `focused` 那个会话，不是"唯一的会话"。
  - 焦点从会话 X 切到 Y（或回到本机）时，对 X 按下的键逐个补发抬起，再切换；避免对方卡键。
  - 会话结束时从路由里删除；如果它有焦点，焦点回到本机，辅助进程收到 `off`。
- 辅助进程自己的 `ROOT`/`VIDEO` 只表示"当前捕获目标"，由主进程的 `on <root> <video>` 设置，本来就只有一份，可以保留。
- 纯逻辑部分（路由、切换时补发抬起）写成平台无关的结构，三平台单元测试。

### 8.3 一条 IPC 连接承载多个会话

第 5 节：`AgentLink` 只有一个，按 `session_id` 分发。agent 每个连接最多 4 个本地会话（IPC 设计 6.2），够阶段 2 以后的多会话起步。

## 9. 与 `dev-lan` 共存

- `dev-lan` 留到 2.19 删除。第 8 节的改造同时覆盖 `dev-lan`：它也是"一个会话"，用同一套视频窗口和键盘路由，局域网测试照常可用，正好回归测试改造后的结构。
- 首页：release 和普通调试构建只有正式流程；带 `dev-lan` feature 的构建在首页多一个"开发模式（局域网）"切换，显示阶段 1 的地址 + 配对码表单。
- `session.rs` 拆成"怎么连上"（`dev-lan` 的配对 / 正式流程的第 6 节）和"连上之后"（`ControllerSession` 驱动、渲染、输入）两部分，后者共用。

## 10. 测试

### 10.1 单元测试（三平台，`rapport-controller` 和 `apps/client` 的纯逻辑）

- 设备 ID：Luhn、分组、空格和 `-`（Rust 和 TS 共用测试向量，放在 `crates/protocol/tests/vectors/device_id.json`）。
- 地址簿：编码往返；超过 1000 条；解不开时报错而不是当成空；只在认证成功后写入公钥。
- 控制端密钥：首次生成、再次读取得到同一把；读取失败不自动覆盖。
- `KeyboardRouter`：按键交给焦点会话；切换焦点时对旧会话补发抬起；会话结束时清理。
- 错误映射：每个 `ErrorCode` 都有原因代码，每个原因代码在 `zh-CN` 和 `en` 里都有文案（沿用 `commands.rs` 现有的测试写法）。
- 密码和验证码类型的 `Debug` 输出 `[REDACTED]`。

### 10.2 端到端测试（三平台，内存通道）

沿用 2.4、2.5 的测试设施：真实信令 + 真实 agent（A）+ 另一个 agent（B）作为本机 agent，C 端用 `rapport-controller` 经 IPC（内存版）连 B：

- 正常：密码正确 → 连通，DTLS 验证通过，收到第一帧画面（合成帧源），地址簿记下 A 的公钥。
- 开启 TOTP：不带验证码 → "需要验证码"；带正确验证码 → 连通；同一个验证码再用 → 失败。
- 密码错误 → 本地判定"密码错误"，A 的失败计数 +1。
- 地址簿里放一把别的公钥 → `IdentityChanged`，KE1 没有发出（A 端没有记失败）；确认后重连成功并替换公钥。
- 恶意 A（测试替身）：`Answer` 指纹与 SDP 不一致、DTLS 证书与密封指纹不一致 → `FINGERPRINT_MISMATCH`；不按顺序发密封消息 → 断开。
- A 上已有操作中的会话 → `IN_USE_BY_OTHER`；空闲的旧会话被新会话接替 → 旧 C 收到 `TAKEN_OVER` 且不自动重连。
- A 离线 → `PEER_OFFLINE`；B 的信令断开 → `SIGNAL_OFFLINE`。
- 同一条 IPC 连接上同时开两个会话，消息不串。

### 10.3 真机测试（写在 PR 里，由负责人执行）

正式的 T2-3（局域网正式流程）在 2.6 完成后就能做；T2-4 及以后要等 2.13 部署。2.6 的 PR 里写：

1. 两台电脑都运行 agent（指向测试信令），A 上用 `dev-setup` 设密码和 TOTP。
2. C 打开控制端：首页显示本机 ID 和"在线"。
3. 输入 A 的 ID（故意输错一位看提示）→ 密码 → 验证码 → 连接：能看能控；记录从点"连接"到出画面的秒数。
4. 断开；输错密码 5 次 → 提示已锁定和剩余时间；锁定期间正确密码也连不上（同 T2-3）。
5. 在 A 上重置设备密钥（按提供的步骤）→ C 再连 → 提示身份已变更（同 T2-7 的前半）。
6. 两台控制端抢控制权（同 T2-12 的 ①②）。
7. 切换中英文看一遍新界面（T2-10 的一部分）。

要收集：两端的 `logs\`、提示截图。

## 11. 实现顺序（每步一个 PR，每步都能运行）

1. **公共部分搬家**：`paths`、`logging`、`acl` 移到 `rapport-keystore` 并按角色参数化；新增 `SecretName::AddressBook`。agent 行为不变（回归测试）。
2. **多会话结构改造**（第 8 节）：视频窗口、渲染、键盘路由改成按会话 ID 管理；`session.rs` 拆分；`dev-lan` 改用新结构。**只改结构，不加功能**，用 `dev-lan` 真机回归（阶段 1 的 T1 局域网测试步骤）。
3. **`rapport-controller`**：`AgentLink`、控制端密钥、地址簿、会话任务（第 5、6 节）、端到端测试（10.2）。**单独会话安全审查**（第 12 节决定 4）。
4. **界面接入**：首页、身份变更提示、错误页、`client.ftl`、数据目录和日志文件；真机测试步骤写在这个 PR 里。

第 1、2 步互不依赖，可以并行；第 3 步依赖第 1 步；第 4 步依赖第 2、3 步。

## 12. 决定（2026-12-10 负责人确认，全部按建议）

| # | 事项 | 建议 | 理由 |
|---|---|---|---|
| 1 | 新建 `crates/controller`（`rapport-controller`），放平台无关的连接流程；AGENTS.md 第 4 节同步 | 采用 | 和 agent 侧对称；三平台可测；agent 的端到端测试可以用真正的 C 端代替手写的测试控制端；Tauri 应用只剩界面和平台层 |
| 2 | agent 的 `paths.rs`、`logging.rs`、`acl.rs` 移到 `rapport-keystore`，按角色参数化 | 采用 | 控制端的数据目录、日志、目录权限规则和 agent 相同（`security.md` 5.3.1）；`keystore` 本来就允许放平台代码，管的也是"本地数据"。不新建 crate |
| 3 | 不改 `proto/`；地址簿的存储格式是本地消息，定义在 `rapport-controller` 里 | 采用 | 2.6 用到的协议消息（`ipc.proto`、`peer.proto`、`ErrorCode`）都已有；地址簿不经过网络，不是协议契约 |
| 4 | **2.6 加入 2.18 的安全审查名单**（第 3 步的 PR） | 采用 | 2.6 实现了 C 端的鉴权部分：公钥固定、密码和验证码的处理与清零、DTLS 指纹核对、对恶意 A 的防御；和 2.4 加入名单的理由相同（agent 设计决定 7） |
| 5 | 密码和验证码在点"连接"前收齐，不在流程中途弹框 | 采用 | A 端 10 秒内要收到 KE1、验证码只能放在第一条密封消息里（6.2） |
| 6 | "需要验证码"由 C 本地推断（KE2 成功后仍被拒），不新增协议字段 | 采用 | 协议有意不告诉 C 具体失败原因（6.7）；C 本来就知道密码对不对，推断不泄露额外信息 |
| 7 | 地址簿存进 `SecretStore`（DPAPI 用户级），2.6 只建存储、不做界面 | 采用 | 公钥固定需要完整性保护；界面属于 2.11 |
| 8 | 控制端密钥读取失败时不自动重新生成，由用户点"重新生成" | 采用 | 换密钥会让以后的受信任关系失效，应让用户知道 |
| 9 | 控制端的数据目录：release 为 `<程序目录>\data\users\<SID>\`，调试构建为 `%LOCALAPPDATA%\Rapport\client\`；WebView2 缓存一并放到 `webview\` | 采用 | `security.md` 5.3.1 已确认的布局；阶段 2 由控制端自己创建目录，阶段 3 改由服务创建 |
| 10 | 新增依赖：无 | — | 用到的库都已在工作区里 |
