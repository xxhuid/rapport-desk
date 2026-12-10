# 阶段 2 任务 2.5 设计：本机 IPC（控制端 ↔ 被控端）

> 状态：**负责人 2026-12-09 确认**（第 9 节的决定全部按建议采用）。
> 依据：`docs/milestones.md` 2.5、2.6（多会话结构约束第 3 条）、2.7；`security.md` 5.1、5.2；协议 2.1；`docs/stage2-agent-design.md` 5.3、5.4、6.4。
> 本文管本机通道本身：管道、鉴别对端、帧格式、消息、权限分级、agent 侧的接入。控制端界面怎么用这些消息是 2.6 的事；无人值守设置的具体流程是 2.7 的事。

## 1. 为什么要有这条通道

每台电脑只有一个 agent 连着信令（协议 2.1："控制端经本机系统服务的信令连接收发消息，不单独登录信令"）。控制端 `rapport-client` 要连别人，就得借 agent 的信令连接收发 `PeerEnvelope`；它还要查询本机状态（设备 ID、在不在线、有没有人在控制本机）。这些都走本机 IPC。

阶段 2 和阶段 3 的差别决定了这条通道能挡住什么：

| | 阶段 2 | 阶段 3 |
|---|---|---|
| agent 以谁的身份运行 | 当前用户 | SYSTEM 服务 |
| 程序目录 | 解压到哪里就是哪里（可能谁都能写） | `Program Files`，只有管理员能写 |
| IPC 挡住了谁 | **其他用户**、网络、匿名、低完整性和 AppContainer 进程 | 再加上：同一用户下不是我们程序的进程（靠目录 ACL + 签名） |

阶段 2 里，同一用户的任何程序本来就能读这个用户的 DPAPI 机密、模拟键鼠，IPC 再严也挡不住它。所以阶段 2 的 IPC 只承诺上表里能做到的那几条，路径校验是纵深防御，到阶段 3 才成为真正的边界。文档里把这一点写明，免得审查时误以为阶段 2 已经防住了本用户的恶意程序。

## 2. 管道

### 2.1 名字

| 情况 | 名字 |
|---|---|
| 阶段 2 默认 | `\\.\pipe\rapport-agent-<当前用户 SID>` |
| 用 `--data-dir` 启动（多 agent 测试） | 上面的名字后面再加 `-<数据目录哈希 16 位十六进制>`，和单实例互斥体的规则一样（agent 设计 8.3） |
| 阶段 3 | `\\.\pipe\rapport-agent`（服务只有一个） |

命名管道的名字是**整台机器共享**的（不像 `Local\` 互斥体分会话）。名字里带 SID，是为了多个用户同时登录、各自运行阶段 2 的 agent 时互不冲突。名字可以被别人抢先占用，所以光靠名字不够，见 2.3。

控制端默认按同样的规则算出名字；开发和测试时可以用 `--agent-pipe <名字>` 或环境变量 `RAPPORT_AGENT_PIPE` 覆盖（只在调试构建和 `dev-*` feature 下有效）。

### 2.2 agent 创建管道

- `FILE_FLAG_FIRST_PIPE_INSTANCE`：名字已被别的进程占用时创建失败。agent 记一条警告日志、托盘提示"本机通道被占用"，**照常提供被控功能**（被控不依赖 IPC），只是本机控制端连不上。
- `PIPE_REJECT_REMOTE_CLIENTS`：拒绝经网络（SMB）来的连接。
- 安全描述符（SDDL）：

  ```
  D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;<当前用户 SID>)
  ```

  `P` 不继承；先拒绝 `NETWORK`（`NU`），再允许 SYSTEM 和当前用户。没有列出的（匿名、其他用户、`ALL APP PACKAGES`）一律拒绝。不加完整性标签，沿用默认的"中完整性、禁止向上写"，低完整性进程（浏览器沙箱等）打不开。
  阶段 3 换成 SYSTEM + 交互式用户（`security.md` 5.2），但**不能**照搬 `GRGW`：命名管道的 `GENERIC_WRITE` 含 `FILE_APPEND_DATA`，也就是 `FILE_CREATE_PIPE_INSTANCE`，交互式用户就能给 SYSTEM 服务的管道再建一个服务端实例，冒充 agent。届时 `IU` 只给 `FILE_GENERIC_READ | FILE_WRITE_DATA`，客户端对 agent 的鉴别也保留（安全审查 L6）。
- 最多 8 个管道实例（`max_instances`），**始终留一个空闲实例在监听**，所以同时最多 7 个连接；第 8 个连上后立即被断开。这样管道对象一直存在，名字不会在"所有实例都关了"的间隙被别人抢先建成自己的管道（`FIRST_PIPE_INSTANCE` 只管第一个实例；安全审查 L1）。控制端正常只有 1 个，余量留给 2.7 的设置窗口和调试工具。
- 用 tokio 自带的 `tokio::net::windows::named_pipe`，不加新依赖；`windows-sys` 增加 `Win32_System_Pipes`、`Win32_System_RemoteDesktop`（`ProcessIdToSessionId`）等 feature。

### 2.3 双方互相鉴别

**agent 鉴别客户端**（每个连接，在读第一条消息之前）：

1. `GetNamedPipeClientProcessId` 取对方进程 ID；
2. 打开进程（`PROCESS_QUERY_LIMITED_INFORMATION`），`QueryFullProcessImageNameW` 取可执行文件路径，必须**等于** agent 程序所在目录下的 `rapport-client.exe`（大小写不敏感、规范化后比较）；
3. 取进程令牌：用户 SID 必须等于 agent 自己的用户（阶段 2）；`ProcessIdToSessionId` 得到它所在的 Windows 会话，用于第 5 节的分级；
4. 任何一步失败 → 立即断开，记日志（进程 ID、路径、原因）。

进程 ID 来自管道，但程序路径、用户和会话是随后按这个 ID 查的。如果对方把管道句柄交给别的进程后立刻退出，这个 ID 在中间可能被另一个进程复用，查到的就不是真正的对方。阶段 2 只有同一用户能打开管道，这样做得不到任何额外权限；阶段 3 起每个交互式用户都能打开，届时用户和会话改为从连接本身取（`ImpersonateNamedPipeClient`、`GetNamedPipeClientSessionId`），并检查进程的创建时间早于连接（安全审查 L2）。程序路径也改为比较**文件身份**（打开两边的文件，比较卷序列号和文件 ID），不再依赖检查时的路径规范化和大小写转换，同时要求客户端令牌的完整性级别不低于"中"（安全审查 L5）。

**客户端鉴别 agent**（防止有人抢先占用管道名，冒充 agent 收下控制端的消息）：

1. `GetNamedPipeServerProcessId` 取对方进程 ID；
2. 可执行文件路径必须等于控制端所在目录下的 `rapport-agent.exe`；
3. 进程的用户必须是自己（阶段 2）或 SYSTEM（阶段 3）；
4. 失败 → 断开，界面显示"本机服务异常"，不重试同一个连接。

阶段 2 经 IPC 传的都是信令本来就能看到的东西（密封消息、认证消息的原始字节），冒充者拿到也没用；但 2.7 会经 IPC 传长期密码，所以这一步从现在就做。

**测试替身**：鉴别逻辑做成 `PeerCheck` 接口。单元测试和端到端测试里换成"接受测试进程自己"，生产代码里只有上面的实现；替换口只在 `cfg(test)` 和 `dev-*` feature 下存在。

## 3. 代码位置

**新 crate `crates/ipc`（`rapport-ipc`）**，agent（服务端）和控制端（客户端）共用：

| 模块 | 内容 | 平台 |
|---|---|---|
| `frame` | 帧的读写、长度上限 | 三平台 |
| `message` | 消息的格式校验（第 4.3 节） | 三平台 |
| `pipe` | 创建管道、ACL、双方鉴别、管道名 | Windows；其他平台返回 `Unsupported`（能编译即可） |
| `client` | `IpcClient`：连接、握手、请求/回复配对、事件流 | 三平台（底下的 `pipe` 在非 Windows 上返回 `Unsupported`） |

agent 侧的接入写在 `crates/agent/src/ipc/`（连接任务、命令分发、权限分级），平台无关，用 `tokio::io::duplex` 在三平台测试。

为什么不放进现有 crate：`protocol` 不能有平台代码；放进 `agent` 的话控制端就得依赖整个 agent；双方各写一份管道和鉴别代码又会重复。这和当初新建 `keystore` 的理由一样，**需要同步更新 AGENTS.md 第 2 节（允许放平台代码的 crate）和第 4 节（目录结构）**（第 9 节决定 1）。

## 4. 帧与消息

### 4.1 帧

```
[ 4 字节小端长度 N ][ N 字节 Protobuf：IpcMessage ]
```

- `N` 上限 **65 792**（64 KiB + 256 字节）：信令消息上限是 64 KiB（`rapport_protocol::MAX_MESSAGE_BYTES`），转发时外面多一层 `IpcMessage` 的字段头，留 256 字节余量。超过 → 断开。
- `N = 0` 或解码失败 → 断开（`security.md` 5.2"格式错误即断开"）。
- 先读完 4 字节长度、确认不超限，再分配缓冲区。读一帧最多等 10 秒（防止只发半帧占着连接）。

### 4.2 `proto/rapport/v1/ipc.proto`（负责人 2026-12-09 确认）

```proto
syntax = "proto3";

package rapport.v1;

import "rapport/v1/common.proto";
import "rapport/v1/peer.proto";
import "rapport/v1/signal.proto";

// Contract for docs/stage2-ipc-design.md. Changes require owner approval (AGENTS.md §9.3).
// Only additive, backward-compatible changes: never renumber, remove or repurpose fields.
// Local only: these messages never leave the computer.

message IpcMessage {
  // Set by the client on requests, echoed on the reply; 0 on events.
  uint64 request_id = 1;
  oneof body {
    // Handshake
    IpcHello hello = 10;                      // C → A, first message
    IpcWelcome welcome = 11;                  // A → C, reply to hello
    // Generic replies
    IpcOk ok = 12;
    Error error = 13;                         // common.proto; args/debug never hold secrets
    // Status
    GetStatus get_status = 20;                // C → A
    AgentStatus status = 21;                  // A → C: reply, and event while watching
    WatchStatus watch_status = 22;            // C → A
    // Outgoing sessions: this computer is the controller (C)
    OpenLocalSession open_local_session = 30; // C → A
    LocalSessionOpened local_session_opened = 31; // A → C
    CloseLocalSession close_local_session = 32;   // C → A
    PeerEnvelope peer_out = 33;               // C → A → signaling
    PeerEnvelope peer_in = 34;                // signaling → A → C
    TurnCredentials turn_credentials = 35;    // signaling → A → C
    // Incoming sessions: this computer is controlled (A)
    EndSession end_session = 40;              // C → A, same as the tray's "Disconnect"
  }
}

message IpcHello {
  uint32 ipc_version = 1;                     // 1
  VersionInfo client = 2;
}

message IpcWelcome {
  uint32 ipc_version = 1;
  VersionInfo agent = 2;
  IpcTier tier = 3;                           // highest tier this connection may use
}

enum IpcTier {
  IPC_TIER_UNSPECIFIED = 0;
  IPC_TIER_NORMAL = 1;
  IPC_TIER_LOCAL_CONFIRM = 2;                 // client in the agent's own Windows session
  IPC_TIER_ADMIN = 3;                         // stage 3: elevated client
}

message IpcOk {}

message GetStatus {}
message WatchStatus { bool on = 1; }

enum SignalState {
  SIGNAL_STATE_UNSPECIFIED = 0;
  SIGNAL_STATE_CONNECTING = 1;   // 带 STATE 前缀：proto 的枚举值在包内共享命名空间，
  SIGNAL_STATE_ONLINE = 2;       // 不加会和 ErrorCode.SIGNAL_OFFLINE 冲突（实现时发现）
  SIGNAL_STATE_OFFLINE = 3;
}

message AgentStatus {
  SignalState signal = 1;
  string device_id = 2;                       // empty until registered
  ErrorCode offline_reason = 3;               // DEVICE_REVOKED, UPGRADE_REQUIRED, INVITE_REQUIRED, INVITE_INVALID; else unset
  repeated IncomingSessionInfo sessions = 4;  // who is controlling this computer now
}

message IncomingSessionInfo {
  bytes session_id = 1;                       // 16 bytes
  string controller_device_id = 2;
  uint64 started_at_s = 3;
  bool has_input = 4;                         // holds the input right (protocol 6.9)
}

message OpenLocalSession { string target_device_id = 1; }
message LocalSessionOpened { bytes session_id = 1; }   // 16 random bytes chosen by A
message CloseLocalSession { bytes session_id = 1; }
message EndSession { bytes session_id = 1; }
```

`common.proto` 的 `ErrorCode` 增加一个值（只增，向后兼容）：

```proto
  SIGNAL_OFFLINE = 70;            // 本机与信令的连接断开，消息没有发出（IPC）
```

**说明**

- 请求一律带非零 `request_id`，agent 的回复（`IpcOk`、`Error` 或具体的回复消息）带同一个值；事件的 `request_id` 为 0。客户端据此把回复配给请求，多个请求可以同时在途。
- 错误复用 `common.proto` 的 `Error`：控制端按 `ErrorCode` 显示本地化文案，IPC 本身不传给人看的文字（AGENTS.md 第 5 节 i18n）。
- `session_id` 由 agent 生成：控制端无法指定会话 ID，也就无法去撞一个已有会话（包括别人正在控制本机的那个）。控制端拿到 ID 后自己构造 `ConnectRequest`（协议 6.2，`session_id` 本来就是 C 端随机生成的 16 字节，换成由本机 agent 生成，对对端没有区别）。
- 没有心跳：管道断开操作系统会立即告诉双方。

### 4.3 agent 对每条消息的校验

格式问题（断开连接）：
- 帧长度、Protobuf 解码（4.1）；
- 握手之前收到 `hello` 以外的消息；`hello` 之后又收到 `hello`；
- 字段长度：`session_id` 必须 16 字节，设备 ID 按 `DeviceId::parse` 校验。

不合规但格式正确（回 `Error`，连接保留）：
- `body` 为空（较新客户端发来的、本版本不认识的消息）→ `UNEXPECTED_MESSAGE`；
- 消息方向反了（客户端发来 `status`、`peer_in` 之类只由 agent 发的消息）→ `UNEXPECTED_MESSAGE`；
- 权限不够（第 5 节）→ `PERMISSION_DENIED`。

`peer_out` 的额外检查（agent 是控制端信令消息的唯一出口，这里挡住控制端发不该发的东西）：
- `session_id` 必须是**这个连接**打开的本地会话，否则 `SESSION_UNKNOWN`；
- `to_device_id` 必须等于打开会话时的目标；`from_device_id`、`peer_context` 由 agent 清空（信令本来也会覆盖或丢弃）；
- 消息体只能是 C → A 方向的种类：`connect_request`、`opaque_ke1`、`opaque_ke3`、`spake2_msg`、`spake2_confirm`、`device_auth1`、`device_auth3`、`sealed`、`hangup`；其他（如 `session_established`、`connect_accept`）→ `UNEXPECTED_MESSAGE`；
- 包成 `SignalMessage` 后不超过 64 KiB；
- 每个本地会话的**第一条**必须是 `connect_request`，而且只能有一条：agent 先解码，`target_device_id` 必须等于打开会话时的目标，`controller_pk` 必须是 32 字节；否则 `MALFORMED_MESSAGE` 或 `UNEXPECTED_MESSAGE`。信令服务器遇到格式不对的 `connect_request` 会以致命错误断开**整台设备**的连接，所以不能原样转发（安全审查 M1）；
- 信令不在线 → `SIGNAL_OFFLINE`，**不排队**（agent 设计 5.3：会话自己决定等还是放弃，信令恢复后不会发出过期消息）；
- 限速分两层，超出都回 `RATE_LIMITED`：
  - **全机**：所有连接的 `peer_out` 合计每秒 8 条、突发 20 条。信令服务器对每条设备连接的上限是每秒 20 条、突发 50 条，超出就**断开整条连接**；本机的合计额度远低于它，给心跳和别人控制本机的会话留出余量（安全审查 M1）。
  - **每个连接**：要交给主循环处理的请求（`peer_out`、打开和关闭本地会话、断开被控会话）合计每秒 20 条、突发 40 条，状态查询不算。每条请求都要占主循环一圈，一个连接不能靠刷请求拖慢主循环（安全审查 L3）。
  - 理由：信令按设备限流，本机一个失控的客户端不能把整台设备的信令配额用光，连累被控功能。

## 5. 权限分级

`security.md` 5.2 的三级，在阶段 2 的落地：

| 级别 | 命令 | 阶段 2 的条件 | 阶段 3 的条件 |
|---|---|---|---|
| 普通 | `get_status`、`watch_status`、`open_local_session`、`close_local_session`、`peer_out` | 通过 2.3 的鉴别 | 同左，用户为任意交互式用户 |
| 本机确认 | `end_session`；将来的"接受/拒绝连接请求" | 另需客户端与 agent 在**同一个 Windows 会话**（排除同一用户经远程桌面开的另一个会话） | 客户端在当前**被显示**的会话（控制台会话） |
| 管理 | 2.7 的无人值守设置 | 2.7 设计时定（见第 9 节决定 3） | UAC 提权后的 `rapport-client.exe` |

级别在连接鉴别时算好，经 `IpcWelcome.tier` 告诉客户端（界面据此决定显不显示"断开"按钮），之后每条命令都按它检查。

## 6. agent 侧的接入

### 6.1 结构

```
IPC 监听任务（Windows：管道；测试：内存）
 └─ 每个连接一个任务：鉴别 → 握手 → 收发循环
      ├─ 读：校验（4.3）→ 分发
      │    ├─ 状态：读 agent 现有的状态 watch（托盘用的那份）
      │    ├─ 本地会话：Router::add_local / remove_local（LocalId = 连接编号）
      │    ├─ peer_out：经 SignalHandle 发出
      │    └─ end_session：交给会话管理器，和托盘"断开"走同一个函数
      └─ 写：一个有界队列（256 条），满了就断开这个连接
```

- 路由（agent 设计 5.4）里 `Route::Local(id, env)` 和 `Owner::Local(id)` 现在只记 debug 日志然后丢弃，改为送进对应连接的写队列；`router.rs` 里 `add_local` 等函数上的 `#[allow(dead_code)]` 去掉。
- 写队列满（客户端卡住不读）→ 断开这个连接，而不是让信令路由阻塞，被控会话不受影响。
- 状态事件按"最新一份"合并：客户端读得慢只会少看到中间状态，不会堆积。

### 6.2 限额

| 项目 | 上限 | 超出时 |
|---|---|---|
| 同时连接 | 7（8 个实例，留 1 个空闲） | 连上后立即断开 |
| 每个连接打开的本地会话 | 4 | `RATE_LIMITED` |
| 全机本地会话 | 16 | `RATE_LIMITED` |
| 握手 | 连接后 5 秒内收到 `hello` | 断开 |
| `peer_out`（全机合计） | 每秒 8 条，突发 20 条 | `RATE_LIMITED` |
| 交给主循环的请求（每个连接） | 每秒 20 条，突发 40 条 | `RATE_LIMITED` |

阶段 2 界面一次只连一台（2.6），这些上限远高于正常用量，只防失控。2.6 的多会话结构约束第 3 条"一条信令连接（经 IPC）承载多个会话，按 `session_id` 分发"由这里满足：一个连接可以开多个本地会话。

### 6.3 连接断开

- 这个连接打开的本地会话全部从路由里删掉（`remove_local_owner`），之后对方发来的消息按"不属于任何会话"丢弃。
- 因为跟不上被断开的连接，它已经排队、还没处理的请求一律丢弃，不再执行（安全审查 L4）。
- agent **不**代发 `Hangup`：如果 WebRTC 已经建好，画面和输入走的是控制端进程自己的连接，进程退出时 DTLS 一起断开，对端立刻知道；如果还在认证中，对端会按自己的超时结束。
- 被控会话（别人控制本机）不受任何 IPC 连接断开的影响。

### 6.4 日志

只记元数据：连接的进程 ID 和可执行文件路径、鉴别结果、命令种类、`ErrorCode`、会话 ID。**不记**消息内容（`PeerEnvelope` 里有认证消息和密封消息）。

## 7. 测试

### 7.1 单元测试（三平台）

- 帧：正常往返；长度 0；长度刚好等于上限、超过上限 1 字节；半帧后断开；半帧后超时。
- 解码失败、握手前发非 `hello`、重复 `hello` → 断开。
- 未知命令（`body` 为空）、方向反了 → `UNEXPECTED_MESSAGE`，连接保留。
- `peer_out`：别的连接的会话、未打开的会话、错误的 `to_device_id`、A → C 方向的消息体、超长、信令离线、超过速率 → 各自的错误码；`from_device_id` 和 `peer_context` 被清空。
- 会话 ID 由 agent 生成，不与已有的被控会话、本地会话重复；超过每连接 / 全机上限。
- 权限：普通级的连接发 `end_session` → `PERMISSION_DENIED`。
- 写队列满 → 断开该连接，路由和其他连接不受影响。
- 连接断开后它的本地会话从路由里消失。
- 管道名：SID、数据目录哈希的组合（纯函数）。

### 7.2 端到端测试（三平台，内存通道）

真实信令服务 + 两个 agent（沿用 2.4 的测试设施）：B 的本机控制端经 IPC 打开会话、发出 `ConnectRequest`，A 回 `ConnectAccept`，用 `rapport_session::establish` 的 C 端状态机走完 OPAQUE 认证，收到 A 的第一条密封消息。这就是 2.6 要走的路径，WebRTC 部分留给 2.6。

### 7.3 Windows 管道测试（Windows CI）

- 创建管道、客户端连接、双方鉴别（测试替身接受测试进程自己）；
- 名字已被占用时 agent 创建失败并报告；客户端连上冒充者时鉴别失败。

### 7.4 真机测试（写在 PR 里，由负责人执行）

控制端界面在 2.6 才接入 IPC，第 2 步用 `dev-setup` 构建里的两个命令代替控制端（只在调试构建里有，release 不带）：`rapport-agent dev-setup ipc-status` 像控制端一样连接并打印状态；`ipc-squat` 占住管道名，充当冒充者。`dev-setup` 构建的 agent 除了 `rapport-client.exe`，也接受同目录下的 `rapport-agent.exe` 作为客户端。

1. 正常：agent 运行时执行 `ipc-status` → 显示 `IPC_TIER_LOCAL_CONFIRM`、信令状态和设备 ID；agent 日志有"client #1 connected"。
2. 换一个用户：`runas /user:<另一个本地用户> "rapport-agent.exe dev-setup ipc-status --pipe <第 1 步显示的管道名> --no-check"` → 连不上（拒绝访问），agent 日志里没有这个连接。
3. 把 `rapport-agent.exe` 复制到别的目录，执行 `ipc-status --no-check` → agent 拒绝（日志 "connection refused … not …"），命令报连接已关闭。
4. 另一台电脑访问 `\\<这台电脑>\pipe\<管道名>` → 拒绝。
5. 退出 agent；把 `rapport-agent.exe` 复制到别的目录，用这份副本执行 `ipc-squat`；再启动正常的 agent → 托盘提示"本机通道被占用"，被控功能照常；正常目录下执行 `ipc-status` → 拒绝冒充者（"unexpected program on the other end"）。

要收集：agent 日志目录、控制端日志。

## 8. 实现顺序（每步一个 PR）

1. **`proto/rapport/v1/ipc.proto` + `SIGNAL_OFFLINE` + `crates/ipc`**（帧、校验、Windows 管道、双方鉴别、`IpcClient`），单元测试和 Windows 管道测试；AGENTS.md 第 2、4 节同步更新。
2. **agent 接入**（`crates/agent/src/ipc/`、路由改动、限额、日志），端到端测试；真机测试步骤写在这个 PR 里。**单独会话安全审查**（2.18 名单里本来就有 2.5）。

控制端界面在 2.6 才用 `IpcClient`；第 2 步之后可以先用一个 `dev-*` 小工具手动查状态，验证通道可用。

## 9. 决定（负责人 2026-12-09 确认，全部按建议）

| # | 事项 | 建议 | 理由 |
|---|---|---|---|
| 1 | 新建 `crates/ipc`（`rapport-ipc`），允许放 Windows 管道代码；AGENTS.md 第 2、4 节同步 | 采用 | agent 和控制端共用帧、校验、鉴别；理由同当初的 `keystore` |
| 2 | 新增 `proto/rapport/v1/ipc.proto`（4.2 草案）和 `ErrorCode.SIGNAL_OFFLINE = 70` | 采用 | 里程碑 2.5 要求；只增不改 |
| 3 | 里程碑 2.5 列出的"无人值守设置命令"和"接受/拒绝连接"**不在这次的 proto 里**：设置命令随 2.7 的设计一起定（那时再确认一次 proto），接受/拒绝等有了"需要本机确认"模式再加 | 采用 | 2.7 还没设计，现在定消息只能猜；阶段 2 只有无人值守，没有"接受/拒绝"的场景。现在定了、以后改不了（proto 只增不删），猜错的代价更大。2.5 先把分级机制做好，2.7 只需加消息 |
| 4 | 会话 ID 改由本机 agent 生成，控制端不能自己指定 | 采用 | 控制端无法撞已有会话；对对端没有区别 |
| 5 | 阶段 2 管道名带用户 SID；客户端也鉴别 agent（防抢占管道名） | 采用 | 管道名全机共享；2.7 起会经 IPC 传长期密码 |
| 6 | 新增依赖：无（用 tokio 自带的命名管道）；`windows-sys` 增加管道、远程桌面会话相关 feature | 采用 | 不引入新 crate |
| 7 | 阶段 2 不把 IPC 当作挡住"同一用户下恶意程序"的边界（第 1 节） | 已知悉 | 阶段 2 agent 以当前用户运行，做不到；阶段 3 改为 SYSTEM 服务 + 安装目录 ACL + 签名后才成立 |

已同步：`docs/protocol.md` 错误码表新增"本机"一类（70 `SIGNAL_OFFLINE`）；`docs/milestones.md` 2.5、2.7 按第 3 条修改；AGENTS.md 第 2、4 节加入 `ipc`（第 1 条）。`proto/` 的改动在实现第 1 步的 PR 里加入。
