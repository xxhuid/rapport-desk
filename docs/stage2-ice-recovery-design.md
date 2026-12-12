# 阶段 2 任务 2.14 + 2.15 设计：ICE、选路与断线恢复

> 状态：**已确认**（负责人 2026-12-12，第 11 节全部按建议）。
> 上游：`docs/milestones.md` 2.14、2.15；`docs/protocol.md` 6.5、6.6、6.9、8.2、第 9 节；ADR 0001（WebRTC 库）、ADR 0003（选路与部署，第 2、3、7 条）；`docs/stage2-client-design.md`（下称"控制端设计"）；`docs/stage2-agent-design.md`（下称"agent 设计"）。
> 两项合写一份：ICE 重启、改走 TCP 中继、断线恢复都在同一条链路上，分开写会互相引用。本文管"候选从哪里来、走哪条路、断了怎么接回来"；拥塞控制是 2.17，恢复令牌（等级 3）是阶段 3。

## 1. 现状（2026-12-12 查代码）

| # | 现状 | 影响 |
|---|---|---|
| 1 | ICE 服务器**只**来自信令下发的 `TurnCredentials.servers`；`deploy/signal/signal.toml` 里 `[[turn.servers]]` 还是空的 | 两端没有 STUN，拿不到公网地址（srflx），**跨网络打不了洞**，只能同一局域网连接。临时办法：先部署一个只做 STUN 的 coturn，把 `stun:` 地址写进 `[[turn.servers]]`（信令不检查 URL 前缀，库会照常使用） |
| 2 | **webrtc-rs 0.21.2 只支持经 UDP 连 TURN**：`turn_relayer.rs` 遇到 `turns:` 或 `?transport=tcp` 的地址直接跳过（只写一条 warn 日志） | ADR 0003 第 3 条"UDP 被整段掐断时由 TCP / TLS 443 中继接上"按现在的库**做不到**，见第 3.2 节 |
| 3 | Trickle ICE 已经有了：C 在 KE2 之前缓存本地候选（上限 `MAX_PENDING_CANDIDATES`），密钥就绪后密封发送；A 认证完成后才建连接，候选直接密封发送；`IceEndOfCandidates` 双方都发 | 2.14 第一条的"缓存后密封发送"基本完成，只需补测试 |
| 4 | 断线处理：A 在心跳超时（3 秒，`AgentAction::SessionLost`）或 ICE `Failed`/`Closed` 时**直接结束会话**；C（`apps/client/src-tauri/src/session.rs`）收到 ICE `Disconnected` 就**立刻**结束 | 网络一抖就断，2.15 要把这里换成恢复流程 |
| 5 | 已有可用的零件：`Peer::ice_restart_offer()`（C 侧）；`SealedPayload.ice_restart`（proto 已有）；信令的 `TurnRefresh`（每会话每分钟 2 次，已实现并有测试）；库有 `set_configuration`（重启前换 TURN 凭证）和 `get_stats`（取当前候选对） | A 侧还没处理 `ice_restart`；`PathReport` 没实现 |
| 6 | 信令对已认证的会话：任一方离线 **10 分钟**才删除（`OFFLINE_LIMIT`），最长 24 小时（`MAX_SESSION_AGE`） | 一方换网络、信令重连后，同一个 `session_id` 仍能转发密封消息，**ICE 重启不需要重新认证** |

## 2. 目标与范围

做完 2.14 + 2.15 后：

1. 两台不同网络的电脑能打洞直连；打洞失败自动走中继（UDP、TCP、TLS 443 三种）。
2. 界面显示当前路径："直连 · IPv6""直连 · IPv4""局域网""中继 · 美国 · UDP / TCP / TLS"。
3. 会话中途断开（网络切换、拔网线不超过 30 秒、大陆出境 UDP 被整段切断）时自动接回来，**目标 10 秒内恢复画面**；30 秒内接不回来才结束并提示。
4. `PathReport` 每 5 秒一次，写日志，供以后统计和阶段 4 选路。

不做：`PATH_BEST_MEASURED`（并行建立、按实测择优，阶段 4）；会话中从 TCP 中继主动切回 UDP（ADR 0003，下次连接重新选路）；恢复令牌和被控端重启后重连（等级 3、4，阶段 3）；拥塞控制在 TCP 中继下的调优（2.17，本任务只保证能用）。

## 3. 候选与中继

### 3.1 ICE 服务器从哪里来

不变：由信令按会话下发 `TurnCredentials{username, password, expires_at_s, servers[]}`（协议 6.5），每个 `server` 带地域和若干 URL。阶段 2 的部署（ADR 0003 第 7 条）是**一台 coturn，放优化线路 VPS**，URL 为：

```
stun:<turn 域名>:3478
turn:<turn 域名>:3478?transport=udp
turn:<turn 域名>:3478?transport=tcp
turns:<turn 域名>:443?transport=tcp
```

`stun:` 那条不需要凭证，单独列出来是为了在 coturn 中继暂时不可用时仍能打洞。

### 3.2 库不支持 TCP / TLS 中继：怎么补

| 方案 | 做法 | 优点 | 缺点 |
|---|---|---|---|
| **A. 本机 TURN 桥（建议）** | `transport` 里加一个小组件：对每个 `turn:...?transport=tcp` 和 `turns:` 地址，在本机回环地址开一个 UDP 端口，交给 webrtc-rs 的是 `turn:127.0.0.1:<端口>?transport=udp`；桥把收到的每个 UDP 包原样写进到 coturn 的 TCP（或 TLS）连接，反方向按长度拆帧再发回 UDP | 不改 webrtc-rs，升级库不受影响；只有几百行，可以完整测试；TURN 的认证（`MESSAGE-INTEGRITY`）和内容一字不改，coturn 看到的是标准的 TURN over TCP/TLS | 多一跳本机回环（可忽略）；要自己写 TCP 拆帧和 TLS（用 `rustls`，项目里已有） |
| B. 改 webrtc-rs | 在它的 `turn_relayer` 里加 TCP/TLS，fork 或给上游提 PR | 结构最"正" | 要长期维护 fork，或等上游合并；改动在库里，测试和审查都更难 |
| C. 换 WebRTC 库 | 例如 libwebrtc 绑定 | 功能全 | 推翻 ADR 0001，工作量最大 |

**建议 A**。TURN 协议走 TCP 时只多一件事：每条消息前已经有长度（STUN 消息头带长度，ChannelData 头带长度，TCP 上补齐到 4 字节），所以桥不需要理解 TURN，只按长度拆帧（RFC 5766 第 11.5 节）。以后上游支持了 TCP/TLS，删掉桥、把原 URL 直接交给库即可，接口不变。

### 3.3 TURN 桥的规则

- **只监听 `127.0.0.1`**，每个 TCP/TLS 地址一个 UDP 端口，只接受本机回环地址发来的包。
- **库要有一个回环端口**：webrtc-rs 的 TURN 客户端和主机候选共用连接自己的 UDP 端口；配置成 `0.0.0.0:0` 时，库给每块网卡各开一个端口，**唯独不开回环**，而网卡上的端口发不到 `127.0.0.1`（Windows 直接报错，其他系统源地址不是回环、会被桥丢掉）。所以只要有桥，`Peer` 就额外给库一个 `127.0.0.1:0`；这个端口的主机候选对对方没用，不发出去（安全审查高危 1，2026-12-12）。
- **每个本机来源一条到 coturn 的连接**（一个分配对应一条连接是 TURN over TCP 的规定，RFC 6062 §2），一个桥最多 4 个来源，再多的忽略。来源之间互不相通：本机别的程序发来的包走它自己的连接，碰不到我们的分配，也收不到我们的回包。
- 连接断开后，同一来源的下一个包触发重新连接，**每 5 秒最多一次，每个来源一生最多 10 条连接**；分配随旧连接失效，由库的 TURN 客户端或 ICE 重启（第 5 节）重新分配。写入超过 5 秒没完成（服务器不读）就关掉这条连接。连接任务归桥所有，桥随 `Peer` 销毁时一起结束。
- **只连公网能用的地址**：TURN 地址来自信令服务器（不可信），先解析域名，拒绝回环、未指定、组播、广播、链路本地（含 `169.254.169.254` 这类云主机元数据地址）地址，防止被拿来连本机或链路本地的服务。局域网地址允许（coturn 可能就在局域网里）。每个 `Peer` 最多 8 个桥。
- **TLS**：校验证书和域名，用系统根证书（`rustls-platform-verifier`，与 agent 的信令客户端相同）；SNI 用 URL 里的域名。校验失败就不建立这条中继，不降级为不校验。
- 帧长度上限 65 535 + 4 字节；拆帧出错（长度不合法）就关掉这条连接。连接建立期间收到的 UDP 包最多缓存 32 个，多的丢弃。
- 日志：只记 coturn 的域名、端口、连接建立和断开、错误；**不记**凭证和包内容。
- 桥随 `Peer` 创建和销毁，不跨会话共享。

### 3.4 收集哪些候选

- host（IPv4、IPv6）、srflx（来自 STUN）、relay UDP、relay TCP（经桥）、relay TLS（经桥）。**三种中继始终都收集**（ADR 0003 第 2 条）：大陆约 9% 的时段一开始 UDP 就不通，这时只有 TLS 中继能连上。
- 收到 `TurnCredentials` 后开始收集；没有收到（信令没配 TURN）就只收集 host 和 srflx，并写一条 warn 日志（现状如此，保留）。
- 候选在密钥就绪前缓存、就绪后密封发送（现状，补测试）。**候选里有双方的 IP，只在密封消息里传，日志里只在 debug 级别出现**。

### 3.5 部署要配合的地方（写进 `deploy/README.md`，随 2.13 其余部分做）

- coturn 的 `denied-peer-ip` 不能拦住 coturn 自己的公网 IP：欧洲和大陆的分配可能在同一台 coturn 上，它要在自己的两个分配之间转发。
- 优化线路 VPS 的 443 已经被入口 Caddy 占用。TURN 的 TLS 443 有两种做法，部署时选：前面加一个按 SNI 分流的四层代理（nginx `stream`），`turn.` 开头的域名转给 coturn，其余转给 Caddy；或者先用 TLS 5349，被干扰再改 443。
- 欧洲到优化线路 VPS 的 TCP / TLS 一直没测过（UDP 已知被掐）。如果它也不通，欧洲一侧就没有可用的中继，只能直连；这是阶段 4 的问题（ADR 0003 第 4 条），本任务的真机测试会顺带记录（第 9.2 节 R-6）。

## 4. 选路与路径显示

### 4.1 策略

阶段 2 只用 `PATH_DIRECT_FIRST`：ICE 按候选类型自己选，直连（host、srflx）优先于中继。`SessionHello.path_policy` 照常填 `PATH_DIRECT_FIRST`，A 收到其他值时也按它处理并写 debug 日志。

三种中继在库看来都是"UDP 中继"（桥把 TCP/TLS 包装成了 UDP），优先级相同，UDP 可用时也可能选中 TLS 中继。阶段 2 先接受，真机测试记录实际选中的类型；如果经常在 UDP 可用时选中 TCP/TLS，再加调整（例如 TCP/TLS 候选晚 1 秒才交给库）。见第 11 节决定 2。

### 4.2 判断当前路径

在 ICE 进入 `Connected` 和每次 `PathReport` 前，用 `get_stats` 取**当前选中的候选对**，按下表判断：

| 条件（按顺序） | `PathType` |
|---|---|
| 本地候选是经桥的中继，桥是 TLS | `PATH_RELAY_TLS` |
| 本地候选是经桥的中继，桥是 TCP | `PATH_RELAY_TCP` |
| 任一端是中继候选 | `PATH_RELAY_UDP` |
| 双方都是 host 候选，且都是私有地址 | `PATH_LAN` |
| 地址是 IPv6 | `PATH_DIRECT_V6` |
| 其他 | `PATH_DIRECT_V4` |

对方是中继、我方是直连时，我方只知道"对方在中继上"，显示为"中继 · UDP"（对方会在它的 `PathReport` 里报真实类型，界面以**双方中更慢的那一种**为准）。中继的地域取 `TurnServer.region`（按中继地址对应到哪个 TURN 服务器）。

### 4.3 `PathReport`

- 双方每 5 秒在 `control` 通道发一次 `PathReport{path, relay_region, rtt_ms, loss_permille, bitrate_kbps}`（proto 已有）：
  - `rtt_ms`：会话心跳 `Ping/Pong` 的最近值（已有）；
  - `loss_permille`：C 用接收端统计（RTCP），A 用收到的接收端报告；
  - `bitrate_kbps`：A 用当前发送码率估计，C 用实际收到的码率。
- 收到的 `PathReport` 先校验（`path` 必须是已知值、`relay_region` 不超过 16 个字符且只含小写字母和数字），不合法就丢弃，不断开。
- 双方都把**每次路径变化**写一条 info 日志（不含 IP），每分钟写一条汇总（路径、平均 RTT、丢包、码率），用于统计和阶段 4。

### 4.4 界面

- C 的视频窗口状态栏显示路径，文案走 Fluent：`path-lan`、`path-direct-v6`、`path-direct-v4`、`path-relay`（参数：地域、`udp` / `tcp` / `tls`）。地域代码到名称（`usw` → "美国西部"）也是 Fluent 消息，未知代码直接显示代码本身。
- 统计浮层（已有）加上路径、RTT、丢包。
- A 不显示路径。

## 5. 断线恢复（等级 2）

### 5.1 什么时候开始恢复

- **触发条件只有一个**：会话心跳 3 秒没收到任何 `control` 消息（现有的 `SessionLost`）。ICE 的 `Disconnected` 只写 debug 日志，不单独触发（它常常几百毫秒后自己恢复）。ICE `Failed` 立即触发，不等 3 秒。
- 双方各自独立发现，**由 C 发起 ICE 重启**（协议 9.1）。A 只进入"恢复中"并等待。

### 5.2 C 的流程

```
活动 ──心跳超时 / ICE Failed──→ 恢复中 ──ICE Connected 且收到 control 消息──→ 活动
                                   │
                                   └──30 秒内没恢复──→ 结束（提示"连接已中断"）
```

进入"恢复中"：

1. 界面：视频保留最后一帧，盖一层"正在重新连接…"和已等待的秒数；停止发送键鼠（按键状态在本地清空，恢复后不会补发）。
2. 本机信令（经本机 agent）断开时，先等它重连（第 1 节第 6 条，会话在信令上保留 10 分钟）；这段时间计入 30 秒。
3. **TURN 凭证**：`expires_at_s` 距现在不到 60 秒时，先发 `TurnRefresh`，最多等 2 秒；拿到新凭证就用 `set_configuration` 换上，拿不到就用旧的（已建立的中继不受凭证过期影响，新分配会失败，靠直连或 STUN）。
4. 调 `Peer::ice_restart_offer()`，把新的 offer 和**不变的** DTLS 指纹密封成 `SealedPayload.ice_restart` 发给 A；新候选照常经密封消息交换。
5. 一次尝试 **8 秒**没进 `Connected` 就再发一次（重新从第 3 步开始），30 秒内最多 3 次。
6. 恢复后：向 A 请求关键帧（`request_keyframe`），撤掉遮罩，重新判断并显示路径（第 4.2 节），写一条 info 日志（中断时长、恢复后的路径、尝试次数）。
7. 30 秒内没恢复：发 `Hangup{SESSION_TIMEOUT}`（经信令，对方收不到也无妨），结束会话，提示"连接已中断，请重新连接"。阶段 3 有恢复令牌后，这里改为转等级 3。
8. 收到信令报告对方离线（`Error{PEER_OFFLINE}`）：不立即放弃，继续等到 30 秒；对方在这期间重新上线（例如它换了网络）就继续重启。

### 5.3 A 的流程

进入"恢复中"：

1. 立即 `ReleaseAll`（已有），**停止编码和推流**，保留会话状态（显示器选择、画质、权限）。
2. "正在被远程控制"浮窗继续显示，加一行"连接中断，正在等待重新连接"；"断开"按钮照常可用（安全红线第 5 条）。
3. 收到 `ice_restart`：
   - 只接受这个会话自己的密封消息（解密失败照现有规则断开）；
   - 其中的 DTLS 指纹必须与**会话开始时**的一致（常量时间比较），不一致 → `FINGERPRINT_MISMATCH`，结束会话并写审计日志（`session_ended`，原因 `fingerprint_mismatch`）；
   - 每个会话每分钟最多接受 6 次，超过的丢弃并写 warn 日志；
   - 用新 offer 生成 answer，密封发回，交换候选。
4. ICE 重新连上、收到 C 的 `control` 消息后回到"活动"：强制下一帧为关键帧，恢复推流，浮窗恢复原样。
5. **30 秒**（从 A 自己发现中断算起）没恢复：结束会话，审计日志记 `session_ended{reason: lost}`（已有）。
6. 不是"恢复中"时收到 `ice_restart`（例如 C 先发现了中断）：A 同样接受，并直接进入"恢复中"的第 1 步，再按第 3 步处理。

### 5.4 控制权

不改规则，按协议 6.9：恢复中的会话发不来输入，算**空闲**；恢复期间另一台控制端连进来，可以按"空闲接替"替换它（旧会话收到 `TAKEN_OVER`，不自动重连）。同一台控制端在恢复中又重新发起连接（例如用户点了"重新连接"），按现有的"同一控制端替换自己"处理。

### 5.5 10 秒目标的时间拆分（大陆 UDP 被整段切断时）

| 步骤 | 预计 |
|---|---|
| 发现中断（心跳超时） | 3 秒 |
| C → 信令 → A 的重启 offer、A 的 answer（经信令，往返约 2 次跨境） | 约 0.5–1 秒 |
| 收集 TLS 中继候选：TLS 握手 + TURN 分配（大陆 → 优化线路约 145 ms 往返，3–4 次往返） | 约 0.6–1 秒 |
| 连通性检查与 DTLS（会话已建立，DTLS 沿用） | 约 0.5–1 秒 |
| 关键帧编码与首帧显示 | 约 0.3 秒 |
| **合计** | **约 5–7 秒** |

协议要求评估"能否让 TCP 中继候选对保持存活、直接切换而不必完整重启"：webrtc-rs 只保持选中的候选对，不维护备用候选对，要做就得改库，**不做**。替代的优化放在实现时按实测决定：例如桥提前建好一条到 coturn 的 TLS 连接备用，省掉重启时的 TLS 握手。

### 5.6 信令侧

不改代码：会话保留规则（第 1 节第 6 条）和 `TurnRefresh`（每会话每分钟 2 次）已经够用。`ice_restart` 和候选都是密封消息，信令照常转发，看不到内容。

## 6. 代码改动

| 位置 | 改动 |
|---|---|
| `crates/transport` | 新增 `turn_bridge`（第 3.3 节）；`Peer::new` 把 TCP/TLS 的 TURN 地址换成本机桥地址；新增 `Peer::path()`（第 4.2 节，返回 `PathType`、本端的中继方式和地域、ICE 往返时间）、`Peer::link_stats()`（字节数、C 收到和丢失的视频包、A 收到的丢包率）；`IceServer` 加 `region`。**第 1 步已实现**（2026-12-12，安全审查后修复见 3.3 节）。复审（2026-12-12）留下、不阻塞合并的事项：本机别的程序可能抢先占满桥的 4 个来源名额，只会让这次会话用不了 TCP/TLS 中继（低危 A，可在名额用尽或空闲后回收）；"服务器不读时 5 秒断开""销毁桥时关闭卡住的连接"还没有专门测试；UDP 的 `turn:`、`stun:` 地址仍原样交给库，以后可套用同样的地址过滤。第 3 步注意：桥依赖 ICE 重启时继续用原来的本机端口，库的 `discard_local_candidates_during_ice_restart` 必须保持关闭。`Peer::set_ice_servers()`（包一层 `set_configuration`）和 A 侧 `Peer::accept_ice_restart(offer) -> answer` 放到第 3 步，和用到它们的恢复流程一起测试 |
| `crates/session` | `AgentSession` / `ControllerSession` 加"恢复中"状态：心跳超时不再直接结束，改为通知上层；`PathReport` 的发送（每 5 秒）、接收与校验。**`PathReport` 部分第 2 步已实现**（`session/src/path.rs`：校验、取双方中较慢的路径、速率计算、路径日志）；"恢复中"在第 3 步 |
| `crates/agent`（`sessions/incoming.rs`） | 第 5.3 节：恢复中暂停推流、处理 `ice_restart`、30 秒上限、浮窗文案；`Event::Failed` 不再直接结束 |
| `crates/controller` 和 `apps/client` | 第 5.2 节：恢复流程、`TurnRefresh`、遮罩和秒数、路径显示（第 4.4 节）；`session.rs` 里 `Disconnected` 不再直接结束 |
| `locales/{zh-CN,en}` | 路径文案、地域名称、"正在重新连接…"、"连接已中断，请重新连接"、A 浮窗的"正在等待重新连接" |
| `deploy/` | 第 3.5 节（随 2.13 其余部分） |

依赖：`transport` 新增 `rustls`、`tokio-rustls`、`rustls-platform-verifier`。三个都已在工作区依赖树里（agent 的信令 `wss` 在用），不引入新库，只是 `transport` 第一次直接依赖它们。

## 7. `proto/`

**不改**。要用的消息都已经有了：`SealedPayload.ice_restart`、`PathReport`、`PathType`、`PathPolicy`、`TurnRefresh`、`TurnCredentials`。

## 8. 安全检查点（给审查用）

1. `ice_restart` 只经密封消息传，A 核对 DTLS 指纹与会话开始时一致（常量时间），不一致立即结束。信令伪造、重放、篡改都过不了密封层；信令能做的只有丢弃，结果是恢复失败、会话结束。
2. 恢复中 A 不推画面、不注入输入，浮窗和"断开"按钮始终可用。
3. TURN 桥只监听回环地址、只认第一个本机来源、TLS 严格校验、有连接数和缓存上限、不记凭证和内容。
4. 候选和 SDP 里的 IP 只在密封消息里，日志只在 debug 级别。
5. `PathReport` 等对方发来的消息先校验再使用。
6. 重启次数有上限（C 每 30 秒 3 次，A 每分钟接受 6 次）。

**审查**：第 10 节第 1 步（TURN 桥，含 TLS）和第 3 步（恢复流程，含 `ice_restart` 处理）在单独会话里做安全审查后再合并（AGENTS.md 第 6 节第 8 条）。

## 9. 测试

### 9.1 自动测试

- TURN 桥：拆帧（STUN、ChannelData、补齐、跨两次读、一次读多条、非法长度）；只认第一个来源；连接数和缓存上限；TLS 证书不匹配时拒绝。用一个测试用的 TCP 回显服务和 webrtc-rs 自带的 TURN 服务端（若可用）做端到端。
- 路径判断：按第 4.2 节的表逐行测（输入是候选对）。实现时发现库的统计报告里引用不到经 SDP 收到的对方候选，所以候选对取自 ICE 传输的"当前选中候选对"，统计报告只用来取 RTT 和计数。
- 会话层：心跳超时进入"恢复中"而不是结束；30 秒上限；`PathReport` 校验。
- agent 端到端（`session_tests.rs`）：在 `transport` 里加一个**仅测试可用**的开关，让一端丢弃所有进出的包，模拟断网：恢复中 A 不推流、`ReleaseAll` 已执行；打开开关后 C 发起重启、画面恢复；超过 30 秒结束且审计记 `lost`；指纹不一致的 `ice_restart` 结束会话；重启次数上限。
- controller 端到端（`controller_tests.rs`）：断网后恢复、`TurnRefresh` 在凭证快过期时被调用。

### 9.2 真机测试（T2-4、T2-5，由负责人执行）

| # | 步骤 | 预期 | 收集 |
|---|---|---|---|
| R-1 | 两台不同网络的电脑连接 | 能连上；状态栏显示"直连 · IPv4/IPv6"或"中继 · …" | 截图、两边 `logs\` |
| R-2 | 被控端（管理员 PowerShell）临时禁止出站 UDP 后再连接：`New-NetFirewallRule -DisplayName "rapport-test-block-udp" -Direction Outbound -Protocol UDP -RemotePort 1-52,54-65535 -Action Block`；测完删除：`Remove-NetFirewallRule -DisplayName "rapport-test-block-udp"` | 能连上，显示"中继 · TLS"（或 TCP） | 截图、日志 |
| R-3 | 会话中途执行 R-2 的禁止规则 | 10 秒内恢复画面，路径变为 TCP/TLS 中继；记下实际秒数 | 秒数、日志 |
| R-4 | 会话中拔被控端网线 20 秒再插回 | 遮罩显示秒数，插回后自动恢复 | 秒数、日志 |
| R-5 | 会话中拔网线 40 秒 | 30 秒左右结束，提示"连接已中断"；被控端审计日志有 `session_ended{reason: lost}` | 截图、日志 |
| R-6 | 欧洲电脑做 R-2（只在欧洲那台） | 记录能否经 TCP/TLS 连上优化线路的中继（结果用于阶段 4，失败不卡验收） | 日志 |
| R-7 | 会话中被控端从有线切到手机热点 | 自动恢复 | 秒数、日志 |

R-1 到 R-3 时顺带看：配了 TCP/TLS 中继后，候选收集和连接用时是否明显变长（桥额外的回环端口会让库发一些注定失败的包；复审 B），日志里是否有大量库的发送失败报错。

## 10. 实现顺序（每步一个 PR）

1. **`transport`：TURN 桥 + 路径判断 + 统计接口**，含自动测试。安全审查。
2. **2.14 其余**：ICE 服务器全量接入、`PathReport`、界面路径显示、日志汇总；`deploy/README.md` 补 STUN 与 coturn（与 2.13 其余部分一起）。
3. **2.15**：会话层"恢复中"、A 和 C 的恢复流程、界面遮罩和文案、端到端测试。安全审查。
4. 真机测试 R-1 到 R-7（负责人）。

第 1 步不依赖 coturn 部署；第 2、3 步的真机测试需要优化线路 VPS 上的 coturn 先部署好（2.13 其余部分）。

## 11. 决定（负责人 2026-12-12 确认，全部按建议）

1. **TCP / TLS 中继的做法**：建议 **方案 A（本机 TURN 桥）**，见第 3.2 节；不改 webrtc-rs，也不换库。
2. **中继类型的优先级**：建议首次连接**三种中继同时收集、由 ICE 自己选**，真机测试中如果 UDP 可用时也经常选中 TCP/TLS，再加"TCP/TLS 候选晚交给库"之类的调整。
3. **恢复期间的界面**：建议 C 保留最后一帧 + 遮罩 + 已等待秒数，禁止输入；A 的浮窗加一行"正在等待重新连接"。
4. **恢复上限**：建议 **30 秒**（协议 9.1 现有值），每次尝试 8 秒、最多 3 次；超过就结束并提示手动重连（恢复令牌在阶段 3）。
5. **恢复中能否被其他控制端接替**：建议按协议 6.9 现有规则，**能**（恢复中算空闲）。
6. **TLS 证书校验**：建议用系统根证书，与信令客户端一致；不提供"跳过校验"的选项。
7. **安全审查**：建议第 10 节第 1 步和第 3 步单独审查，加入 2.18 的审查名单。
