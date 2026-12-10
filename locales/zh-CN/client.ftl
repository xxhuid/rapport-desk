## 桌面客户端（控制端）界面。

language-label = 语言
language-system = 跟随系统

connect-title = 连接到一台电脑
connect-dev-notice = 开发模式（阶段 1）：输入对方电脑的局域网地址和 rapport-agent 显示的一次性配对码。只在自己的网络中使用。
connect-host-label = 地址
connect-host-placeholder = 例如 192.168.1.23
connect-code-label = 配对码
connect-view-only = 仅查看（不发送键盘和鼠标）
connect-connecting = 正在连接…
connect-device-id-placeholder = 例如 123 4567 8903
connect-password-label = 密码
connect-second-factor-toggle = 对方开启了二次验证？
connect-second-factor-label = 验证码
connect-second-factor-placeholder = 6 位数字，或恢复码 XXXXX-XXXXX
connect-lockout-hint = 连续输错密码或验证码会被对方暂时锁定。
connect-stage-contacting = 正在联系对方…
connect-stage-authenticating = 正在验证密码…
connect-stage-connecting = 正在建立连接…
connect-cancel = 取消
connect-dev-lan-toggle = 开发模式（局域网）

this-device-label = 本机
this-device-copy = 复制
this-device-copied = 已复制
agent-state-starting = 正在启动…
agent-state-not-running = 本机服务未运行。请先启动 rapport-agent，这台电脑才能连接别人或被别人连接。
agent-state-untrusted = 本机服务异常：本机通道上不是灵犀的程序。为安全起见不会使用它，请检查安装是否完整。
agent-state-unsupported = 这个操作系统暂不支持连接本机服务。
agent-state-connecting = 正在连接服务器…
agent-state-online = 在线
agent-state-offline = 未连上服务器。
agent-offline-device-revoked = 这台电脑已被服务器停用。
agent-offline-upgrade-required = 版本过旧，请更新灵犀。
agent-offline-invite-required = 这台电脑还没有注册，需要邀请码。
agent-offline-invite-invalid = 邀请码无效、已过期或已用完。
agent-offline-other = 服务器拒绝了这台电脑的连接。

identity-title = 对方设备身份已变更
identity-body = 设备 { $device } 的身份密钥和上次连接时不一样。可能是对方重装了系统或换了电脑，也可能有人在冒充它。如果不确定，请先向对方核实。
identity-old = 上次的指纹
identity-new = 现在的指纹
identity-hint = 选择"仍要连接"会用刚才输入的密码再连一次，连上后记住新的身份。
identity-cancel = 取消
identity-continue = 仍要连接
key-regenerate = 重新生成本机密钥

toolbar-fullscreen = 全屏
toolbar-exit-fullscreen = 退出全屏
toolbar-stats = 统计
toolbar-view-only = 仅查看
toolbar-keyboard-hint = 按 Ctrl+Alt+Home 把键盘还给本机
toolbar-quality = { $mode ->
        [clarity] 画质：清晰优先
        [smooth] 画质：流畅优先
       *[auto] 画质：自动
    }
    .title = 点击切换：自动 → 清晰优先 → 流畅优先

stats-summary = { $width } × { $height } · { $fps } 帧/秒 · { $rtt ->
        [none] 往返 –
       *[other] 往返 { $rtt } 毫秒
    } · { $decoder ->
        [hw] 硬件解码
       *[sw] 软件解码
    }
notice-secure-desktop = 被控端正在显示 UAC 提示或登录界面，暂时无法远程查看或操作，请在被控端本机处理。处理完画面会自动恢复。
stats-waiting = 正在等待画面…

connect-failed-title = 无法连接
session-ended-title = 会话已结束
session-ended-back = 返回
session-ended-details = 详细信息：{ $detail }

end-reason-hangup = 对方结束了会话。
end-reason-session-lost = 连接已断开（3 秒无响应）。
end-reason-connection-lost = 网络连接中断。
end-reason-security = 安全校验失败：连接的不是预期的那台电脑。
end-reason-wrong-pairing-code = 配对码不对。请核对被控端窗口里显示的配对码（每个配对码只能试一次，填错后被控端会换一个新的）。
end-reason-agent-unreachable = 连不上被控端。请检查地址，并确认被控端程序正在运行、防火墙已允许。
end-reason-pairing-failed = 配对失败。请检查地址和配对码（每个配对码只能用一次）。
end-reason-unsupported-platform = 暂不支持从这个操作系统发起远程控制。
end-reason-already-connected = 已有一个会话在进行中。
end-reason-internal = 出现了错误。
end-reason-bad-device-id = 设备 ID 有误，请检查。
end-reason-bad-code-format = 验证码格式不对：应为 6 位数字，或 XXXXX-XXXXX 形式的恢复码。
end-reason-taken-over = 连接空闲，已被其他设备接替。
end-reason-cancelled = 已取消。
end-reason-identity-expired = 等待确认超时，请重新输入密码再连接。
end-reason-key-corrupt = 本机密钥无法读取。重新生成后，对方已信任这台电脑的记录将失效。
end-reason-storage-unavailable = 本机无法保存密钥和地址簿。
end-reason-agent-not-running = 本机服务未运行，请先启动 rapport-agent。
end-reason-agent-untrusted = 本机服务异常：本机通道上不是灵犀的程序。
end-reason-agent-disconnected = 本机服务已断开。
end-reason-agent-no-reply = 本机服务没有响应。
end-reason-signal-offline = 本机未连上服务器。
end-reason-too-many-sessions = 这台电脑发起的连接太多，请稍后再试。
end-reason-server-busy = { $seconds ->
        [0] 服务器限制了这台电脑的请求频率，请稍后再试。
       *[other] 服务器限制了这台电脑的请求频率，请 { $seconds } 秒后再试。
    }
end-reason-no-answer = 对方没有响应。
end-reason-peer-offline = 对方不在线。
end-reason-peer-busy = 对方当前连接太多，请稍后再试。
end-reason-locked = { $minutes ->
        [0] 尝试失败次数过多，已被暂时锁定，请稍后再试。
       *[other] 尝试失败次数过多，已被锁定，请 { $minutes } 分钟后再试。
    }
end-reason-not-allowed = 对方不允许这台电脑连接。
end-reason-no-password = 对方没有设置密码（未开启无人值守访问）。请先在对方电脑上设置密码。
end-reason-version-mismatch = 双方版本不兼容，请把两边都更新到最新版。
end-reason-wrong-password = 密码错误。
end-reason-second-factor-needed = 对方开启了二次验证，请填写验证码。
end-reason-second-factor-rejected = 验证码错误或已用过。如果对方并未开启二次验证，请把验证码留空。
end-reason-identity-changed = 对方设备身份已变更。
end-reason-in-use-by-other = 对方正在被其他设备操作，请稍后再试。
end-reason-ended-by-remote-user = 对方电脑上的人断开了连接。
end-reason-connect-failed = 无法建立连接。请检查双方网络。
end-reason-remote-error = 对方报告了错误。
