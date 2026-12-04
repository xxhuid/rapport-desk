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
end-reason-unsupported-build = 当前版本无法连接。开发版需要启用 dev-lan 功能。
end-reason-unsupported-platform = 暂不支持从这个操作系统发起远程控制。
end-reason-already-connected = 已有一个会话在进行中。
end-reason-internal = 出现了错误。
