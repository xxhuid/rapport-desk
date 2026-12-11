## 被控端：托盘、提示窗和通知。
## 消息 ID 必须在每种语言中都存在（由 `cargo test -p rapport-i18n` 检查）。

agent-tray-tooltip = { app-name } · { $status }

agent-status-connecting = 正在连接…
agent-status-online = 在线，可以被远程控制
agent-status-offline = 离线，正在重新连接…
agent-status-revoked = 已被服务器移除，无法再被连接
agent-status-upgrade = 需要更新，更新前无法被连接
agent-status-invite-required = 需要邀请码才能上线
agent-status-invite-invalid = 邀请码无效、已过期或已用完
agent-status-controlled = { $peer } 正在远程控制

agent-menu-device-id = 设备 ID：{ $id }（点击复制）
agent-menu-device-id-none = 设备 ID：尚未分配
agent-menu-disconnect = 结束远程控制
agent-menu-settings = 被控设置…
agent-menu-open-logs = 打开日志文件夹
agent-menu-autostart = 登录时自动启动
agent-menu-quit = 退出

agent-notice-clock-skew-title = 系统时间不准
agent-notice-clock-skew = 这台电脑的时间偏差了 { $seconds } 秒，请校正，否则使用验证码登录会失败。
agent-notice-id-changed-title = 设备 ID 已变更
agent-notice-id-changed = 这台电脑的设备 ID 现在是 { $id }。
agent-notice-revoked-title = 设备已被移除
agent-notice-revoked = 服务器已移除这台设备，它不能再被远程控制。
agent-notice-upgrade-title = 需要更新
agent-notice-upgrade = 当前版本过旧，服务器不再接受。请更新{ app-name }后才能再被连接。
agent-notice-invite-title = 需要邀请码
agent-notice-invite-required = 这台电脑第一次上线需要服务器管理员给的邀请码。点击这里填写邀请码。
agent-notice-invite-invalid = 邀请码无效、已过期或已用完。请向服务器管理员要一个新的，点击这里填写。
agent-notice-pipe-taken-title = 本机通道被占用
agent-notice-pipe-taken = 另一个程序占用了 { app-name } 在本机使用的通道。别人照样能远程控制这台电脑，但在重启电脑之前，无法从这台电脑控制别的电脑。
agent-notice-no-password-title = 还没有设置连接密码
agent-notice-no-password = 别人还无法远程控制这台电脑。点击这里设置密码。

agent-already-running = { app-name }已在这台电脑上运行。
agent-start-failed = { app-name }无法启动：{ $error }
