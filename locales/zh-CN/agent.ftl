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

agent-banner-recovering = { $peer } 正在远程控制这台电脑（连接中断，正在等待重新连接）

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
agent-notice-no-client-title = 找不到控制端程序
agent-notice-no-client = 被控设置在控制端程序里。请把 rapport-client.exe 放到和 rapport-agent.exe 同一个文件夹，再点一次。
agent-notice-pipe-taken-title = 本机通道被占用
agent-notice-pipe-taken = 另一个程序占用了 { app-name } 在本机使用的通道。别人照样能远程控制这台电脑，但在重启电脑之前，无法从这台电脑控制别的电脑。
agent-notice-no-password-title = 还没有设置连接密码
agent-notice-no-password = 别人还无法远程控制这台电脑。点击这里设置密码。
agent-notice-controller-locked-title = 已暂停一台设备的连接
agent-notice-controller-locked = 设备 { $id } 多次输错密码，{ $minutes } 分钟内不能再连接这台电脑。
agent-notice-controller-locked-unknown = 一台设备多次输错密码，{ $minutes } 分钟内不能再连接这台电脑。
agent-notice-logins-paused-title = 连接尝试过多
agent-notice-logins-paused = 短时间内有大量失败的连接尝试。{ $minutes } 分钟内只接受受信任设备。
agent-notice-second-factor-locked-title = 连接密码可能已泄露
agent-notice-second-factor-locked = 验证码多次输错，说明有人可能知道了连接密码。24 小时内只接受受信任设备。点击这里修改密码。
agent-notice-audit-unavailable-title = 无法写入审计日志
agent-notice-audit-unavailable = 这台电脑的活动记录无法保存（磁盘满了吗？）。在恢复之前，其他设备无法远程控制这台电脑。
agent-notice-trusted-added-title = 已添加受信任设备
agent-notice-trusted-added = 设备 { $id } 已自助加入受信任设备，今后连接不再需要密码。可以在远程访问设置中移除。
agent-notice-trusted-expired-title = 已移除受信任设备
agent-notice-trusted-expired = { $count } 台受信任设备长时间未使用，已被移除，今后连接需要重新输入密码。
agent-notice-list-invalid-title = 受信任设备已停用
agent-notice-list-invalid = 这台电脑上的受信任设备名单被{ app-name }以外的程序修改或已损坏。在远程访问设置中重置之前，所有设备都需要输入密码。

agent-trust-title = 信任这台设备？
agent-trust-body = 设备 { $id } 请求今后连接这台电脑时不再输入密码。
    它自称：{ $name }
    密钥：{ $key }
    只有认识这台设备时才允许。回答之前，远程键鼠操作已暂停。
agent-trust-allow = 允许
agent-trust-deny = 拒绝

agent-already-running = { app-name }已在这台电脑上运行。
agent-start-failed = { app-name }无法启动：{ $error }
