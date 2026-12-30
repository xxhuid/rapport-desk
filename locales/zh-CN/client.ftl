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
    }{ $loss ->
        [none] {""}
       *[other] {" · "}丢包 { NUMBER($loss, maximumFractionDigits: 1) }%
    } · { $decoder ->
        [hw] 硬件解码
       *[sw] 软件解码
    }
notice-recovering = 连接中断，正在重新连接…（已等待 { $seconds } 秒）。键盘和鼠标暂时不会发送。
notice-input-held = 对方暂时没有回应，按键、点击和滚轮不会发送。
notice-secure-desktop = 被控端正在显示 UAC 提示或登录界面，暂时无法远程查看或操作，请在被控端本机处理。处理完画面会自动恢复。
path-lan = 局域网
path-direct-v6 = 直连 · IPv6
path-direct-v4 = 直连 · IPv4
path-relay = 中继 · { $region } · { $transport ->
        [tcp] TCP
        [tls] TLS
       *[udp] UDP
    }
path-relay-no-region = 中继 · { $transport ->
        [tcp] TCP
        [tls] TLS
       *[udp] UDP
    }
# 中继地域代码（信令配置 `[[turn.servers]] region`）对应的名称；没有列出的代码直接显示代码本身。
region-usw = 美国西部
region-use = 美国东部
region-hk = 香港
region-eu = 欧洲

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
end-reason-server-busy = { $minutes ->
        [0] 尝试太频繁，请稍后再试。
       *[other] 尝试太频繁，请 { $minutes } 分钟后再试。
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

## 本机被控设置（docs/stage2-unattended-design.md 第 2 节）

this-device-auth-none = ⚠ 未设置连接密码，别人无法控制本机
this-device-auth-password = 已设置连接密码 · 建议开启验证码
this-device-auth-totp = 已设置连接密码和验证码
this-device-recovery-low = 恢复码只剩 { $count } 个
this-device-settings = 设置

unattended-back = ← 返回
unattended-title = 本机被控设置
unattended-intro = 别人用本机 ID 加下面的密码（和验证码）就能远程控制这台电脑。这些设置只能在本机修改。
unattended-no-agent = 本机服务未运行，无法读取或修改设置。请先启动 rapport-agent。
unattended-elevated = 正以管理员身份运行：可以不输入当前密码直接重设连接密码。
unattended-password-label = 连接密码
unattended-password-set-at = 已设置（{ $date }）
unattended-password-set = 已设置
unattended-password-not-set = 未设置：别人无法控制这台电脑
unattended-password-set-button = 设置密码
unattended-password-change-button = 修改密码
unattended-password-reset-button = 重设密码
unattended-forgot = 忘记密码？
unattended-forgot-hint = 以管理员身份重新打开灵犀后，不需要当前密码就能设置新密码。Windows 会弹出确认窗口（UAC），需要在这台电脑跟前操作。
unattended-restart-elevated = 以管理员身份重新打开
unattended-totp-label = 验证码（二次验证）
unattended-totp-on = { $count ->
        [1] 已开启 · 恢复码剩 1 个
       *[other] 已开启 · 恢复码剩 { $count } 个
    }
unattended-totp-off = 未开启（无人值守的电脑强烈建议开启）
unattended-totp-enable = 开启验证码
unattended-totp-needs-password = 先设置连接密码，才能开启验证码。
unattended-recovery-regenerate = 重新生成恢复码
unattended-invite-hint = 这台电脑还没有在服务器注册，需要邀请码。请向管理员索取。
unattended-invite-label = 邀请码
unattended-invite-save = 提交
unattended-invite-sent = 已提交，正在注册…

password-dialog-title-set = 设置连接密码
password-dialog-title-change = 修改连接密码
password-dialog-title-reset = 重设连接密码
password-current = 当前密码
password-new = 新密码
password-repeat = 再输一次
password-rules-hint = 至少 12 个字符；不要用常见密码、生日或本机 ID。几个不相关的词连在一起就很好记，也很难猜。
password-save = 保存
password-saving = 正在保存，需要几秒钟…
password-saved = 密码已保存。从下一次连接开始生效，正在进行的远程控制不受影响。
dialog-cancel = 取消
dialog-close = 关闭
settings-continue = 继续
settings-checking = 正在核对密码…

totp-enable-title = 开启验证码
totp-disable-title = 关闭验证码
totp-regenerate-title = 重新生成恢复码
totp-enable-intro = 开启后，别人连接这台电脑时除了密码，还要输入手机验证器上的 6 位数。请先输入当前的连接密码。
totp-disable-intro = 关闭后，只凭密码就能连接这台电脑。请输入当前的连接密码确认。
totp-regenerate-intro = 生成新的恢复码后，旧的恢复码立即失效。请输入当前的连接密码确认。
totp-disable = 关闭验证码
totp-scan = 用手机上的验证器 App（如 Microsoft Authenticator、Google Authenticator）扫描二维码，然后输入它显示的 6 位数。
totp-qr-label = 验证码设置二维码
totp-manual = 无法扫码时，在验证器里手动输入这个密钥：
totp-code-label = 验证器上的 6 位数
totp-expires = 请在 { $time } 前完成。
totp-confirm = 确认开启
totp-enabled = 验证码已开启。
totp-disabled = 验证码已关闭。

recovery-intro = { $count ->
        [1] 下面是 1 个恢复码。手机丢失时，可以用它代替验证码连接一次，用过即失效。它们只显示这一次，请保存在电脑以外的地方。
       *[other] 下面是 { $count } 个恢复码。手机丢失时，每个可以代替验证码连接一次，用过即失效。它们只显示这一次，请保存在电脑以外的地方。
    }
recovery-copy = 复制
recovery-copied = 已复制
recovery-save = 保存为文本文件
recovery-saved = 已保存
recovery-ack = 我已经把恢复码保存在别处
recovery-done = 完成
recovery-file-heading = 灵犀 Rapport 恢复码（每个只能用一次）
recovery-file-name = 灵犀恢复码.txt

settings-error-password-rejected = 这个密码不能用。
settings-error-current-password-wrong = { $attempts ->
        [0] 当前密码不对。
        [1] 当前密码不对，再错 1 次设置将被锁定 15 分钟。
       *[other] 当前密码不对，还可以再试 { $attempts } 次。
    }
settings-error-settings-locked = 当前密码输错次数太多，设置已锁定，请 { $minutes } 分钟后再试。
settings-error-totp-code-wrong = 验证码不对。请确认手机时间准确，并输入验证器当前显示的 6 位数。
settings-error-totp-setup-expired = 开启验证码超时或已取消，请重新开始。
settings-error-password-needed = 请先设置连接密码。
settings-error-permission-denied = 只能在这台电脑本机修改这些设置。
settings-error-invite-invalid = 邀请码格式不对，应为 XXXX-XXXX-XXXX-XXXX。
settings-error-agent-not-running = 本机服务未运行，请先启动 rapport-agent。
settings-error-agent-no-reply = 本机服务没有响应，请稍后再试。
settings-error-elevation-cancelled = 已取消以管理员身份打开。
settings-error-mismatch = 两次输入的新密码不一样。
settings-error-internal = 出现了错误。

password-rule-too-short = 至少需要 12 个字符。
password-rule-too-long = 最多 128 个字符。
password-rule-too-weak = 太容易被猜到。
password-rule-contains-device-id = 不能包含本机 ID。

password-warning-straight-rows-of-keys-are-easy-to-guess = 键盘上连成一排的键很容易被猜到。
password-warning-short-keyboard-patterns-are-easy-to-guess = 短的键盘图案很容易被猜到。
password-warning-repeats-like-aaa-are-easy-to-guess = "aaa" 这样的重复很容易被猜到。
password-warning-repeats-like-abc-abc-are-only-slightly-harder-to-guess = "abcabc" 这样的重复只比 "abc" 难猜一点点。
password-warning-this-is-a-common-password = 这是一个常见密码。
password-warning-this-is-similar-to-a-commonly-used-password = 这和一个常用密码很像。
password-warning-sequences-like-abc-are-easy-to-guess = "abc"、"6543" 这样的序列很容易被猜到。
password-warning-recent-years-are-easy-to-guess = 最近的年份很容易被猜到。
password-warning-a-word-by-itself-is-easy-to-guess = 单独一个词很容易被猜到。
password-warning-dates-are-often-easy-to-guess = 日期通常很容易被猜到。
password-warning-names-and-surnames-by-themselves-are-easy-to-guess = 单独的名字或姓氏很容易被猜到。
password-warning-common-names-and-surnames-are-easy-to-guess = 常见的名字和姓氏很容易被猜到。

password-suggestion-use-a-few-words-avoid-common-phrases = 用几个不相关的词组成，避免常见短语。
password-suggestion-no-need-for-symbols-digits-or-uppercase-letters = 不一定需要符号、数字或大写字母，长度更重要。
password-suggestion-add-another-word-or-two = 再加一两个不常见的词。
password-suggestion-capitalization-doesnt-help-very-much = 改大小写帮助不大。
password-suggestion-all-uppercase-is-almost-as-easy-to-guess-as-all-lowercase = 全部大写和全部小写几乎一样好猜。
password-suggestion-reversed-words-arent-much-harder-to-guess = 把词倒过来写并不会难猜多少。
password-suggestion-predictable-substitutions-dont-help-very-much = 用 "@" 代替 "a" 这类可预测的替换帮助不大。
password-suggestion-use-a-longer-keyboard-pattern-with-more-turns = 键盘图案要更长、转折更多。
password-suggestion-avoid-repeated-words-and-characters = 避免重复的词和字符。
password-suggestion-avoid-sequences = 避免连续的序列。
password-suggestion-avoid-recent-years = 避免最近的年份。
password-suggestion-avoid-years-that-are-associated-with-you = 避免和你有关的年份。
password-suggestion-avoid-dates-and-years-that-are-associated-with-you = 避免和你有关的日期和年份。
