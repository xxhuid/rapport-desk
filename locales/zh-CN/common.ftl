## 所有 Rapport 组件共用的文案。
## 消息 ID 必须在每种语言中都存在（由 `cargo test -p rapport-i18n` 检查）。

app-name = 灵犀

device-id-label = 设备 ID
device-id-invalid = 设备 ID 无效，请检查后重试。

connect-button = 连接
disconnect-button = 断开

being-controlled-banner = { $peer } 正在远程控制这台电脑

error-unknown = 未知错误（代码 { $code }）
error-auth-failed = 密码错误。
error-auth-locked = 尝试失败次数过多，请 { $minutes } 分钟后再试。
error-peer-offline = 对方设备不在线。
error-upgrade-required = 请更新灵犀后继续使用。下载地址：{ $download_url }
