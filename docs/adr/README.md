# 架构决策记录（ADR）

重要技术决策一个文件，编号递增，文件名 `NNNN-简短标题.md`，从 [`0000-template.md`](0000-template.md) 复制。已接受的 ADR 不改内容，要推翻时写新的 ADR 并在旧文件的"状态"里注明被取代。

| 编号 | 主题 | 状态 |
|---|---|---|
| [0001](0001-webrtc-library.md) | WebRTC 库：`webrtc-rs` 还是 `str0m` | 已接受：webrtc-rs |
| [0002](0002-controller-decode-display.md) | 控制端视频解码与显示方案 | 已接受：Rust 解码 + 原生显示 |
| [0003](0003-route-strategy.md) | 选路策略、信令与中继部署位置 | 提议：阶段 2 用美国优化线路 VPS + 直连优先 + 快速切到 TCP/TLS 中继；跨境选路阶段 4 定稿 |
| [0004](0004-accounts.md) | 账号体系、设备注册门槛（邀请码）、后台策略只能收紧、版本门槛 | 已接受 |
