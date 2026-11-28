# Apple 平台外壳（P1，尚未开始）

## 计划结构

```
apple/
  TestV.xcodeproj
  App/                 SwiftUI 菜单栏 App：配置、策略组切换、日志
  PacketTunnel/        NEPacketTunnelProvider（System Extension）
  Core/                tv-core 编成 staticlib + cbindgen 生成的头文件
```

- `PacketTunnel` 进程里运行 `tv-core`。NE 提供 utun 的读写（`packetFlow`）和路由、DNS 设置
- App 和扩展之间用 App Group 共享配置，通过控制接口通信
- Rust 部分用 `cargo build --target aarch64-apple-darwin` 和 `x86_64-apple-darwin` 编出来，再合成 universal 库

## 签名要求（重要）

- **Network Extension 能力需要加入付费的 Apple Developer Program（$99/年）**。据我所知，免费 Apple ID 的 Personal Team 无法给 App 打开 Packet Tunnel 的 entitlement，开工前请到 Xcode 的 Signing & Capabilities 里确认一下
- 不上架 App Store 的话，System Extension 走 Developer ID 签名 + 公证（notarization）分发，自己用最省事
- 本地开发也可以用 `systemextensionsctl developer on`（需要关闭 SIP），但不推荐日常使用

## 没有付费账号时的备选方案

launchd root 守护进程直接打开 utun（`socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL)`），用 `route` 命令设置路由、修改系统 DNS。不需要任何 entitlement，sing-box、Clash 在 macOS 上的 TUN 模式就是这样做的。内核代码两种方案通用。
