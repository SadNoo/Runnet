# macOS App（菜单栏 App + Network Extension）

```
apple/
  project.yml            XcodeGen 工程描述（Xcode 工程由它生成，不提交）
  Local.xcconfig.example 签名配置模板 → 复制成 Local.xcconfig
  App/                   菜单栏 App（SwiftUI）：开关、模式、策略组、网速、编辑配置
  Tunnel/                System Extension：NEPacketTunnelProvider，内部运行 Rust 内核
  Shared/                两个 target 共用：App Group 路径、Rust C 接口的 Swift 封装
  Core/runnet_ffi.h          Rust 内核的 C 头文件（crates/runnet-ffi）
  Core/lib/              构建时生成的 librunnet_ffi.a（不提交）
```

## 工作方式

1. App 启动时安装 System Extension，并创建一个名为 Runnet 的 VPN 配置。
2. 打开开关后，扩展会：
   1. 从 App Group 目录读取 `config.yaml` 并校验；
   2. 按配置里的 `tun:` 设置路由、DNS 和 MTU（`NEPacketTunnelNetworkSettings`）；
   3. 调用 `runnet_start()`。Rust 内核会自己找到扩展进程里的 utun fd，直接读写 IP 包。
3. 扩展用 `NWPathMonitor` 跟踪当前的物理网卡（en0 等），内核把自己发出的所有连接都绑定到这个网卡（`IP_BOUND_IF`），这样不会绕回 TUN。
4. App 通过控制 API（`api:`，默认 `127.0.0.1:9090`）切换模式和策略组、显示网速。同一个 API 也能直接给 metacubexd、zashboard 这些面板用。
5. 内核日志写到系统日志：打开「控制台」App，搜索 subsystem `runnet`。

## 构建步骤

只支持 Apple 芯片（M 系列）的 Mac，不支持 Intel Mac。

需要：Xcode 15 及以上、付费的 Apple Developer 账号、Rust（rustup）、XcodeGen。

```bash
brew install xcodegen
cd apple
cp Local.xcconfig.example Local.xcconfig
```

编辑 `Local.xcconfig`，填入：

- `DEVELOPMENT_TEAM`：你的 Team ID（在 developer.apple.com → Membership 里查看）
- `RUNNET_BUNDLE_ID`：你自己的反向域名，例如 `com.yourname.runnet`

然后：

```bash
xcodegen
open Runnet.xcodeproj
```

在 Xcode 里选择 Runnet scheme，然后 Product → Build 或 Archive。Rust 内核会在构建前自动编译（`scripts/build-apple.sh`）。第一次编译比较慢，要先装 Rust 的两个 macOS target。

第一次用自动签名时，Xcode 会自动在你的账号下注册 App ID、App Group，以及 Network Extension 和 System Extension 能力。如果提示能力不可用，到 developer.apple.com → Identifiers 手动给两个 App ID 勾选 Network Extensions，再给它们加上同一个 App Group。

## 安装和运行

System Extension 有两个硬性要求：

1. **App 必须放在 `/Applications` 里运行**。从 Xcode 的构建目录直接运行，会报扩展安装失败。
   - 做法：Product → Archive → Distribute App → Custom → Copy App，然后拖进 `/Applications`。
   - 开发阶段也可以执行 `systemextensionsctl developer on`（需要先关闭 SIP），这样就能从任意位置加载扩展，但不建议日常这样用。
2. **第一次安装时需要你手动允许**：系统设置 → 隐私与安全性（macOS 15 以后在「通用 → 登录项与扩展 → 网络扩展」），允许 Runnet。然后在 VPN 授权弹窗里点允许。

之后：

1. 在菜单栏图标里点「Edit Config…」，填入你的节点（初始内容就是 `config/example.yaml`）。
2. 打开开关。修改配置后点「Reload Config」生效。

## 排错

| 现象 | 处理 |
|---|---|
| 扩展安装失败 | 确认 App 在 `/Applications` 里；签名的 Team 正确；两个 App ID 都开了 Network Extensions 能力 |
| 一连上就断开 | 菜单里会显示原因（配置错误、缺少 `tun:`、端口被占用等）；详细信息在「控制台」App 里搜 `runnet` |
| 菜单里看不到策略组 | 配置里要有 `api:` 段，菜单通过 API 读取策略组 |
| 想彻底卸载扩展 | `systemextensionsctl list` 查看已安装的扩展；删除 App 后，扩展会在下次重启时移除 |
| 改了 `project.yml` | 重新运行 `xcodegen` |

CI（`.github/workflows/ci.yml` 里的 `macos-app` 任务）会在 macOS 上以不签名的方式编译整个工程，保证 Swift 代码和 Rust 库能一起编译、链接通过。签名和安装只能在你自己的 Mac 上完成。
