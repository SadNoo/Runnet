# 架构

## 目标

- 对标 Surge 的使用体验，内核自研（Rust 主体，Go 只负责几个难啃的模块）
- 先做 macOS。各平台内核实现可以不同，但**用同一份配置**
- 配置能和 Surge / Clash(mihomo) / sing-box 互相导入导出
- 协议一个一个地实现，每个都通过互通测试和实测才算完成

## 分层

```
┌──────── macOS 菜单栏 App (SwiftUI, apple/App) ────────┐
│  开关 / 模式 / 策略组 / 网速 / 编辑配置 / 打开面板        │
└──────────────┬─────────────────────────────────────────┘
               │ 控制 API（兼容 Clash，127.0.0.1:9090；第三方面板也能用）
┌──────────────▼──── System Extension (apple/Tunnel) ────┐
│  NEPacketTunnelProvider ──► tv-ffi (C ABI) ──► tv-runtime │
└─────────────────────────────────────────────────────────┘

tv-core 内部
 Inbound    mixed：HTTP / SOCKS5（含 UDP ASSOCIATE）✅   TUN：ipstack 用户态栈 ✅
 DNS        UDP / TCP / DoT / DoH，按域名分流，缓存，hosts，Fake-IP，劫持 ✅
 Router     有序规则，首条命中 ✅；模式 rule / global / direct ✅
 Policy     select ✅（含自动的 GLOBAL 组）/ url-test / fallback（计划）
 Outbound   DIRECT ✅ REJECT ✅ SS（TCP + UDP）✅ / Hy2 / AnyTLS / VLESS / Mieru / Tailscale（计划）
 Net        所有出站 socket 绑定物理网卡，Happy Eyeballs 连接 ✅
 Stats/API  连接追踪、流量统计、Clash API、WebSocket 推送、日志广播 ✅
```

## Crate 划分

| crate | 职责 |
|---|---|
| `tv-config` | YAML 配置模型、严格解析、规则解析、校验（重名、未知引用、组循环、DNS 上游、TUN 不能用 system DNS）、JSON Schema |
| `tv-core` | `Address`、`Outbound` / `UdpSession` trait、DIRECT / REJECT、策略组、路由、Engine、DNS、TUN、mixed 入站、统计、控制 API、日志广播 |
| `tv-proto-ss` | Shadowsocks 出站（TCP + UDP） |
| `tv-runtime` | 用一份配置启动完整内核：节点、Engine、各入站、API。CLI 和 Network Extension 共用 |
| `tv-ffi` | 给 Apple 外壳用的 C ABI（staticlib），头文件在 `apple/Core/tv_ffi.h` |
| `tv-cli` | 可执行文件 `tv`：`run` / `check` / `schema`；以 root 运行时可以自己创建 TUN |

以后每个协议一个 crate：`tv-proto-hy2`、`tv-proto-anytls`、`tv-proto-vless`……
core 不依赖任何协议 crate，由 `tv-runtime` 把「节点名 → Outbound」的映射交给 `Engine::build`。

## 核心抽象

```rust
#[async_trait]
pub trait Outbound: Send + Sync {
    fn name(&self) -> &str;
    async fn connect_tcp(&self, target: &Address) -> io::Result<BoxStream>;
    async fn connect_udp(&self, target: &Address) -> io::Result<BoxUdp>; // 默认：不支持
}

#[async_trait]
pub trait UdpSession: Send + Sync {
    async fn send_to(&self, data: &[u8], target: &Address) -> io::Result<()>;
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Address)>;
}
```

协议、策略组、DIRECT / REJECT 都实现同一个接口，Engine 不关心对面是什么。
UDP 按「流」来路由：每个（客户端, 目标）对由第一个包决定走哪个出站，和 TCP 连接的路由方式一样。

## 数据通路（TUN 模式）

```
应用 → 系统 DNS (172.19.0.2) → TUN → DNS 劫持 → 返回 Fake-IP 198.18.x.x
应用 → 连接 198.18.x.x:443 → TUN → ipstack → 把 Fake-IP 还原成域名
    → 规则（域名规则照常生效） → 策略组 → 出站（SS 把域名交给服务器解析）
    → 出站 socket 绑定 en0（IP_BOUND_IF），不会绕回 TUN
```

- 回包始终从应用原来连接的地址发出，包括 Fake-IP。
- 不认识的 Fake-IP（比如应用在内核重启前缓存的）直接关闭连接，不做猜测。
- 被 REJECT 的 TCP 会正常关闭：握手完成后发 FIN。ipstack 不会在状态变化时唤醒 shutdown，所以要分几轮重试。
- Fake-IP 模式下，AAAA / HTTPS / SVCB 查询返回空结果，防止应用拿到真实 IP 绕开分流。
- TUN 模式下必须配置 `dns.servers`，不能用 `system`：系统 DNS 此时指向 TUN 本身，会形成循环。配置校验会直接拒绝。

## Rust 与 Go 的对接方式（计划）

Tailscale、REALITY（uTLS）和 Mieru 先用 Go 实现：

- Go 部分编译成 `c-archive`，链接进同一个进程
- Rust 调用 `go_dial(json参数)`，Go 返回 socketpair 的一端 fd，自己在真实连接和另一端 fd 之间搬数据
- 对 Rust 来说，它就是一个普通的 `BoxStream`，以后换成 Rust 实现时，其他地方不用改

## macOS 运行方式

- **App**：System Extension（NEPacketTunnelProvider），详见 [apple/README.md](../apple/README.md)
- **CLI**：`sudo tv run`，直接创建 utun，用 `ifconfig` / `route` 配置；适合调试内核
- 两种方式跑的是同一个 `tv-runtime`

## 控制 API

兼容 Clash 的一个子集，让 metacubexd / zashboard 和菜单栏 App 都能直接用：

- HTTP：`/version`、`/configs`（GET，PATCH 切换模式）、`/proxies`（列表、`PUT` 选择）、`/proxies/:name/delay`、`/group`、`/group/:name/delay`、`/rules`、`/connections`（列表、关闭单个或全部）
- WebSocket：`/traffic`、`/connections`、`/logs`、`/memory`
- 鉴权：`Authorization: Bearer <secret>`，或者在 URL 里加 `?token=`（浏览器的 WebSocket 没法设置请求头）

## 已知问题与修复记录

- **shadowsocks crate 首包截断**：`ProxyClientStream` 把头部和第一段数据打包成一个 AEAD chunk。超过 chunk 上限的部分会被截断，但仍然报告“已全部写入”。`tv-proto-ss` 的包装层把首次写入限制在 8KB 以内，并用状态机保证 Pending 后重试时传入的缓冲区不变。
- **服务端先说话的协议**：SS 头部只随第一次写入发出。客户端 100ms 内没有发数据，就单独发出头部。
- **shadowsocks crate 双向高负载偶发卡死**（未修复，crate 内部问题）：在 4 个测试进程同时运行的高负载下，同时双向传输 1MB 时约 1%～2% 的连接最后几 KB 数据停在进程内存里、再无唤醒。已用对照实验排除本项目代码：直接用 crate 的 `ProxyClientStream` 概率相同；单向传输、`none`（不加密）、普通 TCP 中转均为 0。SS-2022 比旧版 AEAD 更常见。复现与对照测试见 `crates/tv-proto-ss/tests/stall_hunt.rs`（默认忽略，`-- --ignored` 运行）。计划：自研 SS 流实现替换。
- `tv-proto-ss` 包装层曾有一个 bug：补发请求头的空写在 flush Pending 后会被重复执行，导致多发一个空加密块；已修复（`HeaderFlush` 状态）。
- HTTP 明文代理：同一个 keep-alive 连接上的后续请求会原样转发到第一个目标。
- TUN 模式下目标是真实 IP（应用绕过了 DNS，直接连 IP）时，只有 IP 规则能匹配。TLS SNI / HTTP Host 嗅探在计划中。
- ICMP（ping）还不转发。
