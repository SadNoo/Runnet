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
│  NEPacketTunnelProvider ──► runnet-ffi (C ABI) ──► runnet-runtime │
└─────────────────────────────────────────────────────────┘

runnet-core 内部
 Inbound    mixed：HTTP / SOCKS5（含 UDP ASSOCIATE）✅   TUN：ipstack 用户态栈 ✅
 DNS        UDP / TCP / DoT / DoH，按域名分流，缓存，hosts，Fake-IP，劫持 ✅
 Router     有序规则，首条命中 ✅；模式 rule / global / direct ✅
 Policy     select ✅（含自动的 GLOBAL 组）/ url-test / fallback（计划）
 Outbound   DIRECT ✅ REJECT ✅ SS（TCP + UDP）✅ / Hy2 / AnyTLS / VLESS / Mieru / Tailscale ✅
 Net        所有出站 socket 绑定物理网卡，Happy Eyeballs 连接 ✅
 Stats/API  连接追踪、流量统计、Clash API、WebSocket 推送、日志广播 ✅
```

## Crate 划分

| crate | 职责 |
|---|---|
| `runnet-config` | YAML 配置模型、严格解析、规则解析、校验（重名、未知引用、组循环、DNS 上游、TUN 不能用 system DNS）、JSON Schema |
| `runnet-core` | `Address`、`Outbound` / `UdpSession` trait、DIRECT / REJECT、策略组、路由、Engine、DNS、TUN、mixed 入站、统计、控制 API、日志广播 |
| `runnet-proto-ss` | Shadowsocks 出站（TCP + UDP），自研实现：AEAD 与 AEAD-2022（含多用户身份头） |
| `runnet-proto-mieru` | mieru 出站（TCP 底层，TCP + UDP 转发），按公开协议文档与黑盒观察自研 |
| `runnet-runtime` | 用一份配置启动完整内核：节点、Engine、各入站、API。CLI 和 Network Extension 共用 |
| `runnet-ffi` | 给 Apple 外壳用的 C ABI（staticlib），头文件在 `apple/Core/runnet_ffi.h` |
| `runnet-cli` | 可执行文件 `runnet`：`run` / `check` / `schema`；以 root 运行时可以自己创建 TUN |

以后每个协议一个 crate：`runnet-proto-hy2`、`runnet-proto-anytls`、`runnet-proto-vless`……
core 不依赖任何协议 crate，由 `runnet-runtime` 把「节点名 → Outbound」的映射交给 `Engine::build`。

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

## Tailscale（Rust 与 Go 的对接）

Tailscale 节点用官方的 `tsnet` 库（Go），在 `crates/runnet-tailscale` 里编译成 `c-archive` 链接进同一个进程。只有打开 `tailscale` feature 才会编译（需要 Go），macOS App 默认打开。

- `build.rs` 调 `go build -buildmode=c-archive`，带 `ts_omit_logtail` 等标签：不向 Tailscale 上传日志，去掉 SSH、Taildrop 等用不上的功能
- 连接：Rust 调 `runnet_ts_dial`，Go 通过 tailnet 拨号，再建一对 Unix socketpair（TCP 用 STREAM，UDP 用 DGRAM），把一端 fd 交给 Rust、自己在两边搬数据。对 Rust 来说就是普通的 `UnixStream` / `UnixDatagram`
- 路由：引擎在匹配规则前先问 tailnet，`100.64.0.0/10`、`fd7a:115c:a1e0::/48`、`*.ts.net`、MagicDNS 后缀和已接受的子网路由直接走 `TAILSCALE` 出站（规则显示为 `TAILNET`），任何模式下都生效
- 登录：状态保存在数据目录的 `tailscale/` 下，第一次用浏览器登录（或配置 `auth-key`），以后启动自动登录。控制 API 提供 `GET /tailscale`、`POST /tailscale/login`、`POST /tailscale/logout`、`/tailscale/ping/{ip}`
- exit node：配置 `exit-node`，然后在规则或策略组里把流量指向 `TAILSCALE`
- macOS TUN 模式会把 `100.64.0.0/10` 和 `fd7a:115c:a1e0::/48` 加进隧道路由
- 测试：`scripts/tailscale-e2e.sh` 起一个 Headscale 和一个测试设备，跑认证、HTTP/TCP/UDP、MagicDNS、ping、自动登录、退出和浏览器登录

## macOS 运行方式

- **App**：System Extension（NEPacketTunnelProvider），详见 [apple/README.md](../apple/README.md)
- **CLI**：`sudo runnet run`，直接创建 utun，用 `ifconfig` / `route` 配置；适合调试内核
- 两种方式跑的是同一个 `runnet-runtime`

## 控制 API

兼容 Clash 的一个子集，让 metacubexd / zashboard 和菜单栏 App 都能直接用：

- HTTP：`/version`、`/configs`（GET，PATCH 切换模式）、`/proxies`（列表、`PUT` 选择）、`/proxies/:name/delay`、`/group`、`/group/:name/delay`、`/rules`、`/connections`（列表、关闭单个或全部）
- WebSocket：`/traffic`、`/connections`、`/logs`、`/memory`
- 鉴权：`Authorization: Bearer <secret>`，或者在 URL 里加 `?token=`（浏览器的 WebSocket 没法设置请求头）

## Mieru 协议实现说明

官方实现是 GPL-3.0，本项目是 MIT，所以没有读它的源代码。依据是公开协议文档，加上对官方客户端/服务端的黑盒观察：在两者之间放一个抓包中转，用文档里的密钥算法解密线上数据，看实际行为。文档没写、靠观察确定的部分：

- nonce：24 字节，按**大端**整数每次加密后加 1；每个方向只在第一段出现。末 4 字节 = SHA256(用户名 + nonce 前 16 字节) 的前 4 字节
- 时间盐：Unix 时间取整到最近的 2 分钟；对方第一段要用前后各一个时间槽尝试
- 会话建立：客户端第一段 `openSessionRequest`（seq 0）的负载就是 SOCKS5 请求（`05 01 00 ...` 或 UDP ASSOCIATE `05 03 00 ...`），没有 SOCKS5 方法协商；服务端回 `openSessionResponse`，再用第一个数据段（seq 1）回 SOCKS5 应答
- 数据段：每个方向 seq 递增；TCP 底层下没有 ACK 段，`unack` 为 0、窗口约 4096；单段最多 32768 字节；prefix / suffix 为随机填充
- 关闭：一方 `closeSessionRequest`，另一方 `closeSessionResponse`
- UDP：会话内每个数据报封装为 `0x00 | 长度(2) | SOCKS5 UDP 包 | 0xff`

尚未实现：mieru 的 UDP 底层（自带重传的可靠传输）、多会话复用一条连接、低熵编码（只有客户端先请求时服务端才会使用，我们不请求）。

## 已知问题与修复记录

- **已用自研 SS 实现替换 shadowsocks crate**（`crates/runnet-proto-ss/src/{crypto,tcp,udp}.rs`），原因是该 crate 客户端的两个问题：
  - 首包截断：头部和首段数据超过一个 AEAD 块上限时被截断，但仍报告全部写入；
  - 双向高负载下偶发卡死：同时双向传输时约 1%～2% 的连接最后几 KB 停在进程内存中不再被唤醒。对照实验（`tests/stall_hunt.rs`，每组 600 次）：crate 客户端对 crate 服务端 20 次，自研客户端对 crate 服务端 0 次，自研对自研 0 次，普通 TCP 中转 0 次，所以问题在 crate 的客户端一侧。
  - 自研实现的读路径只在底层 socket 返回 Pending 时才返回 Pending；写路径如实报告接受的字节数，由 flush 推送缓冲。性能与 crate 持平（`tests/bench.rs`，7 轮中位数）。
- 服务端先说话的协议：客户端 100ms 内没有发数据，就单独发出带填充的请求头。
- HTTP 明文代理：同一个 keep-alive 连接上的后续请求会原样转发到第一个目标。
- TUN 模式下目标是真实 IP（应用绕过了 DNS，直接连 IP）时，只有 IP 规则能匹配。TLS SNI / HTTP Host 嗅探在计划中。
- ICMP（ping）还不转发。
