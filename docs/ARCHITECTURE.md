# 架构

## 目标

- 对标 Surge 的使用体验，内核自研（Rust 主体，Go 只负责几个难啃的模块）
- 先做 macOS。各平台内核实现可以不同，但**用同一份配置**
- 配置能和 Surge / Clash(mihomo) / sing-box 互相导入导出
- 协议一个一个地实现，每个都通过互通测试和实测才算完成

## 分层

```
┌──────────── macOS App (SwiftUI 或 Tauri) ────────────┐
│  配置 / 订阅 / 策略组切换 / 连接面板 / 日志             │
└──────────────┬────────────────────────────────────────┘
               │ 控制接口（计划兼容 Clash API，可以直接用现成面板）
┌──────────────▼──── Network Extension ─────────────────┐
│  NEPacketTunnelProvider  ──►  tv-core (Rust staticlib)  │
└────────────────────────────────────────────────────────┘

tv-core 内部
 Inbound    mixed(HTTP+SOCKS5) ✅ / TUN（计划）
 Sniffer    TLS SNI / HTTP Host / QUIC SNI（计划）
 DNS        Fake-IP / DoH / DoQ / 按域名分流（计划）
 Router     有序规则，首条命中 ✅
 Policy     select ✅ / url-test / fallback（计划）
 Outbound   DIRECT ✅ REJECT ✅ SS ✅ / Hy2 / AnyTLS / VLESS / Mieru / Tailscale（计划）
```

## Crate 划分

| crate | 职责 |
|---|---|
| `tv-config` | YAML 配置模型、严格解析、规则解析、校验（重名、未知引用、组循环）、JSON Schema |
| `tv-core` | `Address`、`Outbound` trait、DIRECT / REJECT、策略组、规则路由、Engine、入站 |
| `tv-proto-ss` | Shadowsocks 出站 |
| `tv-cli` | 可执行文件 `tv`：`run` / `check` / `schema` |

以后每个协议一个 crate：`tv-proto-hy2`、`tv-proto-anytls`、`tv-proto-vless`……
core 不依赖任何协议 crate，由上层（CLI 或 NE 的 FFI 层）把 `节点名 -> Outbound` 的映射交给 `Engine::build`。

## 核心抽象

```rust
#[async_trait]
pub trait Outbound: Send + Sync {
    fn name(&self) -> &str;
    async fn connect_tcp(&self, target: &Address) -> io::Result<BoxStream>;
}
```

协议、策略组、DIRECT / REJECT 都实现这一个接口，Engine 不关心对面是什么。
UDP 会再加一个 `connect_udp`，和 SS UDP / Hy2 一起做。

## Rust 与 Go 的对接方式（计划）

Tailscale、REALITY（uTLS）和 Mieru 先用 Go 实现：

- Go 部分编译成 `c-archive`，链接进同一个进程
- Rust 调用 `go_dial(json参数)`，Go 返回 socketpair 的一端 fd，自己在真实连接和另一端 fd 之间搬数据
- 对 Rust 来说，它就是一个普通的 `BoxStream`，以后换成 Rust 实现时，其他地方不用改

## macOS 运行方式

- 正式方案：**Network Extension（NEPacketTunnelProvider）**，需要 Apple Developer Program（付费）账号
- 备选方案：launchd root 守护进程 + 直接打开 utun（不需要 NE 权限，sing-box / Clash 在 Mac 上也是这样做的）
- 两种方式共用同一个 `tv-core`，区别只在外壳

详见 [apple/README.md](../apple/README.md)。

## 配置

- 格式用 YAML，严格解析（未知字段直接报错），配 JSON Schema（`tv schema`）
- 规则用一行一条的字符串写法：`TYPE,VALUE,TARGET[,no-resolve]`，和 Surge / Clash 一致
- 规则从上往下匹配，第一条命中的生效。末尾没有 FINAL 时默认 DIRECT
- 遇到 IP 规则而目标是域名时，最多解析一次 DNS，而且只有真正走到 IP 规则时才解析（`no-resolve` 可以跳过）
- 计划：`platform.macos / ios / linux` 平台覆盖段；Surge / Clash / sing-box 导入导出，按能力矩阵降级并给出警告

## 已知问题与修复记录

- **shadowsocks crate 首包截断**：`ProxyClientStream` 把头部和第一段数据打包成一个 AEAD chunk。超过 chunk 上限（AEAD 0x3FFF，2022 是 0xFFFF）的部分会被截断，但仍然报告“已全部写入”，release 构建下会悄悄丢数据。`tv-proto-ss` 的包装层把首次写入限制在 8KB 以内来绕开（测试：`echo_all_methods` 首次写入 1MB）。
- **服务端先说话的协议**：SS 头部只随第一次写入发出，SSH / SMTP 这类服务端先发数据的协议会卡住。现在客户端 100ms 内没有发数据，就单独发出头部（测试：`server_speaks_first`）。
- HTTP 明文代理：同一个 keep-alive 连接上的后续请求会原样转发到第一个目标（P0 限制，换 Host 的情况很少见，以后改成逐个请求解析）。
