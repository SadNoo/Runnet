# Third-Party Notices / 第三方声明

Runnet 本身以 MIT 许可证发布（见 [LICENSE](LICENSE)）。本文件列出项目**直接使用的开源代码**以及**设计和协议上参考过的项目**。

## 1. 直接使用的库（会被编译进程序）

下面只列核心依赖。完整的依赖清单（含间接依赖，约 310 个 crate，以及内置 Tailscale 用到的约 30 个 Go 模块）见 [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)，由 `scripts/gen-third-party.py` 自动生成。目前所有依赖都是宽松许可证（MIT / Apache-2.0 / BSD / ISC / Unicode / CC0 / CDLA-Permissive 等），没有 GPL 依赖。

| 项目 | 用途 | 许可证 | 地址 |
|---|---|---|---|
| ring | AES-GCM / ChaCha20-Poly1305（SS 的 AEAD）、rustls 加密后端 | Apache-2.0 AND ISC | https://github.com/briansmith/ring |
| RustCrypto: aes / chacha20poly1305 / hkdf / sha1 / md-5 | AES 单块加密与 XChaCha20-Poly1305（SS-2022 UDP）、旧版 SS 的密钥派生 | MIT OR Apache-2.0 | https://github.com/RustCrypto |
| sha2 / pbkdf2 | Mieru 密钥派生 | MIT OR Apache-2.0 | https://github.com/RustCrypto |
| blake3 | SS-2022 密钥派生 | CC0-1.0 OR Apache-2.0 | https://github.com/BLAKE3-team/BLAKE3 |
| base64 / rand | SS-2022 密钥解码、随机数 | MIT OR Apache-2.0 | https://github.com/marshallpierce/rust-base64 |
| shadowsocks (shadowsocks-rust) | **仅测试使用**：作为独立实现的服务端，验证我们自研 SS 客户端的互通性（运行时不再依赖） | MIT | https://github.com/shadowsocks/shadowsocks-rust |
| tokio | 异步运行时 | MIT | https://github.com/tokio-rs/tokio |
| serde / serde_json | 序列化 | MIT OR Apache-2.0 | https://github.com/serde-rs/serde |
| serde_yaml_ng | YAML 解析 | MIT | https://github.com/acatton/serde-yaml-ng |
| schemars | 生成配置 JSON Schema | MIT | https://github.com/GREsau/schemars |
| httparse | HTTP 代理请求解析 | MIT OR Apache-2.0 | https://github.com/seanmonstar/httparse |
| flate2 / miniz_oxide | 解压 `.srs` 规则集（zlib） | MIT OR Apache-2.0 | https://github.com/rust-lang/flate2-rs |
| ipnet | CIDR 规则 | MIT OR Apache-2.0 | https://github.com/krisprice/ipnet |
| clap | 命令行 | MIT OR Apache-2.0 | https://github.com/clap-rs/clap |
| ipstack | TUN 用户态 TCP/IP 协议栈 | Apache-2.0 | https://github.com/narrowlink/ipstack |
| hickory-proto | DNS 报文解析与构造 | MIT OR Apache-2.0 | https://github.com/hickory-dns/hickory-dns |
| quinn / quinn-proto | Hysteria2 的 QUIC 实现（含 BBR 拥塞控制接口） | MIT OR Apache-2.0 | https://github.com/quinn-rs/quinn |
| h3 / h3-quinn / http | Hysteria2 认证用的 HTTP/3 请求 | MIT | https://github.com/hyperium/h3 |
| x25519-dalek | REALITY 的 X25519 密钥交换 | BSD-3-Clause | https://github.com/dalek-cryptography/curve25519-dalek |
| ml-kem | REALITY 握手中 X25519MLKEM768 的 ML-KEM-768 部分 | Apache-2.0 OR MIT | https://github.com/RustCrypto/KEMs |
| blake2 / md-5 | Hysteria2 Salamander 混淆（BLAKE2b-256）、AnyTLS padding scheme 的 MD5 | MIT OR Apache-2.0 | https://github.com/RustCrypto/hashes |
| rustls / tokio-rustls | VLESS / AnyTLS / Hysteria2 的 TLS（Vision 配合普通 TLS 时只用于握手），DoT / DoH / 延迟测试的 TLS | Apache-2.0 OR ISC OR MIT | https://github.com/rustls/rustls |
| webpki-roots | 内置的 CA 根证书列表 | CDLA-Permissive-2.0 | https://github.com/rustls/webpki-roots |
| hyper / hyper-util / http-body-util | DoH（HTTP/2 客户端）与控制 API（HTTP 服务端） | MIT | https://github.com/hyperium/hyper |
| tokio-tungstenite / tungstenite | 控制 API 的 WebSocket | MIT / MIT OR Apache-2.0 | https://github.com/snapview/tokio-tungstenite |
| socket2 / libc | 出站 socket 绑定网卡、TUN 设备 | MIT OR Apache-2.0 | https://github.com/rust-lang/socket2 |
| futures-util | 异步工具 | MIT OR Apache-2.0 | https://github.com/rust-lang/futures-rs |
| maxminddb | 读取 GeoIP 数据库（.mmdb） | ISC | https://github.com/oschwald/maxminddb-rust |
| tracing / tracing-subscriber | 日志 | MIT | https://github.com/tokio-rs/tracing |
| anyhow / thiserror / async-trait | 错误处理、异步 trait | MIT OR Apache-2.0 | https://github.com/dtolnay |
| Tailscale (`tailscale.com/tsnet`) | 内置 Tailscale 节点：用 Go 编译成静态库链接进核心（`crates/runnet-tailscale/go`），只调用其公开 API。编译时去掉日志上传（`ts_omit_logtail`）、SSH、Taildrop 等用不上的功能 | BSD-3-Clause | https://github.com/tailscale/tailscale |
| wireguard-go (tailscale 分支) / gVisor netstack | Tailscale 的 WireGuard 实现与用户态 TCP/IP 栈（随 tsnet 一起编译进来） | MIT / Apache-2.0 | https://github.com/tailscale/wireguard-go · https://github.com/google/gvisor |
| Go 标准库与 golang.org/x/* | Go 运行时、加密与网络库 | BSD-3-Clause | https://go.dev |
| Headscale | **仅测试使用**：CI 里自建的控制服务器，验证 Tailscale 登录、自动登录、退出登录和收发数据（单独编译运行，不分发） | BSD-3-Clause | https://github.com/juanfont/headscale |

## 2. 参考的项目与规范（没有复制代码）

下面这些项目用来参考架构设计、配置格式或协议规范。**本仓库没有复制它们的源代码**。其中 GPL 项目只看文档和行为，不搬代码。

| 项目 | 参考了什么 | 许可证 | 地址 |
|---|---|---|---|
| SIP022 (Shadowsocks 2022) | AEAD-2022 协议规范（TCP、UDP、多用户身份头），自研实现依据 | — | https://github.com/Shadowsocks-NET/shadowsocks-specs |
| Shadowsocks AEAD 规范 | AEAD 协议规范 | — | https://shadowsocks.org/doc/aead.html |
| sing-box | 整体架构（inbound / outbound / endpoint）、TUN 栈模式、规则集设计；**也用作互通测试的服务端** | GPL-3.0-or-later | https://github.com/SagerNet/sing-box |
| mihomo (Clash.Meta) | Clash 配置格式、规则语法、Clash 控制 API | GPL-3.0 | https://github.com/MetaCubeX/mihomo |
| Clash (原版) | 配置格式、策略组概念 | GPL-3.0 | https://github.com/Dreamacro/clash（已归档） |
| Surge | 规则行语法（`TYPE,VALUE,POLICY`）、功能设计参考；仅做配置格式兼容 | 闭源商业软件 | https://nssurge.com |
| Xray-core | VLESS 请求格式、UUID 映射（非标准 id 用 UUIDv5）行为参考；**REALITY 客户端**：参考了 `transport/internet/reality/reality.go` 中会话 ID 的构造、认证密钥推导（X25519 + HKDF-SHA256 + AES-GCM）和临时证书的 HMAC-SHA512 校验方式，代码为自行编写（底层 TLS 1.3 客户端也是自写）；**Vision（xtls-rprx-vision）**：参考了 `proxy/proxy.go` 的填充块格式、TLS 流量识别和切换直连的时机，以及 XUDP（`common/xudp`、`common/mux` 的帧格式），代码为自行编写；Vision 配合普通 TLS 时外层只用 TLS 1.3，同样参考 Xray 的行为；**也用作 VLESS / REALITY / Vision 互通测试的服务端**（单独下载或编译运行，不分发） | MPL-2.0 | https://github.com/XTLS/Xray-core |
| RFC 8446 / RFC 8448 / FIPS 203 | TLS 1.3（REALITY 用的自写客户端）、其测试向量、ML-KEM 规范 | — | https://www.rfc-editor.org |
| anytls-go (anytls/anytls-go) | **AnyTLS 协议**：只依据其公开协议文档 `docs/protocol.md`（认证包、帧格式、padding scheme、会话复用、v2 命令）。该仓库没有许可证文件，因此**没有阅读或使用其源代码** | 未声明 | https://github.com/anytls/anytls-go |
| sing-box UDP-over-TCP v2 | AnyTLS 的 UDP 转发格式（`sp.v2.udp-over-tcp.arpa` + 长度前缀包），依据公开的协议说明实现；sing-box 的 anytls / vless 服务端用作互通测试对端 | GPL-3.0-or-later | https://sing-box.sagernet.org |
| mieru (enfein/mieru) | **Mieru 协议**：依据其公开协议文档 `docs/protocol.md`，并用其官方客户端/服务端做黑盒观察（抓取线上字节、用文档中的密钥算法解密，观察会话建立、SOCKS5 请求/应答、关闭流程、UDP 封装，以及 UDP 底层的序号/确认/窗口、保活与关闭行为）。**没有阅读或使用其源代码**。官方服务端 mita 只作为 CI 里的互通测试对端，从源码单独编译运行，不随本项目分发 | GPL-3.0 | https://github.com/enfein/mieru |
| Hysteria (apernet/hysteria) | **Hysteria2 协议**：依据其协议文档 `PROTOCOL.md`（认证、TCP/UDP 消息、分片、拥塞控制协商、Salamander）。调试时参考了其服务端代码（MIT）里的 UDP 分片重组与 4096 字节 UDP 上限，Brutal 拥塞控制的思路（按目标速率和确认率设定发送量）来自该项目，代码为自行编写。端口跳跃依据其文档的「Port Hopping」说明（服务端 DNAT 一段端口、客户端定时换端口），代码为自行编写。官方服务端只作为互通测试对端单独编译运行 | MIT | https://github.com/apernet/hysteria |
| WireGuard (wireguard-apple) | 在 Network Extension 进程里查找 utun 文件描述符的方法（`getsockopt(UTUN_OPT_IFNAME)` 遍历 fd） | MIT | https://github.com/WireGuard/wireguard-apple |
| metacubexd / zashboard | 控制 API 兼容的目标面板；菜单里「Open Dashboard」打开 metacubexd 网页版（只链接，不打包代码） | 见各自仓库 | https://github.com/MetaCubeX/metacubexd |
| RFC 8484 / RFC 7858 / RFC 8305 | DoH、DoT、Happy Eyeballs 规范 | — | https://www.rfc-editor.org |
| MaxMind DB 格式规范 | 测试里手写最小 .mmdb 文件所依据的格式 | — | https://maxmind.github.io/MaxMind-DB/ |
| Clash / Surge 规则集格式 | RULE-SET 的 classical / domain / ipcidr 格式兼容 | — | 见 mihomo 与 Surge 文档 |
| sing-box 二进制规则集（`.srs`） | 读取 `.srs` 文件。格式是用 `sing-box rule-set compile` 编译各种规则、对输出字节做黑盒分析得出的（容器头、zlib、规则项编号、域名 LOUDS 字典树、IP 区间集合），**没有阅读 sing-box 源代码**；sing-box 只在本地当编译工具运行，不分发 | GPL-3.0-or-later | https://sing-box.sagernet.org |
| XNU `sys/proc_info.h` | macOS 进程查找（`proc_pidinfo` / `proc_pidfdinfo`）用到的结构体布局，按 Apple 公开头文件手算偏移，测试里用系统头文件的 `offsetof` 核对 | APSL-2.0 | https://github.com/apple-oss-distributions/xnu |
| 配置导入导出（`runnet-convert`） | Clash / mihomo、Surge、sing-box 的配置格式都只依据各自的**公开文档**和实际配置文件编写转换器，没有阅读它们的源代码；sing-box 导出结果在测试里交给 sing-box 本身检查 | — | https://wiki.metacubex.one · https://manual.nssurge.com · https://sing-box.sagernet.org |
| 分享链接格式 | `ss://` 依据 SIP002；`vless://` 依据 XTLS 的 VMessAEAD / VLESS 分享链接提案；`hysteria2://` 依据 Hysteria 文档的 URI 格式；`anytls://` 依据 anytls-go 的 URI 文档 | — | https://shadowsocks.org/doc/sip002.html · https://github.com/XTLS/Xray-core/discussions/716 · https://v2.hysteria.network/docs/developers/URI-Scheme/ |

## 3. 运行时下载的数据（不随程序分发）

| 数据 | 默认来源 | 说明 |
|---|---|---|
| GeoIP 国家数据库 | Loyalsoldier/geoip 的 `Country.mmdb` | 只有配置里用到 `GEOIP,<国家>` 规则时才会下载。数据许可以其仓库为准（基于 MaxMind GeoLite2 等数据），可以用 `geoip.url` / `geoip.path` 换成其他来源 |
| 规则集 | 用户在 `rule-sets` 里自己填写的地址 | 本项目不内置任何规则集 |

> 名称说明：Surge、Clash、sing-box 等名称和商标归各自所有者。本项目和它们没有关联，只是兼容它们的配置格式。
