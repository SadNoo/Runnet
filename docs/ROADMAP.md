# 路线图

每个协议的完成标准：

1. 单元测试和集成测试
2. 与官方或独立实现的服务端做互通测试（`scripts/interop/`，CI 自动跑）
3. 用 iperf3 / 大文件测吞吐，和 sing-box 客户端对比
4. Mac 上日常使用一周

## P0 内核骨架 ✅

- [x] Cargo workspace、`Outbound` 抽象、Engine
- [x] YAML 配置：严格解析、校验、JSON Schema
- [x] 规则：DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD / IP-CIDR(6) / FINAL，支持 `no-resolve`
- [x] select 策略组（可嵌套，检测循环引用）
- [x] mixed 入站：SOCKS5 CONNECT、HTTP CONNECT、HTTP 明文代理
- [x] SS 出站：2022-blake3-aes-128/256-gcm、2022-blake3-chacha20-poly1305、aes-128/256-gcm、chacha20-ietf-poly1305
- [x] 与 sing-box 服务端的互通测试脚本 + CI

## P1 macOS 可日常使用 ✅（待你在 Mac 上实测）

- [x] SS UDP + SOCKS5 UDP ASSOCIATE
- [x] DNS 模块：UDP / TCP / DoT / DoH、按域名分流、缓存、hosts、Fake-IP
- [x] 出站 socket 绑定物理网卡（防止绕回 TUN）、Happy Eyeballs
- [x] TUN：ipstack 用户态栈，DNS 劫持（UDP + TCP），真实网卡端到端测试
- [x] Network Extension 外壳（`apple/`）：System Extension + 菜单栏 App
- [x] 控制接口（兼容 Clash API）、连接列表、流量统计、延迟测试、模式切换、日志推送
- [x] C ABI（`runnet-ffi`）+ 共用启动逻辑（`runnet-runtime`）

## P1.5 体验补全

- [x] url-test / fallback 组，定时延迟测试，连接失败时立刻切换
- [x] GEOIP（MaxMind mmdb，内置 LAN）、RULE-SET（Surge list / Clash classical / domain / ipcidr，含 YAML payload），远程下载 + 缓存 + 定时刷新
- [x] PROCESS-NAME / PROCESS-PATH（macOS 用 libproc、Linux 用 /proc 查找连接所属进程，只在用到进程规则时查找）
- [x] sing-box 二进制规则集 `.srs`（v1–v4）直接当 RULE-SET 用；`runnet rule-set FILE` 可把它转成文本
- [ ] mihomo 二进制规则集 `.mrs`
- [x] TLS SNI / HTTP Host 嗅探（TUN 模式下直接连 IP 的流量也能按域名分流）
- [x] 自研 SS AEAD / 2022 实现（TCP + UDP + 多用户身份头），替换 shadowsocks crate
- [ ] 不断开连接的配置热重载
- [ ] TUN 系统栈模式（性能）、ICMP 转发
- [ ] DNS 经代理查询（detour）、DoQ

## P2 协议

- [x] Mieru（TCP 底层；TCP 与 UDP 转发）。按协议文档 + 黑盒观察自研，与官方 mita 互通测试
- [x] Mieru UDP 底层（自带重传/确认的可靠传输：累计确认、超时与快速重传、AIMD 拥塞窗口、保活），与官方 mita 互通测试（含丢包中继）
- [ ] TLS 类协议一起做（共用 TLS / 指纹层）：
  - [x] 共用 TLS 客户端层（rustls；SNI / ALPN / 跳过校验 / 自定义 CA）
  - [x] AnyTLS（会话复用、padding scheme、服务端更新 scheme、UDP over TCP v2），与 sing-box 互通测试
  - [x] VLESS + TLS（TCP + UDP），与 sing-box、Xray 互通测试
  - [x] VLESS REALITY（自写 TLS 1.3 客户端、Chrome 风格 ClientHello、X25519 / X25519MLKEM768），与 Xray、sing-box 互通测试
  - [x] VLESS Vision（xtls-rprx-vision，配合 REALITY；内层 TLS 1.3 时切直连，UDP 走 XUDP），与 Xray、sing-box 互通测试
  - [x] Vision 配合普通 TLS（rustls 握手 + 证书校验，之后切到自写的 TLS 1.3 记录层以便切直连），与 Xray、sing-box 互通测试
  - [x] Hysteria2（quinn、HTTP/3 认证、TCP + UDP 分片、Brutal / BBR、Salamander 混淆），与官方服务端、sing-box 互通测试
  - [x] Hysteria2 端口跳跃（`ports` + `hop-interval`，换端口时 QUIC 连接不断），与官方服务端、sing-box 互通测试

## P3 生态

- [ ] Tailscale 端点（libtailscale，支持 MagicDNS、exit node 作为节点、Headscale）
- [x] 配置导入导出：Surge / Clash / sing-box / 分享链接（含 base64 订阅），不支持的项给出警告；`runnet convert`、App 菜单导入导出（[说明](CONVERT.md)）
- [ ] 订阅：拉取、过滤、重命名、合并

## P4 高级功能

- [ ] MITM、URL 重写、Header 修改
- [ ] JS 脚本（rquickjs）
