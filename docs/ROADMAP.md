# 路线图

每个协议的完成标准：

1. 单元测试和集成测试
2. 与官方或独立实现的服务端做互通测试（`scripts/interop/`，CI 自动跑）
3. 用 iperf3 / 大文件测吞吐，和 sing-box 客户端对比
4. Mac 上日常使用一周

## P0 内核骨架 ✅（当前）

- [x] Cargo workspace、`Outbound` 抽象、Engine
- [x] YAML 配置：严格解析、校验、JSON Schema
- [x] 规则：DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD / IP-CIDR(6) / FINAL，支持 `no-resolve`
- [x] select 策略组（可嵌套，检测循环引用）
- [x] mixed 入站：SOCKS5 CONNECT、HTTP CONNECT、HTTP 明文代理
- [x] SS 出站：2022-blake3-aes-128/256-gcm、2022-blake3-chacha20-poly1305、aes-128/256-gcm、chacha20-ietf-poly1305
- [x] 与 sing-box 服务端的互通测试脚本 + CI

## P1 macOS 可日常使用

- [ ] SS UDP + SOCKS5 UDP ASSOCIATE
- [ ] DNS 模块：DoH / DoT / DoQ、按域名分流、Fake-IP
- [ ] TUN：系统栈和用户态栈两种
- [ ] Network Extension 外壳（`apple/`），菜单栏 App
- [ ] 控制接口（兼容 Clash API）、连接列表、流量统计
- [ ] url-test / fallback 组、延迟测试
- [ ] GEOIP、PROCESS-NAME、RULE-SET（Surge list / Clash text / .srs / .mrs 导入）

## P2 协议

- [ ] Hysteria2（quinn、Brutal 拥塞控制、Salamander 混淆、端口跳跃）
- [ ] AnyTLS
- [ ] VLESS + TLS，然后是 REALITY + Vision（先用 Go/uTLS 桥接，再换成 Rust）

## P3 生态

- [ ] Tailscale 端点（libtailscale，支持 MagicDNS、exit node 作为节点、Headscale）
- [ ] Mieru
- [ ] 配置导入导出：Surge / Clash / sing-box，基于能力矩阵，不支持的项给出警告
- [ ] 订阅：拉取、过滤、重命名、合并

## P4 高级功能

- [ ] MITM、URL 重写、Header 修改
- [ ] JS 脚本（rquickjs）
