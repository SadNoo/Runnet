# Runnet

自研代理工具：对标 Surge 的使用体验，**内核自研**（Rust）。先做 macOS（只支持 Apple 芯片的 Mac），各平台共用同一份配置，可以和 Surge / Clash / sing-box 的配置互相导入导出。

> 个人自用项目，持续开发中。协议一个一个地实现，每个都通过互通测试后才算完成。

## 当前进度

| 模块 | 状态 |
|---|---|
| 入站：mixed（HTTP 代理 + SOCKS5，含 UDP）、TUN（用户态协议栈） | ✅ |
| DNS：UDP / TCP / DoT / DoH、按域名分流、缓存、Fake-IP、DNS 劫持 | ✅ |
| 规则：DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD / IP-CIDR / GEOIP / RULE-SET（文本、YAML、sing-box `.srs`）/ PROCESS-NAME / PROCESS-PATH / FINAL；模式 rule / global / direct；嗅探 | ✅ |
| 策略组：select、url-test、fallback | ✅ |
| 协议：Shadowsocks（2022 + AEAD）、mieru（TCP / UDP 底层）、VLESS（TLS / REALITY / Vision）、AnyTLS、Hysteria2（含端口跳跃），均含 UDP | ✅ 和官方实现做互通测试 |
| 配置导入导出：Clash / mihomo、Surge、sing-box、分享链接（[说明](docs/CONVERT.md)） | ✅ |
| 控制 API（兼容 Clash，可用 metacubexd / zashboard） | ✅ |
| macOS 菜单栏 App + Network Extension | ✅ 已写完，CI 编译；需要在你的 Mac 上签名并实测 |
| Hysteria2 端口跳跃 | ✅ |
| Tailscale | ✅ 内置节点（tsnet），浏览器登录一次后自动登录；支持 auth key、Headscale、MagicDNS、子网路由、exit node |

完整计划见 [docs/ROADMAP.md](docs/ROADMAP.md)，设计说明见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。

## macOS App

见 [apple/README.md](apple/README.md)：用 XcodeGen 生成工程，填入你的 Team ID，然后构建、拷到 `/Applications`，第一次运行时允许系统扩展。

## 命令行

```bash
cargo build --release
cp config/example.yaml config.yaml          # 填入你的节点
./target/release/runnet check -c config.yaml
sudo ./target/release/runnet run -c config.yaml  # 有 tun 段：接管整机流量（需要 root）
```

如果去掉配置里的 `tun:` 段，就不需要 root，只提供 `127.0.0.1:7890` 上的 HTTP / SOCKS5 代理：

```bash
./target/release/runnet run -c config.yaml
curl -x socks5h://127.0.0.1:7890 https://ifconfig.me
```

导入 Clash / Surge / sing-box 配置或订阅（详见 [docs/CONVERT.md](docs/CONVERT.md)）：

```bash
./target/release/runnet convert -i clash.yaml -o config.yaml                 # 整份转换
./target/release/runnet convert -i sub.txt --merge-into config.yaml -o config.yaml  # 只换节点、策略组和规则
./target/release/runnet convert -i config.yaml --to sing-box -o sing-box.json # 导出
```

编辑器补全：先执行 `./target/release/runnet schema > runnet.schema.json`，再在 YAML 第一行写
`# yaml-language-server: $schema=./runnet.schema.json`。

## 测试

```bash
cargo test --workspace                                       # 单元测试 + 集成测试
sudo -E cargo test -p runnet-core --test tun_linux -- --ignored  # 真实 TUN 网卡端到端测试（Linux，需要 root）
SING_BOX=/path/to/sing-box scripts/interop/ss-singbox.sh     # 和 sing-box 服务端的互通测试（TCP + UDP）
```

## 目录

```
crates/runnet-config     配置模型、校验、JSON Schema
crates/runnet-core       路由引擎、DNS、TUN、入站、统计、控制 API
crates/runnet-proto-ss   Shadowsocks 出站
crates/runnet-runtime    用一份配置启动完整内核（CLI 和 App 共用）
crates/runnet-ffi        C ABI（给 macOS App 用的静态库）
crates/runnet-cli        命令行 `runnet`
apple/               macOS 菜单栏 App + Network Extension
scripts/             互通测试、Apple 构建脚本、许可证清单生成
```

## 许可证与致谢

MIT，见 [LICENSE](LICENSE)。用到的开源库和参考过的项目见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)，完整依赖许可证清单见 [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)。

本项目和 Surge、Clash、sing-box 没有任何关联，只是兼容它们的配置格式。
