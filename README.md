# testv

自研代理工具：对标 Surge 的使用体验，**内核自研**（Rust）。先做 macOS，各平台共用同一份配置，可以和 Surge / Clash / sing-box 的配置互相导入导出。

> 个人自用项目，持续开发中。协议一个一个地实现，每个都通过互通测试后才算完成。

## 当前进度（P0）

| 模块 | 状态 |
|---|---|
| mixed 入站（HTTP 代理 + SOCKS5 同一个端口） | ✅ |
| 规则：DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD / IP-CIDR / FINAL | ✅ |
| select 策略组 | ✅ |
| Shadowsocks：SS-2022（blake3-aes-128/256-gcm、chacha20）+ AEAD | ✅ TCP |
| TUN / Network Extension、DNS、UDP | P1 |
| Hysteria2、AnyTLS、VLESS(+REALITY)、Tailscale、Mieru | P2–P3 |

完整计划见 [docs/ROADMAP.md](docs/ROADMAP.md)，设计说明见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。

## 快速开始

```bash
cargo build --release
cp config/example.yaml config.yaml   # 填入你的节点
./target/release/tv check -c config.yaml
./target/release/tv run -c config.yaml
```

然后把系统代理设为 `127.0.0.1:7890`（HTTP 和 SOCKS5 都可以），或者：

```bash
curl -x socks5h://127.0.0.1:7890 https://ifconfig.me
```

编辑器补全：`./target/release/tv schema > testv.schema.json`，然后在 YAML 第一行写
`# yaml-language-server: $schema=./testv.schema.json`。

## 测试

```bash
cargo test --workspace                                   # 单元测试 + 集成测试
SING_BOX=/path/to/sing-box scripts/interop/ss-singbox.sh # 和 sing-box 服务端的互通测试
```

## 目录

```
crates/tv-config     配置模型、校验、JSON Schema
crates/tv-core       路由引擎、Outbound 抽象、策略组、入站
crates/tv-proto-ss   Shadowsocks 出站
crates/tv-cli        命令行 `tv`
apple/               macOS / iOS 外壳（Network Extension，P1）
scripts/interop/     互通测试
```

## 许可证与致谢

MIT，见 [LICENSE](LICENSE)。用到的开源库和参考过的项目见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)，完整依赖许可证清单见 [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)。

本项目和 Surge、Clash、sing-box 没有任何关联，只是兼容它们的配置格式。
