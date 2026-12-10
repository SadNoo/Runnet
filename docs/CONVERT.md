# 配置导入导出

`runnet convert` 在 Runnet、Clash / mihomo、Surge、sing-box 和分享链接之间互相转换。输入格式自动识别。**转换不了的内容一律输出警告**，不会悄悄丢掉。

```bash
runnet convert -i clash.yaml -o config.yaml                  # 任意格式 → Runnet
runnet convert -i config.yaml --to clash -o clash.yaml       # Runnet → Clash / mihomo
runnet convert -i config.yaml --to surge -o surge.conf
runnet convert -i config.yaml --to sing-box -o sing-box.json
runnet convert -i config.yaml --to links                     # 每行一个分享链接
curl -s "$SUB_URL" | runnet convert --merge-into config.yaml -o config.yaml
```

`--merge-into`：只拿输入里的节点、策略组、规则和规则集，保留现有配置的其他部分（tun、dns、api、端口等）。适合导入订阅。macOS App 菜单里的「Import Config…」就是这个模式，旧文件会备份成 `config.yaml.bak`；「Export Config As」导出为其他格式。

导入结果一定能通过 `runnet check`。名字里的逗号会换成全角 `，`（规则行用逗号分隔），重名的会加编号。策略组里引用了被跳过的节点，会去掉这个成员；组变空了就删掉整个组，指向它的规则也一起删掉。

## 支持情况

| | Runnet | Clash / mihomo | Surge | sing-box | 分享链接 |
|---|---|---|---|---|---|
| SS（AEAD、2022） | ✅ | ✅ | ✅ | ✅ | ✅ `ss://` |
| SS 插件（obfs / v2ray-plugin） | ❌ | 跳过 | 跳过 | 跳过 | 跳过 |
| VLESS + TLS / REALITY / Vision | ✅ | ✅ | ❌ Surge 不支持 | ✅ | ✅ `vless://` |
| VLESS ws / grpc 等传输层 | ❌ | 跳过 | — | 跳过 | 跳过 |
| AnyTLS | ✅ | ✅ | ✅ | ✅ | ✅ `anytls://` |
| Hysteria2（含 Salamander） | ✅ | ✅ | ✅（导出时 Salamander 节点跳过） | ✅ | ✅ `hysteria2://` `hy2://` |
| Hysteria2 端口跳跃 | ✅ `ports` / `hop-interval` | ✅ `ports` / `hop-interval` | ✅ `port-hopping` / `port-hopping-interval` | ✅ `server_ports` / `hop_interval` | ✅ `host:443,20000-30000`（也认 `mport=`；没有间隔参数） |
| mieru（TCP / UDP 底层） | ✅ | ✅ | ❌ | ❌ sing-box 不支持 | ❌ 没有通用链接格式 |
| VMess、Trojan、TUIC、Snell、WireGuard… | ❌ | 跳过 | 跳过 | 跳过 | 跳过 |
| select / url-test / fallback | ✅ | ✅（load-balance → url-test） | ✅ | fallback 导出为 urltest | — |
| proxy-providers、policy-path、filter | ❌ | 警告 | 警告 | — | — |
| DOMAIN / SUFFIX / KEYWORD / IP-CIDR / GEOIP / FINAL | ✅ | ✅ | ✅ | ✅（GEOIP 用 SagerNet 的 geoip-xx.srs） | — |
| RULE-SET（文本 / YAML 列表） | ✅ | ✅ rule-providers | ✅ RULE-SET / DOMAIN-SET | ❌ sing-box 只认 .srs / JSON | — |
| RULE-SET（sing-box `.srs`） | ✅ | ❌ 跳过并警告 | ❌ 跳过并警告 | ✅ `rule_set`（binary，remote / local） | — |
| PROCESS-NAME / PROCESS-PATH | ✅ | ✅ | ✅（PROCESS-PATH 导出为带路径的 PROCESS-NAME） | ✅ `process_name` / `process_path`（和目标条件混用的规则跳过） | — |
| DST-PORT、GEOSITE、AND/OR… | ❌ | 跳过 | 跳过 | 跳过 | — |
| DNS 服务器、按域名分流、Fake-IP、hosts | ✅ | ✅ | 服务器 + hosts | ✅（1.12 新格式，也读旧格式） | — |
| mixed 端口、TUN、控制 API | ✅ | ✅ | 端口拆成 HTTP + SOCKS5 | ✅ | — |

## 说明

- 订阅内容可以是分享链接（每行一个），也可以是它们的 base64 编码，两种都能识别。
- sing-box 导出用 1.11+ 的规则动作（`sniff`、`hijack-dns`、`reject`、`resolve`）和 1.12+ 的 DNS 服务器格式。CI 会用 `sing-box check` 检查导出结果，并用导出的配置实际启动 sing-box 客户端跑通流量。
- Clash 的 IP 规则默认会先解析域名，sing-box 默认不会。所以导出到 sing-box 时，会在第一条没有 `no-resolve` 的 IP 规则前插入一条 `resolve`；从 sing-box 导入的 IP 规则则都带 `no-resolve`。
- Surge 没有 mixed 端口，导出时拆成 HTTP（原端口）和 SOCKS5（原端口 + 1）两个端口。
