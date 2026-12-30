# Yakit 原生脚本（Yaklang）

可在 Yakit 客户端作为「Yak 原生模块」插件运行，也可用 `yak <file>.yak` 命令行执行。
所有脚本输出与 ReconFlow 平台一致的 NDJSON 事件流，可被平台编排器直接消费。

| 脚本 | 对应平台阶段 | 主要 Yak API |
| --- | --- | --- |
| `reconflow_hw_scan.yak` | 全流程一键插件（表单 + 进度 + 表格 + 饼图 + 风险） | `cli` `subdomain` `servicescan` `poc` `risk` `yakit` |
| `10_subdomain.yak` | 1 子域名枚举 | `subdomain.Scan` |
| `20_portscan.yak` | 4 端口与服务识别 | `servicescan.Scan` / `fp.MatchResult` |
| `30_http_probe.yak` | 3 存活探测与 Web 指纹 | `poc.Get` `LowhttpResponse` |
| `40_sensitive_paths.yak` | 5 敏感路径探测 | `poc.Get` + 软 404 基线降噪 |
| `50_vuln_rules.yak` | 6 漏洞检测与风险评级 | `risk.NewRisk` `yakit.NewPieGraph` |

统一参数：`--target`（必填，已授权根域）、`--work`、`--profile`、`--stage`、`--task`；
各脚本另有 `--dict` / `--ports` / `--hosts` / `--urls` / `--base` / `--limit` 等。

```bash
yak reconflow_hw_scan.yak --target example.com --profile hw
```

详细文档见 `docs/yakit/`（官方文档索引、语法速查、插件体系与 cli、安全 API 速查、集成说明）。

**合规**：仅无害黑盒探测，无利用、无爆破、无 DoS；运行前须确认已获得目标书面授权。
