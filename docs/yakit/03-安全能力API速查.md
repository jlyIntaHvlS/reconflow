# Yakit 安全能力 API 速查（本项目脚本实际调用）

来源均为官方 API 文档，链接见 `00-官方文档索引与能力地图.md`。
标注「官方示例」的代码来自文档原文；标注「本项目写法」的是按官方签名组合的实现。

## 1. subdomain · 子域枚举

```yak
ch, err = subdomain.Scan(target,
    subdomain.modes("brute", "search", "zone-transfer"),
    subdomain.mainDict(dictFile),
    subdomain.workerConcurrent(50),
    subdomain.targetTimeout(120),
    subdomain.wildcardToStop(true),
)
for result = range ch { println(result) }
```

常用选项：`dnsServer` / `eachQueryTimeout` / `eachSearchTimeout` / `mainDict` / `recursiveDict` /
`recursive` / `maxDepth` / `targetConcurrent` / `workerConcurrent` / `targetTimeout` /
`wildcardProbeCount` / `wildcardSinkholeVerify` / `wildcardToStop` / `modes`。
`modes` 可取 `search` / `brute` / `zone-transfer`（axfr）。结果流式返回 `chan *SubdomainResult`。

## 2. synscan / servicescan · 端口与服务指纹

```yak
// 官方示例：全连接 + 指纹（不需要原始套接字权限）
ch, err = servicescan.Scan("127.0.0.1", "22,80,443,3306")
die(err)
for result := range ch {
    if result.IsOpen() { println(result.String()); println(result.GetCPEs()) }
}
```

- `servicescan.Scan(target string, ports string, opts...) (chan *fp.MatchResult, error)`：全连接扫描，返回服务/Web 指纹与 CPE。
- `servicescan.ScanOne(target string, port int, opts...) (*fp.MatchResult, error)`：单体同步扫描。
- `servicescan.ScanFromSynResult(res, opts...)`：先用 `synscan` 快速筛端口，再做指纹，兼顾速度与精度。
- 常用选项：`proto("TCP")`、`concurrent(20)`、`active(true)`、`all(true)`、`service(true)`、`web()`、
  `probeTimeout(10)`、`proxy(...)`、`excludePorts`、`excludeHosts`、`nmapRule`、`webRule`、`maxProbes`。
- `synscan.Scan(hosts, ports, opts...)` 是 masscan 式 SYN 半开放扫描，需原始套接字权限（root/管理员）与 libpcap；
  选项含 `callback`、`submitTaskCallback`、`wait`、`rateLimit`、`concurrent`、`outputFile`、`excludeHosts` 等。
- 指纹体系：nmap 原生协议指纹 + wappalyzer Web 指纹 + 用户自定义规则，规范化输出 CPE。

> 本项目默认只用 `servicescan`（全连接、无需提权），符合「无害探测」约束。

## 3. poc · 原始报文级 HTTP

```yak
// 官方示例（本地 mock，可离线验证）
host, port = tcp.MockServe(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
rsp, req = poc.Get(f"http://${host}:${port}/")~
assert rsp.GetStatusCode() == 200
```

- 请求：`poc.Get/Post/Do/Delete/Head/Options(url, opts...) (*lowhttp.LowhttpResponse, *http.Request, error)`；
  `poc.HTTP(i any, opts...) (rsp []byte, req []byte, err error)` 返回**原始报文**；`poc.HTTPEx` 返回结构体。
- **务必设置 `poc.timeout(10)`**；其他选项：`poc.https(true)`、`poc.proxy`、`poc.host`、`poc.body(...)`、
  `poc.replaceHeader/replaceHost/replacePath/replaceMethod/replaceBody`、`poc.session`。
- 原始报文读取：`poc.GetStatusCodeFromResponse(packet) int`、`poc.GetHTTPPacketBody(packet) []byte`、
  `poc.GetHTTPPacketHeader(packet, key) string`、`poc.GetHTTPPacketHeaders(packet) map[string]string`、
  `poc.GetHTTPPacketFirstLine`、`poc.IsResponse`、`poc.AutoUnzipPacketEncoding`。
- `poc.BuildRequest` 只拼包不发包，适合本地调试。
- `poc` 是 `fuzz` / `nuclei` 的底层报文基石；`http` 库是更易用的通用客户端。

## 4. risk · 结构化风险记录

```yak
risk.NewRisk(url,
    risk.title("环境变量配置文件泄露"),
    risk.severity("high"),           // critical/high/warning/info/low
    risk.type("info-exposure"),
    risk.description("..."), risk.solution("..."),
    risk.cve("CVE-2021-22145"),
    risk.request(req), risk.response(rsp),
    risk.details({"evidence": "..."}),
    risk.fromYakScript("reconflow-vuln-rules"),
    risk.potential(false),
)
```

可用选项（22 个）：`title` `titleVerbose` `severity` `level` `type` `typeVerbose` `description` `solution`
`cve` `ip` `parameter` `payload` `request` `response` `appendPacketPairs` `details` `tag` `token`
`runtimeId` `fromYakScript` `potential` `ignore`。
`risk.NewRisk(target string, opts ...yakit.RiskParamsOpt)` 直接入库；`risk.CreateRisk` 返回 `*schema.Risk` 需 `risk.Save`。
查询：`risk.YieldRiskByTarget` / `QueryRisksByKeyword` / `QueryRiskInDatabase`；反连：`risk.NewDNSLogDomain` / `NewHTTPLog` / `CheckDNSLogByToken`。

> 本项目只用 `NewRisk` 做记录，不做反连验证与利用。

## 5. yakit · 输出与进度

`AutoInitYakit()` / `Info` / `Warn` / `Error` / `Success` / `Debug` / `Output(any) error` /
`SetProgress(f float64)` / `SetProgressEx(id, f)` / `NewTable(head...)` / `New*Graph` /
`EnableTable(name, columns)` / `TableData(name, data)` / `StatusCard(id, data, tags...)`。
详见 `02-插件体系与cli参数.md`。

## 6. nuclei / 模板化检测

Yakit 内置模板化漏洞检测能力，对应 `nuclei` / `httptpl` 库与「Yaml 模块」插件类型；
与 `poc`（底层报文）、`fuzz`（批量变异）、`risk`（风险中枢）串联。
本项目 Python 侧的可选增强同样是「有 nuclei 则调用、无则内置规则兜底」，两边口径一致。

## 7. 与 ReconFlow Python 引擎的对照

| 能力 | Python 侧 | Yak 侧 |
| --- | --- | --- |
| 子域 | 被动源 + crt.sh + DNS 字典爆破 + 泛解析检测 | `subdomain.Scan` |
| 端口 | 内置 TCP 连接 + banner 抓取（可选 naabu/nmap） | `servicescan` / `synscan` |
| Web 指纹 | 自研 `fingerprint.detect` | wappalyzer 指纹 + CPE |
| 路径探测 | `ffuf` 优先，内置并发 HTTP 兜底 | `poc` + fuzztag / `fuzz` |
| 漏洞规则 | `vuln_rules.evaluate`（16 个规则族） | `nuclei` 模板 + `risk.NewRisk` |
| 输出 | SQLite + HTML/MD/JSON 报告 | `yakit.Output` 表格/图表 + risk 库 |

**结论**：Yak 生态在协议级探测、指纹库与 GUI 交互上更强；Python 侧在零依赖、任务编排、持久化与报告交付上更可控。二者是互补关系，不是替代。
