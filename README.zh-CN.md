# ReconFlow · 外部攻击面与暴露面评估平台

**纯 Python 安全评估平台：输入一个域名 → 得到子域名、存活主机、端口、敏感路径、漏洞、主动渗透验证结果与可交付报告。自托管、跨平台、零第三方依赖。**

[English](README.md) · `中文`

[![release](https://img.shields.io/github/v/release/jlyIntaHvlS/reconflow)](https://github.com/jlyIntaHvlS/reconflow/releases/latest)
[![python](https://img.shields.io/badge/python-3.9%2B-blue)](https://www.python.org/)
[![deps](https://img.shields.io/badge/dependencies-none-brightgreen)](requirements.txt)
[![platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Windows-lightgrey)](#快速开始)

## 界面截图

| 单次扫描总览 | 公司资产 | 设置与 AI |
| --- | --- | --- |
| ![单次扫描](https://raw.githubusercontent.com/jlyIntaHvlS/reconflow/main/docs/screenshots/overview.png) | ![公司资产](https://raw.githubusercontent.com/jlyIntaHvlS/reconflow/main/docs/screenshots/company.png) | ![设置](https://raw.githubusercontent.com/jlyIntaHvlS/reconflow/main/docs/screenshots/settings.png) |

---

## 为什么选 ReconFlow

- **一条流水线，九个阶段**：授权门禁 → 子域名枚举 → DNS 归一 → 存活与指纹 → 端口 → 敏感路径 → 漏洞规则 → **主动渗透验证** → 报告。
- **纯 Python asyncio 引擎**：macOS / Linux / Windows 开箱即用，不需要 pip 依赖（装了 `nuclei`、`naabu`、`subfinder`、`httpx`、`ffuf`、`yak` 时自动增强覆盖）。
- **不只是扫描，还会主动验证**：错误型 / 布尔盲注 / 时间盲注 SQL 注入；反射型 XSS（含 polyglot 载荷）；**CSRF（无令牌 POST 表单）、目录穿越（/etc/passwd 只读探针）、SSRF（云元数据/回环探针）**；Cookie 属性检查（HttpOnly / Secure / SameSite）；JS 硬编码凭据检测（AWS/GitHub/大模型 key、私钥、JWT…）；arjun 风格参数发现；Wayback 历史 URL 发现；限深同域爬虫；子域名接管检测；验证码页面交给 AI 评估。
- **克制、防封禁**：令牌桶限速 + 抖动、**遇到 429/WAF 拦截自动降速**、轮换 User-Agent、可选代理池（`RECONFLOW_PROXY` / `RECONFLOW_PROXIES`）、被 WAF 拦时用 sqlmap 风格 tamper 编码重试；每一次被拦都会作为「扫描问题」暴露出来。
- **扫描中遇到的问题都暴露**：单次扫描和公司资产页都会列出 issues —— 哪些主机有 WAF/CDN（内置 178 家指纹）、哪些请求被限流/拦截、哪些端口疑似被防火墙过滤、哪些验证码没能做 AI 评估。
- **178 家 WAF/CDN 指纹**、130+ 敏感路径、40+ 内置漏洞规则，每条修复建议中英双语（英文优先、中文补齐）；可选 nuclei / Yakit 增强。
- **内置 AI 助手**：支持 OpenAI、DeepSeek、通义千问、智谱、Moonshot、OpenRouter、Ollama 及任意 OpenAI 兼容接口；支持公司级定时巡检报告与验证码 AI 评估。
- **公司资产视图**：录入公司域名、按需或定时扫描、对比多次扫描的新增/减少资产；公司扫描不与单次扫描混在一起。
- **全部存入 SQLite**（`data/reconflow.db`）并自动在线备份（`data/backups/`）；界面中英双语（默认英文，可切中文）；设置页有逐项功能开关。
- **自带本地漏洞靶场**（`lab/vuln_lab.py`）用于自测，每类规则都经过靶场验证。

---

## 快速开始

### 方式 A — 下载 Release 包（最快）

1. 到 [Releases](https://github.com/jlyIntaHvlS/reconflow/releases/latest) 下载最新 **ReconFlow 发布包** 并解压。
2. 运行对应系统的启动器（或者直接 `python3 app/server.py 8848`）。
3. 打开 <http://127.0.0.1:8848/> —— 填项目名、你的**自有/授权**域名，选档位，勾选授权确认，开始扫描。

```bash
python3 -m pip install -r requirements.txt   # 可选：纯标准库，无需安装任何依赖
python3 app/server.py 8848                   # 手动启动（仅监听 127.0.0.1）
```

### 方式 B — 图形启动器（一次安装）

| 系统 | 安装 | 日常使用 |
| --- | --- | --- |
| macOS | `bash platforms/macos/build-app.sh` | 菜单栏雷达图标：打开平台 · 启动/停止/重启 · 日志 · 开机自启 · `reconflow open\|status\|restart\|stop` |
| Linux | `bash platforms/linux/install.sh`（可加 `--autostart`） | 应用菜单 → **ReconFlow** · `reconflow open\|start\|stop\|restart\|status\|logs` |
| Windows | `powershell -ExecutionPolicy Bypass -File platforms\windows\install.ps1`（可加 `-Login`） | 开始菜单/桌面 **ReconFlow** 托盘图标 · `ReconFlow.ps1 -Action status` |

启动器只需要 Python 3.9+：后台启动 `app/server.py 8848`，等待 `/api/health` 就绪后打开界面。

### 方式 C — 本地靶场先练手

```bash
python3 lab/vuln_lab.py --port 8081   # 本地故意留洞的演示站点（仅 127.0.0.1）
# 在界面里扫描 lvh.me（大多数系统解析到 127.0.0.1）即可演练全部规则
```

### 扫描档位

| 档位 | 适用 | 子域名 | 端口 | 路径 | 检查 |
| --- | --- | --- | --- | --- | --- |
| 快速 | 快速暴露概览 | 被动情报 | 12 个高危端口 | Top 40 | 内置规则 |
| 标准（默认） | 常规外部暴露复核 | 被动 + DNS 爆破 | 40 个常见/高危端口 | 全量 130+ | 内置规则 + nuclei（已装时） |
| 深度 | 全量资产测绘 | 全部来源 + 更长超时 | 1–1024 + 补充端口 | 全量 | 内置规则 + nuclei |

速率、并发、超时和目标上限按档位设了边界；任务随时可取消并保留已有结果。

---

## 功能清单

### 九阶段流水线

| # | 阶段 | 做了什么 |
| --- | --- | --- |
| 0 | 授权门禁 | 必选授权确认、根域范围锁定、拒绝内网/回环目标、工具链自检 |
| 1 | 子域名枚举 | subfinder、证书透明日志、HackerTarget、RapidDNS、AnubisDB、DNS 字典爆破（asyncio 限速）、泛解析检测与 IP 指纹去重 |
| 2 | DNS 归一 | A/CNAME/NS/MX/TXT、AXFR 探测、C 段聚合、CDN 识别、本地 DNS 被过滤时 **DoH 兜底解析** |
| 3 | 存活与指纹 | httpx + 内置双协议 HTTP 探测、标题/响应头、组件指纹、favicon 哈希、TLS/证书检查、**WAF 指纹（178 家产品）** |
| 4 | 端口与服务 | 优先 nmap/naabu，内置 asyncio TCP 探测 + banner 兜底；被过滤端口记为防火墙 issue |
| 5 | 敏感路径 | 优先 ffuf，内置 asyncio 探测 + 软 404 基线；纳入非标准 Web 端口；130+ 精选路径 |
| 6 | 漏洞检测 | 40+ 内置规则、CORS / 开放重定向 / 可选默认口令检查、**子域名接管**（can-i-take-over-xyz 指纹）、可选 nuclei（限制严重级别，排除 dos/fuzz/bruteforce） |
| 7 | 主动渗透 | SQLi（错误/布尔盲注/时间盲注）、反射型 XSS（script + polyglot）、JS 凭据与接口提取、参数发现、Wayback CDX、限深同域爬虫、验证码检测 → **AI 验证码评估**；**被 WAF 拦时自动降速 + tamper 编码重试** |
| 8 | Yakit + 报告 | 可选 Yak 原生脚本；HTML / Markdown / JSON 报告，含证据、双语整改建议（英文优先）、严重级别与优先级 |

### 扫描问题（issues）—— 问题本身就是产出

每次扫描都会记录 issues，单次扫描页直接展示，公司资产页汇总最近一次：

- `waf` —— 主机前面有 WAF / 防护产品（给出具体名称）
- `blocked` —— 请求收到 HTTP 429 / WAF 拦截页（被限流或封 IP）—— 限速器会自动降速
- `firewall` —— 探测的端口全部超时，疑似被防火墙过滤
- `captcha` —— 发现验证码但 AI 未配置或评估失败

### 渗透与发现细节

- **SQL 注入**：引号 + sqlmap 风格报错预言机（`EXTRACTVALUE`、`GTID_SUBSET`）、布尔盲注（`'1'='1` 与 `'1'='2` 响应长度差）、时间盲注（`SLEEP(2)` 延迟对比）。保守策略：盲注只测前 8 个 URL，载荷非破坏性。
- **XSS**：先 `<script>` 载荷再 XSStrike 风格 polyglot `'"><svg/onload=…>`；仅在 HTML 响应且载荷原样回显时成立。
- **WAF 绕过检测**：原始载荷被拦后自动用 tamper 编码（space2comment、randomcase、charencode、double-urlencode）重试，成功则报 `RF-SQLI-04 WAF 可被 tamper 编码绕过`。
- **凭据检测**：私钥块、AWS AKIA、GitHub Token、OpenAI/LLM key、Google API Key、阿里云/腾讯云 Key、Stripe/Slack Token、JWT、硬编码密码/API key。
- **防封禁**：共享令牌桶限速（rps + 15% 抖动）、单主机并发上限、`slow_down()/speed_up()` 自适应、UA 池轮换、`RECONFLOW_PROXY` / `RECONFLOW_PROXIES` 代理池、可选 `RECONFLOW_SPOOF_XFF=1`、指数退避，以及每次被拦记录 `blocked` issue。

### AI 助手

- 设置 → AI：预设 8 家服务商（OpenAI、DeepSeek、通义千问、智谱、Moonshot、OpenRouter、Ollama、自定义 OpenAI 兼容），填 base URL、模型、API key，支持「测试连接」。
- 公司资产页：开启 **AI 定时巡检**（6 / 12 / 24 / 72 / 168 小时），确认后立即巡检或按计划运行；报告按当前语言整篇生成。
- 阶段 7 发现的验证码页面会交给已配置的 AI 做类型/强度/自动化测试思路评估。

### 平台能力

- **公司资产**：录入公司域名 → 发起扫描 → 查看活跃资产与两次扫描间**新增/移除变化**、最近 issues 与 AI 报告；公司扫描不出现在单次扫描列表。
- **功能开关**（设置页）：被动情报、DNS 爆破、端口扫描、路径探测、规则引擎、nuclei、Yakit、Python asyncio 引擎、默认口令探测（默认关闭）、渗透测试、AI 验证码评估、主动发现（Wayback / JS / 参数发现）。
- **双语界面**（默认英文，可切中文），修复建议英文优先、中文兜底。
- **存储**：SQLite（`data/reconflow.db`）存项目/任务/资产/端口/漏洞/日志/阶段数据/issues/设置/AI 报告；后台在线备份到 `data/backups/`；启动时自动收尾孤儿任务。
- **启动器**：macOS 菜单栏应用、Linux 桌面项 + CLI、Windows 托盘 + PowerShell/VBS。

---

## 致谢 —— 我们从哪些开源项目学来的

ReconFlow 站在开源安全社区的肩膀上（逐行学习笔记见 [`docs/LEARNING_LOG.md`](docs/LEARNING_LOG.md)）：

| 项目 | 学到的并已落地 |
| --- | --- |
| [enableSecurity/wafw00f](https://github.com/enableSecurity/wafw00f) | 解析 179 个插件为 178 家 WAF/CDN 指纹（header / cookie / body 规则）→ `engine/data/waf_signatures.json` + `engine/waf.py` |
| [sqlmapproject/sqlmap](https://github.com/sqlmapproject/sqlmap) | 报错预言机（`EXTRACTVALUE`、`GTID_SUBSET`）、布尔盲注与时间盲注设计；**86 个 tamper 脚本** → 4 种编码 + 被拦重试（`engine/evasion.py`） |
| [s0md3v/XSStrike](https://github.com/s0md3v/XSStrike) | 上下文载荷思路、polyglot XSS 载荷、编码器思想 |
| [swisskyrepo/PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) | SQLi 错误/布尔/时间载荷模式、WAF 绕过要点 |
| [0xInfection/Awesome-WAF](https://github.com/0xInfection/Awesome-WAF) | 绕过技巧：代理轮换、混合/双重编码、注释与大小写混淆 |
| [EdOverflow/can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz) | 25 条子域名接管指纹 → `engine/takeover.py`，规则 `RF-TAKEOVER` |
| [trufflesecurity/trufflehog](https://github.com/trufflesecurity/trufflehog) · [gitleaks/gitleaks](https://github.com/gitleaks/gitleaks) | 高置信度凭据正则（AWS/GitHub/LLM key、私钥、JWT、API key 赋值） |
| [GerbenJavado/LinkFinder](https://github.com/GerbenJavado/LinkFinder) | 5 分支端点正则原样移植（`discovery._LINKFINDER_RE`） |
| [003random/getJS](https://github.com/003random/getJS) | `script[src]` + 懒加载 `data-src` 提取、解析/过滤流水线思想 |
| [hakluke/hakrawler](https://github.com/hakluke/hakrawler) | `<form action>` 提取、范围内主机过滤正则、爬取超时处理 |
| [s0md3v/Arjun](https://github.com/s0md3v/Arjun) | 常见参数名反射发现（arjun-lite） |
| [gau](https://github.com/lc/gau) / Wayback CDX | 经 CDX API 的历史 URL 发现（每域名 1 次请求） |
| [projectdiscovery/katana](https://github.com/projectdiscovery/katana) | 同域、限深、URL 哈希去重的小爬虫（`discovery.crawl`） |
| [projectdiscovery/dnsx](https://github.com/projectdiscovery/dnsx) | 泛解析自动过滤思路、DoH 兜底解析（`common.doh_resolve`） |
| [projectdiscovery/tlsx](https://github.com/projectdiscovery/tlsx) | TLS/证书检查字段 |
| [projectdiscovery/cdncheck](https://github.com/projectdiscovery/cdncheck) | CDN/WAF 识别数据 |
| [projectdiscovery/nuclei](https://github.com/projectdiscovery/nuclei) · [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) | 模板引擎接入、按严重级别限定的模板运行 |
| [projectdiscovery/subfinder](https://github.com/projectdiscovery/subfinder) · [httpx](https://github.com/projectdiscovery/httpx) · [naabu](https://github.com/projectdiscovery/naabu) | 作为可选引擎、被动来源与探测字段 |
| [ffuf/ffuf](https://github.com/ffuf/ffuf) · [epi052/feroxbuster](https://github.com/epi052/feroxbuster) · [maurosoria/dirsearch](https://github.com/maurosoria/dirsearch) | 限速/延迟/自动校准参数思想、软 404 基线过滤与字典扩充 |
| [lissy93/web-check](https://github.com/lissy93/web-check) | 一站式暴露检查清单与证据呈现 |
| [Yakit](https://github.com/yaklang/yakit) / Yaklang | 经桥接阶段的 Yak 原生风险脚本（可选） |

---

## 架构与目录

```
app/        标准库 HTTP 服务 + SQLite 数据层 + 编排器 + AI 客户端 + 双语界面（app/static）
stages/     01_subdomain 02_dns 03_alive 04_ports 05_paths 06_vulns 07_report 08_yakit 09_pentest
engine/     common（HTTP/DNS/TLS/探测）、async_scan（asyncio 原语）、discovery、pentest、evasion、
            waf、takeover、extra_checks、fingerprint、vuln_rules、fix_en、data/{waf_signatures,takeover}.json
lab/        本地漏洞靶场（自测目标）
platforms/  macOS（菜单栏应用）、linux（install.sh）、windows（ps1/vbs）
wordlists/  子域名/路径字典； yak/ Yak 脚本； tests/ 单元测试； docs/ 学习笔记
```

- API：`GET /api/health`、`/api/state`、`/api/settings`、`/api/tasks/<id>`（含 `/assets /ports /vulns /logs /issues /report`）、`/api/companies/<id>`（含 `/ai`、`/ai/run`），`POST /api/projects`、`/api/settings`、`/api/settings/test`，`DELETE /api/projects/<id>`。
- 编排器与阶段之间的事件协议：NDJSON（`log`、`record`、`stat`、`progress`、`action`、`report`、`error`、`issue`）。

---

## 安全与合规

- 每个项目强制**授权确认**并校验目标在范围内；除显式使用自带本地靶场外，拒绝内网/回环目标。
- **只扫描你拥有或获得书面授权的域名。**
- 主动验证载荷仅用于探测、非破坏性（不提取数据、不做拒绝服务）；爆破类探测使用自带字典，且仅可用于授权资产。
- 观测到拦截会记录并自动降速；请遵守速率限制与当地法律。

## 常见问题

- **缺外部工具能用吗？** 能 —— 内置 asyncio 引擎覆盖所有阶段；安装 `nuclei`、`naabu`、`subfinder`、`httpx`、`ffuf`、`yak` 可额外增强。
- **服务打不开？** 看 `reconflow status` / `logs`（macOS：`~/Library/Logs/ReconFlow/service.log`）；默认端口 8848。
- **数据想回滚？** 停服务后从 `data/backups/reconflow-*.db` 恢复。
- **Yakit 文档**：见 [`docs/yakit/`](docs/yakit/) 与 [`docs/YAK-INTEGRATION.md`](docs/YAK-INTEGRATION.md)。

*用 Python 标准库、asyncio，以及对所学习开源作者的敬意构建。*
