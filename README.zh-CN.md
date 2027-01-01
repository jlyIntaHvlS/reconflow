# ReconFlow · 超级网络安全扫描平台

**输入项目名称 + 域名，一键完成渗透测试标准的自动化侦察与漏洞摸排，输出可直接交付的评估报告。**

平台 UI 是唯一入口：所有扫描动作由后端按序触发独立 Python 阶段脚本，界面只负责创建项目、展示实时进度与结果、导出报告。
代码全部为 Python（零第三方依赖），外部工具可用时自动增强，缺失时内置引擎兜底。

---

## 一、快速开始

**启动器 — 按系统选一个即可（Web 界面与 API 三平台一致）**

| 系统 | 一次性安装 | 日常使用 |
| --- | --- | --- |
| macOS | `bash platforms/macos/build-app.sh` | 菜单栏雷达图标：打开平台 · 启动/停止/重启服务 · 日志 · 登录时启动 · `open "reconflow://open"` · `reconflow open\|status\|restart\|stop` |
| Linux | `bash platforms/linux/install.sh`（加 `--autostart` 登录自动起服务） | 应用菜单 → **ReconFlow** · `reconflow open\|start\|stop\|restart\|status\|logs` |
| Windows | `powershell -ExecutionPolicy Bypass -File platforms\windows\install.ps1`（加 `-Login` 登录后自动驻留托盘） | 开始菜单 / 桌面 **ReconFlow** 托盘图标（绿色=运行中）：打开平台 · 启动/停止/重启 · 日志 · `ReconFlow.ps1 -Action status` |

三个启动器都只依赖 Python 3.9+：后台启动 `app/server.py 8848`，等 `/api/health` 就绪后自动打开 `http://127.0.0.1:8848/`。

1. 左侧填写 **项目名称**、**目标域名**，选择档位，勾选 **授权确认**，点击 **开始扫描**。
2. 主区实时显示 8 阶段流水线进度、扫描日志、资产与风险统计；完成后在「评估报告」页打开 HTML 报告或下载 Markdown / JSON。
3. 点阶段卡 / 统计卡会跳到对应数据的筛选清单；每条风险都带解决方案。
4. 在 **设置** 里配置 AI 服务商（OpenAI / DeepSeek / 通义千问 DashScope / 智谱 / Moonshot / OpenRouter / Ollama 或任意 OpenAI 兼容接口），也可以逐个开关扫描功能（被动情报、DNS 字典爆破、端口扫描、敏感路径、规则引擎、nuclei、Yakit）。在 **公司资产** 页开启 **AI 定时巡检**（6/12/24/72 小时或每周）并点确认即可，模型会根据资产清单、本次变化与风险项生成巡检报告。侧边栏里的项目可用 × 删除；公司资产发起的扫描不会出现在单次扫描列表里。

手动启动（不用启动器）：`python3 app/server.py 8848`（端口可改，占用时自动顺延）。服务只监听 `127.0.0.1`。

> macOS 说明：仓库真身在 `~/reconflow`，`~/Documents/GitHub/reconflow` 是软链接（macOS 不允许后台进程读 Documents 真身里的代码）。

### 三档说明

| 档位 | 适用 | 子域 | 端口 | 路径 | 漏洞 |
| --- | --- | --- | --- | --- | --- |
| 快速核验 | 快速看暴露面 | 被动情报 | 12 个高危端口 | Top 40 | 内置规则 |
| 标准（默认） | 日常外部暴露面巡检 | 被动情报 + DNS 字典爆破 | 40 个高危/常见端口 | 全量 130+ | 内置规则 + nuclei（若装） |
| 深度摸排 | 全面资产测绘 | 全量 + 更长超时 | 1-1024 + 扩展端口 | 全量 | 内置规则 + nuclei |

速率、并发、超时、目标数量上限均按档位约束；任务可随时「停止」，已发现结果保留。

---

## 二、流水线与检查项映射

| # | 阶段 | 主要动作 | 对应安全检查项 |
| --- | --- | --- | --- |
| 0 | 授权与范围校验 | 强制授权确认、锁定根域及子域、拒绝内网/回环、工具链自检 | 授权与范围界定 |
| 1 | 子域名枚举 | subfinder、证书透明日志、HackerTarget、RapidDNS、Anubis、DNS 字典爆破、泛解析检测、智能排序与解析验证 | 互联网暴露面梳理、影子资产发现 |
| 2 | DNS 归一 | A/CNAME/NS/MX/TXT、AXFR 检测、C 段聚合、CDN 识别 | 资产梳理、攻击路径预判 |
| 3 | 存活与指纹 | httpx + 内置 HTTP 双协议探测、标题/状态码/响应头、Wappalyzer 式指纹、Shodan 兼容 favicon hash、TLS/证书核查 | Web 资产识别、指纹库、传输保密性 |
| 4 | 端口与服务 | nmap/naabu 优先，内置 TCP connect + banner 兜底，服务映射 | 端口扫描、服务识别、高危端口收敛 |
| 5 | 敏感路径 | ffuf 优先，内置并发探测 + 软 404 过滤，专项字典 130+ | 敏感信息清理、未授权访问、管理后台暴露 |
| 6 | 漏洞检测 | 内置规则引擎 + 可选 nuclei（限定 severity、排除 dos/fuzz/bruteforce/headless） | 漏洞扫描、渗透测试、基线检查、口令入口排查 |
| 7 | Yakit 原生能力增强 | 通过桥接阶段调用 Yak 原生风险脚本，NDJSON 事件合并进风险项与报告；未装 Yak 引擎时自动跳过 | Yakit/Yaklang 能力融合 |
| 8 | 报告生成 | 风险评级、证据链、修复建议、整改优先级，输出 HTML/MD/JSON | 检查范围及结果上传附件、整改闭环 |

### 内置检测覆盖（40+ 规则）

- **互联网暴露面**：高危端口（Redis/ES/Docker API/RDP/SMB/数据库等）、影子/测试/默认页面、管理后台与登录入口
- **未授权访问**：Actuator/HeapDump、Swagger、Druid、Nacos、Jenkins、Tomcat Manager、WebLogic console、phpMyAdmin、Solr、ES `_cat`、Kibana、Grafana、MinIO
- **敏感信息泄露**：`.env`/`.git`/`web.config`/备份包/数据库 dump、页面密钥与凭据特征、目录列表、堆栈与报错、phpinfo
- **安全配置缺陷**：CSP/HSTS/X-Frame-Options/nosniff/Referrer-Policy、Cookie 属性、CORS 任意源、危险 HTTP 方法、版本泄露
- **已知高危漏洞**：组件指纹 → 版本比对（Apache 2.4.49/2.4.50、Struts2、ThinkPHP、WebLogic、Jenkins、Confluence、ProxyLogon、Spring4Shell、Shiro、Nacos、泛微/致远/用友等），标注「疑似需验证」
- **传输与证书**：证书过期/临期/自签名、TLS 1.0/1.1、明文 HTTP 访问
- **域名与解析**：子域接管线索（CNAME 指向云服务商且无 A 记录）、DNS 泛解析、AXFR 未限制

每条风险含：严重性（严重/高危/中危/低危/信息）、分类、资产与 URL、规则编号、CVE/CWE/OWASP 映射、描述、**证据**、**整改建议（中英双语）**、可信度（确认/疑似）、CVSS 参考值。

---

## 三、架构

```
UI（单页） ──HTTP API──> 平台服务 ──> SQLite（项目/任务/资产/端口/漏洞/日志/阶段）
                            │
                            └─> 编排器：按序以子进程触发 8 个独立阶段脚本
                                        │ stdout NDJSON 事件流
                                        └─> 实时落库 + 进度/日志推送给 UI
```

- **零第三方依赖**：仅 Python 标准库（`http.server`/`sqlite3`/`urllib`/`ssl`/`socket`/`concurrent.futures`），双击即用。
- **脚本化触发**：每个阶段是 `stages/` 下可独立执行的 Python 脚本，接受 `--work/--target/--profile/--stage`，输出 NDJSON 事件；编排器负责超时、取消、错误隔离（单阶段失败不阻断后续）。
- **工具链自适应**：`subfinder`/`httpx`/`ffuf`/`nmap`/`naabu`/`nuclei`/`dig` 存在则调用增强，缺失时纯 Python 实现兜底，检测结果不因此出现空洞。
- **数据落库**：SQLite WAL，任务、资产、端口、漏洞、日志、阶段状态全部持久化，刷新页面后可继续查看，进行中的扫描不会因刷新中断；项目可重复发起新任务做复测对比。
- **公司资产**：一个公司可填多个根域名；定时扫描（关闭 / 每天 / 每周）维护滚动资产清单，新增资产标红色 `+`，消失资产进入「已消失资产」列表。
- **AI 巡检**：设置页配置 OpenAI 兼容模型（GPT / DeepSeek / Qwen / 智谱 / Moonshot / OpenRouter / Ollama / 自定义），公司资产页可开启定时 AI 巡检并生成巡检报告。
- **功能开关**：设置页可单独启用/停用被动情报、DNS 爆破、端口扫描、敏感路径、规则引擎、nuclei、Yakit，不勾选的扫描阶段直接跳过。

### 目录

```
app/        平台服务、数据层、编排器、AI 模块、静态 UI
engine/     引擎公共库、指纹库与 CVE 映射、漏洞规则库、修复建议英文库（fix_en.py）
stages/     8 个独立阶段脚本（全部扫描动作由此触发）
yak/        6 份可运行的 Yakit/Yaklang 原生脚本（.yak）
docs/yakit/ Yakit 官方文档笔记、语法/API 速查与集成说明
platforms/  macOS / Linux / Windows 启动器
wordlists/  子域名字典、敏感路径字典、通用路径字典
tests/      标准库 unittest 回归测试（`python3 -m unittest discover -s tests -v`）
docs/       集成说明（Yakit / Yaklang 对照见 docs/YAK-INTEGRATION.md）
data/       SQLite 数据库（不入库）
output/     每次任务的原始产物与报告（不入库）
```

---

## 四、安全与合规

- **仅用于你拥有或已获书面授权的目标**。UI 强制勾选授权确认，服务端每次启动都显式校验（缺少 `authorized: true` 一律拒绝）；平台拒绝未授权启动。
- 本地 API 加固：变更类请求必须为 `application/json` 且 `Origin`（如有）须为本机来源，阻断跨站表单/CSRF；响应带 `nosniff` / `X-Frame-Options: SAMEORIGIN` / `Referrer-Policy: no-referrer`；服务仅监听 `127.0.0.1`。
- 范围锁定：所有目标必须是输入根域或其子域（含其解析出的 IP），默认拒绝私有/回环/保留地址，防止 SSRF 打到内网或越界。
- 全部动作均为**无害黑盒探测**：不做漏洞利用、不做口令爆破、不做 DoS、不执行破坏性载荷；nuclei 若启用会排除危险模板标签。
- 疑似项须由安全工程师人工复核；报告不构成对目标系统安全性的保证。
- 凭据一律走环境变量，不写入仓库或日志。

---

## 五、常见问题

| 现象 | 说明 |
| --- | --- |
| 外部工具一个都没装 | 内置 Python 引擎独立完成全部 8 个阶段，功能不缺失，只是被动情报/模板覆盖略少 |
| 子域名特别多但存活很少 | 被动源会掺入证书透明日志噪声；引擎已做价值排序 + 解析验证优先，可在「资产清单」按类型筛选 |
| 想加速 | 选「快速核验」；或在任务中点「停止」提前结束，已发现结果保留 |
| 报告打不开 | 仅任务完成后生成；也可直接看 `output/<任务目录>/report.html` |
| 端口被占用 | 服务自动顺延端口，启动终端会打印实际地址 |

---

## 六、Yakit 文档与脚本

仓库内置了 Yakit / Yaklang 原生能力资产，与 Python 引擎互补：

- `docs/yakit/00` 官方文档索引与能力映射（条目均附 yaklang.com / yaklang.io / 官方 GitHub 链接）
- `docs/yakit/01` Yaklang 语法速查
- `docs/yakit/02` 插件体系与 `cli` 参数 → GUI 表单映射
- `docs/yakit/03` 安全能力 API 速查（`subdomain` / `servicescan` / `poc` / `risk` / `yakit` / `nuclei`）
- `docs/yakit/04` 集成说明、事件协议、实测踩坑与边界
- `yak/reconflow_scan.yak` 一键插件（自动表单、进度条、表格、饼图、原生风险）
- `yak/10~50` 五份与平台阶段对应的独立脚本

Yakit 客户端里用作「Yak 原生模块」插件，或从命令行运行：

```bash
yak yak/reconflow_scan.yak --target example.com --profile standard
```

装了 `yak` 引擎时，Yakit 阶段（第 7 阶段）会调用 `yak/50_vuln_rules.yak`，把它的 NDJSON 事件桥接进平台并合并到 `vulns.json` / `summary.json`，UI 与三种报告格式口径一致；未装引擎时该阶段自动跳过，不影响其余检查项。

---

## 七、界面语言

界面默认 **English**；右上角 `中文` / `EN` 按钮切换（选择记在 `localStorage` 的 `rf-lang`）。风险修复建议（Solution）在英文界面显示英文版，中文界面显示中文版，报告中两者都会给出。

## 八、纯 Python 引擎、SQLite 存储与本地靶场

- **扫描 / 爆破 / 渗透检测全部由 Python 脚本驱动**（`engine/async_scan.py`、`engine/extra_checks.py`）：asyncio 异步 + 全局令牌桶限速（带抖动）+ 单主机并发上限 + 软 404 基线，尽量温和，避免被 WAF 拦或把出口 IP 封掉。nmap/naabu/httpx/ffuf/nuclei 只是可选外部工具，「Python 异步引擎」开关默认开启。
- **所有阶段结果都存进 SQLite**（`data/reconflow.db` 的 `stage_data` 表），macOS / Windows / Linux 行为一致；只有渲染好的报告还在 `output/` 下。
- **本地靶场**：`python3 lab/vuln_lab.py --port 8081`（只绑 127.0.0.1），然后扫 `lvh.me`；里面有 .git、.env、备份包、actuator/heapdump、WEB-INF、phpinfo、CORS 反射、开放重定向、默认口令 admin/admin。

## 九、安装依赖（一条指令）

ReconFlow 只用 Python 标准库，**不需要任何第三方包**。按文档要求跑一条安装指令即可：

```bash
python3 -m pip install -r requirements.txt
```

可选外部程序（都可以不装，纯 Python 引擎已覆盖）：`nuclei`、`naabu`、`subfinder`、`httpx`、`ffuf`、`yak`。
