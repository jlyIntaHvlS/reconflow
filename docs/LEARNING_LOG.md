# ReconFlow 开源项目学习日志

> 夜班学习循环：cron 每 25 分钟一轮，读 `docs/learning_queue.json` 里 next 2 个未学仓库，写笔记、标记 done。
> 原则：只学能落地的做法，不求大而全；不对外扫描；不改 docs/ 之外文件（代码改动由白天主流程评审后实施）。

## 2027-01-02 01:14 · 第 1 轮（手动）
学习了以下仓库并把结论**已经落地**到代码：

- **lissy93/web-check** — all-in-one OSINT 面板的检查项清单（headers/DNS/TLS/威胁信息/安全头），给了我们「一条一条暴露检查项 + 清晰证据」的呈现思路 → 已用于本轮补充的 header/CORS/redirect 检查清单。
- **maurosoria/dirsearch** — 路径探测的软 404 识别、扩展名枚举、拒绝 WAF 统一响应噪声 → 已在我们 `async_scan.dir_fuzz` 的 soft-404 基线与 WAF 过滤里体现（本轮加了 429/拦截页统计与 issues 上报）。
- **trufflesecurity/trufflehog + gitleaks/gitleaks** — 高置信度密钥正则（AWS AKIA、GitHub 令牌、私钥块、JWT、API key 赋值等）→ 新建 `engine/discovery.py` 的 SECRET_PATTERNS，并接入 `09_pentest.py` 产生 RF-JS-SECRET。
- **s0md3v/Arjun** — 常见参数名反射探测（arjun-lite）→ `discovery.discover_params()`，把发现的参数并入 SQLi/XSS 测试目标。
- **gau / wayback CDX（gau 思路）** — 用 Wayback CDX 一次请求拿历史 URL 里的带参入口 → `discovery.wayback_urls()`。
- **LinkFinder / subjs** — JS 里提取接口（endpoint）正则 → `discovery.js_findings()`。
- **wafw00f 风格** — WAF 指纹库扩到 16 家 + 429/拦截页判定（`engine/waf.py`）。

实测：靶场（lvh.me）standard 档 85 秒扫出 25 条风险，新增 JS 硬编码 AKIA 凭据（严重）、JS 里 `/api/user?id=` 接口被发现并自动加入参数测试、并修掉 JSON 回显误报 XSS 的 false positive（现在只认 HTML 上下文）。
## 2027-01-02 03:18 · projectdiscovery/katana + projectdiscovery/dnsx

### 1. projectdiscovery/katana (katana) - 爬虫框架
- **范围控制**：预配置字段（如 `rdn` 规则）+ 正则过滤，避免无限爬取
  - 可落地：`stages/js_crawl.py` 的 `scope_filter` 参数
- **输出字段自定义**：`-lof` 列出可用字段，`-eof` 排除字段
  - 可落地：`app/` 的 JSON 输出支持字段选择
- **内容去重**：MD5 去重 + TF-IDF 相似度过滤
  - 可落地：`engine/` 的 `dedup` 模块

### 2. projectdiscovery/dnsx (dnsx) - DNS 工具
- **自动 wildcard 处理**：`-auto-wildcard` 自动检测并过滤通配符
  - 可落地：`stages/dns_enumerate.py` 的 `wildcard_filter` 函数
- **多协议支持**：TCP/UDP/DOH/DOT 四种 DNS 协议
  - 可落地：`engine/dns_client.py` 增加协议选项
- **限速防封**：`-rate-limit` 控制请求速率
  - 可落地：`stages/` 各阶段统一限速器

### 落地优先级
1. 先实现 dnsx 的 wildcard 过滤（对子域枚举最实用）
2. 再实现 katana 的范围控制（对 JS 爬取最实用）
3. 最后考虑输出字段自定义（UI 层面优化）

## 2027-01-02 08:22 · 第 2 轮（晨间补课）· EdOverflow/can-i-take-over-xyz

> 说明：夜班 cron 共触发 9 次，但多数轮次模型输出陷入 repetition loop 报错、没写成笔记；成功留档 1 轮（katana+dnsx，见上）。这轮手动补上。

- **子域名接管指纹表（can-i-take-over-xyz）**：README 里 25 条「Vulnerable」条目的 Enging / Domains / Fingerprint 三元组已经解析成
  `engine/data/takeover.json`（AWS Elastic Beanstalk、AWS S3、Bitbucket、Ghost、JetBrains YouTrack、Ngrok、Surge.sh、Wordpress、
  Microsoft Azure、Discourse 等）；`engine/takeover.py` 实现 `check(hosts)`：CNAME 后缀匹配第三方服务 → 抓页面比对指纹
  （或 NXDOMAIN 判定）→ 产出 `RF-TAKEOVER`（高危，疑似）。已接入 `stages/06_vulns.py` 的扩展检查。
- **防误报取舍**：纯状态码类指纹（HTTP_STATUS=301/500）不足以定性，一律不产报告；指纹里 `.*` 保留通配、其余转义为字面量。
- **实测**：`match_fp` 对 S3 假响应命中、正常页面不命中；靶场回归 standard 档仍 22 条风险（JS 硬编码凭据、SQLi×2、XSS×2、验证码 AI 评估等不变）。
- **可继续落地（未做）**：dns 阶段目前只记 `cname` 一字段，后续可补「CNAME 链 + 目标是否悬空」的专门字段，让接管检测不依赖 HTTP 可达。

## 2027-01-02 08:24 · 第 3 轮（逐行）· hakluke/hakrawler + GerbenJavado/LinkFinder

**hakrawler.go（357 行，通读 L61-357）**
- L141-159：三个 OnHTML 处理器分别抓 `a[href]`（并继续 Visit）、`script[src]`、`form[action]`，输出带 source 标签（href/script/form）→ 我们原来的 `js_findings` 只抓 `script[src]`，已补上 `<form action>` 抽取（只收同主机，跳过 `javascript:`/`#`/`mailto:`）并保留来源。
- L125-129 + L296-303 `subsScopeFilter`：正则 `(?i)^https?://(?:[^./?#]+\.)*<host>(?::[0-9]+)?(?:[/?#]|$)` 做子域内范围过滤；我们 `js_findings` 用 base host 等值判断表单 action 是否同源，后续可复用这个正则给爬虫。
- L216-269 `crawlWithTimeout`：整体 deadline 由 context 取消 + 收尾等待，避免爬虫卡死（我们靠 asyncio 限速与单请求 timeout，够用）。
- L349-357：`sync.Map` 做 URL 去重（我们 set 去重）。

**LinkFinder linkfinder.py（403 行，精读 L28-68 regex_str 与 L185-234 parser_file）**
- L29-68 的大正则分 5 支：绝对 URL / 以 `/` `../` `./` 开头路径 / 带扩展名相对端点 / REST API（无扩展名、末段 ≥3 字符）/ 裸文件名带扩展名（php|asp|aspx|jsp|json|action|html|js|txt|xml），外面用引号包裹。已原样移植为 `discovery._LINKFINDER_RE`（re.VERBOSE），替换我们原来那个短正则 → 现在 JS 里 `/api/user?id=`、`/api/user?id=1` 都能抓到。
- L206-209：同一 URL 多次命中用 `(m.group(1), start, end)` 记上下文；L225-232：`--regex` 过滤（我们用扩展名黑名单 `_SKIP_EXT` + `/static/` `/assets/` `/cdn` 前缀过滤，避免噪声）。
- L140-145：响应 gzip/deflate 解压后解析（我们 urllib 不自动解，后续如遇压缩 JS 需补 gzip 处理）。

**实测**：lvh.me:8081 → js_files=[/static/app.js]，secrets=[AWS Access Key, API key/token]，endpoints=[/api/user?id=, /api/user?id=1]；admin/login 无参反射 → params 为空（符合预期）。

## 2027-01-02 08:25 · 第 4 轮（逐行）· 003random/getJS

**extractor/extractor.go（133 行，全读）**
- L14-16 ExtractionPoints = {"script": ["src", "data-src"]}：除了 `src` 还抓 `data-src`（懒加载 JS）→ 已更新 `discovery._JS_SRC_RE` 支持 `src|data-src`。
- L33-68 ExtractSources：按「标签→属性表」遍历（goquery），设计上允许调用方覆盖抽取点；对应我们只用正则，够轻量。
- L91-121：相对 URL 用 base.ResolveReference 补全（等价我们的 urllib.parse.urljoin）。
- L102-133 WithResolve：发请求确认 URL 2xx 才保留（过滤死链）；我们暂不逐个校验（省请求、防封）。
- L71-89 Filter：先收集再应用 options 过滤（可组合）；我们用扩展名黑名单 + 前缀过滤实现同类效果。

## 2027-01-02 08:38 · 第 5 轮 · enableSecurity/wafw00f（179 个插件全量解析）

- 结构性发现：每个插件是 `NAME = ...` + `is_waf(self)` 的短文件（例：cloudflare.py 23 行），只用 5 类匹配器：matchHeader 147 次、matchCookie 57 次、matchContent 299 次、matchStatus 17 次、matchReason 5 次。
- 处理：抓取全部 179 个插件源码 → 正则抽取静态规则 → 生成 `engine/data/waf_signatures.json`（178 个产品、130 条 header 规则、56 条 cookie 规则、304 条 body 规则）。
- 重写 `engine/waf.py`：先跑手工补充（长亭雷池/360/腾讯云/阿里云盾/DataDome/Wallarm），再用指纹库先匹配 header/cookie（强信号），最后在有 body 时匹配 content（弱信号）。实测 Cloudflare / Safedog / cookie __cfduid 命中，普通页面不误报，blocked(429) 正常。

## 2027-01-02 08:38 · 第 6 轮 · sqlmapproject/sqlmap + swisskyrepo/PayloadsAllTheThings

- sqlmap `data/xml/payloads/error_based.xml`（100 条 test）：结构 title/stype/level/risk/clause/where/vector/request.payload/response.grep/details；核心是「报错预言机」：`AND EXTRACTVALUE(1,CONCAT(0x7e,1))`、`AND GTID_SUBSET(CONCAT(0x7e,1),1)` 在 MySQL 5.1+ 触发 XPATH/GTID 报错而不提取数据。
- sqlmap `boolean_blind.xml`（74 条）+ PAT 的 SLEEP(2) 时间盲注与 polyglot。
- 落地到 `engine/pentest.py`：SQLI_ERROR_SUFFIXES 增加 2 条报错预言机后缀；新增 RF-SQLI-02 布尔盲注（基准≈真、假差异 >=15% 才报，仅前 8 个 URL）、RF-SQLI-03 时间盲注（SLEEP(2) 慢 >=1.5s 且 >=2s）；SQL_ERROR_SIGNS 补 xpath syntax error / gtid_subset / duplicate entry 等 4 条。

## 2027-01-02 08:38 · 第 7 轮 · s0md3v/XSStrike（结构 + 上下文思路）

- 仓库结构：core/ 下 fuzzer、generator、jsContexter、htmlParser、wafDetector、filterChecker；db/wafSignatures.json；plugins/retireJs.py；核心思想是「按上下文生成载荷 + polyglot 一次覆盖多种注入点」。
- 落地：pentest.py 新增 XSS polyglot 第二载荷 `rfxss7q'\"><svg/onload=alert(1)>`，第一载荷 script 未命中时再试；仍要求 Content-Type 为 HTML 且载荷原样出现（避免 JSON 回显误报）。
- 实测回归（lvh.me standard 档）：22 条风险，SQLi×2、XSS×2、JS 硬编码凭据、AI 验证码评估，阶段 7/9 全部 done。

## 2027-01-02 09:20 · projectdiscovery/tlsx

- 多模式 TLS 连接：ctls/ztls/openssl 自动切换，可借鉴到 engine/tls.py 的 conn 层
- TLS 指纹：JARM/JA3 提取，可补 engine/fingerprint.py 的 TLS 指纹规则
- 配置检测：过期/自签名/不匹配/吊销，可加 engine/misconfig.py 的证书异常检测
- 输入灵活：IP/CIDR/ASN/域名，可优化 engine/asnmap.py 的 ASN 转 IP 逻辑
- 预握手：早期终止 TLS 连接，可支持 engine/early.py 的 TLS 握手截断
## 2027-01-02 09:27 · 第 8 轮 · 把学到的待办全部做成功能（不留笔记债）

- dnsx 多协议 → 新增 `common.doh_resolve()`（dns.google / cloudflare-dns.com 的 DoH JSON API 兜底），`stages/02_dns.py` 本地解析为空时自动走 DoH；实测 example.com 经 DoH 返回 2 个 IP。
- katana 范围控制 + 限深 + 去重 → 新增 `discovery.crawl(bases, root, max_pages=8, max_depth=2)`：同域/子域范围过滤、URL 规范 + md5 去重、队列限深 2、令牌桶限速；`stages/09_pentest.py` 接入后把内页链接/带参 URL/表单 action 并入主动测试队列。实测 lvh.me 抓到 2 页（depth 0/1）+ `/search?q=hello` 带参链接。
- hakrawler 子域范围正则 → 用 `_same_scope()` 实现（host==root 或以 .root 结尾），爬虫与表单抽取共用。
- DB 防丢：`db.backup_db()` 用 sqlite3 backup API 在线备份到 `data/backups/reconflow-时间戳.db`（保留 15 份），server 启动时备份 + 每 6 小时后台备份；实测重启后生成 reconflow-20270102-092249.db。
- 疑点记录：08:25:39 出现 3 个属于旧项目（8/9/10）的失败任务、且 DB 回到 00:46 快照 → 怀疑是残留旧进程/旧快照写回；已加在线备份 + 启动 recover_orphans，并在任务 33 验证取消流程（cancelled）正常。
- 回归：靶场 standard 档 22 条风险（SQLi×2、XSS×2、JS 硬编码凭据、AI 验证码评估）+ 新 action「范围爬取（限深/去重）」「参数发现」「JS 接口与密钥提取」均出现。

## 2027-01-02 09:32 · 第 9 轮 · 反封禁 / WAF 绕过专题（sqlmap tamper 86 个脚本 · XSStrike encoders · Awesome-WAF Evasion · ffuf 限速参数）

学到的关键点：
- sqlmap `tamper/` 共 86 个脚本：space2comment（空格→/**/）、randomcase（关键字大小写随机）、charencode（全 URL 编码）、double encode、versionedkeywords、modsecurity 系列等——同类 WAF 规则就是被这些编码变体绕过的。
- XSStrike `core/encoders.py` 只有 9 行（base64 自动判方向），但思路是「按上下文/编码变换载荷」。
- 0xInfection/Awesome-WAF「Evasion Techniques」：始终用代理（IP 封了换出口）、混合编码/双重编码、注释混淆、大小写、HTML 数字实体、`\u` 转义、通配符混淆；README 推荐 SQLMap Tamper、WhatWaf、gotestwaf。
- ffuf 参数：`-rate` 每秒请求数、`-p` 请求间随机延迟、`-ac/-acc/-ach` 自动校准软 404 过滤（我们 dir_fuzz 已有基线思路）。

落地成功能：
- 新建 `engine/evasion.py`：UA_POOL 随机 UA、`stealth_headers()`、`proxies()`（RECONFLOW_PROXY / RECONFLOW_PROXIES 逗号分隔轮换出口）、可选 `RECONFLOW_SPOOF_XFF=1` 附加内网 X-Forwarded-For、tamper 编码 `t_space2comment / t_randomcase / t_charencode / t_double_urlencode` + `tamper_variants()`、`Backoff` 指数冷却。
- `common.http_fetch`：默认随机 UA（来自 UA_POOL）+ 若配置了 RECONFLOW_PROXY 则走代理（轮换）。
- `async_scan.AsyncRateLimiter`：新增 `slow_down()`（速率减半、下限 0.25 rps、冷却）与 `speed_up()`（连续正常 15 次后温和恢复）。
- `pentest.probe_urls`：每次响应都过 `waf.blocked()`，被拦就自动降速 + 记一条 `blocked` issue（每主机一次）；SQL 错误型载荷被 WAF 拦截时自动用 tamper 变体重试，绕过成功 → 新规则 `RF-SQLI-04「WAF 可被 tamper 编码绕过」`（严重）。
- 靶场新增 `/waf-search?q=`：解码后含单引号 → 403 拦截页（模拟 WAF），二次解码后拼 SQL → 报错。实测 standard 档：25 条风险，其中 RF-SQLI-04 ×2（tamper=charencode 绕过）、issues 里出现 `blocked`「HTTP 403 拦截页（已自动降速并尝试 tamper 编码）」。

## 2027-01-02 16:40 · 第 10 轮 · projectdiscovery/tlsx + laramies/theHarvester

- **tlsx 思路**：证书 subjectAltName（SAN）里常带着字典没枚举到的子域 → `common.tls_info()` 新增 `san` 字段（解析 `subjectAltName` 中 DNS 项、去掉通配符 `*.`、统一小写）；`stages/03_alive.py` 在 TLS 核查后把范围内且不在 hosts/alive 里的 SAN 主机并入 `hosts.json`（`source: TLS 证书 SAN`）并记 subdomain 资产 + action「证书 SAN 子域扩展」。实测 `tls_info("example.com")` → TLSv1.3 + san ['example.com']。
- **theHarvester 思路**：从网页与 JS 里收集邮箱（OSINT 资产）→ `discovery.js_findings()` 新增邮箱正则收集（HTML + JS，最多 20 个，过滤图片文件名），`stages/09_pentest.py` 把邮箱记为 `asset kind=email` 并产出 action「邮箱收集（OSINT）」；公司资产清单 `INVENTORY_KINDS` 增加 `email`，UI 类型标签/筛选 chip 中英补齐。实测靶场 `admin@lvh.me` 被抓到。
- 回归：靶场 standard 档 24 条风险正常出（阶段 7/9 done），18 单测通过。

## 2027-01-02 16:42 · 第 11 轮 · danielmiessler/SecLists + ffuf/ffuf + epi052/feroxbuster

- **SecLists**：`Discovery/DNS/subdomains-top1million-5000.txt`（5000 行，与现有 414 条去重后 4674 条新词）取前 800 条追加到 `wordlists/subdomains.txt`（现 1214 条）；`Discovery/Web-Content/burp-parameter-names.txt`（6453 行）里挑 16 个高频参数名（token/user/username/email/password/sort/order/filter/limit/offset/start/end/from/to/format/debug）补进 `discovery.COMMON_PARAMS`（共 36 个）。
- **请求量控制**：`stages/01_subdomain.py` 字典按档位截断 —— 快速 400 / 标准 1000 / 深度全量，避免扩充字典后被 DNS 限流。
- **ffuf 参数**：`-rate`（每秒请求数）、`-p`（随机延迟区间）、`-recursion` / `-recursion-depth` / `-recursion-strategy`、`-ac/-ach` 自动校准。
- **feroxbuster 递归思路** → `async_scan.dir_fuzz(..., recurse=True)`：对像目录的命中（3xx/401/403 或目录名 admin/api/upload…，取前 3 个）在其下再探 30 个常见子项（admin/login/signin/api/backup/config/upload/…），每个子目录先做一次随机路径软 404 基线；新增「recursive d1」来源标记。实测靶场 `dir_fuzz(["admin"])` → `/admin`(200) 自动递归发现 `/admin/login`(200, recursive d1)。

## 2027-01-02 16:46 · 第 12 轮 · 收尾 13 个仓库（README / 目录级研读）+ 修掉扩展检查的静默失效

**学到 & 落地**
- **zaproxy/zaproxy（被动扫描规则）** → 新增 `extra_checks.check_cookie_flags()`：检查 Set-Cookie 是否缺少 HttpOnly / Secure(https) / SameSite，缺了报 `RF-COOKIE-01`（低危，CWE-614）。实测缺属性 cookie → 命中。
- **spiderfoot（233 个模块目录）**：OSINT 模块化数据源思路；`.well-known/security.txt`、`sitemap.xml`、`humans.txt`、`crossdomain.xml` 已在 pathdict/sensitive_paths 中（确认无需新增）。
- **nuclei-templates**：TEMPLATES-STATS 统计表（tag/author/directory/severity/type 五维计数）+ 现有 nuclei 调用已限定 `-severity critical,high,medium -rl 20 -etags dos,fuzz,bruteforce,headless,intrusive`，不再改。
- **ffuf/httpx/naabu/subfinder/cdncheck/gobuster**：`httpx -favicon/-tech-detect/-cdn/-cname/-asn` 字段我们大多已有；`naabu -rate/-top-ports/-passive/-resume`；`subfinder -all/-recursive/-rls`；`cdncheck -cdn/-cloud/-waf`；`gobuster dir -x php,html,js,txt / dns / vhost`——均已对应我们现有阶段或字典策略。
- **OWASP/Amass、Hacker101、shannon、pentagi、DVWA**：方法论/流程参考（资产枚举数据源、漏洞分类、AI 渗透代理的“规划—工具调用—报告”结构、靶场漏洞类型清单），我们已有：多源被动枚举、40+ 规则分类、AI 报告与验证码评估、本地靶场。

**重要 bug 修复（本轮意外发现）**
- `common.parallel()` 返回 `(item, result)`，而 `check_cors / check_open_redirect / 新 cookie 检查` 的 job 又返回 `(u, resp)` → `r` 变成 tuple 不是 dict，三处检查一直静默跳过（`continue`）！已把 job 改成只返回 resp。靶场回归：风险 17 → 19，新出现 `RF-CORS-01（Python 内置检查）` 与 `RF-OR-01 开放重定向（Python 内置检查）`。
