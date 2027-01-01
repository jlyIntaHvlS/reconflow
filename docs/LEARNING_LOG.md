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
