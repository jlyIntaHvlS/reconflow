# ReconFlow 推广素材 / Launch kit

## 一句话
- EN: Self-hosted, pure-Python attack surface & exposure assessment: 9 stages, 178 WAF signatures, active pentest (SQLi/XSS/CSRF/SSRF/traversal), anti-ban controls, AI inspection, bilingual EN/中文 UI, macOS/Linux/Windows, zero dependencies.
- 中: 自托管的纯 Python 攻击面与暴露面评估平台：9 阶段流水线、178 家 WAF 指纹、主动渗透（SQLi/XSS/CSRF/SSRF/目录穿越）、防封禁（自适应限速/代理池/tamper 编码重试）、AI 巡检、中英双语、三平台零依赖。

## 英文短帖（X / Reddit r/netsec / HN Show）
> **ReconFlow v3.1.1** — external attack surface & exposure assessment in pure Python (no pip deps, Python 3.9+).
> 9 stages: subdomains → DNS/DoH → liveness + WAF fingerprinting (178 products via wafw00f rules) → ports → 130+ sensitive paths → 40+ vuln rules → **active pentest** (error/boolean/time SQLi, XSS polyglot, CSRF/traversal/SSRF probes, JS secrets, param & Wayback discovery, subdomain takeover, AI captcha review) → HTML/MD/JSON report.
> Anti-ban by design: adaptive rate limiter that slows on 429/WAF blocks, rotating User-Agents, proxy pool, sqlmap-style tamper retry with a `WAF bypassable` finding, and every block surfaced as a scan issue.
> Built-in AI assistant (OpenAI/DeepSeek/Qwen/Zhipu/Moonshot/OpenRouter/Ollama), company-asset tracking with drift detection, SQLite storage + backups, bilingual EN/中文 UI, macOS/Linux/Windows launchers, bundled vulnerable lab.
> 👉 https://github.com/jlyIntaHvlS/reconflow/releases/latest (zip, 30-second start)
> Only scan domains you own or are authorized to test.

## 中文短帖（掘金 / V2EX / 安全社区）
> **ReconFlow v3.1.1** — 纯 Python、零依赖的开源攻击面评估平台（Python 3.9+，macOS/Linux/Windows）。
> 一条流水线 9 个阶段：子域名 → DNS/DoH → 存活 + WAF 指纹（178 家）→ 端口 → 130+ 敏感路径 → 40+ 漏洞规则 → **主动渗透验证**（报错/布尔/时间盲注 SQLi、XSS polyglot、CSRF、目录穿越、SSRF、JS 硬编码凭据、参数发现、Wayback 历史 URL、子域接管、AI 验证码评估）→ 报告。
> 主打**防封禁**：命中 429/WAF 自动降速、随机 UA、代理池、tamper 编码绕过检测（WAF 可绕会单独报 RF-SQLI-04），所有被拦截/防火墙/WAF 都作为「扫描问题」展示。
> 内置 AI 助手（支持 DeepSeek/通义/智谱/Kimi/OpenAI/Ollama）、公司资产漂移对比、SQLite + 自动备份、中英双语界面、自带靶场。
> 👉 https://github.com/jlyIntaHvlS/reconflow/releases/latest （下载 zip，30 秒上手）
> 仅扫描自有或获得书面授权的域名。

## 发布前检查清单
- [x] README 中英双语 + 界面截图 + 致谢表（学过的 25+ 开源项目）
- [x] GitHub About 英文描述 + 20 个话题标签
- [x] Release 包（zip / tar.gz / SHA256SUMS）解压即可用：`bash start.sh` 或 `start.bat`
- [x] MIT LICENSE
