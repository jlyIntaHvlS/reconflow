# ReconFlow · External Attack Surface & Exposure Assessment Platform

**Pure-Python security assessment platform: enter a domain → get subdomains, live hosts, ports, sensitive paths, vulnerabilities, active pentest verification and a deliverable report. Self-hosted, cross-platform, zero third-party dependencies.**

`English` · [中文文档](README.zh-CN.md)

[![release](https://img.shields.io/github/v/release/jlyIntaHvlS/reconflow)](https://github.com/jlyIntaHvlS/reconflow/releases/latest)
[![python](https://img.shields.io/badge/python-3.9%2B-blue)](https://www.python.org/)
[![deps](https://img.shields.io/badge/dependencies-none-brightgreen)](requirements.txt)
[![platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Windows-lightgrey)](#quick-start)

## Screenshots

| Single scan overview | Company assets | Settings & AI |
| --- | --- | --- |
| ![overview](https://raw.githubusercontent.com/jlyIntaHvlS/reconflow/main/docs/screenshots/overview.png) | ![company assets](https://raw.githubusercontent.com/jlyIntaHvlS/reconflow/main/docs/screenshots/company.png) | ![settings](https://raw.githubusercontent.com/jlyIntaHvlS/reconflow/main/docs/screenshots/settings.png) |

---

## Why ReconFlow

- **One pipeline, nine stages**: authorization gate → subdomain enumeration → DNS normalization → liveness & fingerprint → ports → sensitive paths → vulnerability rules → **active pentest verification** → report.
- **Pure Python asyncio engine**: runs on macOS / Linux / Windows with no pip packages required (external tools like `nuclei`, `naabu`, `subfinder`, `httpx`, `ffuf`, `yak` add coverage when installed).
- **Active verification, not just scanning**: error-based, boolean-blind and time-based SQL injection probes; reflected XSS with a polyglot payload; **CSRF (POST forms without tokens), path traversal (/etc/passwd oracle) and SSRF (cloud metadata / loopback) probes**; cookie flag checks (HttpOnly / Secure / SameSite); JS hard-coded secret detection (AWS/GitHub/LLM keys, private keys, JWTs…); arjun-style parameter discovery; Wayback history URL discovery; scoped depth-limited crawler; subdomain takeover detection; captcha pages routed to AI for assessment.
- **Polite by design (anti-ban)**: token-bucket rate limiter with jitter, **adaptive slowdown when 429/WAF blocks are seen**, rotating User-Agents, optional proxy pool (`RECONFLOW_PROXY` / `RECONFLOW_PROXIES`), sqlmap-style tamper encodings retried when a WAF blocks a payload, and every blocked/WAF event surfaced as a scan issue.
- **Tells you what went wrong**: each scan (single and company) lists *issues seen during the scan* — which hosts are behind a WAF/CDN (178 products fingerprinted via wafw00f rules), which requests got rate-limited or blocked, which ports look firewall-filtered, which captchas could not be AI-assessed.
- **178 WAF/CDN signatures**, 130+ sensitive-path probes, 40+ built-in vulnerability rules with bilingual remediation advice (English first, Chinese included), nuclei/Yakit enhancement when available.
- **AI assistant built in**: connect OpenAI, DeepSeek, Qwen (DashScope), Zhipu, Moonshot, OpenRouter, Ollama or any OpenAI-compatible endpoint; scheduled per-company inspection reports and AI captcha assessment.
- **Company assets view**: record company domains, scan them on demand, track added/removed assets between scans, keep company scans separate from single scans.
- **Everything in SQLite** (`data/reconflow.db`) with automatic online backups (`data/backups/`), bilingual UI (English default / 中文), per-feature switches in Settings.
- **Local vulnerable lab** bundled for self-testing (`lab/vuln_lab.py`) — every rule class is verified against it.

---

## Quick start

### Option A — download a release (fastest)

1. Grab the latest **ReconFlow release package** from [Releases](https://github.com/jlyIntaHvlS/reconflow/releases/latest) and unzip it.
2. Start the launcher for your OS (or just run `python3 app/server.py 8848`).
3. Open <http://127.0.0.1:8848/> — enter a project name, your **owned/authorized** domain, pick a profile, tick authorization, start scanning.

```bash
python3 -m pip install -r requirements.txt   # optional: stdlib only, nothing to install
python3 app/server.py 8848                   # manual start (binds 127.0.0.1 only)
```

### Option B — launchers (one-time install)

| OS | Install | Daily use |
| --- | --- | --- |
| macOS | `bash platforms/macos/build-app.sh` | menu-bar app: Open platform · Start / Stop / Restart · logs · Launch at login · `reconflow open\|status\|restart\|stop` |
| Linux | `bash platforms/linux/install.sh` (`--autostart` optional) | app menu → **ReconFlow** · `reconflow open\|start\|stop\|restart\|status\|logs` |
| Windows | `powershell -ExecutionPolicy Bypass -File platforms\windows\install.ps1` (`-Login` optional) | Start Menu / Desktop **ReconFlow** tray icon · `ReconFlow.ps1 -Action status` |

Every launcher only needs Python 3.9+; it starts `app/server.py 8848` in the background, waits for `/api/health`, then opens the UI.

### Option C — local lab (try before you scan)

```bash
python3 lab/vuln_lab.py --port 8081   # intentionally vulnerable demo target on 127.0.0.1
# then scan "lvh.me" in the UI (resolves to 127.0.0.1 on most systems) or 127.0.0.1 only via lab flag
```

### Profiles

| Profile | Best for | Subdomains | Ports | Paths | Checks |
| --- | --- | --- | --- | --- | --- |
| Quick | fast exposure overview | passive intel | 12 high-risk ports | top 40 | built-in rules |
| Standard (default) | regular external exposure review | passive + DNS brute | 40 common/high-risk ports | full 130+ | built-in rules + nuclei (if installed) |
| Deep | full asset mapping | all sources + longer timeouts | 1–1024 + extras | full | built-in rules + nuclei |

Rate, concurrency, timeouts and target caps are bounded per profile; tasks can be cancelled at any time and partial findings are kept.

---

## What's inside

### 9-stage pipeline

| # | Stage | What it does |
| --- | --- | --- |
| 0 | Authorization gate | mandatory authorization tick, root-domain scope lock, rejects private/loopback targets, toolchain check |
| 1 | Subdomain enumeration | subfinder, CT logs, HackerTarget, RapidDNS, AnubisDB, DNS dictionary brute force (asyncio, rate-limited), wildcard detection with IP-fingerprint filtering |
| 2 | DNS normalization | A/CNAME/NS/MX/TXT, AXFR probe, C-segment clustering, CDN detection, **DNS-over-HTTPS fallback** when local DNS is filtered |
| 3 | Liveness & fingerprint | httpx + built-in dual-protocol HTTP probe, titles/headers, Wappalyzer-style fingerprints, favicon hash, TLS/certificate check, **WAF fingerprinting (178 products)** |
| 4 | Ports & services | nmap/naabu preferred, built-in asyncio TCP probe + banner fallback; filtered ports reported as firewall issues |
| 5 | Sensitive paths | ffuf preferred, built-in asyncio probe with soft-404 baseline; non-standard web ports included; 130+ curated paths |
| 6 | Vulnerability checks | 40+ built-in rules, CORS / open-redirect / optional default-credential checks, **subdomain takeover** (can-i-take-over-xyz fingerprints), optional nuclei (severity-limited, excludes dos/fuzz/bruteforce) |
| 7 | Active pentest | SQLi (error / boolean-blind / time-blind), reflected XSS (script + polyglot), JS secret & endpoint extraction, parameter discovery, Wayback CDX URLs, scoped crawler, captcha detection → **AI captcha assessment**; **adaptive slowdown + tamper-encoding retry when a WAF blocks** |
| 8 | Yakit + report | optional Yak native scripts; HTML / Markdown / JSON report with evidence, bilingual remediation (EN first), severity and priority |

### Scan issues (problems are first-class output)

Every scan records an `issues` list shown in the single-scan view and aggregated on the company assets page:

- `waf` — host is behind a WAF / protection product (name from signature DB)
- `blocked` — our request got HTTP 429 / WAF block page (rate limit or IP block) — the limiter slows down automatically
- `firewall` — all probed ports timed out, likely firewall-filtered
- `captcha` — captcha found but AI assessment was not possible

### Pentest & discovery details

- **SQL injection**: quote + sqlmap-style error oracles (`EXTRACTVALUE`, `GTID_SUBSET`), boolean-blind (`'1'='1` vs `'1'='2` response length delta), time-blind (`SLEEP(2)` delay vs baseline). Conservative: blind probes limited to the first 8 URLs, non-destructive payloads only.
- **XSS**: `<script>` payload then XSStrike-style polyglot `'"><svg/onload=…>`; only counted when the response is HTML and the payload appears unescaped.
- **WAF bypass check**: when the plain payload is blocked, tamper encodings (space2comment, randomcase, charencode, double-urlencode) are retried; success raises `RF-SQLI-04 WAF bypassable via tamper encoding`.
- **Secret detection**: private key blocks, AWS AKIA, GitHub tokens, OpenAI/LLM keys, Google API keys, Alibaba/Tencent keys, Stripe/Slack tokens, JWTs, hard-coded passwords/API keys in JS.
- **Anti-ban controls**: shared token-bucket limiter (rps + 15% jitter), per-host concurrency caps, `AsyncRateLimiter.slow_down()/speed_up()`, rotating UA pool, `RECONFLOW_PROXY` / `RECONFLOW_PROXIES` proxy pool, optional `RECONFLOW_SPOOF_XFF=1`, exponential backoff helper, and a `blocked` issue for every block observed.

### AI assistant

- Settings → AI: provider preset (OpenAI, DeepSeek, Qwen/DashScope, Zhipu, Moonshot, OpenRouter, Ollama, custom OpenAI-compatible), base URL, model, API key; **Test connection** button.
- Company assets page: enable **periodic AI inspection** (6 / 12 / 24 / 72 / 168 hours), confirm, run now or scheduled; the report is generated in one language (EN or 中文) from the company's inventory, scan delta and findings.
- Captcha pages found by stage 7 are sent to the configured AI for type/strength/automation-test advice.

### Platform

- **Company assets**: add company domains, run scans from the company page, see active assets and **added/removed changes** between scans, plus recent issues and AI reports; company scans never appear in the single-scan list.
- **Feature switches** (Settings): passive intel, DNS brute force, port scan, path probing, rule engine, nuclei, Yakit, Python asyncio engine, default credential probe (opt-in, off by default), pentest, AI captcha assessment, discovery (Wayback / JS / param discovery).
- **Bilingual UI** (English default, switch to 中文), English-first remediation text with Chinese fallback.
- **Storage**: SQLite (`data/reconflow.db`) for projects, tasks, assets, ports, vulns, logs, stage data, issues, settings, AI reports; background online backups in `data/backups/`; orphaned tasks recovered on startup.
- **Launchers** for macOS (menu bar), Linux (desktop entry + CLI), Windows (tray + PowerShell/VBS).

---

## Credits — projects we learned from

ReconFlow stands on the shoulders of the open-source security community. Techniques adopted (with study notes in [`docs/LEARNING_LOG.md`](docs/LEARNING_LOG.md)):

| Project | What we adopted |
| --- | --- |
| [enableSecurity/wafw00f](https://github.com/enableSecurity/wafw00f) | 179 plugins parsed into 178 WAF/CDN signatures (header / cookie / body rules) → `engine/data/waf_signatures.json` + `engine/waf.py` |
| [sqlmapproject/sqlmap](https://github.com/sqlmapproject/sqlmap) | error-based oracles (`EXTRACTVALUE`, `GTID_SUBSET`), boolean-blind and time-blind probe design; **86 tamper scripts** → 4 tamper encodings + retry-on-block (`engine/evasion.py`) |
| [s0md3v/XSStrike](https://github.com/s0md3v/XSStrike) | context-aware payload generation, polyglot XSS payload, encoder idea |
| [swisskyrepo/PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) | SQLi error/boolean/time payload patterns, WAF-bypass notes |
| [0xInfection/Awesome-WAF](https://github.com/0xInfection/Awesome-WAF) | evasion techniques: proxy rotation, mixed/double encoding, comments & case obfuscation |
| [EdOverflow/can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz) | 25 subdomain-takeover fingerprints → `engine/takeover.py`, rule `RF-TAKEOVER` |
| [trufflesecurity/trufflehog](https://github.com/trufflesecurity/trufflehog) · [gitleaks/gitleaks](https://github.com/gitleaks/gitleaks) | high-confidence secret regexes (AWS/GitHub/LLM keys, private keys, JWT, API key assignments) |


| [GerbenJavado/LinkFinder](https://github.com/GerbenJavado/LinkFinder) | 5-branch endpoint regex ported verbatim (`discovery._LINKFINDER_RE`) |
| [003random/getJS](https://github.com/003random/getJS) | `script[src]` + lazy `data-src` extraction, resolve/filter pipeline idea |
| [hakluke/hakrawler](https://github.com/hakluke/hakrawler) | `<form action>` extraction, in-scope host filter regex, crawl timeout handling |
| [s0md3v/Arjun](https://github.com/s0md3v/Arjun) | common-parameter reflection discovery (arjun-lite) |
| [gau](https://github.com/lc/gau) / Wayback CDX | historical URL discovery via CDX API (1 request per domain) |

**Recon ecosystem**

| [projectdiscovery/katana](https://github.com/projectdiscovery/katana) | in-scope, depth-limited, URL-hash-deduplicated mini crawler (`discovery.crawl`) |
| [projectdiscovery/dnsx](https://github.com/projectdiscovery/dnsx) | wildcard auto-filtering idea, DNS-over-HTTPS fallback (`common.doh_resolve`) |
| [projectdiscovery/tlsx](https://github.com/projectdiscovery/tlsx) | TLS/certificate inspection fields |
| [projectdiscovery/cdncheck](https://github.com/projectdiscovery/cdncheck) | CDN/WAF recognition data |
| [projectdiscovery/nuclei](https://github.com/projectdiscovery/nuclei) · [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) | template engine integration, severity-limited template runs |
| [projectdiscovery/subfinder](https://github.com/projectdiscovery/subfinder) · [httpx](https://github.com/projectdiscovery/httpx) · [naabu](https://github.com/projectdiscovery/naabu) | used as optional engines, passive sources and probe fields |
| [ffuf/ffuf](https://github.com/ffuf/ffuf) · [epi052/feroxbuster](https://github.com/epi052/feroxbuster) · [maurosoria/dirsearch](https://github.com/maurosoria/dirsearch) | rate/delay/auto-calibration ideas, soft-404 baseline filtering extending wordlists |
| [lissy93/web-check](https://github.com/lissy93/web-check) | all-in-one exposure checklist & clear evidence presentation |
| [Yakit](https://github.com/yaklang/yakit) / Yaklang | native risk scripts via bridge stage (optional) |

---

## Architecture & layout

```
app/        stdlib HTTP server + SQLite data layer + orchestrator + AI client + bilingual UI (app/static)
stages/     01_subdomain 02_dns 03_alive 04_ports 05_paths 06_vulns 07_report 08_yakit 09_pentest
engine/     common (HTTP/DNS/TLS/probe), async_scan (asyncio primitives), discovery, pentest, evasion,
            waf, takeover, extra_checks, fingerprint, vuln_rules, fix_en, data/{waf_signatures,takeover}.json
lab/        vulnerable local lab (self-test target)
platforms/  macOS (menu bar app), linux (install.sh), windows (ps1/vbs)
wordlists/  subdomain / path dictionaries;  yak/  Yak scripts;  tests/  unittest suite;  docs/  study notes
```

- API: `GET /api/health`, `/api/state`, `/api/settings`, `/api/tasks/<id>` (+ `/assets /ports /vulns /logs /issues /report`), `/api/companies/<id>` (+ `/ai`, `/ai/run`), `POST /api/projects`, `/api/settings`, `/api/settings/test`, `DELETE /api/projects/<id>`.
- Event protocol between orchestrator and stages: NDJSON (`log`, `record`, `stat`, `progress`, `action`, `report`, `error`, `issue`).

---

## Security & legal

- ReconFlow enforces an **authorization confirmation** on every project and validates that the target is in scope; it refuses private/loopback targets unless the bundled local lab is explicitly used for testing.
- **Only scan domains you own or are explicitly authorized in writing to test.**
- Active verification payloads are detection-only and non-destructive (no data extraction, no denial of service); brute-force-style probing uses the bundled wordlists and should only target authorized assets.
- Observed blocks are recorded and the limiter backs off; respect rate limits and the law.

## FAQ

- **Missing external tools?** Not required — the built-in asyncio engine covers all stages; install `nuclei`, `naabu`, `subfinder`, `httpx`, `ffuf`, `yak` for extra coverage.
- **Service not reachable?** Check `reconflow status` / `logs` (macOS: `~/Library/Logs/ReconFlow/service.log`); default port 8848.
- **Data reset?** Stop service and restore from `data/backups/reconflow-*.db`.
- **Yakit docs**: see [`docs/yakit/`](docs/yakit/) and [`docs/YAK-INTEGRATION.md`](docs/YAK-INTEGRATION.md).

*Built with Python's standard library, asyncio and respect for the people who wrote the tools we learned from.*
