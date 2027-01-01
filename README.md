# ReconFlow · Advanced Security Assessment Platform

**Enter a project name and a domain — get a full reconnaissance and vulnerability sweep following international penetration-testing standards, ending in a deliverable assessment report.**

The web UI is the single entry point: every scan action is triggered in sequence by the backend as an independent Python stage script; the UI only creates projects, shows live progress and results, and exports reports.
Everything is pure Python (zero third-party dependencies): external tools enhance coverage when available, and the built-in engine takes over when they are missing.

*Chinese docs: [README.zh-CN.md](README.zh-CN.md) · UI switches between English / 中文, English by default.*

---

## 1. Quick start

**Launchers — pick your OS (the web UI and the API are identical everywhere)**

| OS | One-time install | Daily use |
| --- | --- | --- |
| macOS | `bash platforms/macos/build-app.sh` | menu-bar radar icon: Open platform · Start / Stop / Restart service · log · Launch at login · `open "reconflow://open"` · `reconflow open\|status\|restart\|stop` |
| Linux | `bash platforms/linux/install.sh` (add `--autostart` to start the service at login) | app menu → **ReconFlow** · `reconflow open\|start\|stop\|restart\|status\|logs` |
| Windows | `powershell -ExecutionPolicy Bypass -File platforms\windows\install.ps1` (add `-Login` to run the tray at login) | Start Menu / Desktop **ReconFlow** tray icon (green = running): Open platform · Start / Stop / Restart · log · `ReconFlow.ps1 -Action status` |

Every launcher only needs Python 3.9+: it starts `app/server.py 8848` in the background, waits for `/api/health`, then opens `http://127.0.0.1:8848/`.

1. In the sidebar enter a **project name** and **target domain**, pick a profile, tick **authorization confirmation**, then click **Start scan**.
2. The main area shows the 8-stage pipeline, live scan logs, asset and risk statistics. When done, open the HTML report or download Markdown / JSON on the **Report** tab.
3. Click any stage card or stat card to jump to its filtered list; every finding row shows its solution inline.
4. Open **Settings** to connect an AI provider (OpenAI, DeepSeek, Qwen/DashScope, Zhipu, Moonshot, OpenRouter, Ollama or any OpenAI-compatible endpoint) and to switch individual scan features on/off (passive intel, DNS brute force, port scan, path probing, rule engine, nuclei, Yakit). On the **Company assets** page, enable **Periodic AI inspection** (6h / 12h / 24h / 72h / weekly) and confirm — the model writes a short inspection report from each company's inventory, scan delta and findings. Projects in the sidebar can be deleted with the × button; company-owned scans are kept out of the single-scan list.

Manual start without any launcher: `python3 app/server.py 8848` (port can be changed; auto-increments if busy). The service listens on `127.0.0.1` only.

> macOS note: the repo lives at `~/reconflow` with a symlink at `~/Documents/GitHub/reconflow`, because macOS blocks background processes from reading the real Documents folder.

### Profiles

| Profile | Best for | Subdomains | Ports | Paths | Vulnerability checks |
| --- | --- | --- | --- | --- | --- |
| Quick check | Fast exposure overview | Passive intel | 12 high-risk ports | Top 40 | Built-in rules |
| Standard (default) | Regular external exposure review | Passive intel + DNS brute force | 40 high-risk/common ports | Full 130+ | Built-in rules + nuclei (if installed) |
| Deep scan | Full asset mapping | All sources + longer timeouts | 1–1024 + extra ports | Full | Built-in rules + nuclei |

Rate, concurrency, timeouts and target caps are bounded per profile. A task can be **stopped** at any time; findings gathered so far are kept.

---

## 2. Pipeline and check mapping (stage 0 = authorization gate, stages 1–8 = scan stages)

| # | Stage | Main actions | Security check |
| --- | --- | --- | --- |
| 0 | Authorization gate | Mandatory authorization tick, root-domain scope lock, reject private/loopback, toolchain self-check | Authorization & scope definition |
| 1 | Subdomain enumeration | subfinder, CT logs, HackerTarget, RapidDNS, Anubis, DNS dictionary brute force, wildcard detection, smart ranking & resolution validation | Internet exposure mapping, shadow asset discovery |
| 2 | DNS normalization | A/CNAME/NS/MX/TXT, AXFR probe, C-segment clustering, CDN detection | Asset inventory, attack-path prediction |
| 3 | Liveness & fingerprint | httpx + built-in dual-protocol HTTP probe, title/status/headers, Wappalyzer-style fingerprint, Shodan-compatible favicon hash, TLS/certificate check | Web asset identification, fingerprint DB, transport security |
| 4 | Ports & services | nmap/naabu preferred, built-in TCP connect + banner fallback, service mapping | Port scan, service identification, high-risk port reduction |
| 5 | Sensitive paths | ffuf preferred, built-in concurrent probe + soft-404 filtering, 130+ curated paths | Sensitive info cleanup, unauthorized access, admin panel exposure |
| 6 | Vulnerability checks | Built-in rule engine + optional nuclei (severity-limited; excludes dos/fuzz/bruteforce/headless) | Vuln scan, pentest, baseline checks, credential-entry review |
| 7 | Yakit native enhancement | Calls Yak native risk scripts via the bridge stage; NDJSON events merged into findings and reports; skipped gracefully if the Yak engine is absent | Yakit/Yaklang capability fusion |
| 8 | Report generation | Risk rating, evidence chain, remediation advice, priority, HTML/MD/JSON output | Scope & result attachments, remediation loop |

### Built-in coverage (40+ rules)

- **Internet exposure**: high-risk ports (Redis/ES/Docker API/RDP/SMB/databases…), shadow/test/default pages, admin panels and login entries
- **Unauthorized access**: Actuator/HeapDump, Swagger, Druid, Nacos, Jenkins, Tomcat Manager, WebLogic console, phpMyAdmin, Solr, ES `_cat`, Kibana, Grafana, MinIO
- **Information disclosure**: `.env`/`.git`/`web.config`/backup archives/database dumps, page secrets & credential patterns, directory listing, stack traces, phpinfo
- **Security misconfiguration**: CSP/HSTS/X-Frame-Options/nosniff/Referrer-Policy, cookie flags, wildcard CORS, dangerous HTTP methods, version disclosure
- **Known high-risk components**: fingerprint → version matching (Apache 2.4.49/2.4.50, Struts2, ThinkPHP, WebLogic, Jenkins, Confluence, ProxyLogon, Spring4Shell, Shiro, Nacos, Weaver/Seeyon/Yonyou, etc.), marked "suspected — needs verification"
- **Transport & certificates**: expired/expiring/self-signed certs, TLS 1.0/1.1, plaintext HTTP exposure
- **DNS & resolution**: subdomain takeover hints (CNAME to cloud provider without A record), DNS wildcard, open AXFR

Every finding carries: severity (Critical/High/Medium/Low/Info), category, asset & URL, rule ID, CVE/CWE/OWASP mapping, description, **evidence**, **remediation** (English + Chinese), confidence (confirmed/suspected), CVSS reference.

---

## 3. Architecture

```
UI (single page) ──HTTP API──> Platform server ──> SQLite (projects / tasks / assets / ports / vulns / logs / stages)
                                    │
                                    └─> Orchestrator: spawns the 8 stage scripts in order
                                              │ stdout NDJSON event stream
                                              └─> persisted live + progress/logs pushed to the UI
```

- **Zero third-party dependencies**: Python stdlib only (`http.server`/`sqlite3`/`urllib`/`ssl`/`socket`/`concurrent.futures`) — double-click and go.
- **Scripted stages**: each stage is a standalone script under `stages/` taking `--work/--target/--profile/--stage` and emitting NDJSON events; the orchestrator handles timeouts, cancellation and error isolation (one failed stage doesn't block the rest).
- **Adaptive toolchain**: `subfinder`/`httpx`/`ffuf`/`nmap`/`naabu`/`nuclei`/`yak`/`dig` are used when present; otherwise pure-Python fallbacks keep results gap-free.
- **Persistence**: SQLite WAL stores tasks, assets, ports, findings, logs and stage state — reloads survive; a project can be re-scanned to compare.
- **Company assets**: add a company with many root domains; periodic scans (off / daily / weekly) keep a rolling inventory and mark every added asset with a red `+` and every removed asset in a dedicated "Removed assets" list.

### Layout

```
app/        platform server, data layer, orchestrator, static UI (index.html / app.js / style.css)
engine/     shared engine lib, fingerprint DB & CVE map, vulnerability rules
stages/     8 standalone stage scripts (all scan actions run here)
yak/        6 runnable Yakit/Yaklang native scripts (.yak)
docs/yakit/ Yakit official-documentation notes, syntax/API cheat sheets and integration guide
wordlists/  subdomain, sensitive-path and general path dictionaries
tests/      stdlib unittest regression suite (`python3 -m unittest discover -s tests -v`)
docs/       integration notes (see docs/YAK-INTEGRATION.md for Yakit / Yaklang mapping)
data/       SQLite database (not committed)
output/     per-task raw artifacts and reports (not committed)
```

---

## 3.1 Yakit documentation & scripts

The repo ships the Yakit/Yaklang assets for Yakit-native scanning, not just the Python engine:

- `docs/yakit/00` official documentation index + capability-to-stage map (all entries link to yaklang.com / yaklang.io / official GitHub)
- `docs/yakit/01` Yaklang syntax cheat sheet
- `docs/yakit/02` plugin system and `cli` parameter -> GUI form mapping
- `docs/yakit/03` security API cheat sheet (`subdomain` / `servicescan` / `poc` / `risk` / `yakit` / `nuclei`)
- `docs/yakit/04` integration guide, event protocol, verified pitfalls and boundaries
- `yak/reconflow_scan.yak` one-click plugin for the Yakit GUI (auto-generated form, progress bars, tables, pie chart, native risks)
- `yak/10~50` five standalone scripts mirroring the platform stages

Run them either in the Yakit client (create a "Yak native module" plugin, paste the source) or from the engine:

```bash
yak yak/reconflow_scan.yak --target example.com --profile standard
```

When the `yak` engine is installed, the Yakit stage (stage 7) calls `yak/50_vuln_rules.yak` through `stages/08_yakit.py` and bridges its NDJSON events into the platform, merging findings into `vulns.json` / `summary.json` so the UI and all three report formats stay consistent. Without the engine the stage is skipped without affecting the rest of the checklist.

---

## 4. Security & compliance

- **Only for targets you own or have written authorization for.** The UI requires the authorization tick and the server re-validates it explicitly on every launch (missing `authorized: true` is rejected); tasks refuse to start otherwise.
- Local API hardening: state-changing requests must be `application/json` with a same-host `Origin` if present (blocks cross-site form/CSRF requests), responses carry `nosniff` / `X-Frame-Options: SAMEORIGIN` / `Referrer-Policy: no-referrer`, and the server binds `127.0.0.1` only.
- Scope lock: every target must be the root domain or its subdomains (and their resolved IPs); private/loopback/reserved addresses are rejected by default to prevent SSRF into internal networks or scope creep.
- All actions are **harmless black-box probes**: no exploitation, no password brute force, no DoS, no destructive payloads; if nuclei is enabled, dangerous template tags are excluded.
- Suspected findings must be verified manually by a security engineer; the report is not a guarantee of target security.
- Credentials travel only via environment variables and are never written to the repo or logs.

---

## 5. FAQ

| Symptom | Explanation |
| --- | --- |
| No external tools installed | The built-in Python engine completes all 8 stages; only passive-intel/template coverage is a bit smaller |
| Many subdomains but few alive | Passive sources include CT-log noise; the engine ranks by value and validates resolution — filter by kind on the Assets tab |
| Want it faster | Pick "Quick check", or hit "Stop" mid-task; findings so far are kept |
| Report won't open | It exists only after task completion; or open `output/<task dir>/report.html` directly |
| Port in use | The server auto-increments the port and prints the actual URL in the terminal |

---

## 6. UI language

The interface defaults to **English**; use the `中文` / `EN` button in the top-right corner to switch (the choice is remembered in `localStorage` under `rf-lang`).

## 8. Python-only engine, SQLite storage and the local lab

- **All scanning / brute force / pentest checks are pure Python** (`engine/async_scan.py`, `engine/extra_checks.py`). They use asyncio with a global token-bucket rate limiter (plus jitter), per-host concurrency caps and soft-404 baselining, so a scan stays polite and does not get the scanner IP banned. External binaries (nmap/naabu/httpx/ffuf/nuclei) are optional; the "Python asyncio engine" feature switch is on by default.
- **All stage results are stored in SQLite** (`data/reconflow.db`, table `stage_data`), so the platform behaves the same on macOS, Windows and Linux; only rendered reports stay on disk under `output/`.
- **Local vulnerable lab** for practice: `python3 lab/vuln_lab.py --port 8081` (binds 127.0.0.1 only) then scan `lvh.me` — it exposes `.git`, `.env`, backups, actuator/heapdump, WEB-INF, phpinfo, CORS reflection, open redirect and a default `admin/admin` login.

## 9. Install (one command)

ReconFlow is pure Python (standard library only) — **no third-party packages are needed**. To satisfy the install step in one command:

```bash
python3 -m pip install -r requirements.txt
```

Optional external binaries (all optional, the pure-Python engine covers them): `nuclei`, `naabu`, `subfinder`, `httpx`, `ffuf`, `yak`.
