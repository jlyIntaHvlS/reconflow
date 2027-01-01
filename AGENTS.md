# AGENTS.md — rules for every agent working on ReconFlow

These rules are mandatory for all agents (human or AI) that change this repository.
Read them before editing UI, backend or reports, and check your diff against them before you commit.

Project in one line: a self-hosted, zero-dependency (Python stdlib + vanilla JS) external
exposure assessment platform. English is the default language everywhere; Chinese is a toggle.

---

## 1. Non-negotiables

- **No third-party runtime dependencies.** Backend is Python 3 stdlib only (`http.server`, `sqlite3`, `subprocess`).
  Frontend is vanilla JS/CSS, no build step, no CDN.
- **English by default, Chinese on toggle.** Every UI string goes through `I18N` in `app/static/app.js`
  (`data-i18n` attributes in `index.html`). New strings must be added in both `en` and `zh`.
- **Never ship vendor/competition wording.** This is an international product: no regional exercise names,
  no "HW"/"护网" style strings in code, UI, logs, reports or docs. Scan profiles are exactly three:
  `quick` (快速), `standard` (标准), `deep` (深度). `standard` keeps the full-intensity check set — never weaken it.
- **Authorized targets only.** Scans require an explicit authorization checkbox; everything is
  non-intrusive probing (no exploitation, no brute force, no destructive payloads).
- **All scan actions live in `stages/`** and emit NDJSON events on stdout. The orchestrator only
  schedules, collects, stores and streams events.
- **Do not touch Hermes config or unrelated repos.** This repo lives at `~/reconflow` (a symlink at `~/Documents/GitHub/reconflow` keeps the old path working — macOS blocks background processes from reading the real Documents folder).

## 1b. Platform launchers

- `platforms/macos/` — Swift menu-bar app (`ReconFlowBar.swift`) + `build-app.sh` (compiles `~/Applications/ReconFlow.app`, registers `reconflow://` URL scheme, installs the `reconflow` CLI).
- `platforms/linux/` — `reconflow.sh` CLI template (repo path baked by `install.sh`) + `install.sh` (app-menu entry, icon, optional `--autostart`).
- `platforms/windows/` — `ReconFlow.ps1` (CLI + tray app via WinForms NotifyIcon), `ReconFlow.vbs` (windowless launcher), `install.ps1` (Start Menu / Desktop / Startup shortcuts).
- Every launcher runs `python3 app/server.py 8848` and polls `http://127.0.0.1:8848/api/health`; keep port/URL in sync with `app/server.py`.
- Python must stay cross-platform: `pathlib`, `os.pathsep`, `os.path.join`; no POSIX-only APIs. CI (`.github/workflows/ci.yml`) runs the unittest suite on ubuntu / windows / macos and syntax checks for the launchers.

## 2. UI / design self-check (mandatory, run every time you touch a screen)

The interface must pass all 17 checks. Treat each one as a defect if violated.

| # | Rule | 自查项 |
|---|------|--------|
| 01 | Delete redundant explanations — no filler copy, no obvious hints | 删掉多余说明 |
| 02 | Delete little tags/labels on titles (kickers, "NEW", "BETA" badges) | 删掉标题上的小标签 |
| 03 | Let layout express relationships — grouping and order, not boxes | 让布局表达关系 |
| 04 | Prefer a diagram/bar over a paragraph | 能用图就别用字 |
| 05 | Turn choices into visible controls (segmented, chips) | 把选择变成可视化操作 |
| 06 | One focal point per screen | 每一屏只突出一个重点 |
| 07 | Tags only for exceptional information | 标签只给特别的信息 |
| 08 | No boxes inside boxes | 别框套框 |
| 09 | Don't make every card the same size | 别让卡片一样大 |
| 10 | Design should echo the product (radar / monospace data / terminal) | 让设计呼应产品 |
| 11 | Remove useless shadows | 去掉没用的阴影 |
| 12 | Copy states the user's situation, not the system's internals | 文案写出用户的处境 |
| 13 | No gradients, no glow | 去掉渐变和发光 |
| 14 | Remove decorative emoji / pictographs | 删掉装饰用的 Emoji |
| 15 | Remove invented numbers (no fake "40+", "7 stages" stats) | 删掉编造的数字 |
| 16 | Don't over-round corners (radius 4–6 px) | 圆角别太圆 |
| 17 | Don't use one uniform spacing everywhere — vary by hierarchy | 别让间距都一样 |

## 3. Data & API conventions

- SQLite at `data/reconflow.db`, schema in `app/db.py:SCHEMA`; `db.init()` also runs idempotent migrations
  (old profile `hw` → `standard`).
- Severity values stay Chinese in the database/API (`严重/高危/中危/低危/信息`); translate only for display.
- Profiles: `quick`, `standard`, `deep` (engine reads `engine/common.py:PROFILES`). Legacy `hw` is accepted as alias.
- Company assets: tables `companies`, `company_domains`, `company_scans`, `company_assets`, `company_changes`.
  A company scan = one assessment task per domain, then `company.finalize_scan()` computes added (+) / removed (−)
  assets against the previous snapshot. Scheduling runs in `company.start_scheduler()` (60 s tick).
- Company API:
  - `GET /api/companies`, `POST /api/companies` `{name, domains, interval_hours, authorized, scan_now}`
  - `GET /api/companies/<id>` → `{company, domains, scans, latest_changes:{added, removed}, assets}`
  - `POST /api/companies/<id>/scan`
  - `POST /api/companies/<id>/config` `{domains?, interval_hours?}`
  - `DELETE /api/companies/<id>`
- Clicking a stage card or a stat card must jump to the matching data view and filter it
  (`STAGE_JUMP` map in `app.js`); every finding row shows its solution (`remediation`) inline.

## 4. Before you commit

1. `node --check app/static/app.js` and `python3 -m py_compile app/*.py engine/*.py stages/*.py`.
2. Start the platform (`reconflow open` / menu-bar icon, or `python3 app/server.py 8848`) and load the page:
   default language must be English, 中文 toggle must work, no console errors.
3. Run the 17-point checklist against any UI change.
4. Keep commits scoped and describe the change in one line.
