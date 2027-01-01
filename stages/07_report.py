#!/usr/bin/env python3
"""阶段 7 · 安全评估报告生成（Markdown / HTML / JSON 三份交付物）。

报告结构：执行摘要 → 资产暴露面 → 风险明细（含证据与修复建议）
→ 整改优先级 → 方法论与声明。
"""
from __future__ import annotations

import html
import json
import os
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))
from common import action, emit, load_data, log, progress, save_data, stage_args, stat
from vuln_rules import SEV_ORDER

def md_cell(v):
    return str(v if v is not None else "-").replace("|", "\\|").replace("\r", " ").replace("\n", " ").strip()


def atomic_write(path, text):
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


a = stage_args()
root, cfg, work = a.target, a.cfg, a.work
task_meta = load_data(work, "task.json", {})
project = task_meta.get("project", root)
started = task_meta.get("started_at", "")
now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

vulns = load_data(work, "vulns.json", [])
summary = load_data(work, "summary.json", {})
subs = load_data(work, "subs.json", [])
hosts = load_data(work, "hosts.json", [])
alive = load_data(work, "alive.json", [])
ports = load_data(work, "ports.json", [])
paths = load_data(work, "paths.json", [])
meta = load_data(work, "dns_meta.json", {})
sev = summary.get("severity", {})

sev_color = {"严重": "#e5484d", "高危": "#f76b15", "中危": "#f5c518", "低危": "#3e9ddd", "信息": "#8b93a7"}
sev_zh = list(SEV_ORDER.keys())

# ---------------------------------------------------------------- Markdown
md = []
md.append(f"# 互联网暴露面安全评估报告 · {project}")
md.append("")
md.append(f"| 项目 | 内容 |\n| --- | --- |")
md.append(f"| 项目名称 | {project} |")
md.append(f"| 目标根域 | {root} |")
md.append(f"| 评估档位 | {cfg['label']} |")
md.append(f"| 启动时间 | {started or now} |")
md.append(f"| 报告生成 | {now} |")
md.append(f"| 评估方式 | 授权范围内的自动化黑盒探测（被动情报 + 主动无损探测） |")
md.append("")
md.append("> **授权声明**：本报告仅针对已获得书面授权的目标生成，所有检测动作均为无害探测，"
          "未执行漏洞利用、口令爆破、拒绝服务或任何破坏性载荷。疑似项需人工复核后定性。")
md.append("")
md.append("## 一、执行摘要")
md.append("")
md.append(f"本次评估共发现 **{len(vulns)}** 项风险，其中严重 {sev.get('严重',0)} 项、高危 {sev.get('高危',0)} 项、"
          f"中危 {sev.get('中危',0)} 项、低危 {sev.get('低危',0)} 项、信息 {sev.get('信息',0)} 项。")
md.append("")
md.append("| 严重性 | 数量 | 整改时限建议 |\n| --- | --- | --- |")
md.append(f"| 严重 | {sev.get('严重',0)} | P0 立即整改（限期清零） |")
md.append(f"| 高危 | {sev.get('高危',0)} | P0 立即整改 |")
md.append(f"| 中危 | {sev.get('中危',0)} | P1 限期整改 |")
md.append(f"| 低危/信息 | {sev.get('低危',0) + sev.get('信息',0)} | P2 持续加固 |")
md.append("")
md.append("### 关键发现（Top 10）")
md.append("")
top = [v for v in vulns if v["severity"] in ("严重", "高危")][:10] or vulns[:10]
for i, v in enumerate(top, 1):
    md.append(f"{i}. **[{v['severity']}] {v['title']}** — {v['asset']} {v['url']}（{v['confidence']}）")
md.append("")
md.append("## 二、资产暴露面")
md.append("")
md.append(f"| 类别 | 数量 |\n| --- | --- |")
md.append(f"| 子域名 / 域名资产 | {len(subs)} |")
md.append(f"| 存活 Web 资产 | {len(alive)} |")
md.append(f"| 独立 IP | {len({ip for h in hosts for ip in h.get('ips',[])})} |")
md.append(f"| 涉及 C 段 | {len(meta.get('csegments', {}))} |")
md.append(f"| 开放端口 | {len(ports)} |")
md.append(f"| 敏感路径命中 | {len(paths)} |")
md.append("")
md.append("### 2.1 域名资产")
md.append("")
md.append("```")
for s in subs[:200]:
    md.append(f"{s['domain']}  [{s.get('source','')}]")
md.append("```")
md.append("")
md.append("### 2.2 存活 Web 资产")
md.append("")
md.append("| URL | 状态 | 标题 | 指纹 | Server |\n| --- | --- | --- | --- | --- |")
for r in alive[:150]:
    md.append(f"| {md_cell(r['url'])} | {md_cell(r['status'])} | {md_cell((r.get('title') or '-')[:60])} | "
              f"{md_cell(', '.join(t['name'] for t in r.get('tech',[]))[:80])} | {md_cell(r.get('server','-'))} |")
md.append("")
md.append("### 2.3 开放端口与服务")
md.append("")
md.append("| 主机 | 端口 | 服务 | Banner |\n| --- | --- | --- | --- |")
for p in ports[:200]:
    md.append(f"| {md_cell(p['host'])} | {md_cell(p['port'])} | {md_cell(p.get('service',''))} | {md_cell((p.get('banner') or '-')[:100])} |")
md.append("")
md.append("### 2.4 敏感路径命中")
md.append("")
md.append("| URL | 状态 |\n| --- | --- |")
for p in paths[:150]:
    md.append(f"| {md_cell(p['url'])} | {md_cell(p['status'])} |")
md.append("")
md.append("## 三、风险明细")
md.append("")
for s in sev_zh:
    group = [v for v in vulns if v["severity"] == s]
    if not group:
        continue
    md.append(f"### 3.{sev_zh.index(s)+1} {s}（{len(group)} 项）")
    md.append("")
    for i, v in enumerate(group, 1):
        md.append(f"#### {s}-{i:02d} {v['title']}")
        md.append("")
        md.append(f"- **资产 / URL**：{v['asset']} {v['url']}")
        md.append(f"- **分类**：{v['category']}｜**结论可信度**：{v['confidence']}｜**参考 CVSS**：{v.get('cvss',0)}")
        md.append(f"- **规则 / 编号**：{v['rule']}" + (f"｜**CVE**：{v['cve']}" if v.get('cve') else "")
                  + (f"｜**CWE**：{v['cwe']}" if v.get('cwe') else "")
                  + (f"｜**OWASP**：{v['owasp']}" if v.get('owasp') else ""))
        md.append(f"- **风险描述**：{v['description']}")
        md.append(f"- **证据**：`{v['evidence'][:400]}`")
        md.append(f"- **整改建议**：{v['remediation']}")
        if v.get("remediation_en"):
            md.append(f"- **Remediation (EN)**: {v['remediation_en']}")
        md.append("")
md.append("## 四、整改优先级")
md.append("")
md.append("1. **P0 暴露面收敛**：关闭非必要高危端口、下线影子/测试资产、清理泄露配置与备份文件，"
          "对未授权访问类组件（Redis/ES/Docker API/Nacos/Actuator 等）立即加认证与来源白名单。")
md.append("2. **P0 高危组件修补**：按指纹版本比对结果核对 Nday 清单，升级或打虚拟补丁，并做复测验证。")
md.append("3. **P1 口令与入口治理**：对管理后台、VPN、数据库、中间件执行口令复杂度排查与失败锁定，启用 MFA/验证码。")
md.append("4. **P2 配置基线**：补齐 HSTS/CSP/X-Frame-Options/Cookie 属性，禁用危险 HTTP 方法，统一错误页。")
md.append("")
md.append("## 五、方法论与工具链")
md.append("")
md.append("流水线：授权与范围校验 → 子域名枚举（被动情报 / 证书透明 / DNS 爆破 / 泛解析检测）→ "
          "DNS 归一与 C 段聚合 → 存活探测与 Web 指纹 → 端口与服务识别 → 敏感路径探测 → "
          "漏洞检测（内置规则引擎 + 可选 nuclei 模板）→ 风险评级与报告。")
md.append("")
md.append("工具链：" + ("、".join(k for k, v in load_data(work, "tools.json", {}).items() if v) or "内置 Python 引擎"))
md.append("")
md.append("参考标准：OWASP Top 10、CWE、等级保护高风险判定指引。")
md.append("")
md.append("---")
md.append("")
md.append("*本报告由 ReconFlow 自动生成，疑似项须由安全工程师人工复核；本报告不构成对目标系统安全性的保证。*")
md_text = "\n".join(md)
atomic_write(Path(work) / "report.md", md_text)
atomic_write(Path(work) / "report.json", json.dumps({"project": project, "root": root, "generated": now,
                                                    "summary": summary, "vulns": vulns,
                                                    "assets": {"subdomains": subs, "alive": alive,
                                                               "ports": ports, "paths": paths}},
                                                   ensure_ascii=False, indent=1))

# ---------------------------------------------------------------- HTML
def esc(x):
    return html.escape(str(x if x is not None else ""))

rows = ""
for s in sev_zh:
    for v in [x for x in vulns if x["severity"] == s]:
        rows += (f"<tr><td><span class='badge' style='background:{sev_color[s]}'>{s}</span></td>"
                 f"<td><b>{esc(v['title'])}</b><div class='sub'>{esc(v['rule'])} · {esc(v['category'])} · {esc(v['confidence'])}</div></td>"
                 f"<td class='mono'>{esc(v['asset'])}<div class='sub'>{esc(v['url'])}</div></td>"
                 f"<td>{esc(v['description'])}<div class='evidence'>证据：{esc(v['evidence'][:220])}</div>"
                 f"<div class='fix'>整改：{esc(v['remediation'])}</div>"
                 + (f"<div class='fix'>Fix (EN): {esc(v['remediation_en'])}</div>" if v.get("remediation_en") else "")
                 + "</td></tr>")

sev_cards = "".join(
    f"<div class='card'><div class='num' style='color:{sev_color[s]}'>{sev.get(s,0)}</div><div class='lbl'>{s}</div></div>"
    for s in sev_zh)
asset_rows = "".join(
    f"<tr><td>{esc(r['url'])}</td><td>{r['status']}</td><td>{esc(r.get('title','')[:70])}</td>"
    f"<td>{esc(', '.join(t['name'] for t in r.get('tech',[]))[:100])}</td><td>{esc(r.get('server',''))}</td></tr>"
    for r in alive[:120])
port_rows = "".join(f"<tr><td class='mono'>{esc(p['host'])}</td><td>{p['port']}</td>"
                    f"<td>{esc(p.get('service',''))}</td><td class='mono'>{esc((p.get('banner') or '')[:120])}</td></tr>"
                    for p in ports[:150])

html_doc = f"""<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>互联网暴露面安全评估报告 · {esc(project)}</title>
<style>
:root{{--bg:#0d1117;--panel:#161b26;--line:#242c3b;--text:#dbe2f0;--muted:#8b93a7;--accent:#4cc2ff}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--text);font:14px/1.7 -apple-system,"PingFang SC","Microsoft YaHei",sans-serif}}
.wrap{{max-width:1180px;margin:0 auto;padding:36px 28px 80px}}
h1{{font-size:28px;margin:0 0 8px}}h2{{font-size:19px;margin:38px 0 16px;padding-left:12px;border-left:3px solid var(--accent)}}
h3{{font-size:16px;margin:24px 0 10px;color:#a9c7e8}}
.hero{{background:#121a29;border-radius:6px;padding:26px 28px;border-top:3px solid var(--accent)}}
.meta{{display:grid;grid-template-columns:repeat(2,1fr);gap:6px 30px;margin-top:18px;color:var(--muted)}}
.meta b{{color:var(--text);font-weight:500}}
.cards{{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin:20px 0}}
.card{{background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:16px;text-align:center}}
.num{{font-size:30px;font-weight:700}}.lbl{{color:var(--muted);font-size:12px}}
table{{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line);border-radius:8px;overflow:hidden;font-size:13px}}
th{{background:#1b2333;text-align:left;padding:10px 12px;color:#a9c7e8;font-weight:500}}
td{{padding:10px 12px;border-top:1px solid var(--line);vertical-align:top}}
.mono{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;word-break:break-all}}
.badge{{color:#fff;padding:2px 9px;border-radius:10px;font-size:12px;white-space:nowrap}}
.sub{{color:var(--muted);font-size:12px;margin-top:3px}}
.evidence{{color:#c9a86a;font-size:12px;margin-top:6px;word-break:break-all}}
.fix{{color:#7fd1a4;font-size:12px;margin-top:4px}}
.note{{background:#1a2233;border:1px solid var(--line);border-left:3px solid #f5c518;padding:14px 18px;border-radius:6px;color:var(--muted)}}
footer{{margin-top:50px;color:var(--muted);font-size:12px;text-align:center}}
@media print{{body{{background:#fff;color:#111}}.hero,table,.card,.note{{background:#fff!important;color:#111!important}}th{{background:#eef2f8!important;color:#111!important}}td,.sub,.mono{{color:#222!important}}}}
</style></head><body><div class="wrap">
<div class="hero"><div style="color:var(--accent);letter-spacing:3px;font-size:12px">RECONFLOW · SECURITY ASSESSMENT</div>
<h1>互联网暴露面安全评估报告</h1><div style="color:var(--muted)">授权范围内的自动化黑盒侦察与风险摸排</div>
<div class="meta"><div>项目名称：<b>{esc(project)}</b></div><div>目标根域：<b>{esc(root)}</b></div>
<div>评估档位：<b>{esc(cfg['label'])}</b></div><div>报告时间：<b>{now}</b></div>
<div>启动时间：<b>{esc(started)}</b></div><div>风险总数：<b>{len(vulns)}</b></div></div></div>
<div class="note">授权声明：本报告仅针对已获书面授权的目标生成；所有探测均为无损黑盒检测，未执行漏洞利用、爆破或拒绝服务。标注「疑似」的条目需人工复核定性。</div>
<h2>一、执行摘要</h2><div class="cards">{sev_cards}</div>
<p>本次评估共发现 <b>{len(vulns)}</b> 项风险，覆盖 {esc(', '.join(summary.get('categories',{}).keys()))} 等检查面。
资产侧梳理出 {len(subs)} 个域名、{len(alive)} 个存活 Web 资产、{len(ports)} 个开放端口、{len(paths)} 条敏感路径命中。</p>
<h2>二、资产暴露面</h2><h3>2.1 存活 Web 资产</h3>
<table><thead><tr><th>URL</th><th>状态</th><th>标题</th><th>指纹</th><th>Server</th></tr></thead><tbody>{asset_rows or '<tr><td colspan="5">无</td></tr>'}</tbody></table>
<h3>2.2 开放端口与服务</h3><table><thead><tr><th>主机</th><th>端口</th><th>服务</th><th>Banner</th></tr></thead><tbody>{port_rows or '<tr><td colspan="4">无</td></tr>'}</tbody></table>
<h2>三、风险明细</h2><table><thead><tr><th>等级</th><th>风险项</th><th>资产</th><th>描述 / 证据 / 整改</th></tr></thead><tbody>{rows or '<tr><td colspan="4">未发现风险项</td></tr>'}</tbody></table>
<h2>四、整改优先级</h2><ol>
<li><b>P0 暴露面收敛</b>：关闭非必要高危端口，下线影子/测试资产，清理泄露配置与备份文件；Redis/ES/Docker API/Nacos/Actuator 等立即加认证与来源白名单。</li>
<li><b>P0 高危组件修补</b>：按指纹版本比对结果核对 Nday 清单，升级或部署虚拟补丁并复测。</li>
<li><b>P1 口令与入口治理</b>：管理后台、VPN、数据库、中间件执行弱口令排查与失败锁定，启用 MFA/验证码。</li>
<li><b>P2 配置基线</b>：补齐 HSTS/CSP/X-Frame-Options/Cookie 属性，禁用危险 HTTP 方法，统一错误页。</li></ol>
<h2>五、方法论与工具链</h2><p style="color:var(--muted)">授权与范围校验 → 子域名枚举（被动情报/证书透明/DNS 爆破/泛解析）→ DNS 归一与 C 段聚合 → 存活探测与 Web 指纹 →
端口与服务识别 → 敏感路径探测 → 漏洞检测（内置规则引擎 + 可选 nuclei 模板）→ 风险评级与报告。<br>
参考：OWASP Top 10、CWE、等级保护高风险判定指引。</p>
<footer>ReconFlow 自动生成 · {now} · 疑似项需人工复核</footer></div></body></html>"""
atomic_write(Path(work) / "report.html", html_doc)

emit({"type": "report", "files": {"html": "report.html", "md": "report.md", "json": "report.json"},
      "summary": summary})
stat("report_ready", 1, "report")
progress("report", 100, "报告已生成")
action("HTML / Markdown / JSON 报告", "内置报告引擎", "done", f"风险 {len(vulns)} 项")
log("ok", f"[报告] 已生成 HTML / Markdown / JSON 三份交付物，风险 {len(vulns)} 项")
