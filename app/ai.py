#!/usr/bin/env python3
"""AI assistant for ReconFlow: provider settings (OpenAI-compatible) and company AI inspection reports.

Only Python stdlib is used: the chat call is a plain POST to {base_url}/chat/completions,
so OpenAI / DeepSeek / Qwen (DashScope compatible mode) / Zhipu / Moonshot / OpenRouter /
Ollama and any custom OpenAI-compatible gateway all work with the same code path.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from collections import Counter

import db

PROVIDERS = {
    "openai": {"label": "OpenAI (GPT)", "base_url": "https://api.openai.com/v1", "model": "gpt-4o-mini"},
    "deepseek": {"label": "DeepSeek", "base_url": "https://api.deepseek.com/v1", "model": "deepseek-chat"},
    "qwen": {"label": "Qwen (DashScope)", "base_url": "https://dashscope.aliyuncs.com/compatible-mode/v1", "model": "qwen-plus"},
    "zhipu": {"label": "Zhipu (GLM)", "base_url": "https://open.bigmodel.cn/api/paas/v4", "model": "glm-4-flash"},
    "moonshot": {"label": "Moonshot (Kimi)", "base_url": "https://api.moonshot.cn/v1", "model": "moonshot-v1-8k"},
    "openrouter": {"label": "OpenRouter", "base_url": "https://openrouter.ai/api/v1", "model": "openai/gpt-4o-mini"},
    "ollama": {"label": "Ollama (local)", "base_url": "http://127.0.0.1:11434/v1", "model": "qwen3.5:9b-64k"},
    "custom": {"label": "Custom (OpenAI-compatible)", "base_url": "", "model": ""},
}


# ---------------------------------------------------------------- settings
def get_config():
    return {
        "provider": db.get_setting("ai_provider", ""),
        "base_url": db.get_setting("ai_base_url", ""),
        "model": db.get_setting("ai_model", ""),
        "api_key": db.get_setting("ai_api_key", ""),
    }


def public_config():
    c = get_config()
    return {
        "provider": c["provider"], "base_url": c["base_url"], "model": c["model"],
        "has_key": bool(c["api_key"]),
        "configured": bool(c["provider"] and c["base_url"] and c["model"]),
        "providers": [{"id": k, **v} for k, v in PROVIDERS.items()],
    }


def save_config(provider, base_url="", model="", api_key=None):
    p = (provider or "").strip().lower()
    if p not in PROVIDERS:
        raise ValueError("unsupported provider")
    preset = PROVIDERS[p]
    base = (base_url or "").strip().rstrip("/") or preset["base_url"]
    mdl = (model or "").strip() or preset["model"]
    if not base:
        raise ValueError("base URL is required")
    if not mdl:
        raise ValueError("model is required")
    db.set_setting("ai_provider", p)
    db.set_setting("ai_base_url", base)
    db.set_setting("ai_model", mdl)
    if api_key is not None and str(api_key).strip():
        db.set_setting("ai_api_key", str(api_key).strip())
    return public_config()


def clear_key():
    db.set_setting("ai_api_key", "")


# ---------------------------------------------------------------- chat
def chat(messages, timeout=90, max_tokens=1200, temperature=0.2):
    c = get_config()
    if not (c["provider"] and c["base_url"] and c["model"]):
        raise ValueError("AI is not configured")
    url = c["base_url"].rstrip("/") + "/chat/completions"
    payload = {"model": c["model"], "messages": messages,
               "temperature": temperature, "max_tokens": max_tokens, "stream": False}
    headers = {"Content-Type": "application/json", "User-Agent": "ReconFlow/3.0"}
    if c["api_key"]:
        headers["Authorization"] = "Bearer " + c["api_key"]
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            j = json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        body = ""
        try:
            body = e.read().decode("utf-8", "replace")[:300]
        except Exception:
            pass
        raise RuntimeError(f"AI request failed (HTTP {e.code}) {body}".strip())
    except Exception as e:
        raise RuntimeError(f"AI request failed: {e}")
    try:
        msg = j["choices"][0]["message"]
    except Exception:
        raise RuntimeError("AI response malformed")
    text = str(msg.get("content") or "").strip()
    if not text:
        # reasoning models (e.g. deepseek-flash / deepseek-reasoner) may spend the whole
        # token budget on reasoning_content and return an empty content field
        text = str(msg.get("reasoning_content") or "").strip()
    return text


def test_connection():
    out = chat([{"role": "user", "content": "Reply with OK"}], timeout=60, max_tokens=300)
    return (out or "")[:160]


# ---------------------------------------------------------------- company report
SEV_EN = {"严重": "Critical", "高危": "High", "中危": "Medium", "低危": "Low", "信息": "Info"}


def _company_context(cid, lang="en"):
    import company
    d = company.detail(cid)
    if not d:
        raise ValueError("company not found")
    co, assets = d["company"], d.get("assets") or []
    active = [a for a in assets if a.get("state") == "active"]
    kinds = Counter(a["kind"] for a in active)
    changes = d.get("latest_changes") or {"added": [], "removed": []}
    scans = d.get("scans") or []
    latest = scans[0] if scans else None
    vulns = []
    if latest:
        for tid in latest.get("task_ids") or []:
            try:
                vulns += db.get_vulns(tid)
            except Exception:
                pass
    en = (lang or "en").lower().startswith("en")
    lines = [f"Company: {co.get('name','')}",
             "Domains: " + ", ".join(d.get("domains") or []),
             "Assets: " + ", ".join(f"{k}={v}" for k, v in kinds.items()),
             f"Scans: {len(scans)}; last scan: {latest.get('finished_at') if latest else 'none'}"]
    lines.append("Added since last scan: " + ("; ".join(f"{a['kind']}:{a['value']}" for a in changes.get("added", [])[:40]) or "none"))
    lines.append("Removed since last scan: " + ("; ".join(f"{a['kind']}:{a['value']}" for a in changes.get("removed", [])[:40]) or "none"))
    sev_order = {"严重": 0, "高危": 1, "中危": 2, "低危": 3, "信息": 4}
    vulns.sort(key=lambda v: sev_order.get(v.get("severity"), 9))
    for v in vulns[:30]:
        sev = SEV_EN.get(v.get("severity"), v.get("severity")) if en else v.get("severity")
        title = v.get("title")
        fix = (v.get("remediation_en") or v.get("remediation") or "") if en else (v.get("remediation") or v.get("remediation_en") or "")
        if en:
            fix = (v.get("remediation_en") or fix)
        lines.append(f"- [{sev}] {title} | {v.get('asset')} | fix: {str(fix)[:160]}")
    return "\n".join(lines)[:6000]


def run_company_report(cid, trigger="manual", lang="en"):
    """Ask the configured model for a short inspection report and store it."""
    ctx = _company_context(cid, lang)
    cfg = get_config()
    en = (lang or "en").lower().startswith("en")
    language = "English" if en else "Simplified Chinese"
    if en:
        heads = "## Summary, ## Notable changes, ## High-risk findings & advice, ## Next steps"
        title_rule = "Start with a single line title: '# Exposure inspection report — <company name>'."
    else:
        heads = "## 摘要, ## 值得关注的变化, ## 高风险发现与建议, ## 下一步"
        title_rule = "第一行写标题：'# 暴露面巡检报告 — <公司名>'。"
    system = ("You are the security analyst inside ReconFlow, an external exposure assessment platform. "
              "Given a company's asset inventory, the latest scan delta and findings, write a concise inspection report in Markdown. "
              f"Write the WHOLE report in {language} (same language for headings, prose and remediation). "
              f"Use exactly these headings in order: {heads}. {title_rule} "
              "Keep it under 450 words; prioritise the findings that matter and give concrete next steps. "
              "Do not invent assets, numbers or CVEs that are not in the data.")
    content = chat([{"role": "system", "content": system},
                    {"role": "user", "content": ctx}], timeout=180, max_tokens=4096)
    with db._lock, db.conn() as c:
        c.execute("INSERT INTO ai_reports(company_id,created_at,provider,model,trigger,content) VALUES(?,?,?,?,?,?)",
                  (int(cid), db.now(), cfg["provider"], cfg["model"], trigger, content))
        c.execute("UPDATE companies SET ai_last_run=? WHERE id=?", (db.now(), int(cid)))
    return {"created_at": db.now(), "provider": cfg["provider"], "model": cfg["model"],
            "trigger": trigger, "content": content}


def list_reports(cid, limit=5):
    with db.conn() as c:
        rows = c.execute("SELECT id,created_at,provider,model,trigger,content FROM ai_reports "
                         "WHERE company_id=? ORDER BY id DESC LIMIT ?", (int(cid), int(limit))).fetchall()
        return [dict(r) for r in rows]
