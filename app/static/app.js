/* ReconFlow 平台前端：轮询式实时看板，零依赖 */
(() => {
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, c =>
    ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const api = async (url, opt) => {
    const r = await fetch(url, opt);
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || ('HTTP ' + r.status));
    return j;
  };
  const SEV = ['严重','高危','中危','低危','信息'];
  const SEVC = {'严重':'#e5484d','高危':'#f76b15','中危':'#e0aa20','低危':'#3e9ddd','信息':'#6b7893'};
  const KIND = {'subdomain':'子域名','host':'DNS 解析','url':'存活 Web','path':'敏感路径'};
  const PROFILE_DESC = {
    quick:'被动情报 + 常见高危端口 + Top 敏感路径，快速核验暴露面',
    hw:'被动情报 + DNS 爆破 + 高危端口 + 全量敏感路径 + 漏洞规则引擎',
    deep:'HW 全项 + 1-1024 端口 + 更长超时 + 更低速率，深度摸排'
  };
  let S = { taskId:null, profile:'hw', stages:[], projects:[], lastLog:0, tab:'overview',
            assetKind:'', sev:'', vulns:[], assets:[], ports:[], task:null, running:false };

  const toast = (msg, err) => {
    const t = $('toast'); t.textContent = msg; t.className = 'toast show' + (err ? ' err' : '');
    clearTimeout(t._t); t._t = setTimeout(() => t.className = 'toast', 3500);
  };

  /* ------------------------------ 初始化 ------------------------------ */
  async function init() {
    if (localStorage.getItem('rf-theme') === 'light') document.body.classList.add('light');
    bind();
    await loadState();
    if (S.taskId) { try { await loadTask(); } catch (e) {} }
    setInterval(tick, 1500);
  }

  function bind() {
    $('profileRow').onclick = e => {
      const b = e.target.closest('.profile'); if (!b) return;
      S.profile = b.dataset.p;
      [...$('profileRow').children].forEach(x => x.classList.toggle('active', x === b));
      $('profileDesc').textContent = PROFILE_DESC[S.profile];
    };
    $('themeBtn').onclick = () => {
      document.body.classList.toggle('light');
      localStorage.setItem('rf-theme', document.body.classList.contains('light') ? 'light' : 'dark');
    };
    $('startBtn').onclick = startScan;
    $('domain').onkeydown = e => { if (e.key === 'Enter') startScan(); };
    $('cancelBtn').onclick = async () => {
      if (!S.taskId) return;
      try { await api(`/api/tasks/${S.taskId}/cancel`, {method:'POST'}); toast('已发送停止指令'); await loadTask(); }
      catch (e) { toast(e.message, true); }
    };
    $('tabs').onclick = e => {
      const t = e.target.closest('.tab'); if (!t) return;
      S.tab = t.dataset.tab;
      [...$('tabs').children].forEach(x => x.classList.toggle('active', x === t));
      document.querySelectorAll('.tab-pane').forEach(p => p.classList.toggle('active', p.id === 'pane-' + S.tab));
    };
    $('assetKinds').onclick = e => {
      const c = e.target.closest('.chip'); if (!c) return;
      S.assetKind = c.dataset.k;
      [...$('assetKinds').children].forEach(x => x.classList.toggle('active', x === c));
      renderAssets();
    };
    $('sevChips').onclick = e => {
      const c = e.target.closest('.chip'); if (!c) return;
      S.sev = c.dataset.s;
      [...$('sevChips').children].forEach(x => x.classList.toggle('active', x === c));
      renderVulns();
    };
    $('assetSearch').oninput = renderAssets;
    $('vulnSearch').oninput = renderVulns;
    const open = (fmt) => { if (S.taskId) window.open(`/api/tasks/${S.taskId}/report?format=${fmt}`, '_blank'); };
    $('reportBtn').onclick = () => $('tabs').querySelector('[data-tab=report]').click();
    $('openReport').onclick = () => open('html');
    $('dlMd').onclick = () => open('md');
    $('dlJson').onclick = () => open('json');
  }

  async function startScan() {
    const name = $('projName').value.trim(), domain = $('domain').value.trim();
    const msg = $('formMsg'); msg.textContent = '';
    if (!name) { msg.textContent = '请填写项目名称'; return; }
    if (!$('authorized').checked) { msg.textContent = '请先勾选授权确认'; return; }
    const btn = $('startBtn'); btn.disabled = true; btn.textContent = '启动中…';
    try {
      const j = await api('/api/projects', {method:'POST', headers:{'Content-Type':'application/json'},
        body: JSON.stringify({name, domain, profile:S.profile, authorized:true})});
      S.taskId = j.task_id; S.lastLog = 0;
      $('terminal').innerHTML = '';
      $('welcome').classList.add('hidden'); $('workspace').classList.remove('hidden');
      toast('扫描已启动：' + domain);
      await loadState(); await loadTask();
    } catch (e) { msg.textContent = e.message; toast(e.message, true); }
    finally { btn.disabled = false; btn.innerHTML = '<svg viewBox="0 0 24 24" fill="currentColor"><path d="M8 5v14l11-7z"/></svg> 开始扫描'; }
  }

  /* ------------------------------ 轮询 ------------------------------ */
  let tickN = 0;
  async function tick() {
    tickN++;
    if (!S.running && tickN % 3 !== 0) return;  // 已完成任务降频轮询，减少开销
    try { await loadState(true); } catch (e) {}
    if (S.taskId) { try { await loadTask(); } catch (e) {} }
  }

  async function loadState(quiet) {
    const j = await api('/api/state');
    S.projects = j.projects; S.stages = j.stages || S.stages;
    $('versionPill').textContent = 'v' + j.version;
    const n = Object.values(j.tools || {}).filter(Boolean).length;
    $('toolsPill').innerHTML = `<span class="dot dot-blue"></span><span>工具链 ${n}/${Object.keys(j.tools||{}).length}</span>`;
    $('projCount').textContent = j.projects.length;
    renderProjects(j.projects, j.tasks);
    renderFlowMini();
    if (!S.taskId && j.tasks.length) { S.taskId = j.tasks[0].id; S.lastLog = 0; }
    if (S.taskId) { $('welcome').classList.add('hidden'); $('workspace').classList.remove('hidden'); }
  }

  function renderProjects(projects, tasks) {
    const el = $('projectList');
    if (!projects.length) { el.innerHTML = '<div class="empty-mini">暂无项目，填写左侧信息开始第一次评估</div>'; return; }
    el.innerHTML = projects.map(p => {
      const ts = tasks.filter(t => t.project_id === p.id);
      const last = ts[0];
      const st = last ? last.status : 'idle';
      const color = st === 'completed' ? 'var(--green)' : (st === 'running' || st === 'queued') ? 'var(--accent)' : 'var(--muted)';
      return `<div class="project-item ${last && last.id === S.taskId ? 'active' : ''}" data-tid="${last ? last.id : ''}" data-pid="${p.id}">
        <div class="pi-name"><span>${esc(p.name)}</span><span class="mini-state" style="background:${color}"></span></div>
        <div class="pi-domain mono">${esc(p.domain)}</div>
        <div class="pi-sub">${ts.length} 次任务 · ${esc(p.created_at)}</div></div>`;
    }).join('');
    el.onclick = e => {
      const it = e.target.closest('.project-item'); if (!it || !it.dataset.tid) return;
      S.taskId = +it.dataset.tid; S.lastLog = 0; $('terminal').innerHTML = '';
      renderProjects(S.projects, tasks); loadTask();
    };
  }

  function renderFlowMini() {
    $('flowMini').innerHTML = S.stages.map((s,i) => `<span>${i+1}. ${esc(s.label)}</span>`).join('');
  }

  /* ------------------------------ 任务 ------------------------------ */
  async function loadTask() {
    const t = await api(`/api/tasks/${S.taskId}`);
    S.task = t; S.running = (t.status === 'running' || t.status === 'queued');
    $('taskTitle').textContent = t.project || '评估任务';
    $('taskDomain').textContent = t.domain || '';
    $('taskProfile').textContent = ({quick:'快速核验',hw:'HW 标准',deep:'深度摸排'})[t.profile] || t.profile;
    $('taskTime').textContent = t.started_at || '';
    const badge = $('taskStatus');
    badge.className = 'status-badge ' + t.status;
    badge.textContent = ({completed:'已完成',running:'扫描中',queued:'排队中',cancelled:'已取消',failed:'异常'})[t.status] || t.status;
    $('cancelBtn').style.display = S.running ? '' : 'none';
    $('progressFill').style.width = (t.progress || 0) + '%';
    $('progressText').textContent = Math.round(t.progress || 0) + '%';
    renderStages(t.stages || []);
    const c = t.counts || {};
    $('stSubs').textContent = c.subdomains || 0; $('stAlive').textContent = c.alive || 0;
    $('stPorts').textContent = c.ports || 0; $('stPaths').textContent = c.paths || 0;
    $('stVulns').textContent = c.vulns || 0;
    $('tcAssets').textContent = (c.subdomains||0)+(c.hosts||0)+(c.alive||0)+(c.paths||0);
    $('tcPorts').textContent = c.ports || 0; $('tcVulns').textContent = c.vulns || 0;
    renderRisk(c.severity || {}, (t.stats && t.stats.summary) || {});
    renderReport(t);
    // 结果数据
    const [lg, as, pt, vu] = await Promise.all([
      api(`/api/tasks/${S.taskId}/logs?since=${S.lastLog}`),
      api(`/api/tasks/${S.taskId}/assets`),
      api(`/api/tasks/${S.taskId}/ports`),
      api(`/api/tasks/${S.taskId}/vulns`)
    ]);
    if (lg.rows.length) { S.lastLog = lg.rows[lg.rows.length-1].id; appendLogs(lg.rows); }
    S.assets = as.rows; S.ports = pt.rows; S.vulns = vu.rows;
    renderAssets(); renderPorts(); renderVulns(); renderFindings(vu.rows);
  }

  function renderStages(stages) {
    const byKey = Object.fromEntries(stages.map(s => [s.stage, s]));
    $('stageFlow').innerHTML = S.stages.map((s,i) => {
      const r = byKey[s.key] || {status:'pending', progress:0};
      const pct = r.status === 'done' ? 100 : (r.progress || 0);
      return `<div class="stage-node ${r.status}">
        <div class="sn-i">${String(i+1).padStart(2,'0')} · ${({pending:'等待',running:'进行中',done:'完成',failed:'异常',skipped:'跳过'})[r.status]||r.status}</div>
        <div class="sn-l">${esc(s.label)}</div><div class="sn-d">${esc(s.desc)}</div>
        <div class="sn-bar" style="width:${pct}%"></div></div>`;
    }).join('');
  }

  function appendLogs(rows) {
    const el = $('terminal');
    if (!el.firstChild || el.firstChild.textContent.indexOf('等待引擎') >= 0) el.innerHTML = '';
    rows.forEach(r => {
      const d = document.createElement('div');
      d.className = 'term-line ' + (r.level || 'info');
      const time = (r.ts || '').slice(11, 19);
      d.innerHTML = `<span class="t-time">${esc(time)}</span>${esc(r.message)}`;
      el.appendChild(d);
    });
    while (el.children.length > 600) el.removeChild(el.firstChild);
    el.scrollTop = el.scrollHeight;
    $('logCount').textContent = el.children.length + ' 条';
  }

  function renderRisk(sev, summary) {
    const max = Math.max(1, ...SEV.map(s => sev[s] || 0));
    $('riskBars').innerHTML = SEV.map(s => `<div class="risk-bar-row">
      <span class="r-name">${s}</span><span class="r-track"><span class="r-fill" style="width:${(sev[s]||0)/max*100}%;background:${SEVC[s]}"></span></span>
      <span class="r-num">${sev[s]||0}</span></div>`).join('');
    const cats = summary.categories || {};
    $('riskCats').innerHTML = Object.keys(cats).length
      ? Object.entries(cats).sort((a,b)=>b[1]-a[1]).map(([k,v]) => `<span class="cat-tag">${esc(k)}<b>${v}</b></span>`).join('')
      : '<span class="cat-tag">等待检出…</span>';
    $('riskSub').textContent = '共 ' + (Object.values(sev).reduce((a,b)=>a+b,0)) + ' 项';
  }

  function renderFindings(rows) {
    const top = rows.slice(0, 12);
    $('topFindings').innerHTML = top.length ? top.map(v => `<div class="finding">
      <span class="f-sev" style="background:${SEVC[v.severity]}">${esc(v.severity)}</span>
      <div class="f-body"><div class="f-title">${esc(v.title)}</div>
      <div class="f-asset">${esc(v.asset)} ${esc(v.url)}</div></div></div>`).join('')
      : '<div class="empty-mini">扫描进行中，风险项将实时出现</div>';
  }

  /* ------------------------------ 表格 ------------------------------ */
  function renderAssets() {
    const q = ($('assetSearch').value || '').toLowerCase();
    const rows = S.assets.filter(a => (!S.assetKind || a.kind === S.assetKind) &&
      (!q || [a.value,a.title,a.ip,a.tech].join(' ').toLowerCase().includes(q)));
    $('assetCount').textContent = rows.length + ' 条';
    $('assetTable').tBodies[0].innerHTML = rows.slice(0, 800).map(a => {
      const k = KIND[a.kind] || a.kind;
      const second = a.kind === 'url' ? `${a.tech || '-'}` : a.kind === 'host' ? `${a.cname||''} ${a.cdn?('CDN:'+a.cdn):''} ${a.cclass||''}` : (a.title || '-');
      return `<tr><td><span class="tag">${esc(k)}</span></td>
        <td class="t-mono">${esc(a.value)}${a.status ? `<div class="t-sub">HTTP ${a.status} ${esc(a.server||'')}</div>` : ''}</td>
        <td class="t-mono">${esc(a.ip || (a.status ? 'HTTP '+a.status : '-'))}</td>
        <td>${esc(second) || '-'}<div class="t-sub">${esc(a.title||'')}</div></td>
        <td><span class="tag">${esc(a.source||'-')}</span></td></tr>`;
    }).join('') || '<tr><td colspan="5" style="text-align:center;color:var(--muted);padding:26px">暂无数据</td></tr>';
  }

  function renderPorts() {
    $('portCount').textContent = S.ports.length + ' 条';
    const RISK = {21:'FTP 明文/匿名',22:'SSH 弱口令重点',23:'Telnet 明文',445:'SMB 暴露',1433:'MSSQL',1521:'Oracle',2049:'NFS',2181:'Zookeeper 未授权',2375:'Docker API 未授权',3306:'MySQL',3389:'RDP',5432:'PostgreSQL',5601:'Kibana',5900:'VNC',5984:'CouchDB',6379:'Redis 未授权',7001:'WebLogic',9200:'ES 未授权',11211:'Memcached',27017:'MongoDB',61616:'ActiveMQ'};
    $('portTable').tBodies[0].innerHTML = S.ports.slice(0, 800).map(p => `<tr>
      <td class="t-mono">${esc(p.host)}</td><td class="t-mono">${p.port}</td>
      <td><span class="tag">${esc(p.service||'-')}</span></td>
      <td>${RISK[p.port] ? `<span class="risk-tag">⚠ ${RISK[p.port]}</span>` : '<span class="t-sub">常规服务</span>'}</td>
      <td class="t-mono t-sub">${esc(p.banner||'-')}</td></tr>`).join('')
      || '<tr><td colspan="5" style="text-align:center;color:var(--muted);padding:26px">暂无数据</td></tr>';
  }

  function renderVulns() {
    const q = ($('vulnSearch').value || '').toLowerCase();
    const rows = S.vulns.filter(v => (!S.sev || v.severity === S.sev) &&
      (!q || [v.title,v.asset,v.url,v.rule,v.cve].join(' ').toLowerCase().includes(q)));
    $('vulnCount').textContent = rows.length + ' 条';
    $('vulnTable').tBodies[0].innerHTML = rows.slice(0, 800).map((v,i) => `<tr class="clickable" data-i="${S.vulns.indexOf(v)}">
      <td><span class="sev sev-${esc(v.severity)}">${esc(v.severity)}</span></td>
      <td><b>${esc(v.title)}</b><div class="t-sub">${esc(v.rule)} ${esc(v.cve||'')}</div></td>
      <td class="t-mono">${esc(v.asset)}<div class="t-sub">${esc(v.url)}</div></td>
      <td><span class="tag">${esc(v.category||'-')}</span></td>
      <td><span class="tag">${esc(v.confidence||'-')}</span></td></tr>`).join('')
      || '<tr><td colspan="5" style="text-align:center;color:var(--muted);padding:26px">暂无风险项</td></tr>';
    $('vulnTable').tBodies[0].onclick = e => {
      const tr = e.target.closest('tr[data-i]'); if (!tr) return;
      const v = S.vulns[+tr.dataset.i]; if (!v) return;
      const d = $('vulnDetail'); d.classList.remove('hidden');
      d.innerHTML = `<div class="vd-head"><h3><span class="sev sev-${esc(v.severity)}">${esc(v.severity)}</span> ${esc(v.title)}</h3>
        <span class="vd-close" onclick="document.getElementById('vulnDetail').classList.add('hidden')">×</span></div>
        <div class="vd-grid">
          <div class="vd-item"><label>资产 / URL</label><div class="t-mono">${esc(v.asset)}<br>${esc(v.url)}</div></div>
          <div class="vd-item"><label>分类 / 可信度 / CVSS</label><div>${esc(v.category)} · ${esc(v.confidence)} · ${esc(v.cvss)}</div></div>
          <div class="vd-item"><label>规则编号</label><div class="t-mono">${esc(v.rule)}</div></div>
          <div class="vd-item"><label>标准映射</label><div>${esc(v.cve||'-')} ${esc(v.cwe||'')} ${esc(v.owasp||'')}</div></div>
        </div>
        <div class="vd-block"><label>风险描述</label><div>${esc(v.description)}</div></div>
        <div class="vd-block"><label>证据</label><div class="t-mono">${esc(v.evidence)}</div></div>
        <div class="vd-block"><label>整改建议</label><div class="vd-fix">${esc(v.remediation)}</div></div>
        <div class="vd-block"><label>来源</label><div>${esc(v.source)}</div></div>`;
      d.scrollIntoView({behavior:'smooth', block:'nearest'});
    };
  }

  function renderReport(t) {
    const s = (t.stats && t.stats.summary) || {};
    const sev = s.severity || {};
    const cards = [['风险总数', s.total || 0, 'var(--red)'], ['严重 / 高危', (sev['严重']||0)+(sev['高危']||0), 'var(--orange)'],
      ['P0 立即整改', (s.priority && s.priority['P0-立即整改']) || 0, 'var(--orange)'],
      ['存活 Web 资产', (s.assets && s.assets.alive) || 0, 'var(--accent)'],
      ['开放端口', (s.assets && s.assets.ports) || 0, 'var(--accent)'],
      ['检测来源', s.nuclei_hits ? `规则引擎 + nuclei ${s.nuclei_hits}` : '内置规则引擎', 'var(--green)']];
    $('reportSummary').innerHTML = cards.map(([l,v,c]) => `<div class="rs-card"><div class="rs-num" style="color:${c}">${esc(v)}</div><div class="rs-lbl">${esc(l)}</div></div>`).join('');
    const ready = t.status === 'completed' && t.report && Object.keys(t.report).length;
    ['openReport','dlMd','dlJson'].forEach(id => {
      const b = $(id); b.disabled = !ready; b.style.opacity = ready ? 1 : .45;
      b.onclick = () => ready
        ? window.open(`/api/tasks/${S.taskId}/report?format=${({openReport:'html',dlMd:'md',dlJson:'json'})[id]}`, '_blank')
        : toast('任务完成后即可查看与下载报告', true);
    });
  }

  init();
})();
