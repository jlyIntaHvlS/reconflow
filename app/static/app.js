/* ReconFlow platform front end: polling live dashboard, zero dependencies. i18n: English default, Chinese toggle. */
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

  /* ------------------------------ i18n ------------------------------ */
  const I18N = {
    en: {
      'doc.title': 'ReconFlow · Automated Security Assessment Platform',
      'brand.sub': 'HW-grade · Automated Security Assessment Platform',
      'engine.online': 'Engine online',
      'tools.title': 'External scanning tools ready',
      'tools.pill': 'Tools',
      'theme.title': 'Toggle theme',
      'lang.btn': '中文',
      'newscan': 'New Assessment',
      'label.name': 'Project name',
      'ph.name': 'e.g. 2026 HW prep · External exposure',
      'label.domain': 'Target domain',
      'label.profile': 'Profile',
      'profile.quick': 'Quick', 'profile.hw': 'HW Standard', 'profile.deep': 'Deep',
      'profiledesc.quick': 'Passive intel + common high-risk ports + Top sensitive paths — quick exposure check',
      'profiledesc.hw': 'Passive intel + DNS brute force + high-risk ports + full sensitive paths + rule engine',
      'profiledesc.deep': 'All HW checks + 1–1024 ports + longer timeouts + lower rate — deep mapping',
      'auth.text': 'I confirm I have <strong>written authorization</strong> for this target and agree to non-intrusive probing within scope only',
      'scan.start': 'Start scan', 'scan.starting': 'Starting…',
      'err.name': 'Please enter a project name', 'err.auth': 'Please confirm authorization first',
      'projects.title': 'Projects / Tasks',
      'projects.empty': 'No projects yet — fill in the form to run your first assessment',
      'flow.title': 'Pipeline (HW self-check scope)',
      'flow.disclaimer': 'For authorized targets only. Every action is run by scripts — no exploitation, no brute force, no destructive payloads.',
      'welcome.h2': 'From one input to a full assessment report',
      'welcome.p': 'Enter a project name and domain; the platform runs: subdomain enumeration → DNS normalization → alive & fingerprint → ports & services → sensitive paths → vulnerability checks → risk report.',
      'welcome.1': 'Automated stages', 'welcome.2': 'HW detection rules', 'welcome.3': 'Risk levels', 'welcome.4': 'Report formats',
      'btn.report': 'View report', 'btn.stop': 'Stop',
      'tab.overview': 'Overview', 'tab.assets': 'Assets', 'tab.ports': 'Ports', 'tab.vulns': 'Findings', 'tab.report': 'Report',
      'stat.subs': 'Subdomains', 'stat.alive': 'Live web assets', 'stat.ports': 'Open ports', 'stat.paths': 'Sensitive paths', 'stat.vulns': 'Findings',
      'box.risk': 'Risk distribution', 'box.risk.total': 'Total', 'box.findings': 'Key findings', 'box.findingsSub': 'Sorted by severity',
      'box.findings.empty': 'Scan running — findings appear live', 'box.log': 'Live scan log', 'box.log.wait': 'Waiting for engine output…',
      'box.waiting': 'Awaiting findings…',
      'all': 'All', 'kind.subdomain': 'Subdomain', 'kind.host': 'DNS record', 'kind.url': 'Live web', 'kind.path': 'Sensitive path',
      'assets.search.ph': 'Search domain / title / IP', 'vulns.search.ph': 'Search finding / asset / rule',
      'th.type': 'Type', 'th.asset': 'Asset', 'th.ip': 'IP / Status', 'th.title': 'Title / Fingerprint', 'th.source': 'Source',
      'th.host': 'Host', 'th.port': 'Port', 'th.service': 'Service', 'th.risk': 'Risk note',
      'th.sev': 'Severity', 'th.finding': 'Finding', 'th.asseturl': 'Asset / URL', 'th.category': 'Category', 'th.confidence': 'Confidence',
      'ports.info': 'Open ports & detected services', 'ports.normal': 'Common service',
      'table.empty': 'No data yet', 'table.novuln': 'No findings',
      'sev.严重': 'Critical', 'sev.高危': 'High', 'sev.中危': 'Medium', 'sev.低危': 'Low', 'sev.信息': 'Info',
      'status.completed': 'Completed', 'status.running': 'Scanning', 'status.queued': 'Queued', 'status.cancelled': 'Cancelled', 'status.failed': 'Error',
      'st.pending': 'Pending', 'st.running': 'Running', 'st.done': 'Done', 'st.failed': 'Failed', 'st.skipped': 'Skipped',
      'task.defaultName': 'Assessment',
      'toast.started': 'Scan started: ', 'toast.stopSent': 'Stop request sent', 'toast.reportNotReady': 'Report is available once the scan completes',
      'vuln.assetUrl': 'Asset / URL', 'vuln.meta': 'Category / Confidence / CVSS', 'vuln.rule': 'Rule',
      'vuln.map': 'Standards', 'vuln.desc': 'Description', 'vuln.evidence': 'Evidence', 'vuln.fix': 'Remediation', 'vuln.source': 'Source',
      'report.h2': 'Internet-facing Security Assessment Report',
      'report.p': 'HW-ready deliverable: executive summary · asset exposure · findings with evidence & remediation · remediation priority · methodology',
      'report.open': 'Open HTML report', 'report.dlMd': 'Download Markdown', 'report.dlJson': 'Download JSON',
      'rc.total': 'Total findings', 'rc.critHigh': 'Critical / High', 'rc.p0': 'P0 — Fix now', 'rc.alive': 'Live web assets',
      'rc.ports': 'Open ports', 'rc.source': 'Detection source', 'rc.builtin': 'Built-in rule engine',
      'unit.n': 'runs', 'unit.lines': 'lines',
      'cat.互联网暴露面': 'Internet exposure', 'cat.未授权访问': 'Unauthorized access', 'cat.敏感信息泄露': 'Information disclosure',
      'cat.安全配置缺陷': 'Security misconfiguration', 'cat.已知高危漏洞': 'Known high-risk components', 'cat.弱口令/管理入口': 'Weak credentials / admin entry',
      'cat.传输与证书': 'Transport & certificates', 'cat.域名与解析': 'DNS & resolution', 'cat.子域接管': 'Subdomain takeover',
    },
    zh: {
      'doc.title': 'ReconFlow · HW 标准自动化渗透测试平台',
      'brand.sub': 'HW 标准 · 自动化渗透测试平台',
      'engine.online': '引擎在线',
      'tools.title': '已就绪的外部扫描工具',
      'tools.pill': '工具链',
      'theme.title': '切换主题',
      'lang.btn': 'EN',
      'newscan': '新建评估',
      'label.name': '项目名称',
      'ph.name': '例如：2026 护网备战 · 外部暴露面',
      'label.domain': '目标域名',
      'label.profile': '评估档位',
      'profile.quick': '快速核验', 'profile.hw': 'HW 标准', 'profile.deep': '深度摸排',
      'profiledesc.quick': '被动情报 + 常见高危端口 + Top 敏感路径，快速核验暴露面',
      'profiledesc.hw': '被动情报 + DNS 爆破 + 高危端口 + 全量敏感路径 + 漏洞规则引擎',
      'profiledesc.deep': 'HW 全项 + 1-1024 端口 + 更长超时 + 更低速率，深度摸排',
      'auth.text': '我确认对该目标拥有<strong>书面授权</strong>，并同意仅在授权范围内进行无害探测',
      'scan.start': '开始扫描', 'scan.starting': '启动中…',
      'err.name': '请填写项目名称', 'err.auth': '请先勾选授权确认',
      'projects.title': '项目 / 任务',
      'projects.empty': '暂无项目，填写左侧信息开始第一次评估',
      'flow.title': '流水线（HW 自查口径）',
      'flow.disclaimer': '仅用于已获授权的目标。全部动作由脚本触发，无利用、无爆破、无破坏性载荷。',
      'welcome.h2': '从一次输入，到一份 HW 标准报告',
      'welcome.p': '输入项目名称与域名，平台自动完成：子域名枚举 → DNS 归一 → 存活与指纹 → 端口服务 → 敏感路径 → 漏洞检测 → 风险报告。',
      'welcome.1': '自动化阶段', 'welcome.2': 'HW 检测规则', 'welcome.3': '风险等级', 'welcome.4': '报告格式',
      'btn.report': '查看报告', 'btn.stop': '停止',
      'tab.overview': '总览', 'tab.assets': '资产清单', 'tab.ports': '端口服务', 'tab.vulns': '漏洞风险', 'tab.report': '评估报告',
      'stat.subs': '子域名资产', 'stat.alive': '存活 Web 资产', 'stat.ports': '开放端口', 'stat.paths': '敏感路径命中', 'stat.vulns': '风险项',
      'box.risk': '风险分布', 'box.risk.total': '共', 'box.findings': '关键发现', 'box.findingsSub': '按严重性排序',
      'box.findings.empty': '扫描进行中，风险项将实时出现', 'box.log': '实时扫描日志', 'box.log.wait': '等待引擎输出…',
      'box.waiting': '等待检出…',
      'all': '全部', 'kind.subdomain': '子域名', 'kind.host': 'DNS 解析', 'kind.url': '存活 Web', 'kind.path': '敏感路径',
      'assets.search.ph': '搜索域名 / 标题 / IP', 'vulns.search.ph': '搜索风险 / 资产 / 规则',
      'th.type': '类型', 'th.asset': '资产', 'th.ip': 'IP / 状态', 'th.title': '标题 / 指纹', 'th.source': '来源',
      'th.host': '主机', 'th.port': '端口', 'th.service': '服务', 'th.risk': '风险提示',
      'th.sev': '等级', 'th.finding': '风险项', 'th.asseturl': '资产 / URL', 'th.category': '分类', 'th.confidence': '可信度',
      'ports.info': '开放端口与服务识别结果', 'ports.normal': '常规服务',
      'table.empty': '暂无数据', 'table.novuln': '暂无风险项',
      'sev.严重': '严重', 'sev.高危': '高危', 'sev.中危': '中危', 'sev.低危': '低危', 'sev.信息': '信息',
      'status.completed': '已完成', 'status.running': '扫描中', 'status.queued': '排队中', 'status.cancelled': '已取消', 'status.failed': '异常',
      'st.pending': '等待', 'st.running': '进行中', 'st.done': '完成', 'st.failed': '异常', 'st.skipped': '跳过',
      'task.defaultName': '评估任务',
      'toast.started': '扫描已启动：', 'toast.stopSent': '已发送停止指令', 'toast.reportNotReady': '任务完成后即可查看与下载报告',
      'vuln.assetUrl': '资产 / URL', 'vuln.meta': '分类 / 可信度 / CVSS', 'vuln.rule': '规则编号',
      'vuln.map': '标准映射', 'vuln.desc': '风险描述', 'vuln.evidence': '证据', 'vuln.fix': '整改建议', 'vuln.source': '来源',
      'report.h2': '互联网暴露面安全评估报告',
      'report.p': 'HW 备战口径交付物：执行摘要 · 资产暴露面 · 风险明细（含证据与整改建议）· 整改优先级 · 方法论',
      'report.open': '打开 HTML 报告', 'report.dlMd': '下载 Markdown', 'report.dlJson': '下载 JSON',
      'rc.total': '风险总数', 'rc.critHigh': '严重 / 高危', 'rc.p0': 'P0 立即整改', 'rc.alive': '存活 Web 资产',
      'rc.ports': '开放端口', 'rc.source': '检测来源', 'rc.builtin': '内置规则引擎',
      'unit.n': '次任务', 'unit.lines': '条',
      'cat.互联网暴露面': '互联网暴露面', 'cat.未授权访问': '未授权访问', 'cat.敏感信息泄露': '敏感信息泄露',
      'cat.安全配置缺陷': '安全配置缺陷', 'cat.已知高危漏洞': '已知高危漏洞', 'cat.弱口令/管理入口': '弱口令/管理入口',
      'cat.传输与证书': '传输与证书', 'cat.域名与解析': '域名与解析', 'cat.子域接管': '子域接管',
    }
  };
  let LANG = localStorage.getItem('rf-lang') || 'en';
  if (!I18N[LANG]) LANG = 'en';
  const t = (k) => (I18N[LANG] && I18N[LANG][k] != null) ? I18N[LANG][k] : k;

  const STAGES_EN = {
    subdomain: ['Subdomain enumeration', 'Passive intel / CT logs / DNS brute force / wildcard detection'],
    dns: ['DNS normalization & C-segment', 'A/CNAME/NS/MX/TXT/AXFR, CDN and C-segment stats'],
    alive: ['Liveness & web fingerprint', 'HTTP status / title / tech fingerprint / TLS check'],
    ports: ['Ports & services', 'TCP ports / banner / high-risk exposure'],
    paths: ['Sensitive paths', 'Config files / unauth endpoints / admin panels / backups'],
    vulns: ['Vulnerability checks & rating', 'HW rule engine + optional nuclei templates'],
    report: ['Report generation', 'HTML / Markdown / JSON deliverables'],
  };

  const SEV = ['严重','高危','中危','低危','信息'];
  const SEVC = {'严重':'#e5484d','高危':'#f76b15','中危':'#e0aa20','低危':'#3e9ddd','信息':'#6b7893'};
  const SEVN = (s) => t('sev.' + s) || s;

  const PORT_RISK = {
    en: {21:'FTP cleartext / anonymous',22:'SSH weak-cred focus',23:'Telnet cleartext',445:'SMB exposed',1433:'MSSQL',1521:'Oracle',
      2049:'NFS',2181:'Zookeeper unauth',2375:'Docker API unauth',3306:'MySQL',3389:'RDP',5432:'PostgreSQL',5601:'Kibana',
      5900:'VNC',5984:'CouchDB',6379:'Redis unauth',7001:'WebLogic',9200:'ES unauth',11211:'Memcached',27017:'MongoDB',61616:'ActiveMQ'},
    zh: {21:'FTP 明文/匿名',22:'SSH 弱口令重点',23:'Telnet 明文',445:'SMB 暴露',1433:'MSSQL',1521:'Oracle',2049:'NFS',
      2181:'Zookeeper 未授权',2375:'Docker API 未授权',3306:'MySQL',3389:'RDP',5432:'PostgreSQL',5601:'Kibana',5900:'VNC',
      5984:'CouchDB',6379:'Redis 未授权',7001:'WebLogic',9200:'ES 未授权',11211:'Memcached',27017:'MongoDB',61616:'ActiveMQ'},
  };

  let S = { taskId:null, profile:'hw', stages:[], projects:[], lastLog:0, tab:'overview',
            assetKind:'', sev:'', vulns:[], assets:[], ports:[], task:null, running:false };

  const toast = (msg, err) => {
    const el = $('toast'); el.textContent = msg; el.className = 'toast show' + (err ? ' err' : '');
    clearTimeout(el._t); el._t = setTimeout(() => el.className = 'toast', 3500);
  };

  const stageLabel = (s) => LANG === 'en' && STAGES_EN[s.key] ? STAGES_EN[s.key][0] : s.label;
  const stageDesc = (s) => LANG === 'en' && STAGES_EN[s.key] ? STAGES_EN[s.key][1] : s.desc;

  function applyI18n() {
    document.documentElement.lang = LANG === 'zh' ? 'zh-CN' : 'en';
    document.title = t('doc.title');
    document.querySelectorAll('[data-i18n]').forEach(el => { el.textContent = t(el.dataset.i18n); });
    document.querySelectorAll('[data-i18n-html]').forEach(el => { el.innerHTML = t(el.dataset.i18nHtml); });
    document.querySelectorAll('[data-i18n-ph]').forEach(el => { el.placeholder = t(el.dataset.i18nPh); });
    document.querySelectorAll('[data-i18n-title]').forEach(el => { el.title = t(el.dataset.i18nTitle); });
    document.querySelectorAll('#sevChips .chip[data-sev]').forEach(el => { el.textContent = SEVN(el.dataset.sev); });
    const lb = $('langBtn');
    if (lb) { lb.textContent = t('lang.btn'); lb.title = 'Switch language / 切换语言'; }
    // 动态内容重绘
    $('profileDesc').textContent = t('profiledesc.' + S.profile);
    const toolsEl = $('toolsPill');
    if (toolsEl && S.toolsTotal != null) toolsEl.innerHTML = `<span class="dot dot-blue"></span><span>${esc(t('tools.pill'))} ${S.toolsReady}/${S.toolsTotal}</span>`;
    if (S.projects && S.projects.length) renderProjects(S.projects, S.tasks || []);
    renderFlowMini();
    if (S.task) {
      renderStages((S.task.stages) || []);
      renderRisk((S.task.counts && S.task.counts.severity) || {}, {});
      renderFindings(S.vulns || []);
      renderAssets(); renderPorts(); renderVulns(); renderReport(S.task);
    }
    if (S.task) {
      $('taskProfile').textContent = t('profile.' + S.task.profile) || S.task.profile;
      $('taskStatus').textContent = t('status.' + S.task.status) || S.task.status;
    }
  }

  /* ------------------------------ init ------------------------------ */
  async function init() {
    if (localStorage.getItem('rf-theme') === 'light') document.body.classList.add('light');
    bind();
    applyI18n();
    await loadState();
    if (S.taskId) { try { await loadTask(); } catch (e) {} }
    setInterval(tick, 1500);
  }

  function bind() {
    $('langBtn').onclick = () => {
      LANG = LANG === 'en' ? 'zh' : 'en';
      localStorage.setItem('rf-lang', LANG);
      applyI18n();
      if (S.taskId) loadTask().catch(() => {});
    };
    $('profileRow').onclick = e => {
      const b = e.target.closest('.profile'); if (!b) return;
      S.profile = b.dataset.p;
      [...$('profileRow').children].forEach(x => x.classList.toggle('active', x === b));
      $('profileDesc').textContent = t('profiledesc.' + S.profile);
    };
    $('themeBtn').onclick = () => {
      document.body.classList.toggle('light');
      localStorage.setItem('rf-theme', document.body.classList.contains('light') ? 'light' : 'dark');
    };
    $('startBtn').onclick = startScan;
    $('domain').onkeydown = e => { if (e.key === 'Enter') startScan(); };
    $('cancelBtn').onclick = async () => {
      if (!S.taskId) return;
      try { await api(`/api/tasks/${S.taskId}/cancel`, {method:'POST'}); toast(t('toast.stopSent')); await loadTask(); }
      catch (e) { toast(e.message, true); }
    };
    $('tabs').onclick = e => {
      const tab = e.target.closest('.tab'); if (!tab) return;
      S.tab = tab.dataset.tab;
      [...$('tabs').children].forEach(x => x.classList.toggle('active', x === tab));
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
    if (!name) { msg.textContent = t('err.name'); return; }
    if (!$('authorized').checked) { msg.textContent = t('err.auth'); return; }
    const btn = $('startBtn'); btn.disabled = true; btn.querySelector('span').textContent = t('scan.starting');
    try {
      const j = await api('/api/projects', {method:'POST', headers:{'Content-Type':'application/json'},
        body: JSON.stringify({name, domain, profile:S.profile, authorized:true})});
      S.taskId = j.task_id; S.lastLog = 0;
      $('terminal').innerHTML = '';
      $('welcome').classList.add('hidden'); $('workspace').classList.remove('hidden');
      toast(t('toast.started') + domain);
      await loadState(); await loadTask();
    } catch (e) { msg.textContent = e.message; toast(e.message, true); }
    finally { btn.disabled = false; btn.querySelector('span').textContent = t('scan.start'); }
  }

  /* ------------------------------ polling ------------------------------ */
  let tickN = 0;
  async function tick() {
    tickN++;
    if (!S.running && tickN % 3 !== 0) return;
    try { await loadState(true); } catch (e) {}
    if (S.taskId) { try { await loadTask(); } catch (e) {} }
  }

  async function loadState(quiet) {
    const j = await api('/api/state');
    S.projects = j.projects || []; S.tasks = j.tasks || []; S.stages = j.stages || S.stages;
    S.toolsReady = Object.values(j.tools || {}).filter(Boolean).length;
    S.toolsTotal = Object.keys(j.tools || {}).length;
    $('versionPill').textContent = 'v' + j.version;
    $('toolsPill').innerHTML = `<span class="dot dot-blue"></span><span>${esc(t('tools.pill'))} ${S.toolsReady}/${S.toolsTotal}</span>`;
    $('projCount').textContent = S.projects.length;
    renderProjects(S.projects, S.tasks);
    renderFlowMini();
    if (!S.taskId && S.tasks.length) { S.taskId = S.tasks[0].id; S.lastLog = 0; }
    if (S.taskId) { $('welcome').classList.add('hidden'); $('workspace').classList.remove('hidden'); }
  }

  function renderProjects(projects, tasks) {
    const el = $('projectList');
    if (!projects.length) { el.innerHTML = `<div class="empty-mini">${esc(t('projects.empty'))}</div>`; return; }
    el.innerHTML = projects.map(p => {
      const ts = tasks.filter(t => t.project_id === p.id);
      const last = ts[0];
      const st = last ? last.status : 'idle';
      const color = st === 'completed' ? 'var(--green)' : (st === 'running' || st === 'queued') ? 'var(--accent)' : 'var(--muted)';
      return `<div class="project-item ${last && last.id === S.taskId ? 'active' : ''}" data-tid="${last ? last.id : ''}" data-pid="${p.id}">
        <div class="pi-name"><span>${esc(p.name)}</span><span class="mini-state" style="background:${color}"></span></div>
        <div class="pi-domain mono">${esc(p.domain)}</div>
        <div class="pi-sub">${ts.length} ${esc(t('unit.n'))} · ${esc(p.created_at)}</div></div>`;
    }).join('');
    el.onclick = e => {
      const it = e.target.closest('.project-item'); if (!it || !it.dataset.tid) return;
      S.taskId = +it.dataset.tid; S.lastLog = 0; $('terminal').innerHTML = '';
      renderProjects(S.projects, S.tasks); loadTask();
    };
  }

  function renderFlowMini() {
    $('flowMini').innerHTML = S.stages.map((s,i) => `<span>${i+1}. ${esc(stageLabel(s))}</span>`).join('');
  }

  /* ------------------------------ task ------------------------------ */
  async function loadTask() {
    const tk = await api(`/api/tasks/${S.taskId}`);
    S.task = tk; S.running = (tk.status === 'running' || tk.status === 'queued');
    $('taskTitle').textContent = tk.project || t('task.defaultName');
    $('taskDomain').textContent = tk.domain || '';
    $('taskProfile').textContent = t('profile.' + tk.profile) || tk.profile;
    $('taskTime').textContent = tk.started_at || '';
    const badge = $('taskStatus');
    badge.className = 'status-badge ' + tk.status;
    badge.textContent = t('status.' + tk.status) || tk.status;
    $('cancelBtn').style.display = S.running ? '' : 'none';
    $('progressFill').style.width = (tk.progress || 0) + '%';
    $('progressText').textContent = Math.round(tk.progress || 0) + '%';
    renderStages(tk.stages || []);
    const c = tk.counts || {};
    $('stSubs').textContent = c.subdomains || 0; $('stAlive').textContent = c.alive || 0;
    $('stPorts').textContent = c.ports || 0; $('stPaths').textContent = c.paths || 0;
    $('stVulns').textContent = c.vulns || 0;
    $('tcAssets').textContent = (c.subdomains||0)+(c.hosts||0)+(c.alive||0)+(c.paths||0);
    $('tcPorts').textContent = c.ports || 0; $('tcVulns').textContent = c.vulns || 0;
    renderRisk(c.severity || {}, (tk.stats && tk.stats.summary) || {});
    renderReport(tk);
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
        <div class="sn-i">${String(i+1).padStart(2,'0')} · ${esc(t('st.' + r.status) || r.status)}</div>
        <div class="sn-l">${esc(stageLabel(s))}</div><div class="sn-d">${esc(stageDesc(s))}</div>
        <div class="sn-bar" style="width:${pct}%"></div></div>`;
    }).join('');
  }

  function appendLogs(rows) {
    const el = $('terminal');
    if (el.firstChild && el.firstChild.classList && el.firstChild.classList.contains('muted')) el.innerHTML = '';
    rows.forEach(r => {
      const d = document.createElement('div');
      d.className = 'term-line ' + (r.level || 'info');
      const time = (r.ts || '').slice(11, 19);
      d.innerHTML = `<span class="t-time">${esc(time)}</span>${esc(r.message)}`;
      el.appendChild(d);
    });
    while (el.children.length > 600) el.removeChild(el.firstChild);
    el.scrollTop = el.scrollHeight;
    $('logCount').textContent = el.children.length + ' ' + t('unit.lines');
  }

  function renderRisk(sev, summary) {
    const max = Math.max(1, ...SEV.map(s => sev[s] || 0));
    $('riskBars').innerHTML = SEV.map(s => `<div class="risk-bar-row">
      <span class="r-name">${esc(SEVN(s))}</span><span class="r-track"><span class="r-fill" style="width:${(sev[s]||0)/max*100}%;background:${SEVC[s]}"></span></span>
      <span class="r-num">${sev[s]||0}</span></div>`).join('');
    const cats = (summary && summary.categories) || {};
    $('riskCats').innerHTML = Object.keys(cats).length
      ? Object.entries(cats).sort((a,b)=>b[1]-a[1]).map(([k,v]) => `<span class="cat-tag">${esc(t('cat.' + k) || k)}<b>${v}</b></span>`).join('')
      : `<span class="cat-tag">${esc(t('box.waiting'))}</span>`;
    const total = Object.values(sev).reduce((a,b)=>a+b,0);
    $('riskSub').textContent = LANG === 'zh' ? `${t('box.risk.total')} ${total} 项` : `${t('box.risk.total')}: ${total}`;
  }

  function renderFindings(rows) {
    const top = (rows || []).slice(0, 12);
    $('topFindings').innerHTML = top.length ? top.map(v => `<div class="finding">
      <span class="f-sev" style="background:${SEVC[v.severity]}">${esc(SEVN(v.severity))}</span>
      <div class="f-body"><div class="f-title">${esc(v.title)}</div>
      <div class="f-asset">${esc(v.asset)} ${esc(v.url)}</div></div></div>`).join('')
      : `<div class="empty-mini">${esc(t('box.findings.empty'))}</div>`;
  }

  /* ------------------------------ tables ------------------------------ */
  function renderAssets() {
    const q = ($('assetSearch').value || '').toLowerCase();
    const rows = (S.assets || []).filter(a => (!S.assetKind || a.kind === S.assetKind) &&
      (!q || [a.value,a.title,a.ip,a.tech].join(' ').toLowerCase().includes(q)));
    $('assetCount').textContent = rows.length + ' ' + t('unit.lines');
    $('assetTable').tBodies[0].innerHTML = rows.slice(0, 800).map(a => {
      const k = t('kind.' + a.kind) || a.kind;
      const second = a.kind === 'url' ? `${a.tech || '-'}` : a.kind === 'host' ? `${a.cname||''} ${a.cdn?('CDN:'+a.cdn):''} ${a.cclass||''}` : (a.title || '-');
      return `<tr><td><span class="tag">${esc(k)}</span></td>
        <td class="t-mono">${esc(a.value)}${a.status ? `<div class="t-sub">HTTP ${a.status} ${esc(a.server||'')}</div>` : ''}</td>
        <td class="t-mono">${esc(a.ip || (a.status ? 'HTTP '+a.status : '-'))}</td>
        <td>${esc(second) || '-'}<div class="t-sub">${esc(a.title||'')}</div></td>
        <td><span class="tag">${esc(a.source||'-')}</span></td></tr>`;
    }).join('') || `<tr><td colspan="5" style="text-align:center;color:var(--muted);padding:26px">${esc(t('table.empty'))}</td></tr>`;
  }

  function renderPorts() {
    $('portCount').textContent = (S.ports || []).length + ' ' + t('unit.lines');
    const RISK = PORT_RISK[LANG] || PORT_RISK.en;
    $('portTable').tBodies[0].innerHTML = (S.ports || []).slice(0, 800).map(p => `<tr>
      <td class="t-mono">${esc(p.host)}</td><td class="t-mono">${p.port}</td>
      <td><span class="tag">${esc(p.service||'-')}</span></td>
      <td>${RISK[p.port] ? `<span class="risk-tag">⚠ ${esc(RISK[p.port])}</span>` : `<span class="t-sub">${esc(t('ports.normal'))}</span>`}</td>
      <td class="t-mono t-sub">${esc(p.banner||'-')}</td></tr>`).join('')
      || `<tr><td colspan="5" style="text-align:center;color:var(--muted);padding:26px">${esc(t('table.empty'))}</td></tr>`;
  }

  function renderVulns() {
    const q = ($('vulnSearch').value || '').toLowerCase();
    const rows = (S.vulns || []).filter(v => (!S.sev || v.severity === S.sev) &&
      (!q || [v.title,v.asset,v.url,v.rule,v.cve].join(' ').toLowerCase().includes(q)));
    $('vulnCount').textContent = rows.length + ' ' + t('unit.lines');
    $('vulnTable').tBodies[0].innerHTML = rows.slice(0, 800).map((v,i) => `<tr class="clickable" data-i="${S.vulns.indexOf(v)}">
      <td><span class="sev sev-${esc(v.severity)}">${esc(SEVN(v.severity))}</span></td>
      <td><b>${esc(v.title)}</b><div class="t-sub">${esc(v.rule)} ${esc(v.cve||'')}</div></td>
      <td class="t-mono">${esc(v.asset)}<div class="t-sub">${esc(v.url)}</div></td>
      <td><span class="tag">${esc(t('cat.' + v.category) || v.category || '-')}</span></td>
      <td><span class="tag">${esc(v.confidence||'-')}</span></td></tr>`).join('')
      || `<tr><td colspan="5" style="text-align:center;color:var(--muted);padding:26px">${esc(t('table.novuln'))}</td></tr>`;
    $('vulnTable').tBodies[0].onclick = e => {
      const tr = e.target.closest('tr[data-i]'); if (!tr) return;
      const v = S.vulns[+tr.dataset.i]; if (!v) return;
      const d = $('vulnDetail'); d.classList.remove('hidden');
      d.innerHTML = `<div class="vd-head"><h3><span class="sev sev-${esc(v.severity)}">${esc(SEVN(v.severity))}</span> ${esc(v.title)}</h3>
        <span class="vd-close" onclick="document.getElementById('vulnDetail').classList.add('hidden')">×</span></div>
        <div class="vd-grid">
          <div class="vd-item"><label>${esc(t('vuln.assetUrl'))}</label><div class="t-mono">${esc(v.asset)}<br>${esc(v.url)}</div></div>
          <div class="vd-item"><label>${esc(t('vuln.meta'))}</label><div>${esc(t('cat.' + v.category) || v.category)} · ${esc(v.confidence)} · ${esc(v.cvss)}</div></div>
          <div class="vd-item"><label>${esc(t('vuln.rule'))}</label><div class="t-mono">${esc(v.rule)}</div></div>
          <div class="vd-item"><label>${esc(t('vuln.map'))}</label><div>${esc(v.cve||'-')} ${esc(v.cwe||'')} ${esc(v.owasp||'')}</div></div>
        </div>
        <div class="vd-block"><label>${esc(t('vuln.desc'))}</label><div>${esc(v.description)}</div></div>
        <div class="vd-block"><label>${esc(t('vuln.evidence'))}</label><div class="t-mono">${esc(v.evidence)}</div></div>
        <div class="vd-block"><label>${esc(t('vuln.fix'))}</label><div class="vd-fix">${esc(v.remediation)}</div></div>
        <div class="vd-block"><label>${esc(t('vuln.source'))}</label><div>${esc(v.source)}</div></div>`;
      d.scrollIntoView({behavior:'smooth', block:'nearest'});
    };
  }

  function renderReport(tk) {
    const s = (tk.stats && tk.stats.summary) || {};
    const sev = s.severity || {};
    const cards = [[t('rc.total'), s.total || 0, 'var(--red)'], [t('rc.critHigh'), (sev['严重']||0)+(sev['高危']||0), 'var(--orange)'],
      [t('rc.p0'), (s.priority && s.priority['P0-立即整改']) || 0, 'var(--orange)'],
      [t('rc.alive'), (s.assets && s.assets.alive) || 0, 'var(--accent)'],
      [t('rc.ports'), (s.assets && s.assets.ports) || 0, 'var(--accent)'],
      [t('rc.source'), s.nuclei_hits ? `Rule engine + nuclei ${s.nuclei_hits}` : t('rc.builtin'), 'var(--green)']];
    $('reportSummary').innerHTML = cards.map(([l,v,c]) => `<div class="rs-card"><div class="rs-num" style="color:${c}">${esc(v)}</div><div class="rs-lbl">${esc(l)}</div></div>`).join('');
    const ready = tk.status === 'completed' && tk.report && Object.keys(tk.report).length;
    ['openReport','dlMd','dlJson'].forEach(id => {
      const btn = $(id); btn.disabled = !ready; btn.style.opacity = ready ? 1 : .45;
      btn.onclick = () => ready
        ? window.open(`/api/tasks/${S.taskId}/report?format=${({openReport:'html',dlMd:'md',dlJson:'json'})[id]}`, '_blank')
        : toast(t('toast.reportNotReady'), true);
    });
  }

  init();
})();
