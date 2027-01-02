/* ReconFlow front end: live dashboard + company asset tracking. English default, 中文 toggle. Zero dependencies. */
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
      'doc.title': 'ReconFlow · Exposure assessment',
      'nav.scan': 'Single scan', 'nav.companies': 'Company assets', 'nav.settings': 'Settings',
      'tools.pill': 'Tools', 'theme.title': 'Toggle theme', 'lang.btn': '中文',
      'newscan': 'New scan',
      'label.domain': 'Target domain', 'label.name': 'Project name', 'label.profile': 'Profile',
      'ph.name': 'e.g. External exposure', 'profile.quick': 'Quick', 'profile.standard': 'Standard', 'profile.deep': 'Deep',
      'profilehint.quick': 'Passive intel, common high-risk ports, top paths',
      'profilehint.standard': 'Subdomains, high-risk ports, full paths, rule engine',
      'profilehint.deep': 'Standard + ports 1–1024, slower rate',
      'auth.text': 'I have written authorization for this target',
      'scan.start': 'Start scan', 'scan.starting': 'Starting…',
      'err.name': 'Enter a project name', 'err.auth': 'Confirm authorization first',
      'projects.title': 'Scans', 'projects.empty': 'No scans yet',
      'welcome.h2': 'Enter a domain to map its exposure',
      'btn.report': 'Report', 'btn.stop': 'Stop',
      'tab.overview': 'Overview', 'tab.assets': 'Assets', 'tab.ports': 'Ports', 'tab.vulns': 'Findings', 'tab.report': 'Report',
      'stat.subs': 'Subdomains', 'stat.alive': 'Live web', 'stat.ports': 'Open ports', 'stat.paths': 'Sensitive paths', 'stat.vulns': 'Findings',
      'box.risk': 'Risk distribution', 'box.risk.total': 'Total', 'box.findings': 'Key findings', 'box.findingsSub': 'By severity',
      'box.findings.empty': 'Findings appear as the scan runs', 'box.log': 'Live log', 'box.log.wait': 'Waiting for engine output…',
      'box.waiting': '—',
      'all': 'All', 'kind.subdomain': 'Subdomain', 'kind.host': 'DNS record', 'kind.url': 'Live web', 'kind.path': 'Path', 'kind.port': 'Port', 'kind.email': 'Email',
      'assets.search.ph': 'Search domain / title / IP', 'vulns.search.ph': 'Search finding / asset / rule',
      'th.type': 'Type', 'th.asset': 'Asset', 'th.ip': 'IP', 'th.title': 'Title / fingerprint', 'th.source': 'Source',
      'th.host': 'Host', 'th.port': 'Port', 'th.service': 'Service', 'th.risk': 'Risk note',
      'th.sev': 'Severity', 'th.finding': 'Finding', 'th.asseturl': 'Asset / URL', 'th.solution': 'Solution',
      'th.firstSeen': 'First seen', 'th.goneAt': 'Gone at',
      'ports.info': 'Open ports & services', 'ports.normal': 'Common service',
      'table.empty': 'No data', 'table.novuln': 'No findings',
      'sev.严重': 'Critical', 'sev.高危': 'High', 'sev.中危': 'Medium', 'sev.低危': 'Low', 'sev.信息': 'Info',
      'status.completed': 'Completed', 'status.running': 'Scanning', 'status.queued': 'Queued', 'status.cancelled': 'Cancelled', 'status.failed': 'Error',
      'st.pending': 'Pending', 'st.running': 'Running', 'st.done': 'Done', 'st.failed': 'Failed', 'st.skipped': 'Skipped',
      'act.title': 'Actions & tools', 'act.done': 'Done', 'act.running': 'Running', 'act.pending': 'Pending',
      'act.skipped': 'Skipped', 'act.failed': 'Failed', 'act.empty': 'No actions recorded',
      'task.defaultName': 'Assessment',
      'toast.started': 'Scan started: ', 'toast.stopSent': 'Stop requested', 'toast.reportNotReady': 'Report is ready when the scan completes',
      'vuln.assetUrl': 'Asset / URL', 'vuln.meta': 'Category / Confidence / CVSS', 'vuln.rule': 'Rule',
      'vuln.map': 'Standards', 'vuln.desc': 'Description', 'vuln.evidence': 'Evidence', 'vuln.fix': 'Solution', 'vuln.source': 'Source',
      'report.h2': 'Security assessment report',
      'report.p': 'Executive summary, exposure, findings with remediation.',
      'report.open': 'Open HTML report', 'report.dlMd': 'Markdown', 'report.dlJson': 'JSON',
      'rc.total': 'Findings', 'rc.critHigh': 'Critical / High', 'rc.medium': 'Medium', 'rc.p0': 'Fix now', 'rc.alive': 'Live web', 'rc.ports': 'Open ports',
      'unit.n': 'runs', 'unit.lines': 'rows',
      'cat.互联网暴露面': 'Internet exposure', 'cat.未授权访问': 'Unauthorized access', 'cat.敏感信息泄露': 'Information disclosure',
      'cat.安全配置缺陷': 'Misconfiguration', 'cat.已知高危漏洞': 'Vulnerable components', 'cat.弱口令/管理入口': 'Admin entry',
      'cat.传输与证书': 'Transport & TLS', 'cat.域名与解析': 'DNS', 'cat.子域接管': 'Subdomain takeover',
      'issues.title': 'Problems seen during the scan', 'issue.waf': 'WAF / firewall', 'issue.firewall': 'Firewall filtering',
      'issue.blocked': 'Rate limited / blocked', 'issue.captcha': 'Captcha (no AI assessment)',
      'feat.pentest': 'Pentest (SQLi / XSS / captcha AI)', 'feat.captcha_ai': 'AI captcha assessment', 'feat.discovery': 'Wayback / JS / param discovery',
      'features.title': 'Scan features', 'feat.sub_passive': 'Passive subdomain intel', 'feat.sub_brute': 'DNS dictionary brute force',
      'feat.ports': 'Port scanning', 'feat.paths': 'Sensitive path probing', 'feat.vulns': 'Built-in rule engine',
      'feat.nuclei': 'Nuclei templates', 'feat.yakit': 'Yakit enhancement', 'feat.saved': 'Feature switches saved', 'feat.py_engine': 'Python asyncio engine', 'feat.creds': 'Default credential probe (slow)',
      'settings.title': 'AI settings', 'settings.sub': 'Connect a model provider to run AI inspection on company assets.',
      'settings.provider': 'Provider', 'settings.base': 'Base URL', 'settings.model': 'Model', 'settings.key': 'API key',
      'settings.save': 'Save', 'settings.test': 'Test connection', 'settings.clear': 'Clear key',
      'settings.saved': 'AI settings saved', 'settings.tested': 'Connection OK: ', 'settings.clearDone': 'API key cleared',
      'settings.statusOn': 'Configured · ', 'settings.statusOff': 'Not configured — fill in provider, URL, model and key',
      'projects.renamePrompt': 'Rename project', 'projects.deleteConfirm': 'Delete this project and its scans?',
      'co.ai.title': 'AI inspection', 'co.ai.unconfigured': 'AI not configured', 'co.ai.needConfig': 'Configure an AI provider in Settings first',
      'co.ai.enable': 'Periodic AI inspection', 'co.ai.every': 'Every {h}h', 'co.ai.confirm': 'Confirm', 'co.ai.run': 'Run now',
      'co.ai.running': 'Running AI inspection…', 'co.ai.done': 'AI inspection finished', 'co.ai.failed': 'AI inspection failed: ',
      'co.ai.last': 'Last inspection', 'co.ai.never': 'Never run', 'co.ai.model': 'Model',
      'co.ai.trigger.manual': 'manual', 'co.ai.trigger.schedule': 'scheduled', 'co.ai.next': 'Next due',
      'company.new': 'New company', 'company.name': 'Company', 'company.nameph': 'Acme Ltd.',
      'company.domains': 'Domains, one per line', 'company.domainsph': 'acme.com\nacme.cn',
      'company.interval': 'Auto scan', 'interval.0': 'Off', 'interval.24': 'Daily', 'interval.168': 'Weekly', 'interval.custom': 'Custom',
      'company.auth.text': 'I have written authorization for these domains',
      'company.create': 'Add company', 'company.list': 'Companies',
      'company.empty': 'Add a company to track its assets over time',
      'company.scanNow': 'Scan now', 'company.scanning': 'Scanning…',
      'company.lastScan': 'Last scan', 'company.never': 'Not scanned yet', 'company.auto': 'Auto',
      'company.domainCount': 'domains', 'company.assetCount': 'assets',
      'company.changes': 'Changes since last scan', 'company.added': 'New', 'company.gone': 'Gone',
      'company.noChange': 'No change since the previous scan', 'company.firstScan': 'First scan recorded — baseline set', 'company.none': 'None',
      'company.inventory': 'Inventory', 'company.removedTitle': 'Removed assets', 'company.removedEmpty': 'No removed assets',
      'company.saveDomains': 'Save domains', 'company.delete': 'Delete company', 'company.deleteConfirm': 'Delete this company and its history?',
      'company.created': 'Company added', 'company.scanStarted': 'Company scan started', 'company.saved': 'Saved',
      'err.coName': 'Enter a company name', 'err.coDomains': 'Enter at least one valid domain', 'err.coAuth': 'Confirm authorization first',
    },
    zh: {
      'doc.title': 'ReconFlow · 暴露面评估',
      'nav.scan': '单次扫描', 'nav.companies': '公司资产', 'nav.settings': '设置',
      'tools.pill': '工具链', 'theme.title': '切换主题', 'lang.btn': 'EN',
      'newscan': '新建扫描',
      'label.domain': '目标域名', 'label.name': '项目名称', 'label.profile': '扫描档位',
      'ph.name': '例如：外部暴露面', 'profile.quick': '快速', 'profile.standard': '标准', 'profile.deep': '深度',
      'profilehint.quick': '被动情报，常见高危端口，Top 敏感路径',
      'profilehint.standard': '子域名枚举，高危端口全集，全量敏感路径，规则引擎',
      'profilehint.deep': '标准全部 + 1–1024 端口，更低速率',
      'auth.text': '我确认对该目标拥有书面授权',
      'scan.start': '开始扫描', 'scan.starting': '启动中…',
      'err.name': '请填写项目名称', 'err.auth': '请先确认授权',
      'projects.title': '扫描记录', 'projects.empty': '还没有扫描记录',
      'welcome.h2': '输入域名，查看它的暴露面',
      'btn.report': '报告', 'btn.stop': '停止',
      'tab.overview': '总览', 'tab.assets': '资产', 'tab.ports': '端口', 'tab.vulns': '风险', 'tab.report': '报告',
      'stat.subs': '子域名', 'stat.alive': '存活 Web', 'stat.ports': '开放端口', 'stat.paths': '敏感路径', 'stat.vulns': '风险项',
      'box.risk': '风险分布', 'box.risk.total': '共', 'box.findings': '关键发现', 'box.findingsSub': '按严重性',
      'box.findings.empty': '扫描进行中，风险项实时出现', 'box.log': '实时日志', 'box.log.wait': '等待引擎输出…',
      'box.waiting': '—',
      'all': '全部', 'kind.subdomain': '子域名', 'kind.host': 'DNS 解析', 'kind.url': '存活 Web', 'kind.path': '敏感路径', 'kind.port': '端口', 'kind.email': '邮箱',
      'assets.search.ph': '搜索域名 / 标题 / IP', 'vulns.search.ph': '搜索风险 / 资产 / 规则',
      'th.type': '类型', 'th.asset': '资产', 'th.ip': 'IP', 'th.title': '标题 / 指纹', 'th.source': '来源',
      'th.host': '主机', 'th.port': '端口', 'th.service': '服务', 'th.risk': '风险提示',
      'th.sev': '等级', 'th.finding': '风险项', 'th.asseturl': '资产 / URL', 'th.solution': '解决方案',
      'th.firstSeen': '首次发现', 'th.goneAt': '消失时间',
      'ports.info': '开放端口与服务', 'ports.normal': '常规服务',
      'table.empty': '暂无数据', 'table.novuln': '暂无风险项',
      'sev.严重': '严重', 'sev.高危': '高危', 'sev.中危': '中危', 'sev.低危': '低危', 'sev.信息': '信息',
      'status.completed': '已完成', 'status.running': '扫描中', 'status.queued': '排队中', 'status.cancelled': '已取消', 'status.failed': '异常',
      'st.pending': '等待', 'st.running': '进行中', 'st.done': '完成', 'st.failed': '异常', 'st.skipped': '跳过',
      'act.title': '动作与工具', 'act.done': '已完成', 'act.running': '执行中', 'act.pending': '待执行',
      'act.skipped': '已跳过', 'act.failed': '失败', 'act.empty': '暂无动作记录',
      'task.defaultName': '评估任务',
      'toast.started': '扫描已启动：', 'toast.stopSent': '已发送停止指令', 'toast.reportNotReady': '任务完成后可查看报告',
      'vuln.assetUrl': '资产 / URL', 'vuln.meta': '分类 / 可信度 / CVSS', 'vuln.rule': '规则编号',
      'vuln.map': '标准映射', 'vuln.desc': '风险描述', 'vuln.evidence': '证据', 'vuln.fix': '解决方案', 'vuln.source': '来源',
      'report.h2': '安全评估报告',
      'report.p': '执行摘要、暴露面、风险明细与解决方案。',
      'report.open': '打开 HTML 报告', 'report.dlMd': 'Markdown', 'report.dlJson': 'JSON',
      'rc.total': '风险总数', 'rc.critHigh': '严重 / 高危', 'rc.medium': '中危', 'rc.p0': '立即整改', 'rc.alive': '存活 Web', 'rc.ports': '开放端口',
      'unit.n': '次', 'unit.lines': '条',
      'cat.互联网暴露面': '互联网暴露面', 'cat.未授权访问': '未授权访问', 'cat.敏感信息泄露': '敏感信息泄露',
      'cat.安全配置缺陷': '安全配置缺陷', 'cat.已知高危漏洞': '已知高危漏洞', 'cat.弱口令/管理入口': '弱口令/管理入口',
      'cat.传输与证书': '传输与证书', 'cat.域名与解析': '域名与解析', 'cat.子域接管': '子域接管',
      'issues.title': '扫描中遇到的问题', 'issue.waf': 'WAF / 防火墙', 'issue.firewall': '疑似防火墙过滤',
      'issue.blocked': '被限流 / 被拦截', 'issue.captcha': '验证码（未做 AI 评估）',
      'feat.pentest': '渗透测试（SQLi / XSS / 验证码 AI）', 'feat.captcha_ai': 'AI 验证码评估', 'feat.discovery': 'Wayback / JS / 参数发现',
      'features.title': '扫描功能', 'feat.sub_passive': '被动子域名情报', 'feat.sub_brute': 'DNS 字典爆破',
      'feat.ports': '端口扫描', 'feat.paths': '敏感路径探测', 'feat.vulns': '内置漏洞规则引擎',
      'feat.nuclei': 'nuclei 模板检测', 'feat.yakit': 'Yakit 原生增强', 'feat.saved': '功能开关已保存', 'feat.py_engine': 'Python 异步引擎（asyncio）', 'feat.creds': '默认口令探测（限速，谨慎）',
      'settings.title': 'AI 设置', 'settings.sub': '配置模型服务后，可在公司资产页启用 AI 巡检。',
      'settings.provider': '服务商', 'settings.base': '接口地址 Base URL', 'settings.model': '模型', 'settings.key': 'API Key',
      'settings.save': '保存', 'settings.test': '测试连接', 'settings.clear': '清除 Key',
      'settings.saved': 'AI 设置已保存', 'settings.tested': '连接成功：', 'settings.clearDone': 'API Key 已清除',
      'settings.statusOn': '已配置 · ', 'settings.statusOff': '未配置 —— 请填写服务商、地址、模型和 Key',
      'projects.renamePrompt': '重命名项目', 'projects.deleteConfirm': '删除这个项目及其扫描记录？',
      'co.ai.title': 'AI 巡检', 'co.ai.unconfigured': 'AI 未配置', 'co.ai.needConfig': '请先在「设置」里配置 AI 服务',
      'co.ai.enable': '开启 AI 定时巡检', 'co.ai.every': '每 {h} 小时', 'co.ai.confirm': '确认', 'co.ai.run': '立即巡检',
      'co.ai.running': 'AI 巡检中…', 'co.ai.done': 'AI 巡检完成', 'co.ai.failed': 'AI 巡检失败：',
      'co.ai.last': '上次巡检', 'co.ai.never': '尚未巡检', 'co.ai.model': '模型',
      'co.ai.trigger.manual': '手动', 'co.ai.trigger.schedule': '定时', 'co.ai.next': '下次',
      'company.new': '新建公司', 'company.name': '公司名称', 'company.nameph': '例如：某某科技',
      'company.domains': '公司域名（每行一个）', 'company.domainsph': 'acme.com\nacme.cn',
      'company.interval': '定时扫描', 'interval.0': '关闭', 'interval.24': '每天', 'interval.168': '每周', 'interval.custom': '自定义',
      'company.auth.text': '我确认对这些域名拥有书面授权',
      'company.create': '添加公司', 'company.list': '公司',
      'company.empty': '添加公司，长期跟踪它的资产变化',
      'company.scanNow': '立即扫描', 'company.scanning': '扫描中…',
      'company.lastScan': '上次扫描', 'company.never': '尚未扫描', 'company.auto': '自动',
      'company.domainCount': '个域名', 'company.assetCount': '项资产',
      'company.changes': '较上次扫描的变化', 'company.added': '新增', 'company.gone': '消失',
      'company.noChange': '与上次扫描相比没有变化', 'company.firstScan': '首次扫描完成，已记录资产基线', 'company.none': '无',
      'company.inventory': '资产清单', 'company.removedTitle': '已消失资产', 'company.removedEmpty': '暂无已消失资产',
      'company.saveDomains': '保存域名', 'company.delete': '删除公司', 'company.deleteConfirm': '删除该公司及其历史记录？',
      'company.created': '公司已添加', 'company.scanStarted': '公司扫描已启动', 'company.saved': '已保存',
      'err.coName': '请填写公司名称', 'err.coDomains': '至少填写一个合法域名', 'err.coAuth': '请先确认授权',
    }
  };
  let LANG = localStorage.getItem('rf-lang') || 'en';
  if (!I18N[LANG]) LANG = 'en';
  const t = (k) => (I18N[LANG] && I18N[LANG][k] != null) ? I18N[LANG][k] : k;

  const STAGES_EN = {
    subdomain: 'Subdomain enumeration', dns: 'DNS records', alive: 'Liveness & fingerprint',
    ports: 'Ports & services', paths: 'Sensitive paths', vulns: 'Vulnerability checks',
    yakit: 'Yakit scripts', report: 'Report',
  };
  const ACT_EN = {
    '被动子域枚举': 'Passive subdomain enumeration', '被动枚举补充': 'Passive enum supplement',
    '证书透明日志': 'Certificate transparency', '被动情报源': 'Passive intel source',
    '泛解析检测': 'Wildcard DNS check', 'DNS 字典爆破': 'DNS brute force',
    'NS/MX/TXT 解析': 'NS/MX/TXT lookup', '域传送检测': 'Zone transfer check',
    'A/CNAME 解析': 'A/CNAME resolution', 'C 段聚合': 'C-class aggregation', 'CDN 识别': 'CDN detection',
    'HTTP 存活探测': 'HTTP liveness probe', '存活探测兜底': 'Liveness fallback',
    'Web 指纹识别': 'Web fingerprinting', 'TLS 证书核查': 'TLS certificate check', 'favicon 指纹': 'Favicon fingerprint',
    '端口扫描': 'Port scan', 'TCP 连接探测': 'TCP connect probe', '服务与 banner 识别': 'Service & banner ID',
    '路径探测': 'Path discovery', '路径探测兜底': 'Path probe fallback',
    '软 404 基线过滤': 'Soft-404 baseline filter', '敏感路径规则匹配': 'Sensitive path matching',
    '漏洞规则引擎': 'Rule engine', '模板化漏洞检测': 'Template vulnerability scan',
    '原生风险脚本': 'Native risk scripts', 'HTML / Markdown / JSON 报告': 'HTML / Markdown / JSON report',
    '授权与范围校验': 'Authorization & scope check',
    '内置解析器': 'Built-in resolver', '内置聚合': 'Built-in aggregator', '内置规则': 'Built-in rules',
    '内置过滤': 'Built-in filter', '内置探测': 'Built-in probe', '内置 HTTP 客户端': 'Built-in HTTP client',
    '内置 TLS 检测': 'Built-in TLS check', '内置哈希': 'Built-in hash', '内置指纹库': 'Built-in fingerprint DB',
    '内置报告引擎': 'Built-in report engine', '内置规则引擎': 'Built-in rule engine',
  };
  const TOOL_EN = {'内置解析器': 'built-in resolver', '内置聚合': 'built-in aggregator', '内置规则': 'built-in rules',
    '内置过滤': 'built-in filter', '内置探测': 'built-in probe', '内置 HTTP 客户端': 'built-in HTTP', '内置 TLS 检测': 'built-in TLS'};
  const toolLabel = (name) => LANG === 'en' ? (TOOL_EN[name] || name) : name;
  const actLabel = (name) => LANG === 'en' ? (ACT_EN[name] || name) : name;

  const STAGE_JUMP = { subdomain: ['assets', 'subdomain'], dns: ['assets', 'host'], alive: ['assets', 'url'],
    ports: ['ports', ''], paths: ['assets', 'path'], vulns: ['vulns', ''], yakit: ['vulns', ''], report: ['report', ''] };

  const SEV = ['严重', '高危', '中危', '低危', '信息'];
  const SEVC = {'严重': '#e5484d', '高危': '#f76b15', '中危': '#e0aa20', '低危': '#3e9ddd', '信息': '#6b7893'};
  const SEVN = (s) => t('sev.' + s) || s;
  // remediation text: English first in the international UI, Chinese fallback
  const fixText = (v) => LANG === 'en' ? (v.remediation_en || v.remediation || '') : (v.remediation || v.remediation_en || '');

  const PORT_RISK = {
    en: {21: 'FTP cleartext', 22: 'SSH exposed', 23: 'Telnet cleartext', 445: 'SMB exposed', 1433: 'MSSQL', 1521: 'Oracle',
      2049: 'NFS', 2181: 'Zookeeper unauth', 2375: 'Docker API unauth', 3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL', 5601: 'Kibana',
      5900: 'VNC', 5984: 'CouchDB', 6379: 'Redis unauth', 7001: 'WebLogic', 9200: 'ES unauth', 11211: 'Memcached', 27017: 'MongoDB', 61616: 'ActiveMQ'},
    zh: {21: 'FTP 明文', 22: 'SSH 暴露', 23: 'Telnet 明文', 445: 'SMB 暴露', 1433: 'MSSQL', 1521: 'Oracle', 2049: 'NFS',
      2181: 'Zookeeper 未授权', 2375: 'Docker API 未授权', 3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL', 5601: 'Kibana',
      5900: 'VNC', 5984: 'CouchDB', 6379: 'Redis 未授权', 7001: 'WebLogic', 9200: 'ES 未授权', 11211: 'Memcached', 27017: 'MongoDB', 61616: 'ActiveMQ'},
  };

  let S = {
    view: 'scan', taskId: null, profile: 'standard', stages: [], projects: [], tasks: [], lastLog: 0, tab: 'overview',
    assetKind: '', sev: '', vulns: [], assets: [], ports: [], task: null, running: false, stageOpen: null,
    companies: [], coId: null, coDetail: null, coSig: '', coKind: '', coSearch: '', coInterval: 0,
    ai: null, providers: [],
  };

  const toast = (msg, err) => {
    const el = $('toast'); el.textContent = msg; el.className = 'toast show' + (err ? ' err' : '');
    clearTimeout(el._t); el._t = setTimeout(() => el.className = 'toast', 3000);
  };
  const STAGES_ZH = { subdomain: '子域名枚举', dns: 'DNS 归一与 C 段聚合', alive: '存活探测与 Web 指纹',
    ports: '端口与服务识别', paths: '敏感路径探测', vulns: '漏洞检测与风险评级', yakit: 'Yakit 原生能力增强',
    report: '报告生成' };
  const stageLabel = (s) => LANG === 'en' ? (STAGES_EN[s.key] || s.label) : (STAGES_ZH[s.key] || s.label);

  /* ------------------------------ i18n apply ------------------------------ */
  function applyI18n() {
    document.documentElement.lang = LANG === 'zh' ? 'zh-CN' : 'en';
    document.title = t('doc.title');
    document.querySelectorAll('[data-i18n]').forEach(el => { el.textContent = t(el.dataset.i18n); });
    document.querySelectorAll('[data-i18n-html]').forEach(el => { el.innerHTML = t(el.dataset.i18nHtml); });
    document.querySelectorAll('[data-i18n-ph]').forEach(el => { el.placeholder = t(el.dataset.i18nPh); });
    document.querySelectorAll('[data-i18n-title]').forEach(el => { el.title = t(el.dataset.i18nTitle); });
    document.querySelectorAll('#sevChips .chip[data-sev]').forEach(el => { el.textContent = SEVN(el.dataset.sev); });
    const lb = $('langBtn'); if (lb) lb.textContent = t('lang.btn');
    $('profileHint').textContent = t('profilehint.' + S.profile);
    if (S.toolsTotal != null) $('toolsPill').innerHTML = `${esc(t('tools.pill'))} <b>${S.toolsReady}/${S.toolsTotal}</b>`;
    if (S.projects.length) renderProjects(S.projects, S.tasks);
    if (S.task) {
      renderStages(S.task.stages || []);
      renderRisk((S.task.counts && S.task.counts.severity) || {}, (S.task.stats && S.task.stats.summary) || {});
      renderFindings(S.vulns || []);
      renderIssues(S.task.issues || []);
      renderAssets(); renderPorts(); renderVulns(); renderReport(S.task);
      $('taskProfile').textContent = t('profile.' + S.task.profile) || S.task.profile;
      $('taskStatus').textContent = t('status.' + S.task.status) || S.task.status;
    }
    renderCoList();
    if (S.coDetail) renderCoDetail(true);
    if ($('aiStatus')) renderSettings();
  }

  /* ------------------------------ init / bind ------------------------------ */
  async function init() {
    if (localStorage.getItem('rf-theme') === 'light') document.body.classList.add('light');
    bind();
    applyI18n();
    await loadState();
    loadSettings().catch(() => {});
    if (S.taskId) { try { await loadTask(); } catch (e) {} }
    setInterval(tick, 1500);
  }

  function bind() {
    $('langBtn').onclick = () => {
      LANG = LANG === 'en' ? 'zh' : 'en';
      localStorage.setItem('rf-lang', LANG);
      applyI18n();
    };
    $('themeBtn').onclick = () => {
      document.body.classList.toggle('light');
      localStorage.setItem('rf-theme', document.body.classList.contains('light') ? 'light' : 'dark');
    };
    $('mainNav').onclick = e => {
      const b = e.target.closest('.nav-btn'); if (!b) return;
      S.view = b.dataset.view;
      [...$('mainNav').children].forEach(x => x.classList.toggle('active', x === b));
      $('view-scan').classList.toggle('hidden', S.view !== 'scan');
      $('view-companies').classList.toggle('hidden', S.view !== 'companies');
      $('view-settings').classList.toggle('hidden', S.view !== 'settings');
      if (S.view === 'companies') loadCompanies();
      if (S.view === 'settings') loadSettings();
    };
    $('profileRow').onclick = e => {
      const b = e.target.closest('.seg-btn'); if (!b) return;
      S.profile = b.dataset.p;
      [...$('profileRow').children].forEach(x => x.classList.toggle('active', x === b));
      $('profileHint').textContent = t('profilehint.' + S.profile);
    };
    $('startBtn').onclick = startScan;
    $('domain').onkeydown = e => { if (e.key === 'Enter') startScan(); };
    $('cancelBtn').onclick = async () => {
      if (!S.taskId) return;
      try { await api(`/api/tasks/${S.taskId}/cancel`, {method: 'POST'}); toast(t('toast.stopSent')); await loadTask(); }
      catch (e) { toast(e.message, true); }
    };
    $('tabs').onclick = e => {
      const tab = e.target.closest('.tab'); if (!tab) return;
      setTab(tab.dataset.tab);
    };
    $('statGrid').onclick = e => {
      const b = e.target.closest('.stat'); if (!b) return;
      jump(b.dataset.jump, b.dataset.kind || '');
    };
    $('stageFlow').onclick = e => {
      const b = e.target.closest('.stage-node'); if (!b) return;
      const key = b.dataset.stage;
      S.stageOpen = S.stageOpen === key ? null : key;
      renderStages(S.task ? (S.task.stages || []) : []);
      if (S.stageOpen) {  // 阶段卡：展开动作面板 + 跳到对应数据清单并筛选
        const j = STAGE_JUMP[key] || [];
        if (j.length) jump(j[0], j[1] || '');
      }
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
    $('reportBtn').onclick = () => setTab('report');
    const open = (fmt) => { if (S.taskId) window.open(`/api/tasks/${S.taskId}/report?format=${fmt}`, '_blank'); };
    $('openReport').onclick = () => open('html');
    $('dlMd').onclick = () => open('md');
    $('dlJson').onclick = () => open('json');

    $('aiProvider').onchange = () => {
      const pr = (S.providers || []).find(x => x.id === $('aiProvider').value);
      if (pr) { $('aiBase').value = pr.base_url || ''; $('aiModel').value = pr.model || ''; }
    };
    $('featSaveBtn').onclick = saveFeatures;
    $('aiSaveBtn').onclick = saveSettings;
    $('aiTestBtn').onclick = testAI;
    $('aiClearBtn').onclick = async () => {
      try {
        await api('/api/settings/clear-key', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: '{}'});
        toast(t('settings.clearDone')); await loadSettings();
      } catch (e) { toast(e.message, true); }
    };

    // company form
    $('coIntervalRow').onclick = e => {
      const b = e.target.closest('.seg-btn'); if (!b) return;
      S.coInterval = +b.dataset.h || 0;
      [...$('coIntervalRow').children].forEach(x => x.classList.toggle('active', x === b));
    };
    $('coCreateBtn').onclick = createCompany;
    $('coList').onclick = e => {
      const it = e.target.closest('.project-item'); if (!it) return;
      selectCompany(+it.dataset.cid);
    };
    $('coDetail').addEventListener('click', onCoDetailClick);
    $('coDetail').addEventListener('input', e => {
      if (e.target.id === 'coSearch') { S.coSearch = e.target.value; refreshCoTable(); }
    });
  }

  function setTab(tab) {
    S.tab = tab;
    [...$('tabs').children].forEach(x => x.classList.toggle('active', x.dataset.tab === tab));
    document.querySelectorAll('.tab-pane').forEach(p => p.classList.toggle('active', p.id === 'pane-' + tab));
  }

  function jump(tab, kind) {
    setTab(tab);
    if (tab === 'assets') {
      S.assetKind = kind || '';
      [...$('assetKinds').children].forEach(x => x.classList.toggle('active', x.dataset.k === S.assetKind));
      renderAssets();
    } else if (tab === 'vulns') {
      renderVulns();
    }
    const main = document.querySelector('.main');
    if (main) main.scrollTo({top: 0, behavior: 'smooth'});
  }

  /* ------------------------------ scan view ------------------------------ */
  async function startScan() {
    const name = $('projName').value.trim(), domain = $('domain').value.trim();
    const msg = $('formMsg'); msg.textContent = '';
    if (!name) { msg.textContent = t('err.name'); return; }
    if (!$('authorized').checked) { msg.textContent = t('err.auth'); return; }
    const btn = $('startBtn'); btn.disabled = true; btn.querySelector('span').textContent = t('scan.starting');
    try {
      const j = await api('/api/projects', {method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({name, domain, profile: S.profile, authorized: true})});
      S.taskId = j.task_id; S.lastLog = 0;
      $('terminal').innerHTML = '';
      $('welcome').classList.add('hidden'); $('workspace').classList.remove('hidden');
      toast(t('toast.started') + domain);
      await loadState(); await loadTask();
    } catch (e) { msg.textContent = e.message; toast(e.message, true); }
    finally { btn.disabled = false; btn.querySelector('span').textContent = t('scan.start'); }
  }

  let tickN = 0;
  async function tick() {
    tickN++;
    if (S.view === 'scan') {
      if (!S.running && tickN % 3 !== 0) return;
      try { await loadState(true); } catch (e) {}
      if (S.taskId) { try { await loadTask(); } catch (e) {} }
    } else {
      const busy = S.coDetail && S.coDetail.scans && S.coDetail.scans[0] && S.coDetail.scans[0].status === 'running';
      if (!busy && tickN % 4 !== 0) return;
      try { await loadCompanies(true); } catch (e) {}
      if (S.coId) { try { await loadCoDetail(); } catch (e) {} }
    }
  }

  async function loadState() {
    const j = await api('/api/state');
    S.projects = j.projects || []; S.tasks = j.tasks || []; S.stages = j.stages || S.stages;
    S.toolsReady = Object.values(j.tools || {}).filter(Boolean).length;
    S.toolsTotal = Object.keys(j.tools || {}).length;
    $('toolsPill').innerHTML = `${esc(t('tools.pill'))} <b>${S.toolsReady}/${S.toolsTotal}</b>`;
    $('projCount').textContent = S.projects.length;
    renderProjects(S.projects, S.tasks);
    if (!S.taskId && S.tasks.length) { S.taskId = S.tasks[0].id; S.lastLog = 0; }
    if (S.taskId) { $('welcome').classList.add('hidden'); $('workspace').classList.remove('hidden'); }
  }

  function renderProjects(projects, tasks) {
    const el = $('projectList');
    if (!projects.length) { el.innerHTML = `<div class="empty-mini">${esc(t('projects.empty'))}</div>`; return; }
    el.innerHTML = projects.map(p => {
      const ts = tasks.filter(x => x.project_id === p.id);
      const last = ts[0];
      const st = last ? last.status : 'idle';
      const color = st === 'completed' ? 'var(--green)' : (st === 'running' || st === 'queued') ? 'var(--accent)' : 'var(--muted)';
      return `<div class="project-item ${last && last.id === S.taskId ? 'active' : ''}" data-tid="${last ? last.id : ''}" data-pid="${p.id}">
        <div class="pi-name"><span>${esc(p.name)}</span><span class="pi-name-right"><span class="mini-state" style="background:${color}"></span><button class="pi-rename" data-rename="${p.id}" title="rename">✎</button><button class="pi-del" data-del="${p.id}" title="delete">×</button></span></div>
        <div class="pi-domain mono">${esc(p.domain)}</div>
        <div class="pi-sub">${ts.length} ${esc(t('unit.n'))} · ${esc((p.created_at || '').slice(5, 16))}</div></div>`;
    }).join('');
    el.onclick = async e => {
      const rn = e.target.closest('.pi-rename');
      if (rn) {
        e.stopPropagation();
        const cur = (S.projects.find(p => p.id == rn.dataset.rename) || {}).name || '';
        const nn = prompt(t('projects.renamePrompt'), cur);
        if (nn && nn.trim() && nn.trim() !== cur) {
          try {
            await api(`/api/projects/${rn.dataset.rename}`, {method: 'PATCH', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({name: nn.trim()})});
            await loadState();
          } catch (err) { toast(String(err.message || err), true); }
        }
        return;
      }
      const del = e.target.closest('.pi-del');
      if (del) {
        e.stopPropagation();
        if (!confirm(t('projects.deleteConfirm'))) return;
        try {
          await api(`/api/projects/${del.dataset.del}`, {method: 'DELETE'});
          if (S.taskId && !S.projects.find(p => p.id === +del.dataset.del)) {}
          await loadState();
          const alive = (S.tasks || []).some(x => x.id === S.taskId);
          if (!alive) {
            S.taskId = (S.tasks || []).length ? S.tasks[0].id : null;
            $('workspace').classList.toggle('hidden', !S.taskId);
            $('welcome').classList.toggle('hidden', !!S.taskId);
            if (S.taskId) await loadTask();
          }
        } catch (err) { toast(err.message, true); }
        return;
      }
      const it = e.target.closest('.project-item'); if (!it || !it.dataset.tid) return;
      S.taskId = +it.dataset.tid; S.lastLog = 0; $('terminal').innerHTML = '';
      renderProjects(S.projects, S.tasks); loadTask();
    };
  }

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
    $('tcAssets').textContent = (c.subdomains || 0) + (c.hosts || 0) + (c.alive || 0) + (c.paths || 0);
    $('tcPorts').textContent = c.ports || 0; $('tcVulns').textContent = c.vulns || 0;
    renderRisk(c.severity || {}, (tk.stats && tk.stats.summary) || {});
    renderReport(tk);
    renderIssues(tk.issues || []);
    const [lg, as, pt, vu] = await Promise.all([
      api(`/api/tasks/${S.taskId}/logs?since=${S.lastLog}`),
      api(`/api/tasks/${S.taskId}/assets`),
      api(`/api/tasks/${S.taskId}/ports`),
      api(`/api/tasks/${S.taskId}/vulns`),
    ]);
    if (lg.rows.length) { S.lastLog = lg.rows[lg.rows.length - 1].id; appendLogs(lg.rows); }
    S.assets = as.rows; S.ports = pt.rows; S.vulns = vu.rows;
    renderAssets(); renderPorts(); renderVulns(); renderFindings(vu.rows);
  }

  function issueRows(list) {
    return list.map(x => `<div class="issue-row"><span class="issue-kind k-${esc(x.kind)}">${esc(t('issue.' + x.kind) || x.kind)}</span><span class="issue-host mono">${esc(x.host)}</span><span class="issue-detail">${esc(x.detail)}</span></div>`).join('');
  }

  function renderIssues(list) {
    const el = $('taskIssues'); if (!el) return;
    if (!list || !list.length) { el.classList.add('hidden'); el.innerHTML = ''; return; }
    el.classList.remove('hidden');
    el.innerHTML = `<div class="issues-head">${esc(t('issues.title'))} <span class="count">${list.length}</span></div>` + issueRows(list);
  }

  function renderStages(stages) {
    const byKey = Object.fromEntries(stages.map(s => [s.stage, s]));
    $('stageFlow').innerHTML = S.stages.map((s, i) => {
      const r = byKey[s.key] || {status: 'pending', progress: 0};
      const pct = r.status === 'done' ? 100 : (r.progress || 0);
      const open = S.stageOpen === s.key ? ' open' : '';
      return `<button class="stage-node ${r.status}${open}" data-stage="${esc(s.key)}">
        <div class="sn-i">${String(i + 1).padStart(2, '0')} · ${esc(t('st.' + r.status) || r.status)}</div>
        <div class="sn-l">${esc(stageLabel(s))}</div>
        <div class="sn-bar" style="width:${pct}%"></div></button>`;
    }).join('');
    renderStageActions(stages);
  }

  function stageActionsFor(key, r) {
    const meta = S.stages.find(s => s.key === key) || {};
    const cat = (meta.actions || []).map(a => ({name: a.name, tool: a.tool, status: ''}));
    const rt = ((S.task && S.task.stage_actions) || []).filter(x => x.stage === key);
    const out = [];
    rt.forEach(x => {
      const hit = cat.find(c => c.name === x.name && c.tool === x.tool && !out.includes(c));
      if (hit) out.push({...hit, status: x.status || 'done'});
      else out.push({name: x.name, tool: x.tool, status: x.status || 'done'});
    });
    if (!rt.length) return cat.map(a => ({...a, status: (r.status === 'done' || r.status === 'failed') ? '' : 'pending'}));
    if (r.status === 'running' || r.status === 'pending') {
      cat.forEach(c => {
        if (!out.some(o => o.name === c.name && o.tool === c.tool)) out.push({...c, status: 'pending'});
      });
    }
    return out;
  }

  function renderStageActions(stages) {
    const el = $('stageActions');
    if (!S.stageOpen) { el.classList.add('hidden'); el.innerHTML = ''; return; }
    const key = S.stageOpen;
    const meta = S.stages.find(s => s.key === key) || {label: key};
    const byKey = Object.fromEntries((stages || []).map(s => [s.stage, s]));
    const r = byKey[key] || {status: 'pending', progress: 0};
    const rows = stageActionsFor(key, r);
    const list = rows.length ? rows.map((a, i) => {
      const st = a.status ? ` act-${esc(a.status)}` : '';
      const badge = a.status ? `<span class="sa-st">${esc(t('act.' + a.status) || a.status)}</span>` : '';
      return `<div class="sa-item${st}">
        <span class="sa-dot"></span><span class="sa-idx">${String(i + 1).padStart(2, '0')}</span>
        <span class="sa-name">${esc(actLabel(a.name))}</span>
        <span class="sa-tool mono">${esc(toolLabel(a.tool))}</span>${badge}</div>`;
    }).join('') : `<div class="sa-empty">${esc(t('act.empty'))}</div>`;
    el.innerHTML = `<div class="sa-head"><span class="sa-title">${esc(stageLabel(meta))}</span>
      <span class="sa-sub">${esc(t('act.title'))}</span></div><div class="sa-list">${list}</div>`;
    el.classList.remove('hidden');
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
    if (!sev || !Object.keys(sev).length) sev = (summary && summary.severity) || {};
    sev = sev || {};
    const max = Math.max(1, ...SEV.map(s => sev[s] || 0));
    $('riskBars').innerHTML = SEV.map(s => `<div class="risk-bar-row">
      <span class="r-name">${esc(SEVN(s))}</span><span class="r-track"><span class="r-fill" style="width:${(sev[s] || 0) / max * 100}%;background:${SEVC[s]}"></span></span>
      <span class="r-num">${sev[s] || 0}</span></div>`).join('');
    const cats = (summary && summary.categories) || {};
    $('riskCats').innerHTML = Object.keys(cats).length
      ? Object.entries(cats).sort((a, b) => b[1] - a[1]).map(([k, v]) => `<span class="cat-tag">${esc(t('cat.' + k) || k)}<b>${v}</b></span>`).join('')
      : `<span class="cat-tag">${esc(t('box.waiting'))}</span>`;
    const total = Object.values(sev).reduce((a, b) => a + b, 0);
    $('riskSub').textContent = LANG === 'zh' ? `${t('box.risk.total')} ${total} 项` : `${t('box.risk.total')}: ${total}`;
  }

  function renderFindings(rows) {
    const top = (rows || []).slice(0, 12);
    $('topFindings').innerHTML = top.length ? top.map(v => `<div class="finding">
      <span class="f-sev" style="background:${SEVC[v.severity]}">${esc(SEVN(v.severity))}</span>
      <div class="f-body"><div class="f-title">${esc(v.title)}</div>
      <div class="f-asset">${esc(v.asset)} ${esc(v.url)}</div>
      <div class="f-fix">${esc(t('vuln.fix'))}: ${esc(fixText(v))}</div></div></div>`).join('')
      : `<div class="empty-mini">${esc(t('box.findings.empty'))}</div>`;
  }

  /* ------------------------------ scan tables ------------------------------ */
  function renderAssets() {
    const q = ($('assetSearch').value || '').toLowerCase();
    const rows = (S.assets || []).filter(a => (!S.assetKind || a.kind === S.assetKind) &&
      (!q || [a.value, a.title, a.ip, a.tech].join(' ').toLowerCase().includes(q)));
    $('assetCount').textContent = rows.length + ' ' + t('unit.lines');
    $('assetTable').tBodies[0].innerHTML = rows.slice(0, 800).map(a => {
      const k = t('kind.' + a.kind) || a.kind;
      const second = a.kind === 'url' ? `${a.tech || '-'}` : a.kind === 'host' ? `${a.cname || ''} ${a.cdn ? ('CDN:' + a.cdn) : ''} ${a.cclass || ''}` : (a.title || '-');
      return `<tr><td><span class="tag">${esc(k)}</span></td>
        <td class="t-mono">${esc(a.value)}${a.status ? `<div class="t-sub">HTTP ${a.status} ${esc(a.server || '')}</div>` : ''}</td>
        <td class="t-mono">${esc(a.ip || '-')}</td>
        <td>${esc(second) || '-'}<div class="t-sub">${esc(a.title || '')}</div></td>
        <td><span class="tag">${esc(a.source || '-')}</span></td></tr>`;
    }).join('') || `<tr><td colspan="5" class="t-sub" style="padding:22px;text-align:center">${esc(t('table.empty'))}</td></tr>`;
  }

  function renderPorts() {
    $('portCount').textContent = (S.ports || []).length + ' ' + t('unit.lines');
    const RISK = PORT_RISK[LANG] || PORT_RISK.en;
    $('portTable').tBodies[0].innerHTML = (S.ports || []).slice(0, 800).map(p => `<tr>
      <td class="t-mono">${esc(p.host)}</td><td class="t-mono">${p.port}</td>
      <td><span class="tag">${esc(p.service || '-')}</span></td>
      <td>${RISK[p.port] ? `<span class="risk-tag">${esc(RISK[p.port])}</span>` : `<span class="t-sub">${esc(t('ports.normal'))}</span>`}</td>
      <td class="t-mono t-sub">${esc(p.banner || '-')}</td></tr>`).join('')
      || `<tr><td colspan="5" class="t-sub" style="padding:22px;text-align:center">${esc(t('table.empty'))}</td></tr>`;
  }

  function renderVulns() {
    const q = ($('vulnSearch').value || '').toLowerCase();
    const rows = (S.vulns || []).filter(v => (!S.sev || v.severity === S.sev) &&
      (!q || [v.title, v.asset, v.url, v.rule, v.cve].join(' ').toLowerCase().includes(q)));
    $('vulnCount').textContent = rows.length + ' ' + t('unit.lines');
    $('vulnTable').tBodies[0].innerHTML = rows.slice(0, 800).map(v => `<tr class="clickable" data-id="${esc(v.id)}">
      <td><span class="sev sev-${esc(v.severity)}">${esc(SEVN(v.severity))}</span></td>
      <td><b>${esc(v.title)}</b><div class="t-sub">${esc(v.rule)} ${esc(v.cve || '')}</div></td>
      <td class="t-mono">${esc(v.asset)}<div class="t-sub">${esc(v.url)}</div></td>
      <td class="sol">${esc(fixText(v))}</td></tr>`).join('')
      || `<tr><td colspan="4" class="t-sub" style="padding:22px;text-align:center">${esc(t('table.novuln'))}</td></tr>`;
    $('vulnTable').tBodies[0].onclick = e => {
      const tr = e.target.closest('tr[data-id]'); if (!tr) return;
      const v = (S.vulns || []).find(x => String(x.id) === tr.dataset.id); if (!v) return;
      const d = $('vulnDetail'); d.classList.remove('hidden');
      d.innerHTML = `<div class="vd-head"><h3><span class="sev sev-${esc(v.severity)}">${esc(SEVN(v.severity))}</span> ${esc(v.title)}</h3>
        <span class="vd-close">×</span></div>
        <div class="vd-grid">
          <div class="vd-item"><label>${esc(t('vuln.assetUrl'))}</label><div class="t-mono">${esc(v.asset)}<br>${esc(v.url)}</div></div>
          <div class="vd-item"><label>${esc(t('vuln.meta'))}</label><div>${esc(t('cat.' + v.category) || v.category)} · ${esc(v.confidence)} · ${esc(v.cvss)}</div></div>
          <div class="vd-item"><label>${esc(t('vuln.rule'))}</label><div class="t-mono">${esc(v.rule)}</div></div>
          <div class="vd-item"><label>${esc(t('vuln.map'))}</label><div>${esc(v.cve || '-')} ${esc(v.cwe || '')} ${esc(v.owasp || '')}</div></div>
        </div>
        <div class="vd-block"><label>${esc(t('vuln.desc'))}</label><div>${esc(v.description)}</div></div>
        <div class="vd-block"><label>${esc(t('vuln.evidence'))}</label><div class="t-mono">${esc(v.evidence)}</div></div>
        <div class="vd-block"><label>${esc(t('vuln.fix'))}</label><div class="vd-fix">${esc(fixText(v))}</div></div>
        <div class="vd-block"><label>${esc(t('vuln.source'))}</label><div>${esc(v.source)}</div></div>`;
      d.querySelector('.vd-close').onclick = () => d.classList.add('hidden');
    };
  }

  function renderReport(tk) {
    const s = (tk.stats && tk.stats.summary) || {};
    const sev = s.severity || {};
    const cards = [[t('rc.total'), s.total || 0, 'var(--red)'], [t('rc.critHigh'), (sev['严重'] || 0) + (sev['高危'] || 0), 'var(--orange)'],
      [t('rc.medium'), (sev['中危'] || 0), 'var(--yellow)'],
      [t('rc.alive'), (s.assets && s.assets.alive) || 0, 'var(--text)'],
      [t('rc.ports'), (s.assets && s.assets.ports) || 0, 'var(--text)']];
    $('reportSummary').innerHTML = cards.map(([l, v, c]) => `<div class="rs-card"><div class="rs-num" style="color:${c}">${esc(v)}</div><div class="rs-lbl">${esc(l)}</div></div>`).join('');
    const ready = tk.status === 'completed' && tk.report && Object.keys(tk.report).length;
    ['openReport', 'dlMd', 'dlJson'].forEach(id => {
      const btn = $(id); btn.disabled = !ready; btn.style.opacity = ready ? 1 : .45;
    });
    const open = (fmt) => ready ? window.open(`/api/tasks/${S.taskId}/report?format=${fmt}`, '_blank') : toast(t('toast.reportNotReady'), true);
    $('openReport').onclick = () => open('html');
    $('dlMd').onclick = () => open('md');
    $('dlJson').onclick = () => open('json');
  }

  /* ------------------------------ companies ------------------------------ */
  async function loadCompanies(quiet) {
    const j = await api('/api/companies');
    S.companies = j.companies || [];
    $('coCount').textContent = S.companies.length;
    renderCoList();
    if (!S.coId && S.companies.length) await selectCompany(S.companies[0].id, true);
  }

  function renderCoList() {
    const el = $('coList'); const cos = S.companies || [];
    $('coCount').textContent = cos.length;
    if (!cos.length) { el.innerHTML = `<div class="empty-mini">${esc(t('company.empty'))}</div>`; return; }
    el.innerHTML = cos.map(co => {
      const last = co.last_scan;
      const st = !last ? 'var(--muted)' : last.status === 'running' ? 'var(--accent)' : last.status === 'done' ? 'var(--green)' : 'var(--red)';
      let sub;
      if (!last) sub = esc(t('company.never'));
      else if (last.status === 'running') sub = esc(t('company.scanning'));
      else sub = `<span style="color:var(--red)">+${last.added}</span> <span style="color:var(--muted)">−${last.removed}</span> · ${esc((last.finished_at || last.started_at || '').slice(5, 16))}`;
      return `<div class="project-item ${co.id === S.coId ? 'active' : ''}" data-cid="${co.id}">
        <div class="pi-name"><span>${esc(co.name)}</span><span class="mini-state" style="background:${st}"></span></div>
        <div class="pi-domain">${co.domains.length} ${esc(t('company.domainCount'))} · ${co.active_assets} ${esc(t('company.assetCount'))}</div>
        <div class="pi-sub">${sub}</div></div>`;
    }).join('');
  }

  async function selectCompany(cid, silent) {
    S.coId = cid; S.coKind = ''; S.coSearch = ''; S.coSig = '';
    try { await loadCoDetail(); } catch (e) { if (!silent) toast(e.message, true); }
  }

  async function loadCoDetail() {
    if (!S.coId) return;
    const d = await api(`/api/companies/${S.coId}`);
    S.coDetail = d;
    const sig = JSON.stringify(d);
    if (sig === S.coSig) return;
    S.coSig = sig;
    renderCoDetail();
  }

  function renderCoDetail(force) {
    const d = S.coDetail; if (!d) return;
    // 用户正在编辑域名时不要整块重绘
    const ae = document.activeElement;
    if (!force && ae && ae.closest && ae.closest('#coDetail') && (ae.tagName === 'TEXTAREA' || ae.tagName === 'INPUT')) return;
    const co = d.company, scans = d.scans || [], latest = scans[0] || null;
    const ch = d.latest_changes || {added: [], removed: []};
    const assets = d.assets || [];
    const active = assets.filter(a => a.state === 'active');
    const gone = assets.filter(a => a.state === 'removed');
    const running = latest && latest.status === 'running';
    const kindLabel = k => t('kind.' + k) || k;
    const intKey = h => h === 0 ? 'interval.0' : h === 24 ? 'interval.24' : h === 168 ? 'interval.168' : 'interval.custom';
    const intLabel = h => (h === 0 || h === 24 || h === 168) ? t(intKey(h)) : `${h}h`;

    $('coEmpty').classList.add('hidden');
    const el = $('coDetail'); el.classList.remove('hidden');
    el.innerHTML = `
    <div class="co-head">
      <div>
        <h1>${esc(co.name)}</h1>
        <div class="co-meta"><span>${d.domains.length} ${esc(t('company.domainCount'))}</span><span>·</span>
          <span>${esc(t('company.lastScan'))}: ${latest ? esc((latest.finished_at || latest.started_at || '').slice(0, 16)) : esc(t('company.never'))}</span>
          <span>·</span><span>${esc(t('company.auto'))}: ${esc(intLabel(co.interval_hours))}</span></div>
      </div>
      <div class="co-actions">
        <button class="btn-primary small" data-act="scan" ${running ? 'disabled' : ''}>${esc(running ? t('company.scanning') : t('company.scanNow'))}</button>
      </div>
    </div>

    <section class="co-section">
      <div class="box-head"><span>${esc(t('company.changes'))}</span><span class="box-sub">${latest ? '#' + latest.id + ' · ' + esc((latest.finished_at || latest.started_at || '').slice(0, 16)) : ''}</span></div>
      ${latest ? ((ch.added.length || ch.removed.length) ? `
      <div class="change-cols">
        <div class="change-col">
          <div class="change-head added"><span class="delta">+</span>${ch.added.length} ${esc(t('company.added'))}</div>
          <ul class="change-list">${ch.added.length ? ch.added.map(a => `<li><span class="plus">+</span><span class="val">${esc(a.value)}</span><span class="tag">${esc(kindLabel(a.kind))}</span></li>`).join('') : `<li class="note-line">${esc(t('company.none'))}</li>`}</ul>
        </div>
        <div class="change-col">
          <div class="change-head removed"><span class="delta">−</span>${ch.removed.length} ${esc(t('company.gone'))}</div>
          <ul class="change-list">${ch.removed.length ? ch.removed.map(a => `<li><span class="minus">−</span><span class="val">${esc(a.value)}</span><span class="tag">${esc(kindLabel(a.kind))}</span></li>`).join('') : `<li class="note-line">${esc(t('company.none'))}</li>`}</ul>
        </div>
      </div>` : `<div class="note-line">${esc(t(scans.length <= 1 ? 'company.firstScan' : 'company.noChange'))}</div>`) : `<div class="note-line">${esc(t('company.never'))}</div>`}
    </section>

    <section class="co-section">
      <div class="box-head"><span>${esc(t('company.inventory'))}</span><span class="box-sub">${active.length}</span></div>
      <div class="toolbar">
        <div class="chip-row" id="coKinds">
          <button class="chip ${S.coKind === '' ? 'active' : ''}" data-ck="">${esc(t('all'))}</button>
          ${['subdomain', 'host', 'url', 'path', 'port', 'email'].map(k => `<button class="chip ${S.coKind === k ? 'active' : ''}" data-ck="${k}">${esc(kindLabel(k))}</button>`).join('')}
        </div>
        <input class="input search" id="coSearch" value="${esc(S.coSearch)}" placeholder="${esc(t('assets.search.ph'))}">
        <span class="toolbar-info" id="coInvCount"></span>
      </div>
      <div class="table-wrap"><table id="coAssetTable"><thead><tr>
        <th style="width:100px">${esc(t('th.type'))}</th><th>${esc(t('th.asset'))}</th><th style="width:130px">${esc(t('th.firstSeen'))}</th>
      </tr></thead><tbody></tbody></table></div>
    </section>

    <section class="co-section">
      <div class="box-head"><span>${esc(t('company.removedTitle'))}</span><span class="box-sub">${gone.length}</span></div>
      ${gone.length ? `<div class="table-wrap"><table><thead><tr>
        <th style="width:100px">${esc(t('th.type'))}</th><th>${esc(t('th.asset'))}</th><th style="width:140px">${esc(t('th.goneAt'))}</th>
      </tr></thead><tbody>${gone.slice(0, 300).map(a => `<tr class="row-gone"><td><span class="tag">${esc(kindLabel(a.kind))}</span></td><td class="t-mono">${esc(a.value)}</td><td class="t-sub">${esc((a.gone_at || '').slice(0, 16))}</td></tr>`).join('')}</tbody></table></div>`
      : `<div class="note-line">${esc(t('company.removedEmpty'))}</div>`}
    </section>

    ${(d.issues || []).length ? `<section class="co-section"><div class="box-head"><span>${esc(t('issues.title'))}</span><span class="box-sub">${esc((d.scans && d.scans[0] && d.scans[0].finished_at) || '')}</span></div><div class="issues-box">${issueRows(d.issues)}</div></section>` : ''}
    ${(S.ai && S.ai.configured) ? `<section class="co-section" id="coAiSection">
      <div class="box-head"><span>${esc(t('co.ai.title'))}</span><span class="box-sub">${esc(t('co.ai.model'))}: ${esc(S.ai.model)}</span></div>
      <div class="ai-controls">
        <label class="auth-check"><input type="checkbox" id="coAiEnabled" ${Number(co.ai_enabled) ? 'checked' : ''}><span>${esc(t('co.ai.enable'))}</span></label>
        <select id="coAiInterval" class="input ai-interval">
          ${[6, 12, 24, 72, 168].map(h => `<option value="${h}" ${Number(co.ai_interval_hours) === h ? 'selected' : ''}>${esc(t('co.ai.every').replace('{h}', h))}</option>`).join('')}
        </select>
        <button class="btn-primary small" data-act="ai-save">${esc(t('co.ai.confirm'))}</button>
        <button class="btn-ghost" data-act="ai-run">${esc(t('co.ai.run'))}</button>
      </div>
      <div class="ai-meta">${co.ai_last_run ? esc(t('co.ai.last') + ': ' + co.ai_last_run) : esc(t('co.ai.never'))}</div>
      ${(d.ai_reports || []).length ? `<div class="ai-report"><div class="ai-report-meta">${esc((d.ai_reports[0].created_at || ''))} · ${esc(d.ai_reports[0].model || '')} · ${esc(t('co.ai.trigger.' + (d.ai_reports[0].trigger || 'manual')))}</div><div class="ai-report-body">${mdLite(d.ai_reports[0].content || '')}</div></div>` : ''}
    </section>`
    : `<section class="co-section"><div class="box-head"><span>${esc(t('co.ai.title'))}</span><span class="box-sub">${esc(t('co.ai.unconfigured'))}</span></div><div class="note-line">${esc(t('co.ai.needConfig'))}</div></section>`}

    <section class="co-section co-settings">
      <div>
        <label class="field-label">${esc(t('company.domains'))}</label>
        <textarea class="input textarea mono" id="coDomainsEdit" rows="4" spellcheck="false">${esc(d.domains.join('\n'))}</textarea>
        <div style="margin-top:8px;display:flex;gap:8px">
          <button class="btn-ghost" data-act="save-domains">${esc(t('company.saveDomains'))}</button>
          <button class="btn-ghost danger co-del" data-act="delete">${esc(t('company.delete'))}</button>
        </div>
      </div>
      <div>
        <label class="field-label">${esc(t('company.interval'))}</label>
        <div class="seg">
          ${[[0, 'interval.0'], [24, 'interval.24'], [168, 'interval.168']].map(([h, k]) =>
            `<button class="seg-btn ${Number(co.interval_hours) === h ? 'active' : ''}" data-act="schedule" data-h="${h}">${esc(t(k))}</button>`).join('')}
        </div>
      </div>
    </section>`;
    refreshCoTable();
  }

  function refreshCoTable() {
    const d = S.coDetail; if (!d) return;
    const tb = $('coAssetTable') && $('coAssetTable').tBodies[0]; if (!tb) return;
    const q = (S.coSearch || '').toLowerCase();
    const rows = (d.assets || []).filter(a => a.state === 'active' &&
      (!S.coKind || a.kind === S.coKind) && (!q || (a.value + ' ' + a.kind).toLowerCase().includes(q)));
    const kindLabel = k => t('kind.' + k) || k;
    $('coInvCount').textContent = rows.length;
    tb.innerHTML = rows.slice(0, 800).map(a => `<tr class="${a.is_new ? 'row-new' : ''}">
      <td><span class="tag">${esc(kindLabel(a.kind))}</span></td>
      <td class="t-mono">${a.is_new ? '<span class="new-tag">+</span>' : ''}${esc(a.value)}</td>
      <td class="t-sub">${esc((a.first_seen || '').slice(0, 16))}</td></tr>`).join('')
      || `<tr><td colspan="3" class="t-sub" style="padding:20px;text-align:center">${esc(t('table.empty'))}</td></tr>`;
  }

  async function createCompany() {
    const msg = $('coFormMsg'); msg.textContent = '';
    const name = $('coName').value.trim(), domains = $('coDomains').value.trim();
    if (!name) { msg.textContent = t('err.coName'); return; }
    if (!domains) { msg.textContent = t('err.coDomains'); return; }
    if (!$('coAuthorized').checked) { msg.textContent = t('err.coAuth'); return; }
    const btn = $('coCreateBtn'); btn.disabled = true;
    try {
      const j = await api('/api/companies', {method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({name, domains, interval_hours: S.coInterval, authorized: true, scan_now: true})});
      $('coName').value = ''; $('coDomains').value = ''; $('coAuthorized').checked = false;
      toast(j.scan_error ? j.scan_error : t('company.created'), !!j.scan_error);
      await loadCompanies();
      if (j.company_id) await selectCompany(j.company_id, true);
    } catch (e) { msg.textContent = e.message; toast(e.message, true); }
    finally { btn.disabled = false; }
  }

  async function onCoDetailClick(e) {
    const chip = e.target.closest('#coKinds .chip');
    if (chip) {
      S.coKind = chip.dataset.ck || '';
      document.querySelectorAll('#coKinds .chip').forEach(x => x.classList.toggle('active', x === chip));
      refreshCoTable();
      return;
    }
    const b = e.target.closest('[data-act]'); if (!b || !S.coId) return;
    const act = b.dataset.act;
    try {
      if (act === 'scan') {
        b.disabled = true;
        await api(`/api/companies/${S.coId}/scan`, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: '{}'});
        toast(t('company.scanStarted'));
        S.coSig = ''; await loadCompanies(true); await loadCoDetail();
      } else if (act === 'schedule') {
        const h = +b.dataset.h || 0;
        await api(`/api/companies/${S.coId}/config`, {method: 'POST', headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({interval_hours: h})});
        toast(t('company.saved')); S.coSig = ''; await loadCompanies(true); await loadCoDetail();
      } else if (act === 'save-domains') {
        const val = ($('coDomainsEdit') && $('coDomainsEdit').value || '').trim();
        await api(`/api/companies/${S.coId}/config`, {method: 'POST', headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({domains: val})});
        toast(t('company.saved')); S.coSig = ''; await loadCompanies(true); await loadCoDetail();
      } else if (act === 'ai-save') {
        const on = !!($('coAiEnabled') && $('coAiEnabled').checked);
        const h = +($('coAiInterval') ? $('coAiInterval').value : 24) || 24;
        await api(`/api/companies/${S.coId}/ai`, {method: 'POST', headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({enabled: on, interval_hours: h})});
        toast(t('company.saved')); S.coSig = ''; await loadCompanies(true); await loadCoDetail();
      } else if (act === 'ai-run') {
        b.disabled = true;
        toast(t('co.ai.running'));
        try {
          await api(`/api/companies/${S.coId}/ai/run`, {method: 'POST', headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({lang: LANG})});
          toast(t('co.ai.done'));
        } catch (err) { toast(t('co.ai.failed') + err.message, true); }
        S.coSig = ''; await loadCompanies(true); await loadCoDetail();
      } else if (act === 'delete') {
        if (!confirm(t('company.deleteConfirm'))) return;
        await api(`/api/companies/${S.coId}`, {method: 'DELETE'});
        S.coId = null; S.coDetail = null; S.coSig = '';
        $('coDetail').classList.add('hidden'); $('coEmpty').classList.remove('hidden');
        await loadCompanies();
      }
    } catch (err) { toast(err.message, true); }
  }

  /* ------------------------------ AI settings ------------------------------ */
  async function loadSettings() {
    const j = await api('/api/settings');
    S.ai = j.ai || null; S.providers = j.providers || []; S.features = j.features || {};
    renderSettings();
    if (S.coDetail) { S.coSig = ''; renderCoDetail(true); }
  }

  function renderSettings() {
    const sel = $('aiProvider'); if (!sel) return;
    const cur = (S.ai && S.ai.provider) || 'openai';
    sel.innerHTML = (S.providers || []).map(pr => `<option value="${esc(pr.id)}" ${pr.id === cur ? 'selected' : ''}>${esc(pr.label)}</option>`).join('');
    $('aiBase').value = (S.ai && S.ai.base_url) || '';
    $('aiModel').value = (S.ai && S.ai.model) || '';
    $('aiKey').value = '';
    $('aiKey').placeholder = (S.ai && S.ai.has_key) ? '•••••••• (saved)' : 'sk-…';
    const feats = (S.features || {});
    document.querySelectorAll('#featGrid input[data-feat]').forEach(cb => { cb.checked = feats[cb.dataset.feat] !== 0; });
    $('aiStatus').textContent = (S.ai && S.ai.configured)
      ? t('settings.statusOn') + S.ai.provider + ' · ' + S.ai.model
      : t('settings.statusOff');
  }

  async function saveFeatures() {
    try {
      const features = {};
      document.querySelectorAll('#featGrid input[data-feat]').forEach(cb => { features[cb.dataset.feat] = cb.checked ? 1 : 0; });
      await api('/api/settings', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({features})});
      toast(t('feat.saved'));
      await loadSettings();
    } catch (e) { toast(e.message, true); }
  }

  async function saveSettings() {
    try {
      const body = {provider: $('aiProvider').value, base_url: $('aiBase').value.trim(),
        model: $('aiModel').value.trim(), api_key: $('aiKey').value.trim()};
      await api('/api/settings', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
      toast(t('settings.saved'));
      await loadSettings();
    } catch (e) { toast(e.message, true); }
  }

  async function testAI() {
    const btn = $('aiTestBtn'); btn.disabled = true;
    try {
      const j = await api('/api/settings/test', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: '{}'});
      toast(t('settings.tested') + (j.reply || 'OK'));
    } catch (e) { toast(e.message, true); }
    finally { btn.disabled = false; }
  }

  // tiny Markdown renderer for AI reports: headings, bold, bullet lists, line breaks
  function mdLite(src) {
    const esc2 = esc(String(src || ''));
    return esc2.split('\n').map(ln => {
      let s2 = ln.replace(/\*\*(.+?)\*\*/g, '<b>$1</b>');
      if (/^#{1,4}\s+/.test(ln)) return '<h4>' + s2.replace(/^#{1,4}\s+/, '') + '</h4>';
      if (/^[-*]\s+/.test(ln)) return '· ' + s2.replace(/^[-*]\s+/, '');
      return s2;
    }).join('\n');
  }

  init();
})();
