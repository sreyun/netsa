'use strict';
// 上线检查与页面添加数据源（依赖 app.js / ops.js 中的全局函数）

OPS_MODALS.push('srcModal');

// ---------------- 上线检查 ----------------
const SETUP_ST = {
  ok: ['✓', 'st-ok', '已完成'], todo: ['○', 'st-todo', '建议处理'], warn: ['!', 'st-warn', '有风险'], info: ['i', 'st-info', '视情况'],
};
async function loadSetup() {
  const r = await api('/api/setup');
  const items = r.items || [];
  const open = items.filter((it) => it.status === 'warn' || it.status === 'todo');
  $('#setupSummary').textContent = `已完成 ${r.done} / ${r.total} 项${open.length ? `，还有 ${open.length} 项待处理` : ''}`;
  setupBadge(open.length);
  const groups = [];
  for (const it of items) {
    let g = groups.find((x) => x.name === it.group);
    if (!g) groups.push(g = { name: it.group, items: [] });
    g.items.push(it);
  }
  $('#setupBody').innerHTML = groups.map((g) => `<h4 class="setup-group">${esc(g.name)}</h4><ul class="setup-list">${g.items.map((it) => {
    const [ico, cls, label] = SETUP_ST[it.status] || SETUP_ST.info;
    return `<li class="${cls}"><span class="setup-ico" title="${esc(label)}">${ico}</span><div><b>${esc(it.title)}</b><div class="muted">${esc(it.detail)}</div></div>
      ${it.tab && it.status !== 'ok' ? `<button type="button" class="btn" data-setup-tab="${esc(it.tab)}">去处理</button>` : ''}</li>`;
  }).join('')}</ul>`).join('');
}
function setupBadge(n) {
  const b = $('#setupCount');
  if (!b) return;
  b.hidden = !n || !isAdmin();
  b.textContent = n;
  if (typeof renderNav === 'function' && (currentTab === 'system' || currentTab === 'notify' || currentTab === 'setup')) {
    renderNav(currentTab);
  }
}
$('#setupBody').addEventListener('click', (e) => {
  const b = e.target.closest('[data-setup-tab]');
  if (b) switchTab(b.dataset.setupTab);
});
$('#setupRefresh').addEventListener('click', () => loadSetup().catch(console.error));
loaders.setup = () => loadSetup().catch(console.error);
// 登录后在菜单上提示待处理的项数（只对管理员显示）
setTimeout(() => { if (isAdmin()) api('/api/setup').then((r) => setupBadge((r.items || []).filter((it) => it.status === 'warn' || it.status === 'todo').length)).catch(() => {}); }, 1500);

// ---------------- 页面添加的数据源 ----------------
let srcUI = { available: false, roots: [] };
async function loadSourcesUI() {
  srcUI = await api('/api/sources/ui');
  $('#srcAdd').hidden = !srcUI.available || !isAdmin();
  const list = srcUI.sources || [];
  $('#srcUIBox').hidden = !list.length;
  $('#srcUITable').innerHTML = `<thead><tr><th>名称</th><th>路径</th><th>类型</th><th>站点名</th><th>状态</th><th>添加人</th><th>添加时间</th><th></th></tr></thead><tbody>${list.map((s) => `<tr>
    <td>${esc(s.name)}</td><td class="mono">${esc(s.path)}</td><td>${esc(s.type)}</td><td>${esc(s.host || '-')}</td>
    <td>${s.running ? '<span class="nt-on">读取中</span>' : '<span class="lv-medium">未启动</span>'}</td><td>${esc(s.user || '-')}</td><td class="nowrap muted">${esc(fmtShort(s.created))}</td>
    <td>${isAdmin() ? `<button type="button" class="btn danger" data-src-del="${esc(s.name)}">删除</button>` : ''}</td></tr>`).join('')}</tbody>`;
}
const _loadSources = loaders.sources;
loaders.sources = () => { _loadSources(); loadSourcesUI().catch(console.error); loadQueuesUI().catch(console.error); };

// ---------------- 高吞吐日志队列与云日志平台（Kafka / Redis / 阿里 SLS / 腾讯 CLS / 华为 LTS） ----------------
async function loadQueuesUI() {
  const panel = $('#queuePanel');
  if (!panel) return;
  let r;
  try { r = await api('/api/queues'); } catch (_) { return; }
  const editable = !!r.editable && isAdmin();
  if ($('#qAddKafka')) $('#qAddKafka').hidden = !editable;
  if ($('#qAddRedis')) $('#qAddRedis').hidden = !editable;
  const kafka = r.kafka || [], redis = r.redis || [];
  const whs = r.webhook?.stats || {};
  const qTotal = kafka.length + redis.length;
  const qActive = [...kafka, ...redis].filter((x) => x.status === 'consuming' || x.running).length;
  const qErr = [...kafka, ...redis].filter((x) => x.status === 'error' || x.error).length;
  const qCard = $('#srcKpiQueue');
  if (qCard) {
    qCard.innerHTML = `<div class="kpi-head"><span class="label">队列与云日志通道</span><span class="kpi-tag ${qErr ? 'risk' : qActive ? 'good' : ''}">${qErr ? `异常 ${qErr}` : qActive ? `消费中 ${qActive}` : '未配置'}</span></div>`
      + `<div class="value" style="color:${qErr ? 'var(--critical)' : qActive ? 'var(--ok)' : 'var(--muted)'}">${num(qTotal)}</div>`
      + `<div class="sub">Kafka/云日志 ${num(kafka.length)} · Redis ${num(redis.length)}</div>`;
  }
  const whCard = $('#srcKpiWh');
  if (whCard) {
    whCard.innerHTML = `<div class="kpi-head"><span class="label">Webhook 批量推送</span><span class="kpi-tag ${whs.rate_limited ? 'warn' : whs.accepted ? 'good' : ''}">${whs.rate_limited ? `限流 ${numShort(whs.rate_limited)}` : 'HTTP GZIP'}</span></div>`
      + `<div class="value" style="color:var(--purple)">${numBig(whs.accepted || 0)}</div>`
      + `<div class="sub">请求 ${numShort(whs.requests || 0)} · 失败 ${numShort(whs.failed || 0)}</div>`;
  }
  const whText = whs.accepted ? ` · Webhook ${num(whs.accepted)} 条` : '';
  $('#queueSummary').textContent = `Kafka / 云日志 ${num(kafka.length)} · Redis ${num(redis.length)}${whText}`;
  const renderQueueStatus = (q) => {
    const st = q.status || (q.running ? 'consuming' : 'stopped');
    const badge = st === 'consuming' ? '<span class="nt-on">消费中</span>'
      : st === 'connecting' ? '<span class="lv-low">连接中</span>'
      : st === 'reconnecting' ? '<span class="lv-medium">重连中</span>'
      : st === 'error' ? '<span class="lv-critical">连接异常</span>'
      : '<span class="muted">未启动</span>';
    const countHtml = (q.lines || q.parsed) ? `<div class="muted mono">已消费 ${num(q.parsed || q.lines)}${q.failed ? ` · 失败 ${num(q.failed)}` : ''}</div>` : '';
    const errHtml = q.error ? `<div class="nt-err" title="${esc(q.error)}">${esc(q.error)}</div>` : '';
    return badge + countHtml + errHtml;
  };
  const rows = [];
  for (const k of kafka) {
    const target = (k.brokers && k.brokers.length) ? k.brokers.join(', ') : [k.project, k.endpoint].filter(Boolean).join(' @ ');
    rows.push(`<tr>
      <td><b>${esc(k.name)}</b><div class="muted">${esc(k.provider_label || 'Kafka')}</div></td>
      <td><span class="chip">Kafka</span>${k.tls ? ' <span class="chip">TLS</span>' : ''}${k.has_secret ? ' <span class="chip">已配密钥</span>' : ''}</td>
      <td class="mono">${esc(target || '-')}</td>
      <td class="mono">${esc((k.topics || []).join(', '))}<div class="muted">消费组 ${esc(k.group || 'netsa-consumer')} · 类型 ${esc(k.type || 'auto')}</div></td>
      <td>${renderQueueStatus(k)}</td>
      <td class="muted">${k.source === 'config' ? '配置文件' : `${esc(k.user || '')} · ${esc(fmtShort(k.created))}`}</td>
      <td class="num">${isAdmin() && k.source !== 'config' ? `<button type="button" class="btn danger" data-q-del="kafka" data-q-name="${esc(k.name)}">删除</button>` : ''}</td>
    </tr>`);
  }
  for (const rd of redis) {
    rows.push(`<tr>
      <td><b>${esc(rd.name)}</b><div class="muted">Redis ${esc(rd.mode || 'list')}</div></td>
      <td><span class="chip">Redis</span>${rd.tls ? ' <span class="chip">TLS</span>' : ''}${rd.has_password ? ' <span class="chip">已配密码</span>' : ''}</td>
      <td class="mono">${esc(rd.addr)} (DB ${rd.db || 0})</td>
      <td class="mono">${esc((rd.keys || []).join(', '))}<div class="muted">${rd.mode === 'stream' ? `消费组 ${esc(rd.group || 'netsa')} · ` : ''}类型 ${esc(rd.type || 'auto')}</div></td>
      <td>${renderQueueStatus(rd)}</td>
      <td class="muted">${rd.source === 'config' ? '配置文件' : `${esc(rd.user || '')} · ${esc(fmtShort(rd.created))}`}</td>
      <td class="num">${isAdmin() && rd.source !== 'config' ? `<button type="button" class="btn danger" data-q-del="redis" data-q-name="${esc(rd.name)}">删除</button>` : ''}</td>
    </tr>`);
  }
  $('#queueTable').innerHTML = `<thead><tr><th>通道名称</th><th>协议 / 安全</th><th>集群地址 / 节点</th><th>主题 / 键名</th><th>状态</th><th>来源</th><th></th></tr></thead><tbody>${rows.join('') || empty(7, '尚未添加队列通道：点击上方“接入 Kafka / 云日志”或“接入 Redis 队列”即可在线对接')}</tbody>`;
}

$('#qAddKafka')?.addEventListener('click', async () => {
  const f = await ui.form({
    title: '接入 Kafka / 云日志平台（阿里 SLS · 腾讯 CLS · 华为 LTS）',
    message: '阿里云 SLS 填 Project + Endpoint（自动拼接 :10012）+ AK/SK；腾讯云 CLS 填 Logset ID + Endpoint（自动拼接 :9096）+ SecretId/SecretKey；华为云 LTS/DMS 或自建 Kafka 填 Brokers 与 SASL。密钥仅保存在服务端 0600 文件中，绝不回显。',
    ok: '保存并启动消费', wide: true,
    fields: [
      { name: 'name', label: '通道名称', required: true, placeholder: '如 aliyun-sls-ai' },
      { name: 'provider', label: '日志平台预设', type: 'select', value: 'aliyun_sls', options: [
        ['aliyun_sls', '阿里云 SLS（Kafka 消费协议）'],
        ['tencent_cls', '腾讯云 CLS（Kafka 消费协议）'],
        ['huawei_lts', '华为云 LTS / DMS Kafka'],
        ['kafka', '标准 Apache Kafka / Redpanda'],
        ['aliyun_kafka', '阿里云消息队列 Kafka'],
        ['tencent_ckafka', '腾讯云 CKafka'],
      ] },
      { name: 'brokers', label: 'Brokers（逗号分隔；阿里云 SLS / 腾讯云 CLS 可留空由下方自动推导）', mono: true, placeholder: '10.0.1.10:9092,10.0.1.11:9092' },
      { name: 'project', label: '云日志 Project / Logset ID（SLS / CLS 必填）', mono: true, placeholder: '如 prod-security' },
      { name: 'endpoint', label: '云日志接入点 Endpoint（如 cn-hangzhou.log.aliyuncs.com / ap-guangzhou.cls.tencentcs.com）', mono: true },
      { name: 'topics', label: 'Topics / Logstore / Topic ID（逗号分隔）', required: true, mono: true, placeholder: 'ai-gateway-audit,server-logs' },
      { name: 'group', label: '消费组名称', value: 'netsa-consumer', mono: true },
      { name: 'type', label: '日志类型', type: 'select', value: 'auto', options: [
        ['auto', '自动识别（推荐：含 Web / 云日志 / 服务器 / AI 推理）'],
        ['ai', 'AI 推理调用会话审计'], ['web', 'Web / WAF 访问日志'], ['auth', '主机 / 数据库 / 邮件认证'], ['edr', '主机进程 / 服务器 / 云审计'], ['firewall', '防火墙 / IDS / IPS'],
      ] },
      { name: 'sasl_mechanism', label: 'SASL 认证方式（SLS/CLS 默认 PLAIN）', type: 'select', value: '', options: [
        ['', '跟随平台预设 / 无认证'], ['plain', 'PLAIN'], ['scram-sha-256', 'SCRAM-SHA-256'], ['scram-sha-512', 'SCRAM-SHA-512'],
      ] },
      { name: 'username', label: 'SASL 用户名（SLS/CLS 留空自动使用 Project/Logset）', mono: true },
      { name: 'access_key_id', label: 'AccessKey ID / SecretId（SLS / CLS）', mono: true },
      { name: 'password', label: 'SASL 密码 或 AccessKey Secret（安全存储，不回显）', type: 'password' },
      { name: 'tls', label: '启用 TLS 加密传输（SLS / CLS 自动开启）', type: 'checkbox', value: true },
      { name: 'from_beginning', label: '首次消费从队列最早偏移量开始读取', type: 'checkbox', value: false },
    ],
  });
  if (!f) return;
  const splitCSV = (s) => (s || '').split(/[,，\s]+/).map((x) => x.trim()).filter(Boolean);
  const isCloudAK = f.provider === 'aliyun_sls' || f.provider === 'tencent_cls';
  const payload = {
    name: f.name.trim(), provider: f.provider, brokers: splitCSV(f.brokers),
    project: f.project.trim(), endpoint: f.endpoint.trim(), topics: splitCSV(f.topics),
    group: f.group.trim(), type: f.type, sasl_mechanism: f.sasl_mechanism,
    username: f.username.trim(), tls: !!f.tls, from_beginning: !!f.from_beginning,
  };
  if (isCloudAK && f.access_key_id.trim()) {
    payload.access_key_id = f.access_key_id.trim();
    payload.access_key_secret = f.password;
  } else if (f.password) {
    payload.password = f.password;
  }
  try {
    await api('/api/queues/kafka', 'POST', payload);
    ui.toast(`已添加并启动队列通道 ${payload.name}`);
    loaders.sources();
  } catch (err) { ui.toast(err.message, 'err'); }
});

$('#qAddRedis')?.addEventListener('click', async () => {
  const f = await ui.form({
    title: '接入 Redis 日志队列（List / Stream / PubSub）',
    message: '适配 Filebeat / Logstash / Fluentd / Vector 写入的 Redis 缓冲队列，支持高吞吐批量消费与 Stream 消费组 ACK。',
    ok: '保存并启动消费', wide: true,
    fields: [
      { name: 'name', label: '通道名称', required: true, placeholder: '如 redis-server-logs' },
      { name: 'addr', label: 'Redis 地址（host:port）', required: true, mono: true, value: '127.0.0.1:6379' },
      { name: 'mode', label: '消费模式', type: 'select', value: 'list', options: [
        ['list', 'List 队列（BLPOP / BRPOP 批量消费）'],
        ['stream', 'Stream 消费组（XREADGROUP + XACK）'],
        ['pubsub', 'Pub/Sub 订阅频道（SUBSCRIBE）'],
      ] },
      { name: 'keys', label: '键名 / 频道名（逗号分隔）', required: true, mono: true, placeholder: 'netsa:logs,ai:audit' },
      { name: 'group', label: 'Stream 消费组（仅 stream 模式）', value: 'netsa', mono: true },
      { name: 'db', label: 'DB 编号（0 ~ 15）', type: 'number', value: '0' },
      { name: 'username', label: 'ACL 用户名（可选）', mono: true },
      { name: 'password', label: '密码（可选，安全存储不回显）', type: 'password' },
      { name: 'type', label: '日志类型', type: 'select', value: 'auto', options: [
        ['auto', '自动识别（推荐）'], ['ai', 'AI 推理调用会话审计'], ['web', 'Web / WAF'], ['auth', '主机 / 数据库 / 邮件认证'], ['edr', '主机进程 / 服务器 / 云审计'], ['firewall', '防火墙 / IDS / IPS'],
      ] },
      { name: 'tls', label: '启用 TLS 加密连接', type: 'checkbox', value: false },
    ],
  });
  if (!f) return;
  const payload = {
    name: f.name.trim(), addr: f.addr.trim(), mode: f.mode,
    keys: (f.keys || '').split(/[,，\s]+/).map((x) => x.trim()).filter(Boolean),
    group: f.group.trim(), db: parseInt(f.db, 10) || 0,
    username: f.username.trim(), password: f.password, type: f.type, tls: !!f.tls,
  };
  try {
    await api('/api/queues/redis', 'POST', payload);
    ui.toast(`已添加并启动 Redis 通道 ${payload.name}`);
    loaders.sources();
  } catch (err) { ui.toast(err.message, 'err'); }
});

$('#queueTable')?.addEventListener('click', async (e) => {
  const b = e.target.closest('[data-q-del]');
  if (!b || !(await ui.confirm(`确定停止并删除队列通道「${b.dataset.qName}」？`, { danger: true, ok: '删除' }))) return;
  try {
    await api(`/api/queues/${encodeURIComponent(b.dataset.qDel)}/${encodeURIComponent(b.dataset.qName)}`, 'DELETE');
    ui.toast(`已删除队列通道 ${b.dataset.qName}`);
    loaders.sources();
  } catch (err) { ui.toast(err.message, 'err'); }
});

function srcBody() {
  return { path: $('#srcPath').value.trim(), name: $('#srcName').value.trim(), type: $('#srcType').value, host: $('#srcHost').value.trim(),
    from_beginning: $('#srcFrom').checked, log_format: $('#srcFormat').value.trim() };
}
$('#srcAdd').addEventListener('click', () => {
  $('#srcForm').reset();
  $('#srcPreview').hidden = true;
  setMsg('#srcMsg', '');
  $('#srcRoots').textContent = srcUI.roots?.length ? `可读取的目录：${srcUI.roots.join('、')}。Docker 部署时先把宿主机的日志目录挂载进容器；其他目录在配置文件的 source_roots 中增加。` : '';
  openModal('srcModal');
  $('#srcPath').focus();
});
function renderPreview(p) {
  const box = $('#srcPreview');
  box.hidden = false;
  if (p.note && !p.lines) { box.innerHTML = `<div class="muted">${esc(p.note)}</div>`; return; }
  const tried = p.lines - p.skipped;
  const rate = tried > 0 ? p.parsed / tried : 0;
  const head = `<div><b>${esc(p.file)}</b>${p.files > 1 ? ` <span class="muted">（共匹配 ${num(p.files)} 个文件，试读最近修改的一个）</span>` : ''}</div>
    <div class="muted">试读末尾 ${num(p.lines)} 行：解析成功 ${num(p.parsed)}、跳过 ${num(p.skipped)}、失败 ${num(p.failed)}${p.detected ? ` · 识别为 <span class="chip">${esc(p.detected)}</span>` : ''}</div>
    ${tried > 0 && rate < 0.9 ? '<div class="lv-medium">解析失败较多：换一个日志类型，或在“自定义日志格式”中粘贴 log_format 后再试读</div>' : ''}`;
  const samples = (p.samples || []).map((s) => `<tr><td class="nowrap">${esc(fmtShort(s.time))}</td><td>${esc(s.kind)}</td><td class="mono">${esc(s.src || '-')}</td><td>${esc(s.host || s.dst || '')}</td><td class="evidence">${esc(s.detail || '')}</td></tr>`).join('');
  const failed = (p.failed_samples || []).map((l) => `<li class="evidence">${esc(l)}</li>`).join('');
  box.innerHTML = head + (samples ? `<div class="table-wrap"><table class="table"><thead><tr><th>时间</th><th>类型</th><th>来源</th><th>站点 / 目的</th><th>内容</th></tr></thead><tbody>${samples}</tbody></table></div>` : '')
    + (failed ? `<div class="muted">无法解析的行：</div><ul class="src-failed">${failed}</ul>` : '');
}
$('#srcTry').addEventListener('click', () => {
  const body = srcBody();
  if (!body.path) { setMsg('#srcMsg', '请填写日志文件路径'); return; }
  ntBusy($('#srcTry'), async () => {
    try { renderPreview(await api('/api/sources/preview', 'POST', body)); setMsg('#srcMsg', ''); } catch (err) { $('#srcPreview').hidden = true; setMsg('#srcMsg', err.message); }
  });
});
$('#srcForm').addEventListener('submit', (e) => {
  e.preventDefault();
  const body = srcBody();
  if (!body.path) { setMsg('#srcMsg', '请填写日志文件路径'); return; }
  ntBusy($('#srcSave'), async () => {
    try {
      const it = await api('/api/sources/ui', 'POST', body);
      closeModal('srcModal');
      toastMsg(`已添加数据源 ${it.name}，开始读取`);
      loaders.sources();
    } catch (err) { setMsg('#srcMsg', err.message); }
  });
});
$('#srcUITable').addEventListener('click', async (e) => {
  const b = e.target.closest('[data-src-del]');
  if (!b || !(await ui.confirm(`确定删除数据源「${b.dataset.srcDel}」？删除后立即停止读取，已分析的数据保留。`, { danger: true, ok: '删除' }))) return;
  try { await api('/api/sources/ui/' + encodeURIComponent(b.dataset.srcDel), 'DELETE'); } catch (err) { ui.toast(err.message, 'err'); return; }
  loaders.sources();
});
function toastMsg(text) {
  if (typeof toast === 'function') { toast(text); return; }
  const m = $('#srcUIHint');
  m.textContent = text;
  m.classList.add('nt-on');
}

// ---------------- 告警推送：推送方式 ----------------
segInit('#ntMode', () => {});

// ---------------- 规则质量（自学习页面） ----------------
let rqData = null;
async function loadRuleQuality() {
  rqData = await api('/api/rules/quality');
  renderRuleQuality();
}
function renderRuleQuality() {
  const d = rqData;
  if (!d) return;
  const only = $('#rqOnly').checked;
  const list = (d.rules || []).map((q) => ({ ...q, advice: q.advice || [] })).filter((q) => !only || q.advice.length);
  $('#rqSummary').textContent = d.alerts
    ? `近 ${Math.round(d.days)} 天 ${num(d.alerts)} 条告警，来自 ${num((d.rules || []).length)} 条规则；前 5 条规则占 ${(d.top5_share * 100).toFixed(0)}%；${num(d.noisy)} 条规则有降噪建议`
    : '近 7 天还没有告警';
  const pct = (v) => (v * 100).toFixed(0) + '%';
  $('#rqTable').innerHTML = `<thead><tr><th>规则</th><th>等级</th><th class="num">告警</th><th class="num">每天</th><th class="num">占比</th><th class="num">来源</th><th class="num">目标</th>
    <th>结果</th><th>研判</th><th>建议</th></tr></thead><tbody>${list.map((q) => `<tr>
    <td><b>${esc(q.name || q.rule)}</b><div class="muted mono">${esc(q.rule)}</div></td><td>${badge(q.severity)}</td>
    <td class="num">${num(q.alerts)}</td><td class="num">${q.per_day >= 10 ? num(Math.round(q.per_day)) : q.per_day.toFixed(1)}</td><td class="num">${pct(q.share)}</td>
    <td class="num" title="${q.top_source ? esc(`最多：${q.top_source}（${pct(q.source_top)}）`) : ''}">${num(q.sources)}</td>
    <td class="num" title="${q.top_target ? esc(`最多：${q.top_target}（${pct(q.target_top)}）`) : ''}">${num(q.targets)}</td>
    <td class="nowrap">${q.success ? `<span class="lv-critical">疑似成功 ${num(q.success)}</span><br>` : ''}<span class="muted">失败 / 拦截 ${pct(q.failed / Math.max(q.alerts, 1))}</span></td>
    <td class="nowrap">${q.tp || q.fp ? `确认 ${num(q.tp)} · 误报 ${num(q.fp)}${q.calibrated ? '<br><span class="lv-medium">已自动下调</span>' : ''}` : '<span class="muted">-</span>'}</td>
    <td>${q.advice.length ? `<ul class="dq-tips">${q.advice.map((a) => `<li>${esc(a)}</li>`).join('')}</ul>` : '<span class="muted">-</span>'}</td></tr>`).join('') || empty(10, only ? '没有需要处理的规则' : '暂无告警')}</tbody>`;
}
$('#rqOnly').addEventListener('change', renderRuleQuality);
const _loadLearn = loaders.learn;
loaders.learn = () => { const p = _loadLearn?.(); loadRuleQuality().catch(console.error); return p; };

// ---------------- 虚拟补丁（netsa shield） ----------------
const SH_MODE = { observe: '观察', block: '拦截', off: '停用' };
let shData = null;
let shStats = {};
async function loadShield() {
  const panel = $('#shPanel');
  panel.hidden = !canOperate();
  if (panel.hidden) return;
  const [r, q] = await Promise.all([api('/api/shield'), api('/api/rules/quality').catch(() => ({ rules: [] }))]);
  shData = r;
  shStats = {};
  for (const x of q.rules || []) shStats[x.rule] = x;
  segSet('#shDefault', 'm', r.default);
  $$('#shDefault button').forEach((b) => { b.disabled = !isAdmin(); });
  const c = r.counts || {};
  $('#shInfo').textContent = `共 ${num((r.rules || []).length)} 条：拦截 ${num(c.block || 0)} · 观察 ${num(c.observe || 0)} · 停用 ${num(c.off || 0)}`;
  renderShield();
}
function renderShield() {
  if (!shData) return;
  const f = $('#shFilter').value;
  const kw = $('#shSearch').value.trim().toLowerCase();
  const list = (shData.rules || []).filter((x) => {
    const st = shStats[x.id];
    if (f === 'hit' && !st) return false;
    if (f === 'custom' && !x.custom) return false;
    if (['block', 'observe', 'off'].includes(f) && x.mode !== f) return false;
    return !kw || `${x.id} ${x.name} ${x.vendor || ''} ${x.ref || ''}`.toLowerCase().includes(kw);
  });
  // 有告警的排在前面：最值得决定的规则
  list.sort((a, b) => ((shStats[b.id] || {}).alerts || 0) - ((shStats[a.id] || {}).alerts || 0) || a.id.localeCompare(b.id));
  const admin = isAdmin();
  const pg = ui.pager($('#shPager'), shPage, list.length, 50, () => { renderShield(); $('#shTable').scrollIntoView({ block: 'start', behavior: 'smooth' }); });
  const rows = list.slice(pg.from, pg.to).map((x) => {
    const st = shStats[x.id];
    const evid = st ? `${num(st.alerts)} 条告警${st.success ? ` · <span class="lv-critical">疑似成功 ${num(st.success)}</span>` : ''}${st.fp ? ` · <span class="lv-medium">误报 ${num(st.fp)}</span>` : ''}` : '<span class="muted">-</span>';
    const hint = st && !st.fp && x.mode === 'observe' && (st.sources >= 3 || st.success) ? '<div class="nt-on" style="font-size:12px">可以考虑拦截：多个来源命中且没有误报</div>' : '';
    const sel = admin ? `<select data-sh="${esc(x.id)}">${['', 'observe', 'block', 'off'].map((m) => `<option value="${m}" ${(x.custom ? x.mode : '') === m ? 'selected' : ''}>${m ? SH_MODE[m] : `跟随默认（${SH_MODE[shData.default]}）`}</option>`).join('')}</select>`
      : esc(SH_MODE[x.mode] || x.mode);
    return `<tr><td><b>${esc(x.name || x.id)}</b><div class="muted mono">${esc(x.id)}</div></td><td>${x.kind === 'path' ? '漏洞接口' : '攻击特征'}</td><td>${badge(x.severity)}</td>
      <td>${evid}${hint}</td><td class="nowrap">${sel}</td></tr>`;
  }).join('');
  $('#shTable').innerHTML = `<thead><tr><th>规则</th><th>类型</th><th>等级</th><th>近 7 天</th><th>模式</th></tr></thead><tbody>${rows || empty(5, '没有符合条件的规则')}</tbody>`;
}
const shPage = { page: 0 };
$('#shFilter').addEventListener('change', () => { shPage.page = 0; renderShield(); });
$('#shSearch').addEventListener('input', () => { shPage.page = 0; renderShield(); });
$('#shTable').addEventListener('change', async (e) => {
  const s = e.target.closest('[data-sh]');
  if (!s) return;
  if (s.value === 'block' && !(await ui.confirm('切换为拦截后，命中这条规则的请求会直接返回 403。确定？'))) { renderShield(); return; }
  try { await api('/api/shield/rules/' + encodeURIComponent(s.dataset.sh), 'PUT', { mode: s.value }); setMsg('#shMsg', '已保存，执行代理下次同步时生效', true); } catch (err) { setMsg('#shMsg', err.message); }
  Promise.all([loadShield(), loadIpsKpis(), loadSuricataPreview()]).catch(console.error);
});
segInit('#shDefault', async (b) => {
  if (b.dataset.m === 'block' && !(await ui.confirm('默认模式改为拦截后，所有没有单独设置的规则都会直接拦截命中的请求。建议先逐条切换。确定？'))) { loadShield().catch(console.error); return; }
  try { await api('/api/shield', 'PUT', { mode: b.dataset.m }); setMsg('#shMsg', '已保存', true); } catch (err) { setMsg('#shMsg', err.message); }
  Promise.all([loadShield(), loadIpsKpis(), loadSuricataPreview()]).catch(console.error);
});

async function runShieldBatch(preset, msg) {
  if (!(await ui.confirm(msg, { title: '批量修改虚拟补丁模式', ok: '确认执行', danger: preset !== 'observe_all' }))) return;
  try {
    const r = await api('/api/shield/batch', 'POST', { preset });
    setMsg('#shMsg', r.updated > 0 ? `已更新 ${num(r.updated)} 条规则` : '没有需要变更的规则', true);
    await Promise.all([loadShield(), loadIpsKpis(), loadSuricataPreview()]);
  } catch (err) { setMsg('#shMsg', err.message); }
}
$('#shBatchRec')?.addEventListener('click', () => runShieldBatch('recommended', '将近 7 天有多个来源命中或疑似成功且 0 误报的观察规则一键切换为“拦截（403）”？'));
$('#shBatchCrit')?.addEventListener('click', () => runShieldBatch('critical', '将所有严重级虚拟补丁一键切换为“拦截（403）”？建议结合业务确认不会误伤后执行。'));
$('#shBatchObs')?.addEventListener('click', () => runShieldBatch('observe_all', '将默认模式设为“观察”并清空所有单条覆写，一键回退纯观察模式？'));

// ---------------- Suricata IDS/IPS 与 OpenResty 规则导出 ----------------
let suriMode = 'auto';
async function loadSuricataPreview() {
  const panel = $('#ipsExportPanel');
  if (!panel) return;
  panel.hidden = !canOperate();
  if (panel.hidden) return;
  $('#suriDl').href = `/api/ips/suricata?mode=${encodeURIComponent(suriMode)}&download=1`;
  try {
    const r = await api('/api/ips/suricata?mode=' + encodeURIComponent(suriMode));
    $('#suriSummary').textContent = `版本 ${r.version} · 共 ${num(r.count)} 条 Suricata 规则（封禁 IP ${num(r.ip_count)} 个，虚拟补丁 ${num(r.rule_count)} 条${r.skipped ? `，跳过不兼容正则 ${num(r.skipped)} 条` : ''}）`;
    $('#suriPreview').textContent = r.preview || '# 暂无规则';
  } catch (err) {
    $('#suriPreview').textContent = '加载预览失败：' + err.message;
  }
}
segInit('#suriMode', (b) => {
  suriMode = b.dataset.m || 'auto';
  loadSuricataPreview().catch(console.error);
});
$('#suriRefresh')?.addEventListener('click', () => loadSuricataPreview().catch(console.error));

loaders.protect = () => Promise.all([loadBlockPanel(), loadShield(), loadSuricataPreview()]).catch(console.error);

// ---- 推送与报告设置（管理员）：详情链接地址、去重窗口、日报时间、断流阈值、周报 / 月报与发信服务器
async function loadOpsSettings() {
  const p = $('#opsPanel');
  p.hidden = !isAdmin();
  if (p.hidden) return;
  const o = await api('/api/settings/ops');
  const f = $('#opsForm');
  const sm = o.smtp || {};
  f.base_url.value = o.base_url || '';
  f.dedup_window.value = o.dedup_window || '';
  f.report_time.value = o.report_time || '';
  f.source_silence.value = o.source_silence || '';
  f.weekly.value = o.weekly || '';
  f.monthly.value = o.monthly || '';
  f.recipients.value = (o.recipients || []).join('\n');
  f.smtp_host.value = sm.host || '';
  f.smtp_port.value = sm.port || '';
  f.smtp_tls.value = sm.tls || '';
  f.smtp_from.value = sm.from || '';
  f.smtp_username.value = sm.username || '';
  f.smtp_password.value = '';
  f.smtp_password.placeholder = sm.password_set ? '已设置，留空表示不修改' : '未设置';
  f.clear_password.checked = false;
  f.smtp_insecure.checked = !!sm.insecure_skip_verify;
  $('#opsInfo').textContent = o.changed_by ? `${o.changed_by} 修改于 ${fmtShort(o.changed)}` : (o.from_ui ? '' : '当前为配置文件中的设置');
}
$('#opsForm')?.addEventListener('submit', async (e) => {
  e.preventDefault();
  const f = e.target;
  const body = {
    base_url: f.base_url.value.trim(), dedup_window: f.dedup_window.value.trim(), report_time: f.report_time.value.trim(),
    source_silence: f.source_silence.value.trim(), weekly: f.weekly.value.trim(), monthly: f.monthly.value.trim(),
    recipients: f.recipients.value.split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean),
    smtp: { host: f.smtp_host.value.trim(), port: parseInt(f.smtp_port.value, 10) || 0, tls: f.smtp_tls.value, from: f.smtp_from.value.trim(),
      username: f.smtp_username.value.trim(), password: f.smtp_password.value, insecure_skip_verify: f.smtp_insecure.checked },
    clear_password: f.clear_password.checked,
  };
  try {
    await api('/api/settings/ops', 'PUT', body);
    setMsg('#opsMsg', '已保存，立即生效', true);
    loadOpsSettings().catch(console.error);
    loadNotify().catch(console.error);
  } catch (err) { setMsg('#opsMsg', err.message); }
});
const _ntLoaderOps = loaders.notify;
loaders.notify = () => { loadOpsSettings().catch(console.error); return _ntLoaderOps?.(); };
