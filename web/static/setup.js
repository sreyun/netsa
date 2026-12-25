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
loaders.sources = () => { _loadSources(); loadSourcesUI().catch(console.error); };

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
