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
  if (!b || !confirm(`确定删除数据源「${b.dataset.srcDel}」？删除后立即停止读取，已分析的数据保留。`)) return;
  try { await api('/api/sources/ui/' + encodeURIComponent(b.dataset.srcDel), 'DELETE'); } catch (err) { alert(err.message); return; }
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
