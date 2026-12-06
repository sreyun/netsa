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
