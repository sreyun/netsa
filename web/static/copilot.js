'use strict';
// Phase 1 企业级 AI 安全能力前端交互模块：
// 1. 内联 AI 安全防火墙与 MCP 运行时护栏（配置、实时遥测与处置明细）
// 2. Agentic SOC 自主调查副驾驶（多步工具取证轨迹 + 一键审批联动处置）
// 3. 自然语言威胁狩猎（NL2Hunt）
// 4. AI 规则工坊（CVE/PoC 造规则 + 历史原始日志影子回放 + 一键上线）
// 5. 护网重保战情模式与一键每日战报导出

OPS_MODALS.push('aigwModal', 'rfModal', 'warModal', 'soarModal', 'tenantModal');

// ---------------- 1. 内联 AI 安全防火墙与 MCP 护栏 ----------------
const AIGW_MODE_LABEL = { observe: '审计放行', redact: '动态脱敏与还原', block: '严格阻断' };
const AIGW_ACT_LABEL = { allow: '放行', redact: '脱敏还原', block: '已拦截', rate_limit: '限流熔断', error: '异常' };
let aigwState = { settings: null, telemetry: null };

async function loadAIGateway() {
  const panel = $('#aigwPanel');
  if (!panel || !canOperate()) return;
  let r;
  try { r = await api('/api/aigw?limit=40'); } catch (_) { return; }
  aigwState = r;
  const s = r.settings || {}, t = r.telemetry || {};
  const chip = $('#aigwStateChip');
  if (chip) {
    chip.className = 'chip ' + (t.running ? 'ok' : t.last_error ? 'warn' : '');
    chip.textContent = t.running ? `运行中 · ${t.listen} · ${AIGW_MODE_LABEL[t.mode] || t.mode}` : (s.enabled ? '启动异常' : '未启用');
  }
  const sum = $('#aigwSummary');
  if (sum) {
    sum.textContent = t.last_error
      ? `异常：${t.last_error}`
      : (s.default_upstream ? `默认上游 ${s.default_upstream} · 策略：${AIGW_MODE_LABEL[s.mode] || s.mode}` : '配置上游大模型或 MCP Server 后可热启停内联实时阻断与动态脱敏');
  }
  const metrics = $('#aigwMetrics');
  if (metrics) {
    metrics.innerHTML = [
      ['代理请求总计', num(t.requests || 0), 'var(--hl)'],
      ['实时阻断拦截', num(t.blocked || 0), (t.blocked || 0) > 0 ? 'var(--critical)' : 'var(--muted)'],
      ['动态脱敏还原', num(t.redacted || 0), (t.redacted || 0) > 0 ? 'var(--accent)' : 'var(--muted)'],
      ['MCP 护栏拦截', `${num(t.mcp_blocked || 0)} / ${num(t.mcp_requests || 0)}`, (t.mcp_blocked || 0) > 0 ? 'var(--high)' : 'var(--muted)'],
      ['输出侧风险检出', num(t.output_flagged || 0), (t.output_flagged || 0) > 0 ? 'var(--medium)' : 'var(--muted)'],
      ['限流 / Token', `${num(t.rate_limited || 0)} · ${numShort(t.tokens_processed || 0)}`, 'var(--purple)'],
    ].map(([l, v, c]) => `<div class="aigw-m"><span>${esc(l)}</span><b style="color:${c}">${esc(v)}</b></div>`).join('');
  }
  const rows = r.recent || [];
  $('#aigwTable').innerHTML = `<thead><tr><th>时间</th><th>客户端 / 用户</th><th>供应商 / 模型</th><th>接口 / MCP 工具</th><th>动作</th><th>风险标签</th><th>说明</th><th class="num">Token / 耗时</th></tr></thead><tbody>${
    rows.map((x) => {
      const actCls = x.action === 'block' || x.action === 'rate_limit' ? 'lv-critical bg-critical' : x.action === 'redact' ? 'lv-low bg-low' : 'lv-info bg-info';
      const flags = (x.risk_flags || []).map((f) => `<span class="chip warn">${esc((au.labels.risk_flags && au.labels.risk_flags[f]) || f)}</span>`).join('');
      const ep = x.mcp_tool ? `MCP:${x.mcp_tool}` : (x.mcp_method ? `MCP:${x.mcp_method}` : (x.endpoint || '-'));
      return `<tr><td class="nowrap muted">${esc(fmtShort(x.time))}</td>
        <td class="mono">${esc(x.client_ip)}${x.user && x.user !== x.client_ip ? `<div class="muted">${esc(x.user)}</div>` : ''}</td>
        <td><b>${esc(x.provider || '-')}</b><div class="mono muted">${esc(x.model || '-')}</div></td>
        <td class="mono">${esc(ep)}</td>
        <td><span class="badge ${actCls}">${esc(AIGW_ACT_LABEL[x.action] || x.action)}</span>${x.redacted_count ? ` <span class="muted">×${x.redacted_count}</span>` : ''}</td>
        <td><div class="cell-chips">${flags || '<span class="muted">—</span>'}</div></td>
        <td class="muted">${esc(x.reason || '—')}</td>
        <td class="num nowrap">${numShort(x.total_tokens || 0)} · ${num(x.latency_ms || 0)}ms</td></tr>`;
    }).join('') || empty(8, '尚无内联 AI 防火墙流量：点击右上角「配置防火墙」启用代理，或运行 netsa ai-gateway 旁挂部署')
  }</tbody>`;
}

if (typeof loaders === 'object' && loaders.aiuse) {
  const _origAIUse = loaders.aiuse;
  loaders.aiuse = () => Promise.allSettled([Promise.resolve(_origAIUse()), loadAIGateway()]);
}

let aigwModeVal = 'redact';
segInit('#aigwMode', (b) => { aigwModeVal = b.dataset.m; });
$('#aigwCfgBtn')?.addEventListener('click', async () => {
  if (!aigwState.settings) await loadAIGateway();
  const s = aigwState.settings || {};
  $('#aigwEnabled').checked = !!s.enabled;
  aigwModeVal = s.mode || 'redact';
  $$('#aigwMode button').forEach((b) => b.classList.toggle('active', b.dataset.m === aigwModeVal));
  $('#aigwListen').value = s.listen || '127.0.0.1:18090';
  $('#aigwUpstream').value = s.default_upstream || '';
  $('#aigwProvider').value = s.default_provider || '';
  $('#aigwBlockedModels').value = (s.blocked_models || []).join(', ');
  $('#aigwAllowedModels').value = (s.allowed_models || []).join(', ');
  $('#aigwMcpTools').value = (s.mcp_blocked_tools || []).join(', ');
  $('#aigwRPM').value = s.max_rpm ?? 120;
  $('#aigwTPH').value = s.max_tokens_per_hour ?? 0;
  $('#aigwBlockInject').checked = s.block_prompt_inject !== false;
  $('#aigwBlockSecret').checked = s.block_secret_leak !== false;
  $('#aigwRedactPII').checked = s.redact_pii !== false;
  $('#aigwBlockMCP').checked = s.block_mcp_dangerous !== false;
  $('#aigwInspectOut').checked = s.inspect_output !== false;
  $('#aigwSemEnabled').checked = s.semantic_enabled !== false;
  $('#aigwSemURL').value = s.semantic_guard_url || '';
  setMsg('#aigwMsg', '');
  openModal('aigwModal');
});
const splitCSV = (v) => String(v || '').split(/[,，\n]/).map((x) => x.trim()).filter(Boolean);
$('#aigwForm')?.addEventListener('submit', (e) => {
  e.preventDefault();
  ntBusy($('#aigwSave'), async () => {
    try {
      await api('/api/aigw', 'PUT', {
        enabled: $('#aigwEnabled').checked,
        mode: aigwModeVal,
        listen: $('#aigwListen').value.trim(),
        default_upstream: $('#aigwUpstream').value.trim(),
        default_provider: $('#aigwProvider').value,
        upstreams: (aigwState.settings && aigwState.settings.upstreams) || [],
        blocked_models: splitCSV($('#aigwBlockedModels').value),
        allowed_models: splitCSV($('#aigwAllowedModels').value),
        mcp_blocked_tools: splitCSV($('#aigwMcpTools').value),
        max_rpm: Number($('#aigwRPM').value) || 0,
        max_tokens_per_hour: Number($('#aigwTPH').value) || 0,
        block_prompt_inject: $('#aigwBlockInject').checked,
        block_secret_leak: $('#aigwBlockSecret').checked,
        redact_pii: $('#aigwRedactPII').checked,
        block_mcp_dangerous: $('#aigwBlockMCP').checked,
        inspect_output: $('#aigwInspectOut').checked,
        semantic_enabled: $('#aigwSemEnabled').checked,
        semantic_guard_url: $('#aigwSemURL').value.trim(),
      });
      closeModal('aigwModal');
      ui.toast('内联 AI 防火墙策略已热更新生效', 'ok');
      await loadAIGateway();
    } catch (err) { setMsg('#aigwMsg', err.message); }
  });
});

// ---------------- 2. Agentic SOC 自主深度调查副驾驶 ----------------
const INV_VERDICT = {
  confirmed_compromise: ['高度疑似失陷（紧急）', 'lv-critical bg-critical'],
  real_attack_unblocked: ['真实攻击未拦截', 'lv-high bg-high'],
  real_attack_blocked: ['真实攻击已拦截', 'lv-medium bg-medium'],
  false_positive: ['疑似业务误报', 'lv-low bg-low'],
  needs_human: ['需人工复核', 'lv-info bg-info'],
};
$('#incInvestigate')?.addEventListener('click', () => {
  if (!inc || !inc.cur) return;
  const id = inc.cur.id;
  setMsg('#incMsg', '');
  ntBusy($('#incInvestigate'), async () => {
    try {
      const rep = await api(`/api/incidents/${id}/investigate`, 'POST');
      const [vLabel, vCls] = INV_VERDICT[rep.verdict] || [rep.verdict || '调查完成', 'lv-info bg-info'];
      const stepsHtml = (rep.steps || []).map((st) => `<div class="agent-step"><span class="toc-num">0${st.step}</span><b>${esc(st.tool)}</b> <span class="muted">${esc(st.thought || '')}</span><span class="spacer"></span><span class="muted">${num(st.duration_ms || 0)}ms</span><div class="agent-find">${esc(st.error || st.finding || '')}</div></div>`).join('');
      const actsHtml = (rep.actions || []).map((a, idx) => {
        const runnable = a.type && a.type !== 'manual';
        return `<div class="agent-act"><b>${esc(a.label || a.type)}</b> <span class="muted">${esc(a.reason || '')}</span>${
          runnable ? `<button type="button" class="btn sm primary" data-ai-act="${esc(a.type)}" data-target="${esc(a.target || inc.cur.key)}" data-rule="${esc(a.rule_id || '')}" data-reason="${esc(a.reason || '')}" data-inc="${id}" data-idx="${idx}">一键执行</button>` : ''
        }</div>`;
      }).join('');
      $('#incAIBox').innerHTML = `<div class="agent-head"><span class="badge ${vCls}">${esc(vLabel)}</span><b>置信度 ${rep.confidence}%</b> <span class="muted">${esc(rep.model || '')} · ${num((rep.steps || []).length)} 步工具取证 · ${num(rep.duration_ms || 0)}ms</span></div>
        <div class="ai-sum">${esc(rep.summary || '')}</div>
        ${rep.root_cause ? `<div class="agent-sec"><b>根因分析：</b>${esc(rep.root_cause)}</div>` : ''}
        ${rep.impact_scope ? `<div class="agent-sec"><b>影响范围：</b>${esc(rep.impact_scope)}</div>` : ''}
        ${rep.attack_narrative ? `<div class="agent-sec"><b>攻防过程还原：</b>${esc(rep.attack_narrative)}</div>` : ''}
        ${stepsHtml ? `<details class="dq-fmt" open><summary>自主取证轨迹（${(rep.steps || []).length} 步）</summary><div class="agent-trace">${stepsHtml}</div></details>` : ''}
        ${actsHtml ? `<div class="agent-acts"><b>可执行处置建议（人工确认后联动执行）</b>${actsHtml}</div>` : ''}`;
      $('#incAIBox').hidden = false;
      loadIncidents().catch(console.error);
    } catch (err) { setMsg('#incMsg', err.message); }
  });
});
$('#incAIBox')?.addEventListener('click', async (e) => {
  const b = e.target.closest('button[data-ai-act]');
  if (!b) return;
  const act = b.dataset.aiAct, target = b.dataset.target, ruleId = b.dataset.rule, incId = Number(b.dataset.inc) || 0, reason = b.dataset.reason || 'AI 自主调查建议执行';
  if (!(await ui.confirm(`确认执行联动动作「${b.closest('.agent-act')?.querySelector('b')?.textContent || act}」？目标：${target || ruleId || ('#' + incId)}`, { ok: '确认执行' }))) return;
  ntBusy(b, async () => {
    try {
      const res = await api('/api/alert/action', 'POST', { action: act, target, rule_id: ruleId, incident_id: incId, reason });
      ui.toast(res.message || '动作执行成功', 'ok');
      b.disabled = true;
      b.textContent = '已执行';
      loadIncidents().catch(console.error);
    } catch (err) { ui.toast(err.message, 'err'); }
  });
});

// ---------------- 3. 自然语言威胁狩猎（NL2Hunt） ----------------
async function runHunt(q) {
  q = (q || '').trim();
  if (!q) return;
  $('#huntInput').value = q;
  const box = $('#huntResult');
  box.hidden = false;
  $('#huntClear').hidden = false;
  box.innerHTML = '<div class="muted">正在编译安全查询计划并检索平台数据…</div>';
  try {
    const r = await api('/api/ai/hunt', 'POST', { question: q });
    const p = r.plan || {};
    const items = (r.items || []).slice(0, 12);
    const listHtml = items.map((x) => {
      if (p.scope === 'ai_sessions') {
        return `<li><span class="mono">${esc(fmtShort(x.time))}</span> <b>${esc(x.provider)}/${esc(x.model)}</b> <span class="muted">${esc(x.src_ip)} ${esc(x.user || '')}</span> · ${(x.risk_flags || []).map((f) => `<span class="chip warn">${esc(f)}</span>`).join('') || esc(x.action || 'allow')}</li>`;
      }
      if (p.scope === 'attackers') {
        return `<li>${ipLink(x.ip)} <span class="muted">${esc(x.location || '')}</span> · 评分 <b>${Math.round(x.score || 0)}</b> · 攻击 ${num(x.attacks || 0)} 次</li>`;
      }
      if (p.scope === 'incidents') {
        return `<li><b>#${x.id} ${esc(x.title)}</b> · ${ipLink(x.key)} · 命中 ${num(x.hits || 0)} 次</li>`;
      }
      if (p.scope === 'chains') {
        return `<li><b>${esc(x.name)}</b> <span class="muted">${esc(x.verdict || '')}</span></li>`;
      }
      if (p.scope === 'rawlog') {
        return `<li><span class="mono muted">${esc(fmtShort(x.time))}</span> <span class="mono">${esc(x.raw || '')}</span></li>`;
      }
      return `<li><span class="mono muted">${esc(fmtShort(x.time))}</span> ${badge(x.severity)} <b>${esc(x.name)}</b> · ${ipLink(x.src_ip)} → <span class="mono">${esc(x.target || '')}</span></li>`;
    }).join('');
    box.innerHTML = `<div class="hunt-res-head"><span class="chip ok">${esc(p.explain || p.scope)}</span><span class="muted">命中 ${num(r.total || 0)} 条 · 引擎：${p.engine === 'llm' ? '大模型语义编译' : '本地极速编译'}</span><span class="spacer"></span><a class="btn sm" href="${esc(r.drill_hash || '#tab=alerts')}">前往完整视图 ›</a></div>
      <div class="hunt-sum">${esc(r.summary || '')}</div>
      ${listHtml ? `<ul class="hunt-list">${listHtml}</ul>` : '<div class="muted">当前时间窗内无匹配记录。</div>'}`;
  } catch (err) {
    box.innerHTML = `<div class="lv-critical">${esc(err.message)}</div>`;
  }
}
$('#huntForm')?.addEventListener('submit', (e) => { e.preventDefault(); ntBusy($('#huntRun'), () => runHunt($('#huntInput').value)); });
$('#huntPresets')?.addEventListener('click', (e) => {
  const b = e.target.closest('[data-hunt]');
  if (b) ntBusy($('#huntRun'), () => runHunt(b.dataset.hunt));
});
$('#huntClear')?.addEventListener('click', () => { $('#huntResult').hidden = true; $('#huntClear').hidden = true; });
$('#huntResult')?.addEventListener('click', (e) => {
  const ip = e.target.closest('[data-ip]');
  if (ip) openIP(ip.dataset.ip);
});

// ---------------- 4. AI 规则工坊 + 历史日志影子回放 ----------------
$('#ruleAIForge')?.addEventListener('click', () => {
  $('#rfAdvisory').value = '';
  $('#rfID').value = '';
  $('#rfName').value = '';
  $('#rfPattern').value = '';
  $('#rfKeywords').value = '';
  $('#rfReplayBox').hidden = true;
  $('#rfPrevWrap').hidden = true;
  setMsg('#rfMsg', '');
  openModal('rfModal');
});
$('#rfGenBtn')?.addEventListener('click', () => {
  const adv = $('#rfAdvisory').value.trim();
  if (!adv) { setMsg('#rfMsg', '请先粘贴漏洞通告、CVE 描述或 PoC 请求报文'); return; }
  setMsg('#rfMsg', '');
  ntBusy($('#rfGenBtn'), async () => {
    try {
      const d = await api('/api/ai/rule-draft', 'POST', { advisory: adv });
      $('#rfID').value = d.id || '';
      $('#rfName').value = d.name || '';
      $('#rfCat').value = d.category || '漏洞利用';
      $('#rfSev').value = d.severity || 'high';
      $('#rfTarget').value = d.target || 'uri';
      $('#rfPhase').value = d.phase || 'exploit';
      $('#rfPattern').value = d.pattern || '';
      $('#rfKeywords').value = (d.keywords || []).join(', ');
      if (d.suricata_preview || d.vpatch_preview) {
        $('#rfPrevText').textContent = `# Suricata 规则预览\n${d.suricata_preview || ''}\n\n# OpenResty 虚拟补丁预览\n${d.vpatch_preview || ''}`;
        $('#rfPrevWrap').hidden = false;
      }
      setMsg('#rfMsg', `规则草稿已生成并校验 Go RE2 语法（${d.engine === 'llm' ? '大模型生成' : '离线 PoC 提取'}），建议点击「历史日志影子回放」检验误报率`, true);
    } catch (err) { setMsg('#rfMsg', err.message); }
  });
});
$('#rfReplayBtn')?.addEventListener('click', () => {
  const pat = $('#rfPattern').value.trim();
  if (!pat) { setMsg('#rfMsg', '请先生成或填写 RE2 正则表达式'); return; }
  ntBusy($('#rfReplayBtn'), async () => {
    try {
      const r = await api('/api/rules/replay', 'POST', {
        target: $('#rfTarget').value,
        pattern: pat,
        keywords: splitCSV($('#rfKeywords').value),
        hours: 24,
      });
      const riskCls = r.fp_risk === 'high' ? 'lv-critical' : r.fp_risk === 'medium' ? 'lv-medium' : 'nt-on';
      const samples = (r.samples || []).slice(0, 6).map((s) => `<div class="mono muted">${esc(fmtShort(s.time))} ${esc(s.src_ip || '')} ${esc(s.text)}</div>`).join('');
      $('#rfReplayBox').innerHTML = `<div><b>历史日志影子回放结果</b>（${esc(r.corpus === 'rawlog' ? '原始留存日志' : '近期告警库')} · 扫描 ${num(r.scanned)} 条 · 命中 <b>${num(r.matched)}</b> 条 · 涉及 ${num(r.unique_ips)} 个 IP · ${num(r.duration_ms)}ms）</div>
        <div class="${riskCls}" style="margin-top:4px">${esc(r.fp_note)}</div>${samples}`;
      $('#rfReplayBox').hidden = false;
    } catch (err) { setMsg('#rfMsg', err.message); }
  });
});
$('#rfForm')?.addEventListener('submit', (e) => {
  e.preventDefault();
  const id = $('#rfID').value.trim(), name = $('#rfName').value.trim(), pattern = $('#rfPattern').value.trim();
  if (!id || !name || !pattern) { setMsg('#rfMsg', '请完善规则 ID、名称与正则表达式'); return; }
  ntBusy($('#rfDeployBtn'), async () => {
    try {
      await api('/api/rules/managed', 'POST', {
        id,
        name,
        category: $('#rfCat').value.trim() || '漏洞利用',
        severity: $('#rfSev').value,
        phase: $('#rfPhase').value,
        target: $('#rfTarget').value,
        pattern,
        shadow: $('#rfShadow').checked,
      });
      closeModal('rfModal');
      ui.toast(`规则 ${id} 已${$('#rfShadow').checked ? '以影子模式' : ''}热加载上线`, 'ok');
      if (typeof loadRuleOps === 'function') loadRuleOps().catch(console.error);
    } catch (err) { setMsg('#rfMsg', err.message); }
  });
});

// ---------------- 5. 护网重保战情模式 ----------------
let warState = { enabled: false };
async function loadWarMode() {
  try {
    warState = await api('/api/settings/war-mode');
  } catch (_) { return; }
  const btn = $('#warModeBtn'), bar = $('#warBanner');
  if (btn) {
    btn.classList.toggle('active', !!warState.enabled);
    btn.title = warState.enabled ? `重保战情模式已开启：${warState.title || ''}` : '开启护网 / 重保战情模式与每日战报';
  }
  if (bar) {
    bar.hidden = !warState.enabled;
    if (warState.enabled) {
      $('#warBannerTitle').textContent = warState.title || '网络安全重保战情值守中';
      const metaParts = [];
      if (warState.duty_lead) metaParts.push('值班负责人：' + warState.duty_lead);
      if (warState.duty_contact) metaParts.push(warState.duty_contact);
      if (warState.end_time) metaParts.push('截止：' + warState.end_time);
      $('#warBannerMeta').textContent = metaParts.join(' · ') || '全员一级战备监控';
    }
  }
}
function openWarModal() {
  $('#warEnabled').checked = !!warState.enabled;
  $('#warName').value = warState.title || '网络安全重保战情值守';
  $('#warLead').value = warState.duty_lead || '';
  $('#warContact').value = warState.duty_contact || '';
  $('#warEnd').value = warState.end_time || '';
  const readonly = !isAdmin();
  ['#warEnabled', '#warName', '#warLead', '#warContact', '#warEnd'].forEach((sel) => { if ($(sel)) $(sel).disabled = readonly; });
  setMsg('#warMsg', readonly ? '当前为只读/分析员权限，仅可预览导出战报；切换重保模式需管理员权限' : '');
  openModal('warModal');
}
$('#warModeBtn')?.addEventListener('click', openWarModal);
$('#warBannerCfg')?.addEventListener('click', openWarModal);
$('#warForm')?.addEventListener('submit', (e) => {
  e.preventDefault();
  if (!isAdmin()) return;
  ntBusy($('#warSave'), async () => {
    try {
      warState = await api('/api/settings/war-mode', 'PUT', {
        enabled: $('#warEnabled').checked,
        title: $('#warName').value.trim(),
        duty_lead: $('#warLead').value.trim(),
        duty_contact: $('#warContact').value.trim(),
        end_time: $('#warEnd').value.trim(),
        strict_alert: true,
      });
      closeModal('warModal');
      ui.toast(warState.enabled ? '重保战情模式已开启' : '已切回常态安全运营模式', 'ok');
      loadWarMode();
    } catch (err) { setMsg('#warMsg', err.message); }
  });
});

// 重保战情状态由 app.js init() 认证完成后统一触发 loadWarMode()，避免未登录时产生 401 噪音

// ---------------- 6. Phase 2: UEBA 实体基线与全品类 Sigma AST / 时序 / API 引擎观测 ----------------
async function loadUEBA() {
  const panel = $('#uebaPanel');
  if (!panel || !canOperate()) return;
  let r;
  try { r = await api('/api/ueba'); } catch (_) { return; }
  const u = r.ueba || {};
  const mManaged = r.multi_rules_managed || [];
  const chains = r.sequence_chains || [];
  const apiChecks = r.owasp_api_checks || [];
  const metrics = $('#uebaMetrics');
  if (metrics) {
    metrics.innerHTML = [
      ['跟踪实体数', num(u.tracked_entities || 0), 'var(--hl)'],
      ['成熟基线实体', num(u.mature_entities || 0), 'var(--accent)'],
      ['累计行为偏离', num(u.total_anomalies || 0), (u.total_anomalies || 0) > 0 ? 'var(--high)' : 'var(--muted)'],
      ['全品类 Sigma AST', `${num(r.multi_rules_builtin || 0)} 内置 + ${num(mManaged.length)} 托管`, 'var(--purple)'],
      ['EQL-Lite 时序链', `${num(chains.length)} 条因果模型`, 'var(--accent)'],
      ['OWASP API 深度检测', `${num(apiChecks.length)} 项已启用`, 'var(--low)'],
    ].map(([l, v, c]) => `<div class="aigw-m"><span>${esc(l)}</span><b style="color:${c}">${esc(v)}</b></div>`).join('');
  }
  const caps = $('#uebaCaps');
  if (caps) {
    caps.innerHTML = chains.map((c) => `<span class="chip" title="滑动时间窗 ${esc(c.window)}">时序链：${esc(c.name)}</span>`).join('')
      + apiChecks.map((a) => `<span class="chip ok">${esc(a)}</span>`).join('');
  }
  const rows = u.top_risky || [];
  $('#uebaTable').innerHTML = `<thead><tr><th>实体标识</th><th>类型</th><th class="num">基线样本</th><th class="num">常驻 IP</th><th class="num">EWMA 均值</th><th class="num">异常次数</th><th>最近偏离说明</th><th>最近活跃</th></tr></thead><tbody>${
    rows.map((x) => `<tr><td class="mono"><b>${esc(x.key)}</b></td><td>${esc(x.kind === 'ai_user' ? 'AI 主体/Key' : '认证账号')}</td>
      <td class="num">${num(x.samples)}</td><td class="num">${num(x.known_ips)}</td><td class="num">${num(x.ewma || 0)}</td>
      <td class="num"><b style="color:${x.anomalies > 0 ? 'var(--high)' : 'var(--muted)'}">${num(x.anomalies)}</b></td>
      <td class="muted">${esc(x.last_anomaly || '基线正常')}</td><td class="nowrap muted">${esc(fmtShort(x.last_seen))}</td></tr>`).join('')
    || empty(8, 'UEBA 正在静默学习账号登录与 AI Token 基线（单实体满 12 条样本自动启用偏离检测）')
  }</tbody>`;
}

if (typeof loaders === 'object' && loaders.learn) {
  const _origLearn = loaders.learn;
  loaders.learn = () => Promise.allSettled([Promise.resolve(_origLearn()), loadUEBA()]);
}

// ---------------- 7. Phase 3: SOAR 可视化编排剧本与连接器 ----------------
const SOAR_ACT_LABEL = {
  block_ip: 'IPS 封禁', cloud_waf_block: '云防火墙/WAF', identity_revoke: '身份熔断',
  k8s_isolate: 'K8s 隔离', im_notify: 'IM 告警群', assign_incident: '分派事件',
};
let soarState = { playbooks: [], runs: [] };

async function loadSOAR() {
  const panel = $('#soarPanel');
  if (!panel || !canOperate()) return;
  let r;
  try { r = await api('/api/soar'); } catch (_) { return; }
  soarState = r;
  const books = r.playbooks || [];
  const runs = r.runs || [];
  $('#soarSummary').textContent = `已配置 ${num(books.length)} 个动态编排剧本 · 累计轨迹 ${num(runs.length)} 条`;
  $('#soarTable').innerHTML = `<thead><tr><th>剧本 ID / 名称</th><th>状态</th><th>触发条件</th><th>编排动作节点</th><th>审批 / 冷却</th><th></th></tr></thead><tbody>${
    books.map((b) => {
      const tr = b.trigger || {};
      const conds = [`≥ ${tr.min_severity || 'high'}`];
      if (tr.only_proven) conds.push('仅实锤/疑似成功');
      if (tr.only_ai_risk) conds.push('仅 AI 风险');
      if ((tr.categories || []).length) conds.push(tr.categories.join('/'));
      const acts = (b.actions || []).map((a) => `<span class="chip">${esc(SOAR_ACT_LABEL[a.type] || a.type)}${a.vendor ? `·${esc(a.vendor)}` : ''}</span>`).join('');
      return `<tr${b.enabled ? '' : ' class="muted"'}><td><b>${esc(b.name)}</b><div class="mono muted">${esc(b.id)}</div></td>
        <td><span class="badge ${b.enabled ? 'lv-low bg-low' : 'lv-info bg-info'}">${b.enabled ? '已启用' : '已停用'}</span></td>
        <td class="muted">${esc(conds.join(' · '))}</td>
        <td><div class="cell-chips">${acts}</div></td>
        <td class="muted">${b.require_approval ? '需审批' : '自动执行'} · ${num(b.cooldown_minutes || 30)}m</td>
        <td class="nowrap"><button type="button" class="btn sm" data-soar-dry="${esc(b.id)}">演练</button>${isAdmin() ? ` <button type="button" class="btn sm" data-soar-toggle="${esc(b.id)}">${b.enabled ? '停用' : '启用'}</button> <button type="button" class="btn sm" data-soar-edit="${esc(b.id)}">编辑</button> <button type="button" class="btn sm danger" data-soar-del="${esc(b.id)}">删除</button>` : ''}</td></tr>`;
    }).join('') || empty(6, '尚未配置动态 SOAR 剧本：点击右上角「新建 SOAR 剧本」编排云防火墙、身份熔断、K8s 隔离与 IPS 联动')
  }</tbody>`;
  $('#soarRunInfo').textContent = runs.length ? `最近 ${num(Math.min(runs.length, 15))} 条` : '';
  $('#soarRunTable').innerHTML = `<thead><tr><th>时间</th><th>剧本</th><th>触发方式</th><th>目标</th><th>结果</th><th>步骤详情</th></tr></thead><tbody>${
    runs.slice(0, 15).map((x) => {
      const cls = x.status === 'success' ? 'lv-low bg-low' : x.status === 'dry_run' ? 'lv-info bg-info' : x.status === 'partial' ? 'lv-medium bg-medium' : 'lv-critical bg-critical';
      const detail = (x.steps || []).map((s) => `${SOAR_ACT_LABEL[s.type] || s.type}:${s.detail}`).join('；');
      return `<tr><td class="nowrap muted">${esc(fmtShort(x.time))}</td><td><b>${esc(x.playbook_name)}</b></td><td>${esc(x.trigger_mode)}</td>
        <td class="mono">${esc(x.target_ip || x.target_user || '-')}</td><td><span class="badge ${cls}">${esc(x.status)}</span></td>
        <td class="muted">${esc(detail)}</td></tr>`;
    }).join('') || empty(6, '尚无 SOAR 剧本执行记录')
  }</tbody>`;
}

if (typeof loaders === 'object' && loaders.protect) {
  const _origProt = loaders.protect;
  loaders.protect = () => Promise.allSettled([Promise.resolve(_origProt()), loadSOAR()]);
}

function syncSoarFields() {
  const t = $('#soarActType')?.value || 'block_ip';
  const ext = t === 'cloud_waf_block' || t === 'identity_revoke' || t === 'k8s_isolate';
  if ($('#soarVendorRow')) $('#soarVendorRow').hidden = !ext;
  if ($('#soarEndpointRow')) $('#soarEndpointRow').hidden = !ext;
  if ($('#soarSecretRow')) $('#soarSecretRow').hidden = !ext;
  if ($('#soarAlsoIMRow')) $('#soarAlsoIMRow').hidden = t === 'im_notify';
  const lbl = $('#soarTargetLabel'), inp = $('#soarTarget'), row = $('#soarTargetRow');
  if (row && lbl && inp) {
    if (t === 'im_notify' || t === 'identity_revoke') {
      row.hidden = true;
    } else {
      row.hidden = false;
      if (t === 'block_ip' || t === 'cloud_waf_block') {
        lbl.textContent = '封禁时长（小时）';
        inp.placeholder = '24';
      } else if (t === 'k8s_isolate') {
        lbl.textContent = 'K8s 命名空间';
        inp.placeholder = 'default';
      } else if (t === 'assign_incident') {
        lbl.textContent = '指派负责人';
        inp.placeholder = '留空不改负责人';
      }
    }
  }
}
$('#soarActType')?.addEventListener('change', syncSoarFields);

function openSoarModal(pb) {
  const editing = !!pb;
  if ($('#soarModalTitle')) $('#soarModalTitle').textContent = editing ? `编辑 SOAR 剧本 · ${pb.id}` : '新建 SOAR 自动化响应剧本';
  $('#soarID').value = editing ? pb.id : '';
  $('#soarID').readOnly = editing;
  $('#soarName').value = editing ? pb.name : '';
  const tr = (editing && pb.trigger) || {};
  $('#soarSev').value = tr.min_severity || 'high';
  $('#soarCD').value = (editing && pb.cooldown_minutes) || 30;
  $('#soarCats').value = (tr.categories || []).join(', ');
  $('#soarEnabled').checked = editing ? !!pb.enabled : true;
  $('#soarProven').checked = editing ? !!tr.only_proven : true;
  $('#soarAIRisk').checked = editing ? !!tr.only_ai_risk : false;
  $('#soarApproval').checked = editing ? !!pb.require_approval : true;
  const acts = (editing && pb.actions) || [];
  const mainAct = acts[0] || { type: 'block_ip', vendor: 'generic', ttl_hours: 24 };
  $('#soarActType').value = mainAct.type || 'block_ip';
  $('#soarVendor').value = mainAct.vendor || 'generic';
  $('#soarTarget').value = mainAct.target || (mainAct.ttl_hours ? String(mainAct.ttl_hours) : '24');
  $('#soarEndpoint').value = mainAct.endpoint || '';
  $('#soarSecret').value = '';
  $('#soarAlsoIM').checked = editing ? acts.slice(1).some((a) => a.type === 'im_notify') : true;
  syncSoarFields();
  setMsg('#soarMsg', editing && mainAct.has_secret ? '提示：已保存鉴权密钥，留空提交将保留原密钥' : '', editing && mainAct.has_secret);
  openModal('soarModal');
}
$('#soarAddBtn')?.addEventListener('click', () => openSoarModal(null));
$('#soarForm')?.addEventListener('submit', (e) => {
  e.preventDefault();
  const type = $('#soarActType').value;
  const ext = type === 'cloud_waf_block' || type === 'identity_revoke' || type === 'k8s_isolate';
  const targetVal = $('#soarTarget').value.trim();
  const primary = {
    type,
    vendor: ext ? $('#soarVendor').value : '',
    endpoint: ext ? $('#soarEndpoint').value.trim() : '',
    secret: ext ? $('#soarSecret').value.trim() : '',
    target: targetVal,
    ttl_hours: (type === 'block_ip' || type === 'cloud_waf_block') ? (Number(targetVal) || 24) : 0,
  };
  const actions = [primary];
  if ($('#soarAlsoIM').checked && type !== 'im_notify') actions.push({ type: 'im_notify' });
  ntBusy($('#soarSave'), async () => {
    try {
      await api('/api/soar/playbooks', 'POST', {
        id: $('#soarID').value.trim(),
        name: $('#soarName').value.trim(),
        enabled: $('#soarEnabled').checked,
        require_approval: $('#soarApproval').checked,
        cooldown_minutes: Number($('#soarCD').value) || 30,
        trigger: {
          min_severity: $('#soarSev').value,
          categories: splitCSV($('#soarCats').value),
          only_proven: $('#soarProven').checked,
          only_ai_risk: $('#soarAIRisk').checked,
        },
        actions,
      });
      closeModal('soarModal');
      ui.toast('SOAR 动态编排剧本已保存并生效', 'ok');
      await loadSOAR();
    } catch (err) { setMsg('#soarMsg', err.message); }
  });
});
$('#soarTable')?.addEventListener('click', async (e) => {
  const dry = e.target.closest('[data-soar-dry]');
  const ed = e.target.closest('[data-soar-edit]');
  const tog = e.target.closest('[data-soar-toggle]');
  const del = e.target.closest('[data-soar-del]');
  if (dry) {
    ntBusy(dry, async () => {
      try {
        const res = await api(`/api/soar/playbooks/${encodeURIComponent(dry.dataset.soarDry)}/run`, 'POST', { ip: '198.51.100.88', dry_run: true });
        ui.toast(`演练完成：${res.steps ? res.steps.length : 0} 个节点验证通过`, 'ok');
        await loadSOAR();
      } catch (err) { ui.toast(err.message, 'err'); }
    });
  } else if (ed) {
    const pb = (soarState.playbooks || []).find((x) => x.id === ed.dataset.soarEdit);
    if (pb) openSoarModal(pb);
  } else if (tog) {
    const pb = (soarState.playbooks || []).find((x) => x.id === tog.dataset.soarToggle);
    if (!pb) return;
    ntBusy(tog, async () => {
      try {
        await api('/api/soar/playbooks', 'POST', { ...pb, enabled: !pb.enabled });
        ui.toast(`剧本「${pb.name}」已${pb.enabled ? '停用' : '启用'}`, 'ok');
        await loadSOAR();
      } catch (err) { ui.toast(err.message, 'err'); }
    });
  } else if (del && (await ui.confirm(`删除 SOAR 编排剧本「${del.dataset.soarDel}」？`, { danger: true, ok: '删除' }))) {
    try {
      await api(`/api/soar/playbooks/${encodeURIComponent(del.dataset.soarDel)}`, 'DELETE');
      ui.toast('剧本已删除', 'ok');
      await loadSOAR();
    } catch (err) { ui.toast(err.message, 'err'); }
  }
});

// ---------------- 8. Phase 3: Micro-BAS 18 项安全防护有效性自测 ----------------
function renderBAS(rep) {
  if (!rep) return;
  $('#basSummary').textContent = `${rep.summary}（耗时 ${num(rep.duration_ms || 0)}ms · ${fmtShort(rep.run_at)}）`;
  const gradeClr = rep.score >= 90 ? 'var(--low)' : rep.score >= 75 ? 'var(--accent)' : 'var(--high)';
  const topCards = [
    ['综合防护评分', `${num(rep.score)} 分 · ${rep.grade} 级`, `检测覆盖 70% + 阻断护栏 30%`, gradeClr],
    ['攻击向量检出率', `${num(rep.detected)} / ${num(rep.total)}`, `覆盖率 ${rep.total ? Math.round((rep.detected * 100) / rep.total) : 0}%（零侵入纯内存）`, 'var(--hl)'],
    ['主动阻断与护栏就绪', `${num(rep.blocked)} / ${num(rep.total)}`, `虚拟补丁：${rep.shield_mode || 'observe'} · AI 防火墙：${rep.ai_enforce_mode || 'off'}`, 'var(--accent)'],
  ].map(([l, v, sub, c]) => `<div class="aigw-m bas-hero"><span>${esc(l)}</span><b style="color:${c}">${esc(v)}</b><small class="muted">${esc(sub)}</small></div>`).join('');
  const catCards = (rep.by_category || []).map((c) => {
    const clr = c.rate === 100 ? 'var(--ok)' : c.rate >= 75 ? 'var(--accent)' : 'var(--high)';
    return `<div class="aigw-m bas-cat"><div class="bas-cat-head"><span>${esc(c.category)}</span><b style="color:${clr}">${c.detected}/${c.total} · ${c.rate}%</b></div><div class="bas-bar"><i style="width:${Math.min(100, c.rate)}%;background:${clr}"></i></div></div>`;
  }).join('');
  $('#basMetrics').innerHTML = `<div class="bas-summary">${topCards}</div>${catCards ? `<div class="bas-cats">${catCards}</div>` : ''}`;
  $('#basTable').innerHTML = `<thead><tr><th class="nowrap">维度</th><th>攻防仿真向量</th><th class="nowrap">技术编号</th><th class="nowrap">检出状态</th><th class="nowrap">阻断/护栏</th><th>命中规则与详情</th><th>改进建议</th></tr></thead><tbody>${
    (rep.results || []).map((x) => `<tr><td class="nowrap"><span class="chip">${esc(x.category)}</span></td><td><b>${esc(x.name)}</b></td><td class="mono nowrap muted">${esc(x.technique)}</td>
      <td class="nowrap"><span class="badge ${x.detected ? 'lv-low bg-low' : 'lv-critical bg-critical'}">${x.detected ? '已检出' : '漏报'}</span></td>
      <td class="nowrap"><span class="badge ${x.blocked ? 'lv-low bg-low' : 'lv-info bg-info'}">${x.blocked ? '已阻断' : '仅检测'}</span></td>
      <td class="muted">${esc(x.detail)}</td><td class="muted">${esc(x.remediation || '—')}</td></tr>`).join('')
  }</tbody>`;
}
async function loadBASLast() {
  const panel = $('#basPanel');
  if (!panel) return;
  try {
    const r = await api('/api/bas/last');
    if (r.ready && r.report) {
      renderBAS(r.report);
    } else {
      $('#basMetrics').innerHTML = '';
      $('#basTable').innerHTML = `<tbody>${empty(7, '点击右上角「一键运行 18 项自测」在内存中安全验证 Web/API/主机/AI 规则与护栏有效性（不污染告警库）')}</tbody>`;
    }
  } catch (_) {}
}
$('#basRunBtn')?.addEventListener('click', () => {
  ntBusy($('#basRunBtn'), async () => {
    try {
      const rep = await api('/api/bas/run', 'POST', {});
      renderBAS(rep);
      ui.toast(`Micro-BAS 自测完成：${rep.score} 分（${rep.grade} 级，检出 ${rep.detected}/${rep.total}）`, 'ok');
    } catch (err) { ui.toast(err.message, 'err'); }
  });
});
if (typeof loaders === 'object' && loaders.assess) {
  const _origAssess = loaders.assess;
  loaders.assess = () => Promise.allSettled([Promise.resolve(_origAssess()), loadBASLast()]);
}

// ---------------- 9. Phase 4: 多框架合规检查包（等保 2.0 / 生成式 AI / 数据安全法） ----------------
let curCompFW = 'mlps';
async function loadComplianceFramework(fw) {
  curCompFW = fw || curCompFW || 'mlps';
  $$('#cpFramework button').forEach((b) => b.classList.toggle('active', b.dataset.fw === curCompFW));
  if (curCompFW === 'mlps' && typeof loadCompliance === 'function') {
    await loadCompliance(true);
    return;
  }
  const url = `/api/compliance/frameworks?framework=${encodeURIComponent(curCompFW)}`;
  let r;
  try { r = await api(url); } catch (err) { ui.toast(err.message, 'err'); return; }
  if ($('#cpStdTitle')) $('#cpStdTitle').textContent = r.standard || '';
  if ($('#cpTime')) $('#cpTime').textContent = `检查时间 ${fmtTime(r.generated)}`;
  const pct = (v) => (v < 0 ? '-' : Math.round(v * 100) + '%');
  if ($('#cpSummary')) {
    const layers = (r.layers || []).map((l) => `<span class="chip">${esc(l.name)} ${pct(l.rate)}</span>`).join('');
    $('#cpSummary').innerHTML = `<div class="cp-rate"><b>${pct(r.rate)}</b><span>技术项符合率</span></div>
      <div class="cp-counts"><span class="nt-on">符合 ${num(r.pass)}</span><span class="nt-warn">部分符合 ${num(r.partial)}</span><span class="lv-critical">不符合 ${num(r.fail)}</span><span class="muted">不适用 ${num(r.na || 0)}</span></div>
      ${layers ? `<div class="cp-layers">${layers}</div>` : ''}`;
  }
  if ($('#cpTable')) {
    const CP_CLS = { pass: 'nt-on', partial: 'nt-warn', fail: 'lv-critical', na: 'muted' };
    $('#cpTable').innerHTML = `<thead><tr><th>控制点</th><th>结果</th><th>证据 / 整改建议</th></tr></thead><tbody>${
      (r.items || []).map((x) => `<tr><td><span class="muted">${esc(x.layer)}</span><br><b>${esc(x.control)}</b><div class="muted cp-req">${esc(x.require)}</div></td>
        <td class="nowrap"><b class="${CP_CLS[x.status] || ''}">${esc(x.label)}</b></td>
        <td>${esc(x.evidence)}${x.advice ? `<div class="cp-adv">整改：${esc(x.advice)}</div>` : ''}</td></tr>`).join('')
    }</tbody>`;
  }
}
$('#cpFramework')?.addEventListener('click', (e) => {
  const b = e.target.closest('button[data-fw]');
  if (b) loadComplianceFramework(b.dataset.fw);
});
$('#cpOpen')?.addEventListener('click', (e) => {
  if (curCompFW !== 'mlps') {
    e.stopImmediatePropagation();
    window.open(`/api/compliance/frameworks?framework=${encodeURIComponent(curCompFW)}&format=html`, '_blank', 'noopener');
  }
}, true);
$('#cpRefresh')?.addEventListener('click', (e) => {
  if (curCompFW !== 'mlps') {
    e.stopImmediatePropagation();
    loadComplianceFramework(curCompFW);
  }
}, true);

// ---------------- 10. Phase 4: 企业多租户联邦空间管理 ----------------
let tenantCache = [];
async function loadTenants() {
  const tbl = $('#tenantTable');
  if (!tbl) return;
  let r;
  try { r = await api('/api/tenants'); } catch (_) { return; }
  const list = r.tenants || [];
  tenantCache = list;
  $('#tenantInfo').textContent = list.length ? `已配置 ${num(list.length)} 个独立租户空间 · 集团联邦视图` : '尚未划分租户空间（默认单租户全局模式）';
  tbl.innerHTML = `<thead><tr><th>租户 ID / 名称</th><th>归属数据源</th><th>归属域名 / 网段</th><th>授权成员</th><th class="num nowrap">24h 告警（高危+）</th><th></th></tr></thead><tbody>${
    list.map((t) => `<tr><td><b>${esc(t.name)}</b><div class="mono muted">${esc(t.id)}</div></td>
      <td class="mono">${esc((t.sources || []).join(', ') || '—')}</td>
      <td class="mono">${esc((t.hosts || []).join(', ') || '—')}</td>
      <td>${esc((t.members || []).join(', ') || '共享可见')}</td>
      <td class="num nowrap"><b>${num(t.alerts_24h || 0)}</b>${t.high_24h ? ` <span class="lv-high">(${num(t.high_24h)})</span>` : ''}</td>
      <td class="nowrap">${isAdmin() ? `<button type="button" class="btn sm" data-tn-edit="${esc(t.id)}">编辑</button> <button type="button" class="btn sm danger" data-tn-del="${esc(t.id)}">删除</button>` : ''}</td></tr>`).join('')
    || empty(6, '尚未创建多租户空间：集团或 MSSP 托管运营可点击右上角「新建租户空间」按数据源/域名/成员实现工作空间隔离')
  }</tbody>`;
}
if (typeof loaders === 'object' && loaders.system) {
  const _origSys = loaders.system;
  loaders.system = () => Promise.allSettled([Promise.resolve(_origSys()), loadTenants()]);
}
function openTenantModal(t) {
  const editing = !!t;
  if ($('#tenantModalTitle')) $('#tenantModalTitle').textContent = editing ? `编辑多租户空间 · ${t.id}` : '新建多租户空间';
  $('#tnID').value = editing ? t.id : '';
  $('#tnID').readOnly = editing;
  $('#tnName').value = editing ? t.name : '';
  $('#tnSources').value = editing ? (t.sources || []).join(', ') : '';
  $('#tnHosts').value = editing ? (t.hosts || []).join(', ') : '';
  $('#tnMembers').value = editing ? (t.members || []).join(', ') : '';
  $('#tnNote').value = editing ? (t.note || '') : '';
  setMsg('#tnMsg', '');
  openModal('tenantModal');
}
$('#tenantAdd')?.addEventListener('click', () => openTenantModal(null));
$('#tenantForm')?.addEventListener('submit', (e) => {
  e.preventDefault();
  ntBusy($('#tnSave'), async () => {
    try {
      await api('/api/admin/tenants', 'POST', {
        id: $('#tnID').value.trim(),
        name: $('#tnName').value.trim(),
        sources: splitCSV($('#tnSources').value),
        hosts: splitCSV($('#tnHosts').value),
        members: splitCSV($('#tnMembers').value),
        note: $('#tnNote').value.trim(),
      });
      closeModal('tenantModal');
      ui.toast('多租户空间已保存', 'ok');
      await loadTenants();
    } catch (err) { setMsg('#tnMsg', err.message); }
  });
});
$('#tenantTable')?.addEventListener('click', async (e) => {
  const ed = e.target.closest('[data-tn-edit]');
  const del = e.target.closest('[data-tn-del]');
  if (ed) {
    const t = tenantCache.find((x) => x.id === ed.dataset.tnEdit);
    if (t) openTenantModal(t);
    return;
  }
  if (!del || !(await ui.confirm(`删除多租户空间「${del.dataset.tnDel}」？不会删除底层日志数据。`, { danger: true, ok: '删除' }))) return;
  try {
    await api(`/api/admin/tenants/${encodeURIComponent(del.dataset.tnDel)}`, 'DELETE');
    ui.toast('租户空间已删除', 'ok');
    await loadTenants();
  } catch (err) { ui.toast(err.message, 'err'); }
});
