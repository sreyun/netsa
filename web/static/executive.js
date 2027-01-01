'use strict';
// v6 未来科技感高管指挥舱模块：
// 1. 全息防线护盾与每日守护脉搏 + 一键复制 3 句话领导战报
// 2. 高仿真实时全链路数据流向与主动防御闭环拓扑（DOM 实时精准锚点光纤 + 负相位无缝粒子流 + 漏斗双视图）
// 3. 高管 ROI 收益与效率增长四维价值矩阵（透明核算口径）
// 4. 零干预自动驾驶三档一键托管与「今日决策焦点」快速行动
// 5. 高管汇报模式一键切换（聚焦价值与全景大屏）

const execState = {
  data: null,
  flowView: 'topo', // topo | funnel
  execMode: false,
  flowRO: null,
};

function fmtCompact(n) {
  n = Number(n) || 0;
  if (n >= 1e8) return (n / 1e8).toFixed(2).replace(/\.00$/, '') + '亿';
  if (n >= 1e4) return (n / 1e4).toFixed(n >= 1e6 ? 0 : 1).replace(/\.0$/, '') + '万';
  return num(n);
}

function fmtPct(v) {
  const x = Number(v) || 0;
  return (x >= 100 ? '100' : x.toFixed(1).replace(/\.0$/, '')) + '%';
}

// 渲染高管防线脉冲头部与零干预自动驾驶控制舱
function renderExecHero(d) {
  const el = $('#execHero');
  if (!el) return;
  const g = d.guard || {};
  const ap = d.autopilot || {};
  const score = Math.max(0, Math.min(100, Number(g.score) || 0));
  const circ = 2 * Math.PI * 36;
  const dash = circ * (1 - score / 100);
  const tone = score >= 80 ? 'good' : score >= 60 ? 'warn' : 'risk';
  const strokeClr = score >= 80 ? 'var(--ok)' : score >= 60 ? 'var(--medium)' : 'var(--critical)';
  const deltaHtml = g.score_delta_24h
    ? `<span class="exec-delta ${g.score_delta_24h > 0 ? 'up' : 'down'}">${g.score_delta_24h > 0 ? '▲ +' : '▼ '}${Math.abs(g.score_delta_24h)} (24h)</span>`
    : '<span class="exec-delta flat">24h 态势平稳</span>';
  const shieldState = g.zero_compromise
    ? `<span class="exec-pill good"><i class="pulse-dot"></i>零失陷守护 · 第 ${num(g.guard_days || 1)} 天</span>`
    : `<span class="exec-pill risk"><i class="pulse-dot"></i>发现 ${num(g.compromised_count)} 个疑似失陷资产 · 需优先核查</span>`;

  const capsHtml = (ap.capabilities || []).map((c) => `
    <span class="ap-cap ${c.active ? 'on' : ''}" title="${esc(c.name)}：${esc(c.metric)}">
      <i class="ap-dot"></i><span>${esc(c.name)}</span>
    </span>`).join('');

  const lvls = [
    ['observe', '领航观察', '只监测与自学习，零拦截干预'],
    ['balanced', '智能托管', '推荐：自动降噪、归档、高危补丁拦截与 AI 脱敏'],
    ['autonomous', '全自动防御', '高置信自动封禁 + 全量虚拟补丁 + AI 严格阻断'],
  ];
  const segHtml = lvls.map(([k, lbl, tip]) => `<button type="button" data-ap-level="${k}" class="${ap.level === k ? 'active' : ''}" title="${esc(tip)}"${isAdmin() ? '' : ' disabled'}>${esc(lbl)}</button>`).join('');

  el.innerHTML = `
    <div class="exec-card exec-guard tone-${tone}">
      <div class="exec-ring-wrap" title="当前 7 维安全基线综合评分：${score} 分（${esc(g.grade || '-')} 级 · ${esc(g.grade_label || '')}）">
        <svg viewBox="0 0 92 92" class="exec-ring" aria-hidden="true">
          <circle class="ring-orbit" cx="46" cy="46" r="43"></circle>
          <circle class="ring-track" cx="46" cy="46" r="36"></circle>
          <circle class="ring-prog" cx="46" cy="46" r="36" style="stroke:${strokeClr};stroke-dasharray:${circ.toFixed(1)};stroke-dashoffset:${dash.toFixed(1)}"></circle>
        </svg>
        <div class="exec-ring-val">
          <b>${score}</b>
          <span>${esc(g.grade || '-')} · ${esc(g.grade_label || '评估中')}</span>
        </div>
      </div>
      <div class="exec-guard-main">
        <div class="exec-guard-top">
          ${shieldState}
          ${deltaHtml}
          <span class="exec-uptime">持续值守 ${esc(g.uptime_human || '刚刚启动')}</span>
        </div>
        <div class="exec-verdict">${esc(g.verdict || '正在汇聚全域日志与防线遥测…')}</div>
        <div class="exec-guard-acts">
          <button type="button" class="btn sm primary" id="execCopyBrief" title="复制 3 句话结构化高管安全简报，可直接发送给领导或群汇报">复制领导简报</button>
          <a class="btn sm" href="/api/reports/war-brief" target="_blank" rel="noopener">打印每日战报</a>
          <button type="button" class="btn sm" data-exec-go="assess">查看 7 维评估 ›</button>
        </div>
      </div>
    </div>
    <div class="exec-card exec-autopilot">
      <div class="exec-ap-head">
        <div>
          <div class="exec-ap-title"><span class="ap-beacon"></span><b>安全自动驾驶 · 零干预托管</b></div>
          <div class="exec-ap-sub">${esc(ap.auto_summary || '系统自动完成日志识别、降噪校准与威胁阻断')}</div>
        </div>
        <div class="seg ap-seg" id="apLevelSeg" role="group" aria-label="安全自动驾驶档位">${segHtml}</div>
      </div>
      <div class="ap-caps">${capsHtml}</div>
    </div>`;

  // 同步更新侧边栏底部自动驾驶脉搏胶囊
  const sideAp = $('#sideAutopilot');
  if (sideAp) {
    sideAp.hidden = false;
    sideAp.className = 'side-autopilot lv-' + (ap.level || 'observe');
    const lblEl = $('#sideApLabel'), subEl = $('#sideApSub');
    if (lblEl) lblEl.textContent = ap.level_label || '安全自动驾驶';
    if (subEl) subEl.textContent = `自动闭环 ${fmtPct(d.value?.auto_handled_rate)} · 省 ${d.value?.saved_hours ?? 0}h`;
  }
}

// 依据真实 DOM 卡片边界精确绘制 100% 像素对齐的贝塞尔光纤导管与负相位流动光点（零缝隙、零遮挡、零孤立点）
function drawCyberWires() {
  const stage = $('#cyberStage');
  const svg = $('#cyberSvg');
  if (!stage || !svg) return;
  const stRect = stage.getBoundingClientRect();
  const W = Math.round(stRect.width);
  const H = Math.round(stRect.height);
  if (W < 640 || H < 120) {
    svg.innerHTML = '';
    return;
  }
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`);

  const boxOf = (sel) => {
    const el = stage.querySelector(sel);
    if (!el) return null;
    const r = el.getBoundingClientRect();
    return {
      l: r.left - stRect.left,
      r: r.right - stRect.left,
      t: r.top - stRect.top,
      b: r.bottom - stRect.top,
      cx: (r.left + r.right) / 2 - stRect.left,
      cy: (r.top + r.bottom) / 2 - stRect.top,
      h: r.height,
    };
  };

  const brain = boxOf('[data-wire-node="brain"]');
  const midOk = boxOf('[data-wire-node="mid-ok"]');
  const midWarn = boxOf('[data-wire-node="mid-warn"]');
  const outShield = boxOf('[data-wire-node="out-shield"]');
  const outIps = boxOf('[data-wire-node="out-ips"]');
  const srcEls = [...stage.querySelectorAll('[data-wire-node^="src-"]')];
  if (!brain || !midOk || !midWarn || !outShield || !outIps || !srcEls.length) return;

  const curve = (x1, y1, x2, y2) => {
    const dx = Math.max(24, (x2 - x1) * 0.48);
    return `M ${x1.toFixed(1)} ${y1.toFixed(1)} C ${(x1 + dx).toFixed(1)} ${y1.toFixed(1)}, ${(x2 - dx).toFixed(1)} ${y2.toFixed(1)}, ${x2.toFixed(1)} ${y2.toFixed(1)}`;
  };
  const pulse = (id, clr, dur, negPhase, r = 3.2) =>
    `<circle r="${r}" class="f-pulse" style="fill:${clr}"><animateMotion dur="${dur}s" begin="${negPhase}s" repeatCount="indefinite"><mpath href="#${id}"/></animateMotion></circle>`;

  const wires = [];
  const colors = ['#38bdf8', '#60a5fa', '#818cf8', '#2dd4bf', '#c084fc'];

  // 1. 左侧 5 个接入源精确汇入核心大脑左侧
  srcEls.forEach((el, idx) => {
    const r = el.getBoundingClientRect();
    const x1 = r.right - stRect.left;
    const y1 = (r.top + r.bottom) / 2 - stRect.top;
    const spread = ((idx - (srcEls.length - 1) / 2) / Math.max(1, srcEls.length)) * Math.min(80, brain.h * 0.45);
    const x2 = brain.l;
    const y2 = brain.cy + spread;
    const id = `cw-in-${idx}`;
    const clr = colors[idx % colors.length];
    const dur = (2.0 + idx * 0.24).toFixed(2);
    wires.push(`<path id="${id}" d="${curve(x1, y1, x2, y2)}" class="f-wire" style="stroke:${clr}"/>`);
    wires.push(pulse(id, clr, dur, (-0.4 * idx).toFixed(2), 3.0));
  });

  // 2. 顶部旁路航道：正常业务零延迟放行（沿列间空槽垂直爬升至顶部专属通道，完全避开所有列标题文字）
  const topLaneY = 17;
  const g23 = (brain.r + midOk.l) / 2;
  const g34 = (midOk.r + outShield.l) / 2;
  const yStart = brain.t + 16;
  const yEnd = outShield.t + 14;
  const rCorner = 12;
  const benignD = [
    `M ${brain.r.toFixed(1)} ${yStart.toFixed(1)}`,
    `L ${(g23 - rCorner).toFixed(1)} ${yStart.toFixed(1)}`,
    `Q ${g23.toFixed(1)} ${yStart.toFixed(1)} ${g23.toFixed(1)} ${(yStart - rCorner).toFixed(1)}`,
    `L ${g23.toFixed(1)} ${(topLaneY + rCorner).toFixed(1)}`,
    `Q ${g23.toFixed(1)} ${topLaneY.toFixed(1)} ${(g23 + rCorner).toFixed(1)} ${topLaneY.toFixed(1)}`,
    `L ${(g34 - rCorner).toFixed(1)} ${topLaneY.toFixed(1)}`,
    `Q ${g34.toFixed(1)} ${topLaneY.toFixed(1)} ${g34.toFixed(1)} ${(topLaneY + rCorner).toFixed(1)}`,
    `L ${g34.toFixed(1)} ${(yEnd - rCorner).toFixed(1)}`,
    `Q ${g34.toFixed(1)} ${yEnd.toFixed(1)} ${(g34 + rCorner).toFixed(1)} ${yEnd.toFixed(1)}`,
    `L ${outShield.l.toFixed(1)} ${yEnd.toFixed(1)}`,
  ].join(' ');
  wires.push(`<path id="cw-benign" d="${benignD}" class="f-wire f-wire-thick" stroke="url(#gFlowCyan)"/>`);
  wires.push(pulse('cw-benign', '#38bdf8', '3.0', '-0.7', 3.2));
  const topPill = stage.querySelector('.lane-pill.cyan');
  if (topPill) {
    topPill.style.position = 'relative';
    topPill.style.left = `${(((g23 + g34) / 2) - W / 2).toFixed(1)}px`;
  }

  // 3. 大脑 -> 降噪自学习（中上） & 高危 AI 脱敏（中下）
  const dAuto = curve(brain.r, brain.cy - 22, midOk.l, midOk.cy);
  wires.push(`<path id="cw-auto" d="${dAuto}" class="f-wire f-wire-thick" stroke="url(#gFlowGreen)"/>`);
  wires.push(pulse('cw-auto', '#36cfc9', '1.9', '-0.3', 3.3));
  wires.push(pulse('cw-auto', '#73d13d', '1.9', '-1.25', 2.6));

  const dThreat = curve(brain.r, brain.cy + 24, midWarn.l, midWarn.cy);
  wires.push(`<path id="cw-threat" d="${dThreat}" class="f-wire f-wire-thick" stroke="url(#gFlowRed)"/>`);
  wires.push(pulse('cw-threat', '#ff7a45', '1.7', '-0.5', 3.3));

  // 4. 第 3 列 -> 第 4 列（受护资产盾 + IPS 主动拦截墙）
  const dCleanOut = curve(midOk.r, midOk.cy, outShield.l, outShield.cy);
  wires.push(`<path id="cw-clean" d="${dCleanOut}" class="f-wire f-wire-thick" stroke="url(#gFlowGreen)"/>`);
  wires.push(pulse('cw-clean', '#52c41a', '1.8', '-0.6', 3.2));

  const dBlockOut = curve(midWarn.r, midWarn.cy, outIps.l, outIps.cy);
  wires.push(`<path id="cw-block" d="${dBlockOut}" class="f-wire f-wire-thick" stroke="url(#gFlowRed)"/>`);
  wires.push(pulse('cw-block', '#ff4d4f', '1.5', '-0.2', 3.4));

  // 5. 底部专属航道：IPS / 虚拟补丁 / SOAR / AI 护栏 实时反向阻断闭环回流轨（绝不与卡片重叠）
  const lastSrc = srcEls[srcEls.length - 1].getBoundingClientRect();
  const srcBottomX = (lastSrc.left + lastSrc.right) / 2 - stRect.left;
  const srcBottomY = lastSrc.bottom - stRect.top;
  const loopY = H - 18;
  const loopD = `M ${outIps.cx.toFixed(1)} ${outIps.b.toFixed(1)} L ${outIps.cx.toFixed(1)} ${(loopY - 12).toFixed(1)} Q ${outIps.cx.toFixed(1)} ${loopY.toFixed(1)} ${(outIps.cx - 14).toFixed(1)} ${loopY.toFixed(1)} L ${(srcBottomX + 14).toFixed(1)} ${loopY.toFixed(1)} Q ${srcBottomX.toFixed(1)} ${loopY.toFixed(1)} ${srcBottomX.toFixed(1)} ${(loopY - 12).toFixed(1)} L ${srcBottomX.toFixed(1)} ${srcBottomY.toFixed(1)}`;
  wires.push(`<path id="cw-loop" d="${loopD}" class="f-wire-loop" stroke="url(#gLoopBack)"/>`);
  wires.push(pulse('cw-loop', '#36cfc9', '4.2', '-0.4', 3.3));
  wires.push(pulse('cw-loop', '#ff9c6e', '4.2', '-2.5', 3.0));

  svg.innerHTML = `
    <defs>
      <linearGradient id="gFlowCyan" x1="0%" y1="0%" x2="100%" y2="0%">
        <stop offset="0%" stop-color="#38bdf8"/><stop offset="100%" stop-color="#36cfc9"/>
      </linearGradient>
      <linearGradient id="gFlowGreen" x1="0%" y1="0%" x2="100%" y2="0%">
        <stop offset="0%" stop-color="#36cfc9"/><stop offset="100%" stop-color="#52c41a"/>
      </linearGradient>
      <linearGradient id="gFlowRed" x1="0%" y1="0%" x2="100%" y2="0%">
        <stop offset="0%" stop-color="#ff7a45"/><stop offset="100%" stop-color="#ff4d4f"/>
      </linearGradient>
      <linearGradient id="gLoopBack" x1="100%" y1="0%" x2="0%" y2="0%">
        <stop offset="0%" stop-color="#ff7a45"/><stop offset="50%" stop-color="#36cfc9"/><stop offset="100%" stop-color="#38bdf8"/>
      </linearGradient>
      <filter id="glowSoft" x="-25%" y="-25%" width="150%" height="150%">
        <feGaussianBlur stdDeviation="2.2" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge>
      </filter>
    </defs>
    <g filter="url(#glowSoft)">${wires.join('')}</g>`;
}

// 渲染高仿真未来科技感「全链路实时数据流向与主动防御闭环」拓扑图（动态光流粒子 + 降噪漏斗双视图）
function renderCyberFlow(d) {
  const body = $('#cyberFlowBody');
  if (!body) return;
  const f = d.flow || {};
  const ing = f.ingest || {}, det = f.detect || {}, ap = f.autopilot || {}, def = f.defend || {};
  const metaEl = $('#cyberFlowMeta');
  if (metaEl) {
    metaEl.innerHTML = `<span class="flow-live-pill"><i class="pulse-dot"></i>LIVE · ${esc(String(ing.eps ?? 0))} EPS</span>`
      + `<span class="muted">· ${num(ing.sources_active || 0)}/${num(ing.sources_total || 0)} 源在线 · ${num(det.active_engines || 6)} 大检测引擎 · ${num(det.rule_count || 0)} 条规则</span>`;
  }

  if (execState.flowView === 'funnel') {
    if (execState.flowRO) { execState.flowRO.disconnect(); execState.flowRO = null; }
    const total = Math.max(1, Number(ing.total_events) || 0);
    const threats = Number(det.threats_detected) || 0;
    const autoHandled = Math.max(0, threats - (Number(def.needs_human_count) || 0));
    const blocked = Number(def.total_blocked) || 0;
    const human = Number(def.needs_human_count) || 0;
    // 单调收敛漏斗比例：视觉上直观呈现从海量流量 -> 极少数人工聚焦的层层收敛
    const stages = [
      ['01 · 全域数据流入', fmtCompact(ing.total_events), `Web ${fmtCompact(ing.web)} · 防火墙 ${fmtCompact(ing.firewall)} · 主机/认证 ${fmtCompact(ing.auth_host)} · AI/MCP ${fmtCompact(ing.ai_mcp)}`, 100, 'var(--accent2)', 'sources'],
      ['02 · 多引擎检出异常威胁', fmtCompact(threats), `正常流量 ${fmtCompact(det.benign_passed)} 零延迟放行 · 高危/严重 ${fmtCompact(det.critical_high_hits)} 条`, Math.max(54, Math.min(82, Math.round((Math.log10(threats + 10) / Math.log10(total + 10)) * 82))), 'var(--medium)', 'alerts'],
      ['03 · 自动降噪与自愈消化', fmtCompact(autoHandled), `告警压缩比 ${esc(d.value?.alert_compression_ratio || '1:1')}（降噪率 ${fmtPct(ap.noise_reduction_pct)}）· 自动校准 ${num(ap.auto_calibrated)} · AI 脱敏 ${num(ap.ai_redacted)}`, 48, 'var(--ok)', 'learn'],
      ['04 · 主动防御实时拦截', fmtCompact(blocked), `综合拦截率 ${fmtPct(def.block_rate)} · 生效封禁 ${num(def.active_blocks)} · 虚拟补丁拦截 ${num(def.vpatch_block_count)}`, 32, 'var(--accent)', 'protect'],
      ['05 · 最终需人工关注决策', num(human), human === 0 ? '当前零积压，系统全自动守护中' : '已精准浓缩至极少数高优待办，避免人工刷屏排查', human === 0 ? 8 : 18, human > 0 ? 'var(--critical)' : 'var(--ok)', 'incidents'],
    ];
    body.innerHTML = `<div class="flow-funnel">${stages.map(([t, val, desc, w, clr, go]) => `
      <button type="button" class="ff-row" data-exec-go="${go}">
        <div class="ff-head"><b>${esc(t)}</b><span class="ff-val" style="color:${clr}">${esc(val)}</span></div>
        <div class="ff-track"><i style="width:${w}%;background:${clr}"></i></div>
        <div class="ff-desc">${esc(desc)}</div>
      </button>`).join('')}</div>`;
    return;
  }

  const sources = [
    { label: 'Web / API 网关', val: fmtCompact(ing.web), clr: '#38bdf8', go: 'sources' },
    { label: '防火墙 / IDS', val: fmtCompact(ing.firewall), clr: '#60a5fa', go: 'sources' },
    { label: '主机 / K8s / 认证', val: fmtCompact(ing.auth_host), clr: '#818cf8', go: 'sources' },
    { label: 'DNS / 网络流量', val: fmtCompact(ing.dns_flow), clr: '#2dd4bf', go: 'sources' },
    { label: 'AI 推理 / MCP', val: fmtCompact(ing.ai_mcp), clr: '#c084fc', go: 'aiuse' },
  ];

  body.innerHTML = `
    <div class="cyber-stage" id="cyberStage">
      <div class="cyber-lane-top">
        <span class="lane-pill cyan">正常业务零延迟放行 · <b>${esc(fmtCompact(det.benign_passed))}</b></span>
      </div>
      <svg class="cyber-svg" id="cyberSvg" role="img" aria-label="NETSA 全链路实时数据流向与主动防御闭环拓扑"></svg>

      <div class="cyber-cols">
        <!-- 列 1：全域接入层 -->
        <div class="cyber-col col-in">
          <div class="col-cap"><span>01 · 全域接入</span><em>${num(ing.formats_detected || 1)} 种格式</em></div>
          <div class="col-nodes">
            ${sources.map((s, idx) => `
              <button type="button" class="c-node c-src" data-wire-node="src-${idx}" data-exec-go="${s.go}" style="--nc:${s.clr}">
                <i class="c-led"></i><span class="c-name">${esc(s.label)}</span><b class="c-val">${esc(s.val)}</b>
              </button>`).join('')}
          </div>
        </div>

        <!-- 列 2：NETSA 多引擎检测大脑 -->
        <div class="cyber-col col-core">
          <div class="col-cap"><span>02 · 智能检测大脑</span><em>${num(det.active_engines || 6)} 引擎</em></div>
          <div class="col-nodes">
            <button type="button" class="c-node c-brain" data-wire-node="brain" data-exec-go="alerts">
              <div class="brain-head"><span class="brain-hex" aria-hidden="true">⬡</span><div><b>NETSA XDR 核心</b><small>${num(det.rule_count || 0)} 规则 + 语义护栏</small></div></div>
              <div class="brain-total"><span>累计实时检测</span><strong>${esc(fmtCompact(det.total_scanned))}</strong></div>
              <div class="brain-grid">
                <div><span>Web/CVE</span><b>${esc(fmtCompact(det.web_cve_hits))}</b></div>
                <div><span>API 安全</span><b>${esc(fmtCompact(det.api_hits))}</b></div>
                <div><span>主机 EDR</span><b>${esc(fmtCompact(det.host_proc_hits))}</b></div>
                <div><span>AI / MCP</span><b>${esc(fmtCompact(det.ai_mcp_hits))}</b></div>
              </div>
            </button>
          </div>
        </div>

        <!-- 列 3：证据复核 + 自学习自动驾驶降噪 -->
        <div class="cyber-col col-mid">
          <div class="col-cap"><span>03 · 证据复核与降噪</span><em>压缩 ${esc(d.value?.alert_compression_ratio || '1:1')}</em></div>
          <div class="col-nodes">
            <button type="button" class="c-node c-mid-ok" data-wire-node="mid-ok" data-exec-go="learn">
              <div class="c-node-h"><span>自学习降噪复核</span><b class="ok">${fmtPct(ap.noise_reduction_pct)}</b></div>
              <div class="c-node-m">压缩 <b>${esc(fmtCompact(ap.noise_compressed))}</b> 条 · 校准 ${num(ap.auto_calibrated)} / 归档 ${num(ap.auto_archived)}</div>
            </button>
            <button type="button" class="c-node c-mid-warn" data-wire-node="mid-warn" data-exec-go="aiuse">
              <div class="c-node-h"><span>高危与 AI 脱敏</span><b class="warn">${esc(fmtCompact(det.critical_high_hits))}</b></div>
              <div class="c-node-m">AI 脱敏 <b>${num(ap.ai_redacted)}</b> 次 · 已消减 ${num(ap.dismissed_success)}</div>
            </button>
          </div>
        </div>

        <!-- 列 4：主动防御闭环与零失陷资产护盾 -->
        <div class="cyber-col col-out">
          <div class="col-cap"><span>04 · 主动防御与价值</span><em>闭环守护</em></div>
          <div class="col-nodes">
            <button type="button" class="c-node c-out-shield" data-wire-node="out-shield" data-exec-go="assets">
              <div class="c-node-h"><span>受护业务资产盾</span><b class="ok">${num(def.assets_protected || 0)} 资产</b></div>
              <div class="c-node-m">${d.guard?.zero_compromise ? '✓ 业务零失陷' : `⚠ ${num(d.guard?.compromised_count)} 疑似失陷`} · 待介入 <b>${num(def.needs_human_count)}</b></div>
            </button>
            <button type="button" class="c-node c-out-ips" data-wire-node="out-ips" data-exec-go="protect">
              <div class="c-node-h"><span>IPS / 补丁 / SOAR</span><b class="risk">${esc(fmtCompact(def.total_blocked))}</b></div>
              <div class="c-node-m">拦截率 <b>${fmtPct(def.block_rate)}</b> · 封禁 ${num(def.active_blocks)} / 补丁 ${num(def.vpatch_block_count)}</div>
            </button>
          </div>
        </div>
      </div>

      <div class="cyber-lane-bot">
        <span class="lane-pill loop">↺ 主动防御实时反制闭环：IPS 封禁下发 · OpenResty 虚拟补丁 · SOAR 云防火墙 · AI 运行时阻断</span>
      </div>
    </div>`;

  requestAnimationFrame(drawCyberWires);
  if (execState.flowRO) execState.flowRO.disconnect();
  if ('ResizeObserver' in window) {
    const st = $('#cyberStage');
    if (st) {
      execState.flowRO = new ResizeObserver(() => requestAnimationFrame(drawCyberWires));
      execState.flowRO.observe(st);
    }
  }
}

// 渲染高管 ROI 收益与效率增长四维矩阵
function renderROIGrid(d) {
  const el = $('#roiGrid');
  if (!el) return;
  const v = d.value || {};
  const autoRate = Math.max(0, Math.min(100, Number(v.auto_handled_rate) || 0));
  const effX = Number(v.efficiency_gain_x) || 1;
  const netPct = Math.max(8, Math.min(96, Math.round(100 / Math.max(effX, 1.5))));
  const tip = v.method_note || '';
  const mttrShort = v.mttr_label === '分钟级闭环' ? '分钟闭环' : '秒级阻断';

  el.innerHTML = `
    <div class="roi-card" style="--rc:var(--accent)" title="${esc(tip)}">
      <div class="roi-head"><span>自动化处置与降噪率</span><span class="roi-tag">零干预效能</span></div>
      <div class="roi-val"><b>${fmtPct(autoRate)}</b><small>压缩比 ${esc(v.alert_compression_ratio || '1:1')}</small></div>
      <div class="roi-bar"><i style="width:${autoRate}%;background:linear-gradient(90deg,#38bdf8,#36cfc9)"></i></div>
      <div class="roi-sub">自动拦截、证据复核与事件聚合降噪</div>
    </div>
    <div class="roi-card" style="--rc:var(--ok)" title="${esc(tip)}">
      <div class="roi-head"><span>累计节省运维工时</span><span class="roi-tag good">等效 ${esc(String(v.fte_equivalent ?? 0))} 人力</span></div>
      <div class="roi-val"><b>${esc(String(v.saved_hours ?? 0))}<small> 小时</small></b></div>
      <div class="roi-bar"><i style="width:${Math.min(100, Math.max(12, Math.round((Number(v.saved_hours) || 0) * 1.2)))}%;background:linear-gradient(90deg,#36cfc9,#52c41a)"></i></div>
      <div class="roi-sub">按 SOC 排查标准透明核算（悬停看口径）</div>
    </div>
    <div class="roi-card" style="--rc:#38bdf8" title="对比传统人工分拣与跨日志溯源平均 45 分钟 MTTR">
      <div class="roi-head"><span>安全排查与响应提速</span><span class="roi-tag">${esc(v.mttr_label || '秒级响应')}</span></div>
      <div class="roi-val"><b>${esc(String(effX))}<small>×</small></b><small>效率增长</small></div>
      <div class="roi-cmp">
        <div class="roi-cmp-row"><span>传统人工</span><div class="cmp-bar"><i style="width:100%;background:var(--border-strong)"></i></div><em>~45m</em></div>
        <div class="roi-cmp-row"><span>NETSA</span><div class="cmp-bar"><i style="width:${netPct}%;background:linear-gradient(90deg,#38bdf8,#36cfc9)"></i></div><em>${esc(mttrShort)}</em></div>
      </div>
    </div>
    <div class="roi-card" style="--rc:#b37feb" title="成功阻断的高危/严重攻击与内联 AI 防火墙脱敏拦截护航次数">
      <div class="roi-head"><span>高危拦截与 AI 护航</span><span class="roi-tag">防入侵 · 防泄密</span></div>
      <div class="roi-val"><b>${esc(fmtCompact((v.high_risk_avoided || 0) + (v.ai_protected || 0)))}<small> 次</small></b></div>
      <div class="roi-bar"><i style="width:${Math.min(100, Math.max(15, Math.round(d.flow?.defend?.block_rate || 50)))}%;background:linear-gradient(90deg,#818cf8,#c084fc)"></i></div>
      <div class="roi-sub">高危阻断 ${esc(fmtCompact(v.high_risk_avoided || 0))} 次 · AI 护航 ${num(v.ai_protected || 0)} 次</div>
    </div>`;
}

// 渲染「今日决策焦点」（最多 3 张，清晰无截断）
function renderDecisionBar(d) {
  const el = $('#decisionBar');
  if (!el) return;
  const list = (d.autopilot && d.autopilot.decisions) || [];
  if (!list.length) { el.hidden = true; return; }
  el.hidden = false;
  el.innerHTML = `
    <div class="dec-label"><span class="dec-ico" aria-hidden="true">◈</span><b>今日决策焦点</b><small>仅聚焦真正需关注的高优事项</small></div>
    <div class="dec-cards">${list.slice(0, 3).map((x) => `
      <div class="dec-card sev-${esc(x.severity || 'medium')}">
        <div class="dec-body"><b>${esc(x.title)}</b><p>${esc(x.impact)}</p></div>
        <button type="button" class="btn sm ${x.severity === 'critical' || x.severity === 'high' ? 'primary' : ''}" data-dec-act="${esc(x.action_key || '')}" data-exec-go="${esc(x.target_tab || '')}">${esc(x.action_label || '查看')}</button>
      </div>`).join('')}</div>`;
}

let execRequest, execSignature;
function loadExecutive(force = false) {
  if (!$('#execHero')) return Promise.resolve();
  if (execRequest && !force) return execRequest;
  const request = api('/api/executive').then((d) => {
    if (request !== execRequest || currentTab !== 'overview') return;
    const signature = JSON.stringify([d, isAdmin(), document.documentElement.dataset.theme]);
    if (!force && signature === execSignature) return;
    execState.data = d;
    renderExecHero(d);
    renderCyberFlow(d);
    renderROIGrid(d);
    renderDecisionBar(d);
    execSignature = signature;
  }).catch(() => { /* 离线提示由 api 处理，下轮重试 */ })
    .finally(() => { if (request === execRequest) execRequest = null; });
  execRequest = request;
  return request;
}

async function switchAutopilot(level) {
  if (!isAdmin()) { ui.toast('切换安全自动驾驶档位需要管理员权限', 'err'); return; }
  const labels = { observe: '领航观察', balanced: '智能托管（推荐）', autonomous: '全自动零干预防御' };
  const notes = {
    observe: '开启自学习降噪与 7 天低危自动归档，IPS 与虚拟补丁保持「观察」模式（零自动拦截）。',
    balanced: '一键启用自学习降噪、低危 3 天自动归档、联动封禁（观察态防误封）、严重级 Web 虚拟补丁拦截，以及 AI 动态脱敏（如已配上游）。',
    autonomous: '开启高置信攻击（诱饵/爆破成功/实锤利用/严重攻击/高频攻击）全自动封禁与全量 Web 虚拟补丁实时拦截（内网与白名单永不封禁）。',
  };
  if (!(await ui.confirm(`切换安全自动驾驶至「${labels[level] || level}」？\n${notes[level] || ''}`, { title: '切换安全自动驾驶模式', ok: '立即生效' }))) return;
  try {
    const res = await api('/api/autopilot', 'POST', { level });
    ui.toast(`已切换至「${labels[level]}」：${(res.changes || []).slice(0, 2).join('；') || '配置已热生效'}`, 'ok');
    await loadExecutive(true);
    if (typeof loadOverview === 'function') loadOverview().catch(console.error);
  } catch (err) {
    ui.toast(err.message, 'err');
  }
}

$('#tab-overview')?.addEventListener('click', async (e) => {
  const copyBtn = e.target.closest('#execCopyBrief');
  if (copyBtn) {
    const txt = execState.data?.guard?.executive_brief || '';
    if (!txt) return;
    try {
      await navigator.clipboard.writeText(txt);
      ui.toast('已复制 3 句话高管安全简报，可直接粘贴发送给领导', 'ok');
    } catch (_) {
      ui.toast('请允许剪贴板权限或点击「打印每日战报」导出', 'err');
    }
    return;
  }
  const apBtn = e.target.closest('[data-ap-level]');
  if (apBtn && !apBtn.disabled) {
    switchAutopilot(apBtn.dataset.apLevel);
    return;
  }
  const fvBtn = e.target.closest('[data-flow-view]');
  if (fvBtn) {
    execState.flowView = fvBtn.dataset.flowView;
    $$('#cyberFlowView button').forEach((b) => b.classList.toggle('active', b.dataset.flowView === execState.flowView));
    if (execState.data) renderCyberFlow(execState.data);
    return;
  }
  const decBtn = e.target.closest('[data-dec-act]');
  if (decBtn && decBtn.dataset.decAct) {
    const act = decBtn.dataset.decAct;
    if (act === 'autopilot_balanced') { switchAutopilot('balanced'); return; }
    if (act === 'open_success') {
      drillTo('alerts', { native: { result: 'success', handled: '0' }, label: '待核查的疑似成功攻击', clearNative: true });
      return;
    }
    if (act === 'run_bas') {
      await switchTab('assess');
      $('#basRunBtn')?.click();
      return;
    }
  }
  const goEl = e.target.closest('[data-exec-go]');
  if (goEl && goEl.dataset.execGo) {
    const tab = goEl.dataset.execGo;
    if (typeof canViewTab === 'function' && !canViewTab(tab)) {
      ui.toast('当前账号权限无法访问该工作区', 'err');
      return;
    }
    switchTab(tab);
  }
});

$('#sideAutopilot')?.addEventListener('click', () => {
  switchTab('overview');
  window.scrollTo({ top: 0, behavior: 'smooth' });
});

function applyExecMode(on) {
  execState.execMode = !!on;
  document.body.classList.toggle('exec-mode', execState.execMode);
  const btn = $('#execViewBtn');
  if (btn) {
    btn.classList.toggle('active', execState.execMode);
    btn.setAttribute('aria-pressed', execState.execMode ? 'true' : 'false');
    btn.title = execState.execMode ? '退出高管汇报模式（恢复完整导航与运营明细）' : '切换为高管汇报模式（沉浸全景流向 + ROI 价值大屏）';
  }
  setTimeout(() => {
    if (typeof resizeCharts === 'function') resizeCharts();
    drawCyberWires();
  }, 220);
}
$('#execViewBtn')?.addEventListener('click', () => {
  if (currentTab !== 'overview') switchTab('overview');
  applyExecMode(!execState.execMode);
});
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && execState.execMode && !openDialog()) applyExecMode(false);
});

if (typeof loaders === 'object' && loaders.overview) {
  const _origOverview = loaders.overview;
  loaders.overview = () => Promise.allSettled([Promise.resolve(_origOverview()), loadExecutive()]);
}
setInterval(() => {
  if (!document.hidden && currentTab === 'overview' && typeof pollOnce === 'function') {
    if (!openDialog()) pollOnce('executive', () => loadExecutive());
  }
}, 8000);
