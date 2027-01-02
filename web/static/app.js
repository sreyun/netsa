'use strict';

// ---------------- 工具 ----------------
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
// 日志中的攻击载荷（如 <script>）必须转义后再插入页面
// NUL 直接去掉：旧版本把华为 syslog 末尾的 NUL 带进了策略名，历史告警的证据里还留着，浏览器会显示成乱码字符；
// 其余控制字符（制表、换行、回车除外）显示为 \xHH：服务端已对日志内容转义，这里兜底，页面上不出现方块或乱码
const ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '\u0000': '' };
const esc = (s) => String(s ?? '').replace(/[&<>"'\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g,
  (c) => ESC[c] ?? '\\x' + c.charCodeAt(0).toString(16).padStart(2, '0'));

const LV = { critical: '严重', high: '高危', medium: '中危', low: '低危', info: '信息' };
const LV_COLOR = { critical: '#ff4d4f', high: '#ff7a45', medium: '#ffc53d', low: '#40a9ff', info: '#8c9ab8' };
const LEVELS = ['critical', 'high', 'medium', 'low', 'info'];
const PHASE = { recon: '侦察扫描', credential: '凭证攻击', exploit: '漏洞利用', persistence: '后门控制', collection: '数据窃取', impact: '拒绝服务' };
const PHASES = ['recon', 'credential', 'exploit', 'persistence', 'collection', 'impact'];
const RESULT = { blocked: '已拦截', failed: '失败', error: '服务异常', success: '疑似成功', passed: '未拦截', allowed: '防火墙放行', unknown: '未知' };
const REVIEW_LABEL = { excluded: '已复核排除', false_positive: '已标误报', resolved: '已确认处置' };
const INC_CLOSED_LABEL = { resolved: '事件已处置', false_positive: '事件已标误报', ignored: '事件已忽略' };
const isAlertHandled = (a) => !!(a.review || (a.incident_status && INC_CLOSED_LABEL[a.incident_status]));
function alertReviewTag(a) {
  if (a.review) {
    const tip = [
      REVIEW_LABEL[a.review] || a.review,
      a.review_by && `处置人：${a.review_by}`,
      a.review_at && !zero(a.review_at) && `时间：${fmtTime(a.review_at)}`,
      a.review_note && `说明：${a.review_note}`,
    ].filter(Boolean).join('\n');
    return ` <span class="chip ok" title="${esc(tip)}">${esc(REVIEW_LABEL[a.review] || a.review)}</span>`;
  }
  if (a.incident_status && INC_CLOSED_LABEL[a.incident_status]) {
    return ` <span class="chip ok" title="所属事件 #${a.incident_id} 已关闭，已同步消减大屏计数">${esc(INC_CLOSED_LABEL[a.incident_status])}</span>`;
  }
  return '';
}
const CONF = { high: '高', medium: '中', low: '低' };
const SRC = { custom: '自定义网段', ip2region: 'ip2region 离线库', maxmind: 'MaxMind GeoLite2', 'ip-api': 'ip-api 在线库', private: '内网地址', rdns: '反向 DNS', gazetteer: '区划地名库（离线城市定位）' };
let TEXT = '#a9b8db';
let GRID_LINE = 'rgba(80,110,170,.18)';
const THEME_KEY = 'netsa.theme';
const isLightTheme = () => document.documentElement.dataset.theme === 'light';
function chartPalette() {
  if (isLightTheme()) {
    return {
      text: '#475569', grid: 'rgba(15,23,42,.08)',
      tooltipBg: 'rgba(255,255,255,.97)', tooltipBorder: 'rgba(15,23,42,.12)', tooltipText: '#0f172a',
      pieBorder: '#ffffff', gaugeTrack: 'rgba(15,23,42,.1)', gaugeSplit: '#cbd5e1', gaugeDetail: '#0f172a', gaugePtr: '#0d9488',
      mapArea: '#e4edf9', mapBorder: '#b7cae4', mapHover: '#c7dcf8', mapLabel: 'rgba(30,41,59,.62)',
      ptLabel: '#0f172a', ptBorder: '#ffffff', inRange: ['#d6e6fb', '#7bb1f5', '#f5b041', '#e8532f'],
    };
  }
  return {
    text: '#a9b8db', grid: 'rgba(80,110,170,.18)',
    tooltipBg: 'rgba(8,16,34,.95)', tooltipBorder: 'rgba(120,160,230,.3)', tooltipText: '#d6e2ff',
    pieBorder: '#0b1428', gaugeTrack: 'rgba(60,90,150,.3)', gaugeSplit: '#2b4a80', gaugeDetail: '#fff', gaugePtr: '#8fe9ff',
    mapArea: '#10244a', mapBorder: '#2b4a80', mapHover: '#25508f', mapLabel: 'rgba(170,195,240,.55)',
    ptLabel: '#e6f0ff', ptBorder: '#06101f', inRange: ['#173566', '#1f5fae', '#c89a1c', '#e8532f'],
  };
}
let baseTooltip = { backgroundColor: 'rgba(8,16,34,.95)', borderColor: 'rgba(120,160,230,.3)', textStyle: { color: '#d6e2ff', fontSize: 12 } };
function syncChartThemeVars() {
  const p = chartPalette();
  TEXT = p.text;
  GRID_LINE = p.grid;
  baseTooltip = { backgroundColor: p.tooltipBg, borderColor: p.tooltipBorder, textStyle: { color: p.tooltipText, fontSize: 12 } };
}
function applyTheme(mode, redraw = true) {
  const light = mode === 'light';
  document.documentElement.dataset.theme = light ? 'light' : 'dark';
  syncChartThemeVars();
  const btn = $('#themeToggle');
  if (btn) {
    btn.setAttribute('aria-pressed', light ? 'true' : 'false');
    btn.title = light ? '切换为深海暗色指挥舱主题' : '切换为清爽浅色日间主题';
  }
  try { localStorage.setItem(THEME_KEY, light ? 'light' : 'dark'); } catch (_) {}
  if (redraw && typeof loaders === 'object') {
    if (currentTab === 'overview') {
      if (lastOverview) loadOverview().catch(console.error);
      loadTrend().catch(console.error);
      if (mapCtl?.rendered) {
        if (charts.cMap) {
          chartObserver.unobserve(charts.cMap.getDom());
          try { charts.cMap.dispose(); } catch (_) {}
          delete charts.cMap;
        }
        requestAnimationFrame(() => renderMap(true).catch(console.error));
      }
    } else {
      loaders[currentTab]?.();
    }
  }
}
try {
  const savedTheme = localStorage.getItem(THEME_KEY);
  if (savedTheme === 'light' || savedTheme === 'dark') applyTheme(savedTheme, false);
  else syncChartThemeVars();
} catch (_) { syncChartThemeVars(); }
$('#themeToggle')?.addEventListener('click', () => applyTheme(isLightTheme() ? 'dark' : 'light', true));

const api = async (path, method = 'GET', body) => {
  const opt = { method, headers: { Accept: 'application/json' } };
  if (body !== undefined) {
    opt.headers['Content-Type'] = 'application/json';
    opt.body = JSON.stringify(body);
  }
  let r;
  try {
    r = await fetch(path, opt);
  } catch (e) {
    setOffline(true); // 网络中断或服务重启：提示并由定时刷新自动重试
    throw e;
  }
  setOffline(false);
  if (!r.ok) {
    const text = await r.text();
    let msg = text || r.statusText;
    let code = '';
    try {
      const j = JSON.parse(text);
      msg = j.error || msg;
      code = j.code || '';
    } catch (_) { /* 非 JSON 错误 */ }
    if (r.status === 401) goLogin(); // 登录已过期或被管理员注销
    else if (code === 'must_change_password') openPasswordForm(true);
    else if (code === 'must_enroll_2fa' && typeof openTwoFactor === 'function') openTwoFactor(true);
    const err = new Error(msg);
    err.status = r.status;
    err.code = code;
    throw err;
  }
  return r.json();
};

function setOffline(on) {
  const b = document.getElementById('connBanner');
  if (b && b.hidden === on) b.hidden = !on;
}

// 对话框：打开时记住原焦点、Tab 键在对话框内循环，关闭后焦点回到打开前的元素
const focusables = 'a[href], button:not([disabled]), input:not([disabled]):not([type=hidden]), select, textarea, [tabindex]:not([tabindex="-1"])';
const openDialog = () => document.querySelector('.ui-mask') || [...document.querySelectorAll('.modal-mask')].reverse().find((m) => !m.hidden)
  || (document.getElementById('drawer').classList.contains('open') ? document.getElementById('drawer') : null);
document.addEventListener('keydown', (e) => {
  if (e.key !== 'Tab') return;
  const dlg = openDialog();
  if (!dlg) return;
  const items = [...dlg.querySelectorAll(focusables)].filter((el) => el.offsetParent !== null);
  if (!items.length) return;
  const first = items[0], last = items[items.length - 1];
  if (!dlg.contains(document.activeElement)) { first.focus(); e.preventDefault(); return; }
  if (e.shiftKey && document.activeElement === first) { last.focus(); e.preventDefault(); }
  else if (!e.shiftKey && document.activeElement === last) { first.focus(); e.preventDefault(); }
});
// 记录对话框之外最近获得焦点的元素（打开对话框的按钮），对话框关闭后把焦点还给它
let lastOutside = null;
// rememberFocus 在打开对话框前调用，同步记录当前焦点（不依赖 focusin 事件）
function rememberFocus() {
  const a = document.activeElement;
  if (a && a !== document.body && !a.closest('.modal-mask')) lastOutside = a;
}
document.addEventListener('focusin', (e) => { if (!e.target.closest('.modal-mask')) lastOutside = e.target; });
new MutationObserver((muts) => {
  for (const m of muts) {
    // 只处理对话框关闭；提示条等元素的显隐不能改变焦点
    if (m.target.classList.contains('modal-mask') && m.target.hidden && lastOutside && document.contains(lastOutside)) lastOutside.focus();
  }
}).observe(document.body, { subtree: true, attributes: true, attributeFilter: ['hidden'] });

// 跳转登录页（保留 #ip=… 等页面内定位，登录后回到原处）
let leaving = false;
function goLogin() {
  if (leaving) return;
  leaving = true;
  location.href = '/login.html' + location.hash;
}

// 当前登录账号；未开启登录认证时为管理员
let me = { user: '', role: 'admin', auth: false, must_change: false, two_factor: false, must_enroll: false };
const isAdmin = () => me.role === 'admin';
// 运营分析员：可处置事件、标记误报、检索原始日志，不能修改系统配置
const canOperate = () => me.role === 'admin' || me.role === 'analyst';
let meta = { china_maps: {}, geo_providers: [] };
const num = (n) => (n ?? 0).toLocaleString('zh-CN');
// 指标卡片里的大数：千万以上按万 / 亿显示（八列卡片放不下 49,660,505 这样的九位数），精确值写在提示里
const numBig = (n) => {
  n = n ?? 0;
  if (n >= 1e8) return `${(n / 1e8).toFixed(2)}<small>亿</small>`;
  if (n >= 1e7) return `${Math.round(n / 1e4).toLocaleString('zh-CN')}<small>万</small>`;
  return num(n);
};
// 指标卡片副标题里的数：1 万以上按万 / 亿显示（纯文本，保留约三位有效数字），精确值写在卡片的提示里。
// 副标题一行放两三个数，75,294,228 这样的原始数字会被截断成“防火墙 75…”
const numShort = (n) => {
  n = n ?? 0;
  const trim = (s) => s.replace(/\.0+$|(\.\d*?)0+$/, '$1');
  if (n < 1e4) return num(n);
  const w = n / 1e4;
  if (Math.round(w) >= 1e4) return `${trim((n / 1e8).toFixed(2))}亿`;
  if (w >= 999.95) return `${Math.round(w).toLocaleString('zh-CN')}万`; // 四舍五入后达到 1000 万的同样带千位分隔
  return `${trim(w.toFixed(w >= 10 ? 1 : 2))}万`;
};
const zero = (t) => !t || t.startsWith('0001');
const pad = (n) => String(n).padStart(2, '0');
// 时间统一按服务端配置的 timezone 展示（未配置时用浏览器本地时区）：值班电脑的系统时区设置不同
// （例如跳板机为 UTC）时，页面上的时间也与日志、告警推送保持一致，不会出现相差 8 小时的情况。
let tzFmt = null;
function setDisplayTimezone(tz) {
  tzFmt = null;
  if (!tz) return;
  try {
    tzFmt = new Intl.DateTimeFormat('en-CA', {
      timeZone: tz, hourCycle: 'h23', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit',
    });
  } catch (_) { /* 浏览器不认识该时区时退回本地时区 */ }
}
// timeParts 返回指定时刻在展示时区下的年月日时分秒（均为两位数字符串，年为四位）。
function timeParts(d) {
  if (!tzFmt) {
    return { y: String(d.getFullYear()), mo: pad(d.getMonth() + 1), d: pad(d.getDate()), h: pad(d.getHours()), mi: pad(d.getMinutes()), s: pad(d.getSeconds()) };
  }
  const o = {};
  for (const p of tzFmt.formatToParts(d)) o[p.type] = p.value;
  return { y: o.year, mo: o.month, d: o.day, h: o.hour === '24' ? '00' : o.hour, mi: o.minute, s: o.second };
}
const fmtTime = (t) => {
  if (zero(t)) return '-';
  const p = timeParts(new Date(t));
  return `${p.y}-${p.mo}-${p.d} ${p.h}:${p.mi}:${p.s}`;
};
const fmtShort = (t) => (zero(t) ? '-' : fmtTime(t).slice(5));
const badge = (lv) => `<span class="badge lv-${esc(lv)} bg-${esc(lv)}">${esc(LV[lv] || lv)}</span>`;
const resTag = (r, proven) => `<span class="res-${esc(r)} nowrap"${proven ? ' title="有响应码之外的证据，如响应明显大于接口基线、目标确有该漏洞"' : ''}>${esc(proven ? '成功（有证据）' : RESULT[r] || r)}</span>`;
const scoreBar = (s, lv) => `<span class="scorebar"><i style="width:${Math.min(100, s)}%;background:${LV_COLOR[lv] || '#888'}"></i></span><b>${Math.round(s)}</b>`;
// 没有来源地址时（防火墙只记录了目的地址的多源洪泛）显示占位，不生成可点击的链接
const ipLink = (ip) => (ip ? `<span class="ip clickable" data-ip="${esc(ip)}">${esc(ip)}</span>` : '<span class="muted">—</span>');
const empty = (cols, text = '暂无数据') => `<tr><td colspan="${cols}" class="empty">${esc(text)}</td></tr>`;
const sortedEntries = (obj, n) => Object.entries(obj || {}).sort((a, b) => b[1] - a[1]).slice(0, n);
// fmtDur 把 Go 的时长字符串（如 10m0s）转为中文
const fmtDur = (s) => {
  const m = /^(?:(\d+)h)?(?:(\d+)m)?(?:([\d.]+)s)?$/.exec(s || '');
  if (!m) return s || '';
  return [m[1] && `${m[1]} 小时`, +m[2] ? `${m[2]} 分钟` : '', +m[3] ? `${m[3]} 秒` : ''].filter(Boolean).join('') || s;
};

// ---------------- 图表 ----------------
const charts = {};
// 图表实例创建后的一次性初始化（事件绑定等），实例重建时会重新执行
const chartSetup = {};
const isVisible = (el) => !!el && el.offsetWidth > 0 && el.offsetHeight > 0;
// 图表容器尺寸变化（面板被拉伸、窗口缩放、切换标签页）时自动重绘，保证图表始终填满面板
const chartObserver = new ResizeObserver((entries) => {
  requestAnimationFrame(() => {
    for (const e of entries) {
      const c = echarts.getInstanceByDom(e.target);
      if (c && isVisible(e.target) && e.contentRect.width > 0 && e.contentRect.height > 0) c.resize();
    }
  });
});
// 隐藏标签页中的容器宽高为 0：此时 resize 会把画布缩成 0 高度，地图飞线拖尾绘制 0 尺寸画布时抛出异常，
// 实例会卡在 ECharts 内部处理流程中，之后所有 setOption / resize 都被拒绝，表现为切回后地图空白。
// 因此只对可见图表 resize，并在取用实例时检查健康状态，异常实例直接重建。
function resizeCharts() {
  for (const c of Object.values(charts)) {
    if (isVisible(c.getDom())) c.resize();
  }
}
function chartHealthy(c) {
  if (c.isDisposed()) return false;
  const el = c.getDom();
  if (!isVisible(el)) return true; // 隐藏时无法判断，等可见后再检查
  if (c.__flagInMainProcess) return false; // 渲染异常后残留的内部标记（正常情况下调用方取实例时必为 false）
  const cv = el.querySelector('canvas');
  return !cv || (cv.offsetWidth > 0 && cv.offsetHeight > 0);
}
function chart(id) {
  let c = charts[id];
  if (c && !chartHealthy(c)) {
    console.warn(`图表 ${id} 状态异常，已重建`);
    chartObserver.unobserve(c.getDom());
    try { c.dispose(); } catch (_) { /* 异常实例可能无法正常释放 */ }
    c = null;
  }
  if (!c) {
    const el = document.getElementById(id);
    c = charts[id] = echarts.init(el, null, { renderer: 'canvas' });
    chartObserver.observe(el);
    chartSetup[id]?.(c);
  }
  return c;
}
// baseTooltip 由 syncChartThemeVars() 按深色 / 浅色主题动态维护

// 可下钻图表的提示信息末尾附加操作说明
const hintLine = (t) => (t ? `<br/><span style="color:var(--muted)">${esc(t)}</span>` : '');
const HINT = hintLine('点击查看明细');

function barChart(id, items, color, horizontal = true, hint = '') {
  const names = items.map((i) => i.name).reverse();
  const vals = items.map((i) => i.value).reverse();
  const cat = { type: 'category', data: names, triggerEvent: !!hint, axisLabel: { color: TEXT, fontSize: 11, width: 110, overflow: 'truncate' }, axisLine: { lineStyle: { color: GRID_LINE } }, axisTick: { show: false } };
  const val = { type: 'value', axisLabel: { color: TEXT, fontSize: 10 }, splitLine: { lineStyle: { color: GRID_LINE } } };
  chart(id).setOption({
    tooltip: { ...baseTooltip, trigger: 'axis', axisPointer: { type: 'shadow' }, formatter: (ps) => `${esc(ps[0].name)}：${num(ps[0].value)}${hintLine(hint)}` },
    grid: { left: 8, right: 30, top: 6, bottom: 4, containLabel: true },
    xAxis: horizontal ? val : cat, yAxis: horizontal ? cat : val,
    series: [{
      type: 'bar', data: vals, barMaxWidth: 14,
      itemStyle: { borderRadius: horizontal ? [0, 3, 3, 0] : [3, 3, 0, 0], color: new echarts.graphic.LinearGradient(0, 0, horizontal ? 1 : 0, horizontal ? 0 : 1, [{ offset: 0, color: color[0] }, { offset: 1, color: color[1] }]) },
      label: { show: horizontal, position: 'right', color: TEXT, fontSize: 10 },
    }],
  }, true);
}

function gauge(id, value, title) {
  const p = chartPalette();
  chart(id).setOption({
    series: [{
      type: 'gauge', startAngle: 210, endAngle: -30, min: 0, max: 100, radius: '92%', center: ['50%', '58%'],
      progress: { show: true, width: 12, roundCap: true, itemStyle: { color: value >= 80 ? LV_COLOR.critical : value >= 60 ? LV_COLOR.high : value >= 35 ? LV_COLOR.medium : value >= 10 ? LV_COLOR.low : '#52c41a' } },
      axisLine: { roundCap: true, lineStyle: { width: 12, color: [[1, p.gaugeTrack]] } },
      axisTick: { show: false }, splitLine: { length: 8, lineStyle: { color: p.gaugeSplit, width: 2 } },
      axisLabel: { color: TEXT, fontSize: 10, distance: 16 }, pointer: { width: 4, itemStyle: { color: p.gaugePtr } },
      anchor: { show: true, size: 8, itemStyle: { color: p.gaugePtr } },
      title: { color: TEXT, fontSize: 12, offsetCenter: [0, '72%'] },
      detail: { valueAnimation: true, fontSize: 28, fontWeight: 700, color: p.gaugeDetail, offsetCenter: [0, '38%'], formatter: '{value}' },
      data: [{ value, name: title }],
    }],
  }, true);
}

function pie(id, items, rose = false, hint = '') {
  const p = chartPalette();
  chart(id).setOption({
    tooltip: { ...baseTooltip, trigger: 'item', formatter: (x) => `${esc(x.name)}<br/>${num(x.value)} (${x.percent}%)${hintLine(hint)}` },
    legend: { type: 'scroll', orient: 'vertical', right: 0, top: 'middle', textStyle: { color: TEXT, fontSize: 11 }, itemWidth: 10, itemHeight: 10, pageTextStyle: { color: TEXT } },
    color: ['#3a8bff', '#36cfc9', '#ff7a45', '#ffc53d', '#ff4d4f', '#9254de', '#73d13d', '#f759ab', '#40a9ff', '#ffa940', '#5cdbd3', '#adc6ff'],
    series: [{
      type: 'pie', radius: rose ? ['15%', '78%'] : ['45%', '72%'], center: ['34%', '50%'], roseType: rose ? 'radius' : false,
      itemStyle: { borderColor: p.pieBorder, borderWidth: 2 }, label: { show: false }, data: items,
    }],
  }, true);
}

// ---------------- 顶栏 ----------------
setInterval(() => { $('#clock').textContent = fmtTime(new Date().toISOString()); }, 1000);

let currentTab = 'overview';
function switchTab(tab) {
  // 地图的飞线和涟漪是持续动画，隐藏后仍在绘制（每秒数万次）。离开总览页时清空，回来时由 loadMap 重绘
  if (tab !== 'overview' && mapCtl.rendered) {
    const g = charts.cMap?.getOption()?.geo?.[0];
    if (g) mapCtl.geoView = { center: g.center, zoom: g.zoom };
    charts.cMap?.clear();
    mapCtl.rendered = false;
  }
  currentTab = tab;
  syncStream();
  $$('#tabs [data-tab]').forEach((b) => b.classList.toggle('active', b.dataset.tab === tab));
  $$('.tab').forEach((s) => s.classList.toggle('active', s.id === 'tab-' + tab));
  renderNav(tab);
  if (SEC_NAV.has(tab)) secNav(tab);
  const loading = loaders[tab]?.();
  // 等浏览器完成新标签页的布局后再校正尺寸；只处理可见图表，隐藏的图表保持原尺寸
  requestAnimationFrame(() => requestAnimationFrame(resizeCharts));
  if (SEC_NAV.has(tab)) Promise.resolve(loading).then(() => setTimeout(() => secNav(tab), 250));
  return Promise.resolve(loading); // 需要在数据加载后定位的调用方（如预填表单后滚动到表单）可以等待
}

// 页内目录：统一收口到顶部单行工作区条（.ws-bar），彻底消除“套娃双层页签”
const SEC_NAV = new Set(['assess', 'surface', 'reports', 'learn', 'protect', 'aiuse', 'tuning', 'system', 'sources', 'notify']);
let secSeq = 0;
let tocObs = null;
function secTitleText(h) {
  const clone = h.cloneNode(true);
  clone.querySelectorAll('small, details, button, .q-acts, .src-head-ctl, .muted').forEach((n) => n.remove());
  return clone.textContent.replace(/\s+/g, ' ').trim();
}
function secNav(tab) {
  if (tab !== currentTab) return;
  if (tocObs) { tocObs.disconnect(); tocObs = null; }
  const sec = $('#tab-' + tab);
  const wsBar = $('#wsBar'), bar = $('#subTabs'), toc = $('#secToc'), tocList = $('#secTocList');
  if (!sec || !wsBar || !bar || !toc || !tocList) return;
  const legacy = $(':scope > .sec-nav', sec);
  if (legacy) legacy.remove();
  const hasSubtabs = bar.dataset.kind === 'subtabs';
  // 按纵向模块聚合：同一 .grid-2 / .grid-3 行内并排的面板共享同一滚动位置，只取首面板作为锚点，避免页内目录冗余拥挤
  const seenRow = new Set();
  const panels = $$(':scope > .panel, :scope > .grid-2 > .panel, :scope > .grid-3 > .panel', sec)
    .filter((p) => {
      if (p.hidden || !$(':scope > h3', p)) return false;
      const parent = p.parentElement;
      if (parent && parent !== sec && (parent.classList.contains('grid-2') || parent.classList.contains('grid-3'))) {
        if (seenRow.has(parent)) return false;
        seenRow.add(parent);
      }
      return true;
    });
  if (panels.length < 3) {
    toc.hidden = true;
    toc.open = false;
    tocList.innerHTML = '';
    if (!hasSubtabs) { bar.innerHTML = ''; wsBar.hidden = true; }
    return;
  }
  const items = panels.map((p, idx) => {
    if (!p.id) p.id = `sec-${tab}-${++secSeq}`;
    return { id: p.id, num: String(idx + 1).padStart(2, '0'), title: secTitleText($(':scope > h3', p)) };
  });
  const setActiveSec = (id) => {
    const target = items.find((x) => x.id === id);
    $$('[data-sec]', wsBar).forEach((b) => b.classList.toggle('active', b.dataset.sec === id));
    if (target && $('#secTocLabel')) $('#secTocLabel').textContent = target.title;
  };
  if (hasSubtabs) {
    // 多子视图工作区：左侧是子视图下划线页签，右侧同行收口为“本页目录”浮层菜单
    toc.hidden = false;
    toc.open = false;
    if ($('#secTocLabel')) $('#secTocLabel').textContent = '本页目录';
    if ($('#secTocCnt')) $('#secTocCnt').textContent = String(items.length);
    tocList.replaceChildren(...items.map((it, i) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.setAttribute('role', 'menuitem');
      b.dataset.sec = it.id;
      if (i === 0) b.className = 'active';
      const n = document.createElement('span');
      n.className = 'toc-num';
      n.textContent = it.num;
      const t = document.createElement('span');
      t.className = 'toc-txt';
      t.textContent = it.title;
      b.append(n, t);
      return b;
    }));
    wsBar.hidden = false;
  } else {
    // 无子视图的长页（如主动防护 IPS）：单行直接承载页内分段锚点，绝不叠加第二行
    toc.hidden = true;
    toc.open = false;
    tocList.innerHTML = '';
    bar.dataset.kind = 'anchors';
    bar.replaceChildren(...items.map((it, i) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.dataset.sec = it.id;
      if (i === 0) b.className = 'active';
      b.textContent = it.title;
      return b;
    }));
    wsBar.hidden = false;
  }
  if ('IntersectionObserver' in window) {
    tocObs = new IntersectionObserver((entries) => {
      const vis = entries.filter((e) => e.isIntersecting).sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top);
      if (vis.length) setActiveSec(vis[0].target.id);
    }, { rootMargin: '-110px 0px -65% 0px', threshold: 0 });
    panels.forEach((p) => tocObs.observe(p));
  }
}

// ---------------- 导航与统一工作区子标签 ----------------
// 工作区元数据：统一为 8 大核心工作区（安全驾驶舱 / 风险与资产 / 事件处置 / 日志与溯源 / 主动防护 IPS / AI 安全治理 / 接入与策略 / 系统管理），
// 保持所有历史 #tab=<id> 锚点与角色权限完全兼容。
const TAB_META = {
  overview:  { group: '安全态势', title: '安全驾驶舱', desc: '全域态势研判、攻击地图与实时告警' },
  assess:    { group: '安全态势', title: '安全评估', desc: '7 维安全评分、失陷研判与处置优先级', parent: 'assess' },
  surface:   { group: '安全态势', title: '攻击面分析', desc: '公网暴露服务、高危接口与风险消减', parent: 'assess' },
  assets:    { group: '安全态势', title: '资产与漏洞', desc: '资产台账、部门归属与漏洞关联', parent: 'assess' },
  reports:   { group: '安全态势', title: '报表与合规', desc: '安全周月报与等保 2.0 自动检查', parent: 'assess' },
  incidents: { group: '威胁运营', title: '事件处置', desc: '聚合事件、SLA 倒计时、取证与消减闭环' },
  alerts:    { group: '威胁运营', title: '告警分析', desc: '实时与归档告警、证据复核与一键消减', parent: 'alerts' },
  rawlog:    { group: '威胁运营', title: '原始日志', desc: '180 天留存日志检索与哈希链防篡改校验', parent: 'alerts', role: 'analyst' },
  attackers: { group: '威胁运营', title: '攻击源画像', desc: '多源定位、威胁评分与同源关联画像', parent: 'alerts' },
  campaigns: { group: '威胁运营', title: '攻击活动', desc: '跨 IP 同源团伙自动归并', parent: 'alerts' },
  chains:    { group: '威胁运营', title: '攻击链路', desc: '单资产全周期入侵时间线还原', parent: 'alerts' },
  protect:   { group: '威胁运营', title: '主动防护 IPS', desc: '联动封禁、虚拟补丁与 Suricata 规则中心', role: 'analyst' },
  aiuse:     { group: '威胁运营', title: 'AI 安全治理', desc: '影子 AI 治理与大模型推理会话审计', role: 'analyst' },
  sources:   { group: '配置与管理', title: '数据接入', desc: '文件、多云队列（Kafka / Redis）、Syslog 与 Webhook', parent: 'sources' },
  tuning:    { group: '配置与管理', title: '检测调优', desc: '误报抑制、授权扫描与主动诱饵', parent: 'sources' },
  whitelist: { group: '配置与管理', title: '全局白名单', desc: '长期信任来源，免检测、永不封禁', parent: 'sources' },
  learn:     { group: '配置与管理', title: '自学习与模型', desc: '规则降噪校准、行为基线与外部 AI 研判', parent: 'sources', role: 'analyst' },
  system:    { group: '配置与管理', title: '系统与审计', desc: '账号令牌、规则运营、备份与审计链', parent: 'system', role: 'admin' },
  notify:    { group: '配置与管理', title: '告警推送', desc: '钉钉 / 企微 / 飞书机器人与日报设置', parent: 'system' },
  setup:     { group: '配置与管理', title: '上线检查', desc: '生产交付安全基线实时核查', parent: 'system', role: 'admin' },
};
const WORKSPACE_TABS = {
  assess:  ['assess', 'surface', 'assets', 'reports'],
  alerts:  ['alerts', 'rawlog', 'attackers', 'campaigns', 'chains'],
  sources: ['sources', 'tuning', 'whitelist', 'learn'],
  system:  ['system', 'notify', 'setup'],
};
function canViewTab(t) {
  const role = TAB_META[t]?.role;
  if (role === 'admin') return isAdmin();
  if (role === 'analyst') return canOperate();
  return true;
}
function parentNavOf(tab) {
  return TAB_META[tab]?.parent || tab;
}
function renderNav(tab) {
  const parent = parentNavOf(tab);
  $$('#tabs .nav-group').forEach((g) => {
    const kids = $$('[data-tab]', g).filter((b) => !b.hidden);
    g.hidden = kids.length === 0;
  });
  $$('#tabs [data-tab]').forEach((b) => {
    const active = b.dataset.tab === parent;
    b.classList.toggle('active', active);
    if (active) b.setAttribute('aria-current', 'page');
    else b.removeAttribute('aria-current');
  });
  const m = TAB_META[tab] || { group: '', title: tab, desc: '' };
  $('#phGroup').textContent = m.group;
  $('#phTitle').textContent = m.title;
  $('#phDesc').textContent = m.desc;
  document.title = m.title + ' · NETSA 安全运营平台';

  const wsBar = $('#wsBar'), bar = $('#subTabs'), toc = $('#secToc');
  if (wsBar && bar) {
    const siblings = (WORKSPACE_TABS[parent] || []).filter(canViewTab);
    if (toc) { toc.hidden = true; toc.open = false; }
    if (siblings.length > 1) {
      bar.dataset.kind = 'subtabs';
      wsBar.hidden = false;
      const setupN = $('#setupCount') && !$('#setupCount').hidden ? $('#setupCount').textContent : '';
      bar.innerHTML = siblings.map((id) => {
        const badgeHtml = id === 'setup' && setupN ? `<i class="sub-badge">${esc(setupN)}</i>` : '';
        return `<button type="button" data-subtab="${esc(id)}" class="${id === tab ? 'active' : ''}">${esc(TAB_META[id]?.title || id)}${badgeHtml}</button>`;
      }).join('');
    } else {
      bar.dataset.kind = '';
      bar.innerHTML = '';
      wsBar.hidden = true;
    }
  }
}
$('#wsBar')?.addEventListener('click', (e) => {
  const sb = e.target.closest('[data-subtab]');
  if (sb) { switchTab(sb.dataset.subtab); return; }
  const secBtn = e.target.closest('[data-sec]');
  if (secBtn) {
    const el = document.getElementById(secBtn.dataset.sec);
    if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' });
    const toc = $('#secToc');
    if (toc) toc.open = false;
    $$('[data-sec]', $('#wsBar')).forEach((b) => b.classList.toggle('active', b.dataset.sec === secBtn.dataset.sec));
  }
});
function setNavOpen(on) {
  document.body.classList.toggle('nav-open', on);
  $('#sideMask').hidden = !on;
  $('#navToggle').setAttribute('aria-expanded', String(on));
}
$$('#tabs [data-tab]').forEach((b) => {
  // 收起为图标栏时只剩图标：悬停提示与读屏用页面名称
  b.title = b.dataset.label;
  b.setAttribute('aria-label', b.dataset.label);
  b.addEventListener('click', () => {
    switchTab(b.dataset.tab);
    setNavOpen(false);
  });
});
$('#navToggle').addEventListener('click', () => setNavOpen(!document.body.classList.contains('nav-open')));
$('#sideMask').addEventListener('click', () => setNavOpen(false));
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    if (document.body.classList.contains('nav-open')) setNavOpen(false);
    $$('.tip-fold[open], .toc-menu[open]').forEach((d) => { d.open = false; });
  }
});
document.addEventListener('click', (e) => {
  if (!e.target.closest('.tip-fold')) $$('.tip-fold[open]').forEach((d) => { d.open = false; });
  if (!e.target.closest('.toc-menu')) $$('.toc-menu[open]').forEach((d) => { d.open = false; });
});
try { if (localStorage.getItem('netsa.nav') === 'mini') { document.body.classList.add('nav-mini'); $('#sideCollapse').title = '展开导航'; } } catch (_) { /* 隐私模式 */ }
matchMedia('(min-width: 1101px)').addEventListener('change', (e) => { if (e.matches) setNavOpen(false); });
$('#sideCollapse').addEventListener('click', () => {
  const mini = document.body.classList.toggle('nav-mini');
  try { localStorage.setItem('netsa.nav', mini ? 'mini' : ''); } catch (_) { /* 隐私模式 */ }
  $('#sideCollapse').title = mini ? '展开导航' : '收起导航';
  setTimeout(resizeCharts, 220);
});

// ---------------- 下钻 ----------------
// 态势总览中的 KPI、图表、排行与地图均可点击，跳转到攻击源或告警列表并带上筛选条件；
// 条件显示在列表上方的“下钻条件”栏中，可一键清除或返回态势总览。
const drillState = { attackers: null, alerts: null };
// drillTo 打开目标列表。params 为附加到接口的筛选参数，label 为条件说明，native 为列表自带的筛选控件取值。
function drillTo(tab, { params = {}, label = '', native = {}, clearNative = false } = {}) {
  exitMapFull(); // 从全屏地图下钻：先退出全屏，目标页面才能显示
  if (tab === 'attackers') {
    $('#atkSearch').value = native.q || '';
    $('#atkLevel').value = native.level || '';
    $('#atkSort').value = native.sort || 'score';
    atkOffset = 0;
    drillState.attackers = label ? { params, label, clearNative } : null;
  } else if (tab === 'alerts') {
    setAlertMode('live');
    fillAlertFilters();
    $('#alSearch').value = native.q || '';
    $('#alSev').value = native.severity || '';
    const cat = $('#alCat');
    if (native.category && ![...cat.options].some((o) => o.value === native.category)) cat.add(new Option(native.category, native.category)); // 不在常见分类中的攻击类型
    cat.value = native.category || '';
    $('#alResult').value = native.result || '';
    $('#alHandled').value = native.handled || '';
    syncAlHandled();
    $('#alKind').value = native.kind || '';
    alPg.page = 0;
    alSel.clear();
    drillState.alerts = label ? { params, label, clearNative } : null;
  }
  renderDrillBars();
  closeDrawer();
  switchTab(tab);
  window.scrollTo({ top: 0 });
}
function renderDrillBars() {
  for (const [tab, id] of [['attackers', '#atkDrill'], ['alerts', '#alDrill']]) {
    const d = drillState[tab];
    const bar = $(id);
    bar.hidden = !d;
    if (!d) continue;
    const hist = tab === 'alerts' && meta.archive ? '<button type="button" class="btn" data-drill="history" title="按相同条件在 PostgreSQL 归档中查询更早的告警">在归档库中查询</button>' : '';
    bar.innerHTML = `<span class="drill-ico">⤵</span><span>下钻条件：<b>${esc(d.label)}</b></span><span class="spacer"></span>${hist}`
      + `<button type="button" class="btn" data-drill="back">← 返回态势总览</button><button type="button" class="btn" data-drill="clear">✕ 清除条件</button>`;
  }
}
const drillParams = (tab) => (drillState[tab] ? drillState[tab].params : {});
['#atkDrill', '#alDrill'].forEach((id) => $(id).addEventListener('click', (e) => {
  const b = e.target.closest('[data-drill]');
  if (!b) return;
  const tab = id === '#atkDrill' ? 'attackers' : 'alerts';
  if (b.dataset.drill === 'back') { switchTab('overview'); return; }
  if (b.dataset.drill === 'history') { openHistoryFromDrill(); return; }
  const prev = drillState[tab];
  drillState[tab] = null;
  if (tab === 'alerts' && prev?.clearNative) {
    $('#alResult').value = '';
    $('#alHandled').value = '';
    syncAlHandled();
    alPg.page = 0;
    alSel.clear();
  }
  renderDrillBars();
  if (tab === 'attackers') { atkOffset = 0; loadAttackers().catch(console.error); } else loadAlerts().catch(console.error);
}));
// data-go="标签页:参数" 的元素（KPI 卡片、面板标题中的“全部 ›”链接）点击后跳转
document.addEventListener('click', (e) => {
  const k = e.target.closest('[data-go]');
  if (!k) return;
  const [tab, arg] = k.dataset.go.split(':');
  if (tab === 'attackers') drillTo('attackers', { native: { level: arg } });
  else if (tab === 'alerts' && arg === 'success') {
    const allCleared = lastOverview && (lastOverview.totals?.success || 0) === 0 && (lastOverview.success_dismissed || 0) > 0;
    drillTo('alerts', {
      native: { result: 'success', handled: allCleared ? '1' : '0' },
      label: allCleared ? '疑似攻击成功（已消减 / 已处置）' : '疑似攻击成功（待核查）',
      clearNative: true,
    });
  } else if (tab === 'alerts') drillTo('alerts', { native: { result: arg } });
  else switchTab(tab);
});
const fmtHM = (sec) => { const p = timeParts(new Date(sec * 1000)); return `${p.mo}-${p.d} ${p.h}:${p.mi}`; };

// IP 点击统一打开溯源详情
document.addEventListener('click', (e) => {
  const ch = e.target.closest('[data-chain-open]');
  if (ch) { openChain(ch.dataset.chainOpen); return; } // 资产攻击链路（失陷研判、IP 详情、事件中的资产）
  const el = e.target.closest('[data-ip]');
  if (el && el.dataset.ip) openIP(el.dataset.ip);
});

// ---------------- 态势总览 ----------------
let lastOverview = null;
let lastIPS = null;
let overviewRead;
function loadOverview() {
  if (!overviewRead) overviewRead = refreshOverview().finally(() => { overviewRead = null; });
  return overviewRead;
}
async function refreshOverview() {
  const [o, ips] = await Promise.all([api('/api/overview'), api('/api/ips/summary').catch(() => null)]);
  lastOverview = o;
  if (ips) lastIPS = ips;
  const lc = o.level_counts || {};
  const t = o.totals;
  const sc = o.sev_counts || {};
  // 两类“等级”含义不同：攻击事件按单次攻击的告警等级统计；攻击源按 IP 的综合威胁等级统计
  // （不低于其触发过的最高告警等级）。一个同时触发高危与严重告警的 IP 计为严重攻击源。
  // 6 张对称核心 KPI 卡片（合并冗余计数、强化视觉层级，彻底消除截断与孤岛卡片）
  const dis = o.success_dismissed || 0;
  const rawSucc = o.success_raw || (t.success + dis);
  const succSub = dis > 0 ? (t.success > 0 ? `已消减 ${numShort(dis)} · 累计 ${numShort(rawSucc)}` : `已全部消减 ${numShort(dis)} 次`) : '点击查看明细并核查处置';
  const succTag = t.success > 0 ? [`近 1h ${numShort(o.recent_success || 0)}`, 'risk'] : ['已清零', 'good'];
  const fDis = o.findings_dismissed || 0;
  const surfSub = fDis > 0 ? `待处置 ${numShort(o.findings)} · 已消减 ${numShort(fDis)}` : `风险发现 ${numShort(o.findings)} 项`;
  const highSrc = (lc.critical || 0) + (lc.high || 0);
  const ipsTitle = lastIPS ? (lastIPS.mode === 'ips' ? 'IPS 拦截' : lastIPS.mode === 'ids' ? 'IDS 监测' : '未启用') : 'IDS 监测';
  const ipsColor = lastIPS ? (lastIPS.block_leaking > 0 ? LV_COLOR.high : lastIPS.mode === 'ips' ? '#52c41a' : 'var(--hl)') : 'var(--hl)';
  const ipsTag = lastIPS
    ? (lastIPS.mode === 'ips' ? [`封禁 ${num(lastIPS.block_active)}`, lastIPS.block_leaking ? 'warn' : 'good'] : [`${num(lastIPS.ids_rules_total)} 规则`, ''])
    : ['监测中', ''];
  const ipsSub = lastIPS
    ? `虚拟补丁 ${num(lastIPS.shield_block)}/${num(lastIPS.shield_total)} · 代理 ${num(lastIPS.agents_online)}/${num(lastIPS.agents_total)}`
    : '点击配置联动封禁与虚拟补丁';

  const pctOf = (part, whole) => (whole > 0 ? Math.max(0, Math.min(100, (part * 100) / whole)) : 0);
  const atkSum = Math.max(1, (sc.critical || 0) + (sc.high || 0) + (sc.medium || 0) + (sc.low || 0));
  const sevBar = `<div class="kpi-bar" aria-hidden="true">${
    [['critical', sc.critical || 0], ['high', sc.high || 0], ['medium', sc.medium || 0], ['low', sc.low || 0]]
      .filter(([, n]) => n > 0)
      .map(([k, n]) => `<i style="width:${pctOf(n, atkSum).toFixed(1)}%;background:${LV_COLOR[k]}"></i>`).join('')
  }</div>`;
  const singleBar = (pct, col) => `<div class="kpi-bar" aria-hidden="true"><i style="width:${Math.max(pct > 0 ? 4 : 0, Math.min(100, pct)).toFixed(1)}%;background:${col}"></i></div>`;
  const srcBar = singleBar(pctOf(highSrc, Math.max(1, o.attackers)), '#ffc53d');
  const blkBar = singleBar(o.block_rate || 0, o.block_rate >= 80 ? '#52c41a' : o.block_rate >= 40 ? '#36cfc9' : LV_COLOR.medium);
  const succBar = t.success === 0
    ? singleBar(100, '#52c41a')
    : `<div class="kpi-bar" aria-hidden="true"><i style="width:${pctOf(t.success, Math.max(1, rawSucc)).toFixed(1)}%;background:${LV_COLOR.critical}"></i>${dis > 0 ? `<i style="width:${pctOf(dis, Math.max(1, rawSucc)).toFixed(1)}%;background:#52c41a"></i>` : ''}</div>`;
  const surfBar = singleBar(o.surface_score || 0, o.surface_score >= 60 ? LV_COLOR.critical : o.surface_score >= 30 ? LV_COLOR.high : o.surface_score > 0 ? LV_COLOR.medium : '#52c41a');
  const ipsPct = lastIPS ? (lastIPS.shield_total > 0 ? pctOf(lastIPS.shield_block, lastIPS.shield_total) : (lastIPS.mode === 'ips' ? 100 : 28)) : 28;
  const ipsBar = singleBar(ipsPct, ipsColor);

  const kpis = [
    ['攻击事件', numBig(t.attacks), `总事件 ${numShort(t.events)}`, '', `严重 ${numShort(sc.critical || 0)} · 高危 ${numShort(sc.high || 0)}`, LV_COLOR.high,
      `累计攻击 ${num(t.attacks)} 次（总事件 ${num(t.events)}：Web ${num(t.web)} · 防火墙 ${num(t.firewall)}）；严重 ${num(sc.critical || 0)} · 高危 ${num(sc.high || 0)} · 中危 ${num(sc.medium || 0)}`, 'alerts:', sevBar],
    ['攻击源 IP', num(o.attackers), `高危+ ${numShort(highSrc)}`, highSrc > 0 ? 'warn' : '', `活跃高危 ${numShort(o.active_high || 0)} · ${num(o.country_count)} 国家/地区`, '#ffc53d',
      `攻击源 ${num(o.attackers)} 个（独立来源 ${num(o.unique_ips)} 个）；高危以上 ${num(highSrc)} 个（严重 ${num(lc.critical || 0)} · 高危 ${num(lc.high || 0)}）；覆盖 ${num(o.country_count)} 个国家/地区、${num(o.city_count)} 个城市`, 'attackers:', srcBar],
    ['攻击拦截率', `${o.block_rate}%`, `已拦截 ${numShort(t.blocked)}`, o.block_rate >= 70 ? 'good' : '', `Web ${numShort(t.web)} · 防火墙 ${numShort(t.firewall)}`,
      o.block_rate >= 80 ? '#52c41a' : o.block_rate >= 40 ? 'var(--hl)' : LV_COLOR.medium, `已拦截 ${num(t.blocked)} 次，点击查看已拦截的告警`, 'alerts:blocked', blkBar],
    ['疑似成功攻击', num(t.success), succTag[0], succTag[1], succSub, t.success > 0 ? LV_COLOR.critical : '#52c41a',
      dis > 0 ? `待核查 ${num(t.success)} 次 · 已消减/处置 ${num(dis)} 次（累计检出 ${num(rawSucc)} 次）` : '需优先核查是否失陷，点击明细支持一键消减', 'alerts:success', succBar],
    ['攻击面风险', `${o.surface_score}`, o.compromised > 0 ? `失陷 ${num(o.compromised)}` : '风险指数', o.compromised > 0 || o.surface_score >= 60 ? 'risk' : o.surface_score >= 30 ? 'warn' : 'good', surfSub,
      o.surface_score >= 60 ? LV_COLOR.critical : o.surface_score >= 30 ? LV_COLOR.high : o.surface_score > 0 ? LV_COLOR.medium : '#52c41a',
      `攻击面风险指数 ${o.surface_score}；待处置风险发现 ${num(o.findings)} 项（已消减 ${num(fDis)} 项）；疑似失陷资产 ${num(o.compromised)} 个`, 'surface:', surfBar],
    ['IDS / IPS 防护', ipsTitle, ipsTag[0], ipsTag[1], ipsSub, ipsColor,
      lastIPS ? `模式 ${ipsTitle} · 生效封禁 ${num(lastIPS.block_active)} · 封禁拦截 ${num(lastIPS.block_hits)} 次 · 虚拟补丁拦截 ${num(lastIPS.shield_block)} / ${num(lastIPS.shield_total)}` : '点击进入 IDS / IPS 联动防护中心', 'protect:', ipsBar],
  ];
  $('#kpis').innerHTML = kpis.map(([l, v, tag, tagCls, s, c, tip, go, bar]) =>
    `<div class="kpi${go ? ' clickable' : ''}" style="--kc:${c}"${go ? ` data-go="${go}"` : ''} title="${esc(tip || s)}">`
    + `<div class="kpi-head"><span class="label">${esc(l)}</span>${tag ? `<span class="kpi-tag ${tagCls}">${esc(tag)}</span>` : ''}</div>`
    + `<div class="value" style="color:${c}">${v}</div>${bar || ''}<div class="sub">${esc(s)}</div></div>`).join('');
  const tb = $('#threatBadge');
  tb.innerHTML = `威胁等级 <b>${esc(LV[o.threat_level] === '信息' ? '安全' : LV[o.threat_level])}</b> · ${o.threat_index}`;
  const tc = LV_COLOR[o.threat_level] || '#52c41a';
  tb.style.color = tc;
  tb.style.borderColor = `color-mix(in srgb, ${tc} 38%, transparent)`;
  tb.style.background = `color-mix(in srgb, ${tc} 8%, transparent)`;
  $('#rangeText').textContent = zero(o.from) ? '' : `${fmtShort(o.from)} ~ ${fmtShort(o.to)}`;

  renderSituation();
  gauge('cGauge', o.threat_index, '近 60 分钟 · 点击查看告警');
  pie('cCategory', (o.categories || []).slice(0, 12), false, '点击查看该类型告警');
  const ph = o.phases || {};
  chart('cPhase').setOption({
    tooltip: { ...baseTooltip, trigger: 'axis', axisPointer: { type: 'shadow' }, formatter: (ps) => `${esc(ps[0].name)}：${num(ps[0].value)} 次${HINT}` },
    grid: { left: 8, right: 30, top: 6, bottom: 4, containLabel: true },
    xAxis: { type: 'value', axisLabel: { color: TEXT, fontSize: 10 }, splitLine: { lineStyle: { color: GRID_LINE } } },
    yAxis: { type: 'category', inverse: true, triggerEvent: true, data: PHASES.map((p) => PHASE[p]), axisLabel: { color: TEXT }, axisTick: { show: false }, axisLine: { lineStyle: { color: GRID_LINE } } },
    series: [{ type: 'bar', barMaxWidth: 14, label: { show: true, position: 'right', color: TEXT, fontSize: 10 },
      data: PHASES.map((p, i) => ({ value: ph[p] || 0, itemStyle: { color: ['#40a9ff', '#ffc53d', '#ff7a45', '#ff4d4f', '#f759ab', '#9254de'][i], borderRadius: [0, 3, 3, 0] } })) }],
  }, true);
  barChart('cCountry', (o.top_countries || []).slice(0, 10), ['#1d4fa8', '#3a8bff'], true, '点击查看该地区攻击源');
  barChart('cCity', (o.top_cities || []).slice(0, 10), ['#126e6a', '#36cfc9'], true, '点击查看该城市攻击源');
  pie('cNetType', o.top_net_types || [], false, '点击查看该类型攻击源');
  $('#topTargets').innerHTML = (o.top_targets || []).length
    ? `<colgroup><col><col style="width:72px"></colgroup><thead><tr><th>目标</th><th class="num">次数</th></tr></thead><tbody>${o.top_targets.map((k) => `<tr class="clickable" data-target="${esc(k.name)}" title="${esc(k.name)}&#10;点击查看攻击该目标的告警"><td class="mono">${esc(k.name)}</td><td class="num">${num(k.value)}</td></tr>`).join('')}</tbody>`
    : empty(2);
}
$('#topTargets').addEventListener('click', (e) => {
  const tr = e.target.closest('[data-target]');
  if (tr) drillTo('alerts', { params: { target: tr.dataset.target }, label: `被攻击目标 = ${tr.dataset.target}` });
});

// 总览图表的下钻：图表实例创建时绑定（实例重建后自动恢复）。条目名称即筛选值，与总览统计口径一致。
const onPick = (c, fn) => c.on('click', (x) => {
  // 系列条目与坐标轴标签（triggerEvent）都可点击
  const name = x.componentType === 'yAxis' || x.componentType === 'xAxis' ? x.value : x.name;
  if (name) fn(name, x);
});
chartSetup.cCategory = (c) => onPick(c, (name) => drillTo('alerts', { native: { category: name } }));
chartSetup.cPhase = (c) => onPick(c, (name) => {
  const ph = PHASES.find((p) => PHASE[p] === name);
  if (ph) drillTo('alerts', { params: { phase: ph }, label: `攻击链阶段 = ${name}` });
});
chartSetup.cCountry = (c) => onPick(c, (name) => drillTo('attackers', { params: { country: name }, label: `来源国家/地区 = ${name}` }));
chartSetup.cCity = (c) => onPick(c, (name) => drillTo('attackers', { params: { city: name }, label: `攻击来源城市 = ${name}` }));
chartSetup.cNetType = (c) => onPick(c, (name) => drillTo('attackers', { params: { net_type: name }, label: `攻击源网络类型 = ${name}` }));
// 威胁指数：点击仪表盘查看近 60 分钟（以最新日志时间为准）的告警
chartSetup.cGauge = (c) => c.getZr().on('click', () => {
  if (!lastOverview || zero(lastOverview.to)) return;
  const to = Math.floor(new Date(lastOverview.to).getTime() / 1000) + 1;
  drillTo('alerts', { params: { from: to - 3600, to }, label: `近 60 分钟（${fmtHM(to - 3600)} ~ ${fmtHM(to)}）` });
});

let trendMinutes = 360;
const pulseWindow = $('#pulseWindow');
function chooseTrend(minutes) {
  trendMinutes = minutes;
  pulseWindow.value = String(minutes);
  $$('#trendRange button').forEach((b) => {
    b.classList.toggle('active', +b.dataset.m === minutes);
    b.setAttribute('aria-pressed', String(+b.dataset.m === minutes));
  });
  loadTrend().catch(console.error);
}
$$('#trendRange button').forEach((b) => {
  const selected = +b.dataset.m === trendMinutes;
  b.setAttribute('aria-pressed', String(selected));
  pulseWindow.add(new Option(b.textContent, b.dataset.m, selected, selected));
  b.addEventListener('click', () => chooseTrend(+b.dataset.m));
});
pulseWindow.addEventListener('change', () => chooseTrend(+pulseWindow.value));
// ---------------- 态势研判 ----------------
// 总览顶部的研判条：近 1 小时攻击量环比、新增与活跃的高危攻击源、疑似成功攻击、失陷资产与安全评分，均可点击下钻。
async function loadSituationAssess() {
  lastAssess = await api('/api/assessment');
  renderSituation();
}
function renderSituation() {
  const o = lastOverview;
  if (!o) return;
  const a = lastAssess;
  const cur = o.recent.attacks, prev = o.prev.attacks;
  let delta = '';
  if (prev > 0) {
    const pct = Math.round(((cur - prev) * 100) / prev);
    delta = pct > 0 ? `<em class="up">↑ ${pct}%</em>` : pct < 0 ? `<em class="down">↓ ${-pct}%</em>` : '<em>持平</em>';
  } else if (cur > 0) delta = '<em class="up">新增</em>';
  const lvl = o.threat_level;
  const verdict = o.compromised > 0 ? `发现 ${o.compromised} 个疑似失陷资产，需立即处置`
    : o.recent_success > 0 ? `近 1 小时出现 ${o.recent_success} 次疑似成功攻击，请尽快核查`
      : lvl === 'critical' || lvl === 'high' ? '攻击活动频繁，请关注高危攻击源并及时封禁'
        : lvl === 'medium' ? '存在持续的攻击活动，整体可控' : '整体态势平稳';
  const accentColor = o.compromised ? LV_COLOR.critical : LV_COLOR[lvl] || '#52c41a';
  const sitEl = $('#situation');
  sitEl.style.setProperty('--sc', accentColor);
  const pill = (go, label, value, extra = '', cls = '') =>
    `<button type="button" class="sit-item ${cls}" data-sit="${go}"><span>${label}</span><b>${value}</b>${extra}</button>`;
  sitEl.innerHTML = `<button type="button" class="sit-verdict" data-sit="${o.compromised ? 'comp' : 'assess'}"><i class="sit-dot"></i><span>态势研判</span><b title="${esc(verdict)}">${esc(verdict)}</b></button>`
    + '<div class="sit-pills">'
    + (a ? pill('assess', '安全评分', `${a.score}<small>${esc(a.grade)} ${esc(a.grade_label)}</small>`, '', a.score < 60 ? 'risk' : a.score < 80 ? 'warn' : 'good') : '')
    + pill('comp', '疑似失陷', num(o.compromised), '', o.compromised ? 'risk' : 'good')
    + pill('trend', '近 1h 攻击', num(cur), delta)
    + pill('new', '新增攻击源', num(o.new_attackers))
    + pill('success', '近 1h 成功', num(o.recent_success), '', o.recent_success ? 'risk' : '')
    + '</div>';
}
$('#situation').addEventListener('click', (e) => {
  const b = e.target.closest('[data-sit]');
  if (!b || !lastOverview) return;
  const to = Math.floor(new Date(lastOverview.to).getTime() / 1000) + 1;
  const hour = `${fmtHM(to - 3600)} ~ ${fmtHM(to)}`;
  switch (b.dataset.sit) {
    case 'trend': drillTo('alerts', { params: { from: to - 3600, to }, label: `近 60 分钟（${hour}）` }); break;
    case 'new': drillTo('attackers', { native: { sort: 'last' } }); break;
    case 'high': drillTo('attackers', { native: { level: 'high', sort: 'last' } }); break;
    case 'success': drillTo('alerts', { params: { from: to - 3600, to }, native: { result: 'success', handled: '0' }, label: `近 60 分钟疑似成功的攻击（待核查，${hour}）` }); break;
    case 'comp': switchTab('assess'); requestAnimationFrame(() => $('#asCompPanel').scrollIntoView({ block: 'start' })); break;
    case 'protect': switchTab(canOperate() ? 'protect' : 'assess'); break;
    default: switchTab('assess');
  }
});

let trendData = [];
// 趋势图：点击任意时间点查看该时段的告警（按图表的时间粒度）
chartSetup.cTrend = (c) => c.getZr().on('click', (e) => {
  if (!trendData.length || !c.containPixel({ gridIndex: 0 }, [e.offsetX, e.offsetY])) return;
  const idx = Math.round(c.convertFromPixel({ xAxisIndex: 0 }, e.offsetX));
  const b = trendData[idx];
  if (!b) return;
  const step = trendData.length > 1 ? trendData[1].t - trendData[0].t : 60;
  drillTo('alerts', { params: { from: b.t, to: b.t + step }, label: `时间段 ${fmtHM(b.t)} ~ ${fmtHM(b.t + step)}（攻击 ${num(b.attacks)} 次）` });
});
// 时间轴接口按最新日志时间返回连续的等距桶。缺失、乱序或异常计数不能当作零攻击。
function validTimeline(rows) {
  if (!Array.isArray(rows) || rows.length > 360) return false;
  const step = rows.length > 1 ? rows[1]?.t - rows[0]?.t : 60;
  if (!Number.isSafeInteger(step) || step < 60 || step % 60) return false;
  const count = (n) => Number.isSafeInteger(n) && n >= 0;
  let total = 0;
  for (const [i, b] of rows.entries()) {
    if (!b || !count(b.t) || !Number.isFinite(new Date((b.t + step) * 1000).getTime())
      || (i && b.t !== rows[i - 1].t + step)) return false;
    if (!count(b.attacks) || !count(b.web) || !count(b.fw) || !Array.isArray(b.sev)
      || !count(b.sev[3]) || !count(b.sev[4]) || b.sev[3] + b.sev[4] > b.attacks) return false;
    total += b.attacks;
  }
  return count(total);
}

const pulseBars = $('#pulseBars');
const pulsePreview = $('#pulsePreview');
const pulsePeak = $('#pulsePeak');
function pulseStatus(message) {
  $('#riskPulse').hidden = false;
  $('#pulseStatus').hidden = !message;
  $('#pulseStatus').textContent = message;
  $('.pulse-legend').hidden = $('.pulse-plot').hidden = pulsePeak.hidden = !!message;
  if (message) {
    previewBin(null);
    pulseBars.replaceChildren();
    pulsePeak.disabled = true;
    $('#pulseTotal').textContent = $('#pulseHigh').textContent = '';
  }
}

function renderPulse(data) {
  pulseStatus('');
  const step = data.length > 1 ? data[1].t - data[0].t : 60;
  // 完整的 1 小时窗口显示 12 段，6 小时、24 小时、7 天显示 24 段。短样本保留原有分组。
  const count = Math.min(data.length, data.length <= 24 ? 8 : data.length <= 120 ? 12 : 24);
  const bins = Array.from({ length: count }, (_, k) => {
    const start = Math.floor(k * data.length / count);
    const end = Math.floor((k + 1) * data.length / count);
    const bin = { from: data[start].t, to: data[end - 1].t + step, total: 0, high: 0,
      x: (start + end) * 500 / data.length, width: end - start };
    for (let j = start; j < end; j++) {
      bin.total += data[j].attacks;
      bin.high += data[j].sev[3] + data[j].sev[4];
    }
    return bin;
  });
  const peak = bins.reduce((best, b) => b.total >= best.total ? b : best);
  const total = bins.reduce((n, b) => n + b.total, 0);
  const high = bins.reduce((n, b) => n + b.high, 0);
  $('#pulseTotal').textContent = numShort(total);
  $('#pulseHigh').textContent = '高危及以上 ' + numShort(high);
  $('.pulse-legend').title = `攻击 ${num(total)} 次 · 高危及以上 ${num(high)} 次`;
  $('#pulseFrom').textContent = fmtHM(bins[0].from);
  $('#pulseTo').textContent = fmtHM(bins[count - 1].to);
  const interval = data.length * step / (60 * count);
  $('#pulseStep').textContent = data.length % count ? `${count} 个时段`
    : interval % 60 ? `每 ${interval} 分钟` : `每 ${interval / 60} 小时`;

  // 两条线共用零基线和峰值刻度。按真实时段中心定位，首尾各延展至时段边缘。
  const y = (value) => 90 - value * 80 / (peak.total || 1);
  const line = (key) => `M0 ${y(bins[0][key])} ` + bins.map((b) => `L${b.x} ${y(b[key])}`).join(' ') + ' H1000';
  const attacks = line('total');
  $('#pulseLine').setAttribute('d', attacks);
  $('#pulseArea').setAttribute('d', attacks + ' V90 H0 Z');
  $('#pulseRiskLine').setAttribute('d', high ? line('high') : '');
  const bindBin = (button, b) => {
    const from = fmtHM(b.from), to = fmtHM(b.to);
    const range = from + ' – ' + (from.slice(0, 5) === to.slice(0, 5) ? to.slice(6) : to);
    const summary = `攻击 ${num(b.total)} 次 · 高危及以上 ${num(b.high)} 次`;
    const label = range + ' · ' + summary;
    button.setAttribute('aria-label', (b === peak && b.total ? '峰值时段 ' : '') + label + (b.total ? '，查看告警' : ''));
    button.setAttribute('aria-disabled', String(!b.total));
    button.dataset.from = b.from;
    button.dataset.to = b.to;
    button.dataset.summary = summary;
    button.dataset.range = range;
    return range;
  };
  // 原位更新，避免轮询重建按钮抢走键盘焦点。
  while (pulseBars.children.length > count) pulseBars.lastElementChild.remove();
  const focused = pulseBars.contains(document.activeElement) ? document.activeElement : null;
  bins.forEach((b, j) => {
    let bar = pulseBars.children[j];
    if (!bar) {
      bar = document.createElement('button');
      bar.type = 'button';
      pulseBars.appendChild(bar);
    }
    bindBin(bar, b);
    bar.tabIndex = (focused ? bar === focused : b === peak) ? 0 : -1;
    bar.classList.toggle('peak', b === peak && !!b.total);
    bar.style.flexGrow = b.width;
    bar.style.setProperty('--point', y(b.total) + '%');
    bar.dataset.x = b.x / 10 + '%';
  });
  const range = bindBin(pulsePeak, peak);
  pulsePeak.disabled = !peak.total;
  $('#pulsePeak span').textContent = peak.total ? `峰值 · ${numShort(peak.total)} 次` : '暂无攻击';
  $('#pulsePeak strong').textContent = peak.total ? range : '当前时段无告警';
  if (!pulsePreview.hidden) previewBin($('.is-current', pulseBars));
}

// 键盘与鼠标直接下钻。触屏先展示时段详情，可再点时段或点浮层进入告警。
function previewBin(button) {
  const prev = $('.is-current', pulseBars);
  if (prev !== button) prev?.classList.remove('is-current');
  pulsePreview.hidden = !button;
  if (!button) return;
  button.classList.add('is-current');
  pulsePreview.style.setProperty('--x', button.dataset.x);
  pulsePreview.disabled = button.getAttribute('aria-disabled') === 'true';
  $('#pulsePreview strong').textContent = button.dataset.range;
  $('#pulsePreview span').textContent = button.dataset.summary;
  $('#pulsePreview b').hidden = pulsePreview.disabled;
}
pulseBars.addEventListener('keydown', (e) => {
  const b = e.target;
  const next = { ArrowLeft: b.previousElementSibling, ArrowRight: b.nextElementSibling,
    Home: pulseBars.firstElementChild, End: pulseBars.lastElementChild }[e.key];
  if (e.key === 'Escape') previewBin(null);
  if (next) {
    e.preventDefault();
    next.focus();
  }
});
pulseBars.addEventListener('focusin', (e) => {
  $('button[tabindex="0"]', pulseBars)?.setAttribute('tabindex', '-1');
  e.target.tabIndex = 0;
  previewBin(e.target);
});
pulseBars.addEventListener('focusout', (e) => {
  if (e.relatedTarget !== pulsePreview) previewBin(null);
});
// 某些触屏浏览器点击按钮时会先移走焦点，保留提示直到 click 完成。
pulsePreview.addEventListener('mousedown', (e) => e.preventDefault());
pulseBars.addEventListener('pointerover', (e) => {
  if (e.pointerType === 'mouse' && e.target.matches('button')) previewBin(e.target);
});
$('.pulse-track').addEventListener('pointerleave', (e) => {
  if (e.pointerType === 'mouse') previewBin(pulseBars.contains(document.activeElement) ? document.activeElement : null);
});
let firstTouch = false;
document.addEventListener('pointerdown', (e) => {
  firstTouch = e.pointerType === 'touch' && pulseBars.contains(e.target) && !e.target.classList.contains('is-current');
  if (!pulsePreview.hidden && !e.target.closest('.pulse-track')) previewBin(null);
});
$('#riskPulse').addEventListener('click', (e) => {
  const b = pulsePreview.contains(e.target) ? $('.is-current', pulseBars) : e.target.closest('button[data-from]');
  if (!b) return;
  if (firstTouch && e.detail && pulseBars.contains(b)) {
    firstTouch = false;
    previewBin(b);
    return;
  }
  if (b.getAttribute('aria-disabled') === 'true' || b.disabled) return;
  previewBin(null);
  drillTo('alerts', { params: { from: +b.dataset.from, to: +b.dataset.to }, label: b.dataset.range + ' · ' + b.dataset.summary });
});

let trendRequest = null, trendSignature = '', renderedMinutes;
function loadTrend() {
  const minutes = trendMinutes;
  if (trendRequest?.minutes === minutes) return trendRequest.promise;
  const request = { minutes };
  trendRequest = request;
  if (renderedMinutes !== undefined && renderedMinutes !== minutes) {
    trendData = [];
    trendSignature = '';
    charts.cTrend?.clear();
    pulseStatus('正在切换时间范围…');
  }
  const display = (rows, error = '') => {
    if (request !== trendRequest || minutes !== trendMinutes) return;
    renderedMinutes = minutes;
    if (rows != null && !validTimeline(rows)) error = '时间序列异常，等待刷新';
    const data = error ? [] : rows || [];
    const sig = JSON.stringify([minutes, TEXT, GRID_LINE, error, data[0] && fmtHM(data[0].t), data]);
    if (sig === trendSignature && charts.cTrend && chartHealthy(charts.cTrend)) return;
    if (data.length) renderPulse(data);
    else pulseStatus(error || '暂无日志数据');
    drawTrend(data);
    trendSignature = sig;
  };
  request.promise = api('/api/timeline?minutes=' + minutes).then(display, () => display(null, '趋势加载失败，等待重试'))
    .finally(() => { if (request === trendRequest) trendRequest = null; });
  return request.promise;
}
function drawTrend(data) {
  trendData = data;
  const x = data.map((b) => {
    const d = new Date(b.t * 1000);
    const p = timeParts(d);
    return trendMinutes > 1440 ? `${p.mo}-${p.d} ${p.h}:${p.mi}` : `${p.h}:${p.mi}`;
  });
  const area = (c) => ({ color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [{ offset: 0, color: c + '66' }, { offset: 1, color: c + '00' }]) });
  chart('cTrend').setOption({
    tooltip: {
      ...baseTooltip, trigger: 'axis',
      formatter: (ps) => `${esc(ps[0].axisValue)}<br/>${ps.map((p) => `${p.marker}${esc(p.seriesName)}：${num(p.value)}`).join('<br/>')}${hintLine('点击查看该时段告警')}`,
    },
    // 图例单独占一行，坐标轴名称放在其下方，避免与右侧轴名“攻击”重叠
    legend: { top: 0, right: 0, textStyle: { color: TEXT, fontSize: 11 }, itemWidth: 12, itemHeight: 8, itemGap: 14 },
    grid: { left: 8, right: 24, top: 44, bottom: 4, containLabel: true },
    xAxis: { type: 'category', data: x, axisLabel: { color: TEXT, fontSize: 10 }, axisLine: { lineStyle: { color: GRID_LINE } } },
    yAxis: [
      { type: 'value', name: '流量', nameGap: 10, nameTextStyle: { color: TEXT, fontSize: 10 }, axisLabel: { color: TEXT, fontSize: 10 }, splitLine: { lineStyle: { color: GRID_LINE } } },
      { type: 'value', name: '攻击', nameGap: 10, nameTextStyle: { color: TEXT, fontSize: 10 }, axisLabel: { color: TEXT, fontSize: 10 }, splitLine: { show: false } },
    ],
    series: [
      { name: 'Web 请求', type: 'line', smooth: true, showSymbol: false, data: data.map((b) => b.web), lineStyle: { width: 1.5, color: '#3a8bff' }, itemStyle: { color: '#3a8bff' }, areaStyle: area('#3a8bff') },
      { name: '防火墙事件', type: 'line', smooth: true, showSymbol: false, data: data.map((b) => b.fw), lineStyle: { width: 1.5, color: '#36cfc9' }, itemStyle: { color: '#36cfc9' } },
      { name: '攻击事件', type: 'bar', yAxisIndex: 1, data: data.map((b) => b.attacks), itemStyle: { color: '#ff7a45' }, barMaxWidth: 6 },
      { name: '高危/严重', type: 'line', yAxisIndex: 1, smooth: true, showSymbol: false, data: data.map((b) => b.sev[3] + b.sev[4]), lineStyle: { width: 1.5, color: '#ff4d4f' }, itemStyle: { color: '#ff4d4f' } },
    ],
  });
}

// ---------------- 攻击来源地图 ----------------
// 视图：world（世界）/ china（中国）/ china + province（省级下钻，地市着色）。
// 刷新时只替换系列数据，保留用户的缩放与平移；切换视图或点击“重置”时恢复默认视角。
const COORD = {
  maxmind: '精确坐标（MaxMind）', 'ip-api': '精确坐标（在线库）', custom: '自定义网段坐标', private: '内网（资产所在地）',
  city: '城市中心（近似）', province: '省级中心（近似）', country: '国家中心（近似）',
};
const isExact = (s) => s === 'maxmind' || s === 'ip-api' || s === 'custom';
const mapCtl = { view: 'world', province: null, data: null, home: null, maps: {}, flashes: [], rendered: false };
try { mapCtl.view = localStorage.getItem('netsa.mapView') === 'china' ? 'china' : 'world'; } catch (_) { /* 隐私模式 */ }
// 飞线密度：key 重点（默认，攻击最多的若干地点，高危与严重优先）/ all 全部 / off 关闭。攻击源多时全部画出会密成一片
const LINE_MODES = { key: '重点', all: '全部', off: '关闭' };
const LINE_NEXT = { key: 'all', all: 'off', off: 'key' };
mapCtl.lines = 'key';
try { const v = localStorage.getItem('netsa.mapLines'); if (LINE_MODES[v]) mapCtl.lines = v; } catch (_) { /* 隐私模式 */ }
// 重点模式下画飞线的来源地点数与内部对外目标数（全屏时版面大，多画一些）
function lineBudget() {
  const k = mapIsFull() ? 1.5 : 1;
  return { in: Math.round((mapCtl.view === 'world' ? 150 : mapCtl.province ? 80 : 100) * k), out: Math.round(60 * k) };
}
function syncLineBtn() {
  const b = $('#mapLines');
  if (!b) return;
  const m = mapCtl.lines, n = lineBudget();
  b.dataset.mode = m;
  b.setAttribute('aria-label', `飞线：${LINE_MODES[m]}`);
  b.title = m === 'key' ? `飞线：重点（攻击最多的 ${n.in} 个来源地点，高危与严重优先）· 点击显示全部`
    : m === 'all' ? '飞线：全部 · 点击关闭飞线' : '飞线：关闭 · 点击只显示重点';
}
function cycleLines() {
  mapCtl.lines = LINE_NEXT[mapCtl.lines];
  try { localStorage.setItem('netsa.mapLines', mapCtl.lines); } catch (_) { /* 隐私模式 */ }
  syncLineBtn();
  renderMap(false);
}

function registerMap(name, url) {
  if (!mapCtl.maps[name]) {
    mapCtl.maps[name] = fetch(url)
      .then((r) => { if (!r.ok) throw new Error(`加载地图 ${url} 失败`); return r.json(); })
      .then((geo) => echarts.registerMap(name, geo))
      .catch((e) => { delete mapCtl.maps[name]; throw e; });
  }
  return mapCtl.maps[name];
}
const mapName = () => (mapCtl.view === 'world' ? 'world' : mapCtl.province ? 'prov:' + mapCtl.province : 'china');
const inChina = (lon, lat) => lon > 73 && lon < 136 && lat > 3 && lat < 54;
const placeShort = (p) => p.label || p.city || p.province || p.country || '未知';
// 内网攻击源（命中自定义网段）用菱形标注，与外部来源区分
const pointSymbol = (p) => (p.internal ? 'diamond' : isExact(p.coord_source) ? 'circle' : 'emptyCircle');

function inView(list) {
  if (mapCtl.view === 'world') return list;
  if (!mapCtl.province) return list.filter((p) => p.world_name === 'China');
  return list.filter((p) => p.province_map === mapCtl.province);
}
const visiblePoints = () => inView((mapCtl.data && mapCtl.data.points) || []);
// 内部对外：内网主机攻击、异常连接（木马回连、周期性外连、数据外传、对外扫描）的外部目标
const visibleOutbound = () => inView((mapCtl.data && mapCtl.data.outbound) || []);
const OUT_COLOR = '#c77dff';

function regionData() {
  const d = mapCtl.data || {};
  if (mapCtl.view === 'world') return (d.countries || []).map((r) => ({ name: r.map_name, label: r.name, value: r.attacks, attackers: r.attackers }));
  if (!mapCtl.province) return (d.provinces || []).map((r) => ({ name: r.map_name, label: r.name, value: r.attacks, attackers: r.attackers }));
  const agg = {};
  for (const p of visiblePoints()) {
    if (!p.city_map) continue;
    const r = (agg[p.city_map] = agg[p.city_map] || { name: p.city_map, label: p.city_map, value: 0, attackers: 0 });
    r.value += p.attacks;
    r.attackers += p.attackers;
  }
  return Object.values(agg);
}

async function loadMap() {
  const m = await api('/api/map');
  mapCtl.data = m.data;
  mapCtl.home = m.home;
  await renderMap(!mapCtl.rendered);
}

function outTip(o) {
  const top = (o.items || [])[0];
  return `<b>内部对外 → ${esc(o.name || placeShort(o))}</b><br/>外部地址 ${o.targets} 个 · 内网主机 ${o.hosts} 台 · ${num(o.hits)} 次`
    + `<br/>最高等级 <span style="color:${LV_COLOR[o.level]}">${LV[o.level]}</span>`
    + (top ? `<br/>${esc(top.name || top.category)}：${esc(top.hosts.join('、'))} → ${esc(top.ip)}` : '')
    + '<br/><span style="color:var(--muted)">点击查看外部地址与内网主机</span>';
}

function pointTip(p) {
  return `<b>${esc(p.name || placeShort(p))}</b><br/>攻击源 ${p.attackers} 个 · 攻击 ${num(p.attacks)} 次<br/>最高等级 <span style="color:${LV_COLOR[p.level]}">${LV[p.level]}</span>`
    + (p.internal ? '<br/><span style="color:var(--warn-text)">内网攻击源 · 自定义网段</span>' : '')
    + `<br/><span style="color:var(--muted)">${esc(COORD[p.coord_source] || '')} · 点击查看攻击源</span>`;
}

// 带涟漪动画的攻击来源数量（涟漪只是突出重点，其余来源用静态点）。飞线不限数量：服务端返回的每个来源地点
// （最多 800 个）都有指向受保护资产的动画飞线，线宽随攻击次数变化，尽量贴合真实的攻击分布。
const MAP_ANIMATED = 60;
async function renderMap(reset) {
  // 地图所在标签页隐藏时不渲染（容器尺寸为 0），切回态势总览时由 loadMap 补上
  if (!isVisible($('#cMap'))) {
    mapCtl.deferredReset = mapCtl.deferredReset || reset;
    return;
  }
  // 实例刚创建或已损坏需重建时，按首次渲染处理（设置初始视角）
  reset = reset || mapCtl.deferredReset || !charts.cMap || !chartHealthy(charts.cMap);
  mapCtl.deferredReset = false;
  const name = mapName();
  try {
    if (name === 'world') await registerMap('world', '/vendor/world.json');
    else if (name === 'china') await registerMap('china', '/vendor/china/china.json');
    else await registerMap(name, `/vendor/china/${encodeURIComponent(meta.china_maps[mapCtl.province])}.json`);
  } catch (e) {
    $('#mapNote').textContent = e.message;
    return;
  }
  // 加载地图数据期间用户可能已切换到其他标签页
  if (!isVisible($('#cMap'))) {
    mapCtl.deferredReset = mapCtl.deferredReset || reset;
    return;
  }
  const home = mapCtl.home || { lat: 0, lon: 0, name: '' };
  const homeXY = [home.lon, home.lat];
  const homeVisible = mapCtl.view === 'world' || inChina(home.lon, home.lat);
  // 服务端返回的全部来源地点（最多 800 个）与内部对外的目标（最多 300 个）都上图、都有飞线
  const pts = [...visiblePoints()].sort((a, b) => b.attacks - a.attacks);
  const outs = visibleOutbound(); // 服务端已按等级、次数排序
  mapCtl.flashes = mapCtl.flashes.filter((f) => Date.now() - f.t < 6000).slice(-30);
  const regions = regionData();
  const maxV = Math.max(1, ...regions.map((r) => r.value));
  const maxA = Math.max(1, ...pts.map((p) => p.attacks));
  const maxO = Math.max(1, ...outs.map((o) => o.hits));
  // 线宽与透明度随攻击次数变化：攻击集中的来源一眼可见，零星的来源也有线但不喧宾夺主
  const weight = (v, m) => Math.sqrt(v / m);
  const inLine = (p) => {
    const w = weight(p.attacks, maxA);
    return { coords: [[p.lon, p.lat], homeXY], lineStyle: { color: LV_COLOR[p.level], width: 0.6 + 1.8 * w, opacity: 0.25 + 0.4 * w } };
  };
  const outLine = (o) => {
    const w = weight(o.hits, maxO);
    return { coords: [homeXY, [o.lon, o.lat]], lineStyle: { width: 1.2 + 1.6 * w, opacity: 0.55 + 0.35 * w } };
  };
  const stagger = (i) => (i * 137) % 4000; // 错开各条飞线的出发时间，避免同时脉动
  // 飞线密度：所有地点都上图（点），飞线按模式选取。重点模式先取高危、严重的地点，再按攻击次数补足
  let linePts = pts, lineOuts = outs;
  if (mapCtl.lines === 'off') {
    linePts = lineOuts = [];
  } else if (mapCtl.lines === 'key') {
    const n = lineBudget();
    const hot = (p) => p.level === 'critical' || p.level === 'high';
    linePts = [...pts.filter(hot), ...pts.filter((p) => !hot(p))].slice(0, n.in);
    lineOuts = outs.slice(0, n.out);
  }
  const mp = chartPalette();
  const size = (a) => 7 + 15 * Math.sqrt(a / maxA);
  const labelN = (mapCtl.view === 'world' ? 7 : 22) * (mapIsFull() ? 2 : 1); // 避免密集区标签重叠，全屏时适当放宽
  const pointItem = (p, i) => ({
    name: placeShort(p), value: [p.lon, p.lat, p.attacks], p,
    symbol: pointSymbol(p), symbolSize: size(p.attacks),
    itemStyle: { color: LV_COLOR[p.level] },
    label: {
      show: i < labelN, formatter: placeShort(p) + (p.attackers > 1 ? ` ×${p.attackers}` : ''),
      position: 'right', distance: 6, color: mp.ptLabel, fontSize: 11, textBorderColor: mp.ptBorder, textBorderWidth: 2,
    },
  });
  const geo = {
    map: name, roam: true, scaleLimit: { min: 0.8, max: 40 },
    label: { show: mapCtl.view !== 'world', color: mp.mapLabel, fontSize: 10 },
    itemStyle: { areaColor: mp.mapArea, borderColor: mp.mapBorder, borderWidth: 0.7 },
    emphasis: { label: { show: true, color: mp.ptLabel }, itemStyle: { areaColor: mp.mapHover } },
    select: { disabled: true },
  };
  if (reset && mapCtl.view === 'world') Object.assign(geo, { center: [30, 22], zoom: 1.2 });
  if (mapCtl.geoView) { // 从其他页面回来时恢复之前的缩放和位置
    Object.assign(geo, mapCtl.geoView);
    mapCtl.geoView = null;
  }
  const option = {
    tooltip: { ...baseTooltip, trigger: 'item' },
    visualMap: {
      type: 'continuous', seriesIndex: 0, min: 0, max: maxV, show: regions.length > 0, right: 10, bottom: 10,
      itemWidth: 10, itemHeight: 90, text: ['攻击多', '少'], textStyle: { color: TEXT, fontSize: 10 }, calculable: false,
      inRange: { color: mp.inRange },
    },
    geo,
    series: [
      {
        type: 'map', geoIndex: 0, data: regions,
        tooltip: {
          formatter: (x) => (x.data
            ? `<b>${esc(x.data.label || x.name)}</b><br/>攻击源 ${x.data.attackers} 个 · 攻击 ${num(x.data.value)} 次`
              + hintLine(mapCtl.view === 'world' ? (x.name === 'China' ? '点击切换到中国地图' : '点击查看该国家/地区的攻击源')
                : !mapCtl.province ? (meta.china_maps?.[x.name] ? '点击查看地市分布' : '点击查看该省攻击源') : '点击查看该地市的攻击源')
            : esc(x.name)),
        },
      },
      { // 外部对内：每个来源地点飞向受保护资产
        type: 'lines', coordinateSystem: 'geo', zlevel: 1, silent: true,
        effect: { show: true, period: 4, delay: stagger, trailLength: 0.3, symbol: 'arrow', symbolSize: 5 },
        lineStyle: { curveness: 0.25 },
        data: homeVisible ? linePts.map(inLine) : [],
      },
      { // 内部对外：受保护资产飞向内网主机攻击、异常连接的外部目标（虚线、反向弯曲，与外部对内区分）
        type: 'lines', coordinateSystem: 'geo', zlevel: 1, silent: true,
        effect: { show: true, period: 3.5, delay: stagger, trailLength: 0.3, symbol: 'arrow', symbolSize: 5, color: OUT_COLOR },
        lineStyle: { curveness: -0.3, type: 'dashed', color: OUT_COLOR },
        data: homeVisible ? lineOuts.map(outLine) : [],
      },
      {
        type: 'scatter', coordinateSystem: 'geo', zlevel: 2, symbol: 'triangle',
        data: outs.map((o) => ({
          name: placeShort(o), value: [o.lon, o.lat, o.hits], o, symbolSize: 8 + 8 * Math.sqrt(o.hits / maxO),
          itemStyle: { color: OUT_COLOR, borderColor: LV_COLOR[o.level], borderWidth: 1.5 },
        })),
        tooltip: { formatter: (x) => outTip(x.data.o) },
      },
      {
        type: 'effectScatter', coordinateSystem: 'geo', zlevel: 2, rippleEffect: { scale: 3, brushType: 'stroke' },
        labelLayout: { hideOverlap: true },
        data: pts.slice(0, MAP_ANIMATED).map(pointItem),
        tooltip: { formatter: (x) => pointTip(x.data.p) },
      },
      {
        type: 'scatter', coordinateSystem: 'geo', zlevel: 2,
        labelLayout: { hideOverlap: true },
        data: pts.slice(MAP_ANIMATED).map((p, i) => pointItem(p, i + MAP_ANIMATED)),
        tooltip: { formatter: (x) => pointTip(x.data.p) },
      },
      {
        type: 'effectScatter', coordinateSystem: 'geo', zlevel: 3, silent: true, rippleEffect: { scale: 6, brushType: 'fill' },
        data: mapCtl.flashes.map((f) => ({ value: [f.lon, f.lat], symbolSize: 8, itemStyle: { color: LV_COLOR[f.severity] } })),
      },
      {
        type: 'scatter', coordinateSystem: 'geo', zlevel: 4, symbol: 'pin', symbolSize: 28, itemStyle: { color: '#36cfc9' },
        labelLayout: { hideOverlap: true },
        label: {
          show: true, formatter: home.name, position: 'top', distance: 10, fontSize: 11, fontWeight: 600,
          color: isLightTheme() ? '#0f766e' : '#8fe9ff',
          backgroundColor: isLightTheme() ? 'rgba(255,255,255,.88)' : 'rgba(7,14,30,.78)',
          borderColor: isLightTheme() ? 'rgba(13,148,136,.35)' : 'rgba(54,207,201,.38)',
          borderWidth: 1, borderRadius: 4, padding: [2, 6],
        },
        data: homeVisible ? [{ name: home.name, value: homeXY }] : [],
        tooltip: { formatter: () => `受保护资产：${esc(home.name)}` },
      },
    ],
  };
  // 切换视图时先清空画布：飞线拖尾使用独立图层，不清空会残留上一个视图的轨迹
  if (reset) chart('cMap').clear();
  chart('cMap').setOption(option, reset ? { notMerge: true } : { replaceMerge: ['series'] });
  mapCtl.rendered = true;
  updateMapChrome(pts, regions, outs);
}

function updateMapChrome(pts, regions, outs = []) {
  const d = mapCtl.data || {};
  const exact = pts.filter((p) => isExact(p.coord_source)).length;
  const attackers = pts.reduce((s, p) => s + p.attackers, 0);
  let stats;
  if (mapCtl.view === 'world') stats = `来源国家/地区<b>${(d.countries || []).length}</b> 地点<b>${pts.length}</b> 攻击源<b>${attackers}</b>`;
  else if (!mapCtl.province) stats = `国内来源省份<b>${(d.provinces || []).length}</b> 城市<b>${pts.length}</b> 攻击源<b>${attackers}</b>`;
  else stats = `${esc(mapCtl.province)} 来源地市<b>${regions.length}</b> 攻击源<b>${attackers}</b>`;
  if (outs.length) {
    const targets = outs.reduce((s, o) => s + o.targets, 0);
    stats += ` <span style="color:${OUT_COLOR}">内部对外</span><b>${targets}</b>`;
  }
  if (pts.length) stats += `<br/>精确坐标占比<b>${Math.round((exact * 100) / pts.length)}%</b>`;
  $('#mapStats').innerHTML = stats;
  // 说明只留结论，原因与改进办法放在悬停提示里（图例“内部对外”另有悬停说明）
  const notes = [], tips = [];
  if (d.no_coord > 0) {
    notes.push(`${d.no_coord} 个攻击源无法定位`);
    tips.push('无法定位：未配置自定义网段的内网地址，或定位库中没有记录');
  }
  if (d.out_no_coord > 0) notes.push(`${d.out_no_coord} 个外连目标无法定位`);
  if (pts.some((p) => p.internal)) {
    notes.push('菱形为内网攻击源');
    tips.push('菱形：命中自定义网段（geo.custom）的内网攻击源');
  }
  if (pts.length && exact < pts.length) {
    notes.push('空心点为近似位置');
    tips.push('空心点：按城市 / 省份 / 国家中心换算的近似位置，配置 MaxMind 或开启在线溯源可获得精确坐标');
  }
  const note = $('#mapNote');
  note.textContent = notes.join(' · ');
  note.title = tips.join('\n');
  $('#mapCrumb').innerHTML = mapCtl.view === 'china' && mapCtl.province
    ? `<button type="button" id="crumbBack">中国</button> › <b>${esc(mapCtl.province)}</b> <button type="button" id="crumbList" title="列出该省全部攻击源">攻击源列表 ›</button>`
    : mapCtl.view === 'china' ? '<button type="button" id="crumbList" title="列出国内全部攻击源">国内攻击源列表 ›</button>' : '';
  const back = $('#crumbBack');
  if (back) back.onclick = () => { mapCtl.province = null; hidePop(); renderMap(true); };
  const list = $('#crumbList');
  if (list) {
    list.onclick = () => (mapCtl.province
      ? drillTo('attackers', { params: { province: mapCtl.province }, label: `来源省份 = ${mapCtl.province}` })
      : drillTo('attackers', { params: { world: 'China' }, label: '来源国家/地区 = 中国' }));
  }
  $$('#mapView button').forEach((b) => b.classList.toggle('active', b.dataset.v === mapCtl.view));
}

function hidePop() { $('#mapPop').hidden = true; }
function showPop(p) {
  const pop = $('#mapPop');
  const ips = p.ips || [];
  pop.innerHTML = `<div class="pt">${badge(p.level)} ${esc(p.name || placeShort(p))}<span class="x" id="popClose">✕</span></div>
    <div class="meta">${esc(COORD[p.coord_source] || '')} · ${(+p.lat).toFixed(3)}, ${(+p.lon).toFixed(3)}<br/>攻击源 ${p.attackers} 个 · 攻击 ${num(p.attacks)} 次</div>
    <table>${ips.map((x) => `<tr class="clickable" data-ip="${esc(x.ip)}"><td class="ip">${esc(x.ip)}</td><td>${badge(x.level)}</td><td>${Math.round(x.score)}</td><td class="muted">${esc(x.isp || '')}</td></tr>`).join('')}</table>
    <div class="pop-foot">${p.attackers > ips.length ? `<span class="muted">仅显示威胁评分最高的 ${ips.length} 个</span>` : '<span></span>'}<button type="button" class="more" id="popAll">查看该地全部攻击源 ›</button></div>`;
  pop.hidden = false;
  $('#popClose').onclick = hidePop;
  $('#popAll').onclick = () => { hidePop(); drillTo('attackers', { params: { place: p.key }, label: `攻击来源地点 = ${p.name || placeShort(p)}` }); };
}

// 内部对外的目标：列出外部地址、攻击类型与发起的内网主机；点主机看其画像，点“告警”看与该外部地址相关的告警
function showOutPop(o) {
  const pop = $('#mapPop');
  const items = o.items || [];
  pop.innerHTML = `<div class="pt">${badge(o.level)} <span style="color:${OUT_COLOR}">内部对外</span> → ${esc(o.name || placeShort(o))}<span class="x" id="popClose">✕</span></div>
    <div class="meta">外部地址 ${o.targets} 个 · 内网主机 ${o.hosts} 台 · ${num(o.hits)} 次</div>
    <table>${items.map((x) => `<tr><td class="ip">${esc(x.ip)}</td><td>${badge(x.level)}</td><td>${esc(x.name || x.category)}</td>
      <td>${x.hosts.map((h) => `<a class="clickable" data-ip="${esc(h)}">${esc(h)}</a>`).join(' ')}</td>
      <td><a class="clickable" data-out="${esc(x.ip)}">告警 ›</a></td></tr>`).join('')}</table>
    <div class="pop-foot">${o.targets > items.length ? `<span class="muted">仅显示等级最高的 ${items.length} 个</span>` : '<span></span>'}<span></span></div>`;
  pop.hidden = false;
  $('#popClose').onclick = hidePop;
  $$('[data-out]', pop).forEach((a) => {
    a.onclick = () => { hidePop(); drillTo('alerts', { native: { q: a.dataset.out } }); };
  });
}

function switchMapView(v) {
  mapCtl.view = v;
  mapCtl.province = null;
  try { localStorage.setItem('netsa.mapView', v); } catch (_) { /* 隐私模式 */ }
  hidePop();
  renderMap(true);
}

// 地图点击事件随实例创建绑定，实例重建后自动恢复
chartSetup.cMap = (c) => c.on('click', (x) => {
  if (x.data && x.data.p) { showPop(x.data.p); return; }
  if (x.data && x.data.o) { showOutPop(x.data.o); return; }
  if (x.seriesType !== 'map' || !x.data) return; // 没有攻击来源的区域不下钻
  const label = x.data.label || x.name;
  if (mapCtl.view === 'world') {
    if (x.name === 'China') switchMapView('china');
    else drillTo('attackers', { params: { world: x.name }, label: `来源国家/地区 = ${label}` });
    return;
  }
  if (!mapCtl.province) {
    if (meta.china_maps && meta.china_maps[x.name]) {
      mapCtl.province = x.name;
      hidePop();
      renderMap(true);
    } else drillTo('attackers', { params: { province: x.name }, label: `来源省份 = ${label}` });
    return;
  }
  drillTo('attackers', { params: { province: mapCtl.province, city_map: x.name }, label: `来源地市 = ${mapCtl.province} ${label}` });
});
// 地图全屏：优先使用浏览器全屏（整块地图面板，含视图切换、统计、图例与说明），浏览器不支持或拒绝时铺满窗口。
// 全屏时保留缩放与平移，标注的地点数加倍；跳转到其他页面（攻击源详情、下钻列表）前先退出全屏。
const mapPanel = () => $('.map-panel');
const mapIsFull = () => !!mapPanel() && (document.fullscreenElement === mapPanel() || mapPanel().classList.contains('map-max'));
function syncMapFull() {
  const b = $('#mapFull');
  if (!b) return;
  const on = mapIsFull();
  // 图标按钮：aria-pressed 切换“展开 / 收起”两个图标（见样式 .map-icon），提示文字随状态变化
  b.title = on ? '退出全屏（Esc）' : '全屏查看（Esc 退出）';
  b.setAttribute('aria-label', on ? '退出全屏' : '全屏查看');
  b.setAttribute('aria-pressed', String(on));
  syncLineBtn(); // 全屏时重点模式的飞线数量不同，提示随之更新
  // 进入 / 退出全屏的过渡结束前尺寸还在变化：过渡后各调整一次（图表高度只由布局决定，见样式 .map-wrap）
  const fit = () => { if (charts.cMap && !charts.cMap.isDisposed()) charts.cMap.resize(); };
  setTimeout(() => {
    fit();
    renderMap(false); // 按新的尺寸调整标注与飞线数量，保留当前视角
  }, 150);
  setTimeout(fit, 450);
}
function toggleMapFull() {
  if (mapIsFull()) { exitMapFull(); return; }
  const p = mapPanel();
  hidePop();
  let done = false;
  const fallback = () => {
    if (done || document.fullscreenElement === p) return;
    done = true;
    p.classList.add('map-max');
    document.body.classList.add('map-max-open');
    syncMapFull();
  };
  if (!p.requestFullscreen || !document.fullscreenEnabled) { fallback(); return; }
  p.requestFullscreen().then(() => { done = true; }, fallback);
  // 嵌入式浏览器（桌面客户端的内置浏览器、iframe 等）可能既不进入全屏也不报错：短时间内没有进入全屏就铺满窗口
  setTimeout(fallback, 600);
}
function exitMapFull() {
  const p = mapPanel();
  if (!p) return;
  if (p.classList.contains('map-max')) {
    p.classList.remove('map-max');
    document.body.classList.remove('map-max-open');
    syncMapFull();
  }
  if (document.fullscreenElement === p) document.exitFullscreen().catch(() => {});
}
document.addEventListener('fullscreenchange', () => {
  const p = mapPanel();
  if (p && document.fullscreenElement === p && p.classList.contains('map-max')) { // 浏览器全屏晚于退化方式生效：以浏览器全屏为准
    p.classList.remove('map-max');
    document.body.classList.remove('map-max-open');
  }
  syncMapFull();
});
document.addEventListener('keydown', (e) => {
  // 铺满窗口的退化方式没有浏览器的 Esc 处理；全局搜索打开时 Esc 先关闭搜索框
  if (e.key === 'Escape' && mapPanel()?.classList.contains('map-max') && $('#gsModal')?.hidden !== false) exitMapFull();
});

function initMapEvents() {
  $$('#mapView button').forEach((b) => b.addEventListener('click', () => switchMapView(b.dataset.v)));
  $('#mapReset').addEventListener('click', () => { hidePop(); renderMap(true); });
  $('#mapFull').addEventListener('click', toggleMapFull);
  $('#mapLines').addEventListener('click', cycleLines);
  syncLineBtn();
}

async function loadTopAttackers() {
  const r = await api('/api/attackers?limit=10');
  $('#topAttackers').innerHTML = r.items.length
    ? `<colgroup><col style="width:36%"><col><col style="width:112px"></colgroup><thead><tr><th>IP</th><th>归属地</th><th class="num">评分</th></tr></thead><tbody>${r.items.map((a) => {
      const loc = [a.country, a.province, a.city].filter(Boolean).filter((v, i, x) => x.indexOf(v) === i).join(' ');
      return `<tr class="clickable" data-ip="${esc(a.ip)}"><td class="ip" title="${esc(a.ip)}">${esc(a.ip)}</td><td title="${esc(loc)}">${esc(loc)}</td><td class="num">${scoreBar(a.score, a.level)}</td></tr>`;
    }).join('')}</tbody>`
    : empty(3);
}

// 实时告警
let feedSeen = 0;
// 连续出现的同名低危告警（互联网背景的端口扫描等）合并为一条，显示次数与来源数，避免把中高危告警挤出视野
const feedGroups = new WeakMap(); // li → { n, ips }
const feedKey = (a) => (a.severity === 'low' ? `low|${a.name}` : '');
function feedItem(a, g) {
  const n = g ? g.n : 1, srcs = g ? g.ips.size : 1;
  return `<li data-sev="${esc(a.severity || 'info')}" ${a.src_ip ? `data-ip="${esc(a.src_ip)}"` : ''} data-key="${esc(feedKey(a))}" title="${esc(a.name)}：${esc(a.target)}"><span class="lv">${badge(a.severity)}</span>`
    + `<span class="title">${esc(a.name)}${n > 1 ? `<em class="cnt">×${num(n)}</em>` : ''}</span><span class="time">${esc(fmtShort(a.time).slice(6))}</span>`
    + `<div class="row2"><span class="ip">${esc(a.src_ip)}</span> ${esc(a.location || '')} → ${esc(a.target)}${srcs > 1 ? `<span class="srcs"> · ${num(srcs)} 个来源</span>` : ''}</div></li>`;
}
async function loadFeed() {
  const list = await api('/api/alerts?limit=60&severity=low');
  // 接口按时间倒序：相邻的同名低危告警合并到最新的一条上
  const rows = [];
  for (const a of list) {
    const last = rows[rows.length - 1], k = feedKey(a);
    if (k && last && last.k === k) {
      last.g.n++;
      last.g.ips.add(a.src_ip);
    } else rows.push({ a, k, g: { n: 1, ips: new Set([a.src_ip]) } });
  }
  const ul = $('#feed');
  ul.innerHTML = rows.slice(0, 40).map((r) => feedItem(r.a, r.g)).join('') || '<li class="empty">暂无告警</li>';
  [...ul.children].forEach((li, i) => rows[i] && feedGroups.set(li, rows[i].g));
}
// 用户向下翻看告警时，新告警插入顶部不应把正在阅读的内容挤走：保持滚动位置并提示新告警数量。
let feedUnseen = 0;
function pushFeed(a) {
  if (a.severity === 'info') return;
  const ul = $('#feed');
  if (ul.firstElementChild?.classList.contains('empty')) ul.innerHTML = '';
  const reading = ul.scrollTop > 4;
  const top = ul.firstElementChild, k = feedKey(a);
  const merged = !!(k && top && top.dataset.key === k && feedGroups.has(top));
  if (merged) {
    // 与最上面一条同名的低危告警：合并计数，不新增一行
    const g = feedGroups.get(top);
    g.n++;
    g.ips.add(a.src_ip);
    top.outerHTML = feedItem(a, g);
    feedGroups.set(ul.firstElementChild, g);
  } else {
    ul.insertAdjacentHTML('afterbegin', feedItem(a, k ? { n: 1, ips: new Set([a.src_ip]) } : null));
    if (k) feedGroups.set(ul.firstElementChild, { n: 1, ips: new Set([a.src_ip]) });
  }
  if (reading && !merged) {
    ul.scrollTop += ul.firstElementChild.offsetHeight;
    feedUnseen++;
    const pill = $('#feedNew');
    pill.textContent = `↑ ${feedUnseen} 条新告警`;
    pill.hidden = false;
  }
  while (ul.children.length > 80) ul.lastElementChild.remove();
  feedSeen++;
  $('#feedCount').textContent = `本次会话推送 ${feedSeen} 条`;
  if (a.lat || a.lon) {
    mapCtl.flashes.push({ lat: a.lat, lon: a.lon, severity: a.severity, t: Date.now() });
    if (mapCtl.flashes.length > 60) mapCtl.flashes.shift(); // 没有渲染时也不能无限累积
    if (currentTab === 'overview') throttledMap();
  }
}
let mapTimer = null;
function throttledMap() {
  if (mapTimer || !mapCtl.rendered) return;
  mapTimer = setTimeout(() => {
    mapTimer = null;
    renderMap(false).catch(console.error);
  }, 800);
}

function resetFeedUnseen() {
  feedUnseen = 0;
  $('#feedNew').hidden = true;
}
$('#feedNew').addEventListener('click', () => { $('#feed').scrollTo({ top: 0, behavior: 'smooth' }); resetFeedUnseen(); });
$('#feed').addEventListener('scroll', () => { if ($('#feed').scrollTop <= 4) resetFeedUnseen(); }, { passive: true });

// 实时告警流只在态势总览页可见时保持。浏览器对同一站点的 HTTP/1.1 连接数上限是 6：每个标签页都占一条长连接的话，
// 开到第 6 个标签页后所有接口请求都会排队卡住。实时告警只显示在总览页，其他页面不需要这条连接。
let stream = null;
let streamEnabled = false;
function syncStream() {
  const want = streamEnabled && currentTab === 'overview' && !document.hidden;
  const dot = $('#liveDot');
  dot.style.visibility = want ? '' : 'hidden';
  if (want === !!stream) return;
  if (!want) {
    stream.close();
    stream = null;
    dot.classList.remove('on');
    return;
  }
  stream = new EventSource('/api/stream');
  stream.onopen = () => dot.classList.add('on');
  stream.onerror = () => dot.classList.remove('on');
  stream.addEventListener('alert', (e) => { try { pushFeed(JSON.parse(e.data)); } catch (_) { /* ignore */ } });
  loadFeed().catch(console.error); // 补上连接断开期间的告警
}
document.addEventListener('visibilitychange', syncStream);

// ---------------- 攻击溯源 ----------------
let atkOffset = 0;
const ATK_PAGE = 50;
// 单元格内的标签最多显示 3 个，其余折叠为“+N”（悬停显示全部），表格行不被标签撑高
function chipList(items, max = 3) {
  const list = items || [];
  const shown = list.slice(0, max).map((x) => `<span class="chip">${esc(x)}</span>`).join('');
  return shown + (list.length > max ? `<span class="chip more" title="${esc(list.slice(max).join('、'))}">+${list.length - max}</span>` : '');
}
async function loadAttackers() {
  const q = new URLSearchParams({ ...drillParams('attackers'), q: $('#atkSearch').value, level: $('#atkLevel').value, sort: $('#atkSort').value, limit: ATK_PAGE, offset: atkOffset });
  const r = await api('/api/attackers?' + q);
  $('#atkTotal').textContent = `共 ${num(r.total)} 个攻击源`;
  const rows = r.items.map((a) => `<tr class="clickable" data-ip="${esc(a.ip)}">
    <td class="nowrap">${ipLink(a.ip)}<div class="cell-chips">${a.via_proxy ? '<span class="chip">经代理还原</span>' : ''}${(a.intel || []).length ? '<span class="chip warn">情报命中</span>' : ''}</div></td>
    <td class="nowrap">${scoreBar(a.score, a.level)}</td><td class="nowrap">${badge(a.level)}</td>
    <td><div class="clamp2" title="${esc(a.location || '')}">${esc(a.location || '未知')}</div></td>
    <td class="nowrap">${a.asn ? 'AS' + a.asn : '-'}</td>
    <td class="nowrap">${esc(a.net_type || '-')}</td>
    <td class="nowrap">${esc(CONF[a.confidence] || '-')}</td>
    <td><div class="cell-chips wide">${chipList(a.categories)}</div></td>
    <td><div class="cell-chips">${chipList((a.phases || []).map((p) => PHASE[p] || p))}</div></td>
    <td class="num">${num(a.attacks)}${a.successes ? (a.success_pending > 0
      ? `<div class="res-success" style="font-size:12px">${num(a.success_pending)} 次疑似成功${a.success_pending < a.successes ? ` <span class="muted">（共 ${num(a.successes)}）</span>` : ''}</div>`
      : `<div class="succ-done" title="该来源的 ${num(a.successes)} 次疑似成功均已通过事件处置或核查消减">疑似成功 ${num(a.successes)} 次（已消减）</div>`) : ''}</td>
    <td class="nowrap muted">${esc(fmtShort(a.last_seen))}</td></tr>`).join('');
  $('#atkTable').innerHTML = `<thead><tr><th>来源 IP</th><th>威胁评分</th><th>等级</th><th>归属地 / 运营商</th><th>ASN</th><th>网络类型</th><th>定位置信度</th><th>攻击类型</th><th>攻击阶段</th><th class="num">攻击次数</th><th>最近活动</th></tr></thead><tbody>${rows || empty(11)}</tbody>`;
  const pages = Math.max(1, Math.ceil(r.total / ATK_PAGE));
  const page = Math.floor(atkOffset / ATK_PAGE) + 1;
  $('#atkPager').innerHTML = `<button type="button" class="btn" id="atkPrev" ${page <= 1 ? 'disabled' : ''}>上一页</button><span class="muted">${page} / ${pages}</span><button type="button" class="btn" id="atkNext" ${page >= pages ? 'disabled' : ''}>下一页</button>`;
  $('#atkPrev').onclick = () => { atkOffset = Math.max(0, atkOffset - ATK_PAGE); loadAttackers(); };
  $('#atkNext').onclick = () => { atkOffset += ATK_PAGE; loadAttackers(); };
}
let atkDebounce;
$('#atkSearch').addEventListener('input', () => { clearTimeout(atkDebounce); atkDebounce = setTimeout(() => { atkOffset = 0; loadAttackers(); }, 300); });
['#atkLevel', '#atkSort'].forEach((s) => $(s).addEventListener('change', () => { atkOffset = 0; loadAttackers(); }));

// ---------------- 告警事件 ----------------
const alSel = new Set();
function syncAlHandled() {
  const show = $('#alResult').value === 'success' || $('#alHandled').value !== '';
  $('#alHandled').hidden = !show;
  if ($('#alResult').value !== 'success') {
    $('#alHandled').value = '';
    $('#alHandled').hidden = true;
  }
}
function renderAlBulk() {
  $('#alSel').textContent = alSel.size;
  $('#alBulk').hidden = !canOperate() || alSel.size === 0;
}
function fillAlertFilters() {
  const cat = $('#alCat');
  if (cat.options.length <= 1 && lastOverview) {
    (lastOverview.categories || []).forEach((c) => cat.add(new Option(c.name, c.name)));
  }
  const res = $('#alResult');
  if (res.options.length <= 1) Object.entries(RESULT).forEach(([k, v]) => res.add(new Option(v, k)));
}
let alertRead = 0, alertLoading = false, alertKey;
function markAlertStale() {
  alSel.clear();
  renderAlBulk();
  alertSig = '';
  $('#alTable').inert = true;
  $('#alPager').inert = true;
  $('#alSummary').textContent = '正在更新告警列表…';
}
function canPollAlerts() {
  return currentTab === 'alerts' && alMode === 'live' && $('#alAuto').checked &&
    !document.hidden && !alSel.size && alPg.page === 0 && !alDebounce &&
    !$('#alTable').contains(document.activeElement) && !openDialog();
}
async function loadAlerts(background = false) {
  if (background && (alertLoading || !canPollAlerts())) return;
  clearTimeout(alDebounce);
  alDebounce = null;
  const seq = ++alertRead;
  fillAlertFilters();
  syncAlHandled();
  const q = new URLSearchParams({
    ...drillParams('alerts'), q: $('#alSearch').value, severity: $('#alSev').value,
    category: $('#alCat').value, result: $('#alResult').value, handled: $('#alHandled').value, kind: $('#alKind').value, limit: 300,
  });
  const key = q.toString();
  if (key !== alertKey && !$('#alTable').inert) markAlertStale();
  alertLoading = true;
  let list, sum;
  try {
    [list, sum] = await Promise.all([api('/api/alerts?' + q), api('/api/alerts/summary')]);
  } catch (err) {
    if (seq === alertRead && $('#alTable').inert) $('#alSummary').textContent = '更新失败，请重新筛选或等待自动刷新';
    throw err;
  } finally {
    if (seq === alertRead) alertLoading = false;
  }
  if (seq !== alertRead || alMode !== 'live' || (background && !canPollAlerts())) return;
  alertKey = key;
  $('#alTable').inert = false;
  $('#alPager').inert = false;
  lastAlertSummary = sum;
  const rt = sum.retained || {}, hits = sum.hits || {};
  const succInfo = (sum.success_pending || sum.success_dismissed)
    ? ` 疑似成功待核查 <b>${num(sum.success_pending || 0)}</b> 次${sum.success_dismissed ? `（已消减 ${num(sum.success_dismissed)} 次）` : ''}。`
    : '';
  $('#alSummary').innerHTML = `当前保留告警 <b>${num(sum.retained_total)}</b> 条（严重 ${num(rt.critical || 0)} · 高危 ${num(rt.high || 0)} · 中危 ${num(rt.medium || 0)} · 低危 ${num(rt.low || 0)}），`
    + `攻击命中共 <b>${num(sum.hits_total)}</b> 次（严重 ${num(hits.critical || 0)} · 高危 ${num(hits.high || 0)} · 中危 ${num(hits.medium || 0)}）。${succInfo}`
    + `<span class="muted">同一 IP 同一规则 ${esc(fmtDur(sum.window))}内最多记录 ${sum.per_rule} 条告警，其余重复命中只累加计数；最多保留最近 ${num(sum.max_alerts)} 条。当前列表显示最近 300 条，每页 50 条。</span>`;
  renderAlSuccBar(sum);
  // 清理不在当前列表中的勾选
  const liveIds = new Set(list.filter((a) => a.result === 'success').map((a) => a.id));
  for (const id of [...alSel]) if (!liveIds.has(id)) alSel.delete(id);
  // 内容没有变化时不重建表格：每 5 秒重建几百行会造成明显卡顿，也会打断阅读
  const sig = JSON.stringify([q.toString(), list, drillState.alerts, canOperate(), $('#alResult').value, $('#alHandled').value]);
  if (sig === alertSig) { renderAlBulk(); return; }
  alertSig = sig;
  alertRows = list;
  renderAlertRows();
}
let lastAlertSummary = null;
function currentAlertReviewFilter() {
  const dp = drillParams('alerts');
  const f = {};
  const set = (k, v) => { if (v !== undefined && v !== null && String(v).trim() !== '') f[k] = String(v).trim(); };
  set('q', $('#alSearch').value);
  set('severity', $('#alSev').value);
  set('category', $('#alCat').value);
  set('kind', $('#alKind').value);
  set('ip', dp.ip);
  set('phase', dp.phase);
  set('target', dp.target);
  set('from', dp.from);
  set('to', dp.to);
  set('technique', dp.technique);
  set('asset', dp.asset);
  if (dp.incident) f.incident = +dp.incident;
  return f;
}
function renderAlSuccBar(sum) {
  const bar = $('#alSuccBar');
  if (!bar) return;
  const inSucc = $('#alResult').value === 'success';
  if (!inSucc) { bar.hidden = true; return; }
  const pend = sum?.success_pending || 0;
  const recent = sum?.recent_success || 0;
  const dis = sum?.success_dismissed || 0;
  const retPend = sum?.retained_success_pending || 0;
  const clears = sum?.success_clears || [];
  const f = currentAlertReviewFilter();
  const hasFilter = Object.keys(f).length > 0;
  const residual = Math.max(0, pend - retPend);
  const ops = canOperate();
  const viewBtn = $('#alHandled').value === '1'
    ? '<button type="button" class="btn" data-succ-act="pending">只看待核查</button>'
    : `<button type="button" class="btn" data-succ-act="handled">查看已消减${dis ? `（${num(dis)}）` : ''}</button>`;
  const clearBtn = ops && pend > 0
    ? `<button type="button" class="btn primary" data-succ-act="clear-all">${hasFilter ? '按当前条件批量消减' : '全部消减（清零大屏）'}</button>`
    : '';
  const histBtn = ops && clears.length > 0
    ? `<button type="button" class="btn" data-succ-act="clears" title="查看全部手动核销记录并支持按条撤销恢复">核销记录（${num(clears.length)}）</button>`
    : '';
  const backBtn = !drillState.alerts ? '<button type="button" class="btn" data-succ-act="overview">← 查看大屏</button>' : '';
  const extra = residual > 0
    ? `<span class="muted">内存中保留待核查明细 ${num(retPend)} 条，其余 ${num(residual)} 次为节流合并或较早历史记录</span>`
    : (pend === 0 && dis > 0 ? '<span class="nt-on">大屏「疑似成功攻击」已清零</span>' : '');
  bar.innerHTML = `<div class="al-succ-info"><span>大屏「疑似成功攻击」待核查 <b class="${pend ? 'lv-critical' : 'nt-on'}">${num(pend)}</b> 次${recent ? `（近 1 小时 <b>${num(recent)}</b> 次）` : ''}</span>`
    + `${dis ? `<span class="muted">· 已消减 <b>${num(dis)}</b> 次</span>` : ''}${extra}</div>`
    + `<div class="al-succ-acts">${backBtn}${viewBtn}${histBtn}${clearBtn}</div>`;
  bar.hidden = false;
}
function openClearHistoryModal(clears) {
  const back = document.activeElement;
  const mask = document.createElement('div');
  mask.className = 'modal-mask ui-mask';
  const box = document.createElement('div');
  box.className = 'modal ui-dialog wide';
  box.setAttribute('role', 'dialog');
  box.setAttribute('aria-modal', 'true');
  box.innerHTML = `<div class="modal-head"><h3>疑似成功核销记录（共 ${num(clears.length)} 条）</h3><button type="button" class="close" aria-label="关闭">×</button></div>`
    + `<div class="modal-body"><div class="nt-help" style="margin-bottom:10px">点击「撤销恢复」将还原该次核销扣除的残留计数、被标记的告警以及联动关闭的安全事件。</div>`
    + `<ul class="clear-list">${clears.map((c) => {
      const parts = [];
      if (c.alerts) parts.push(`核查告警 ${num(c.alerts)} 条`);
      if (c.incidents) parts.push(`关闭事件 ${num(c.incidents)} 个`);
      if (c.residual) parts.push(`核销残留 ${num(c.residual)} 次`);
      return `<li class="clear-item"><div class="clear-main"><div><b>#${c.id} · ${esc(REVIEW_LABEL[c.review] || c.review)}</b> <span class="muted">${esc(fmtTime(c.time))} · ${esc(c.user || '-')}</span></div>`
        + `<div class="clear-sub">${esc(parts.join('，') || '全局核销水位更新')}${c.note ? ` · 说明：${esc(c.note)}` : ''}</div></div>`
        + `<button type="button" class="btn danger" data-undo-id="${c.id}">撤销恢复</button></li>`;
    }).join('')}</ul></div>`
    + `<div class="modal-foot"><span class="spacer"></span><button type="button" class="btn primary" data-done>关闭</button></div>`;
  mask.appendChild(box);
  document.body.appendChild(mask);
  const close = () => { window.removeEventListener('keydown', onKey, true); mask.remove(); if (back && back.focus) back.focus(); };
  const onKey = (e) => { if (e.key === 'Escape') { e.preventDefault(); e.stopImmediatePropagation(); close(); } };
  window.addEventListener('keydown', onKey, true);
  box.querySelector('[data-done]')?.focus();
  mask.addEventListener('click', async (e) => {
    if (e.target === mask || e.target.closest('.close, [data-done]')) { close(); return; }
    const b = e.target.closest('[data-undo-id]');
    if (!b) return;
    const id = +b.dataset.undoId;
    b.disabled = true;
    try {
      const r = await api('/api/alerts/review', 'POST', { undo_clear_id: id });
      const reopenMsg = (r.incidents || []).length ? `，重新打开 ${num(r.incidents.length)} 个事件` : '';
      ui.toast(`已撤销核销 #${id}${reopenMsg}，大屏当前待核查 ${num(r.success_pending)} 次`);
      close();
      alertSig = '';
      loadAlerts().catch(console.error);
      if (typeof refreshIncBadge === 'function') refreshIncBadge();
    } catch (err) {
      b.disabled = false;
      ui.toast(err.message, 'err');
    }
  });
}
async function openAlertReviewAll() {
  const sum = lastAlertSummary || {};
  const pend = sum.success_pending || 0;
  const f = currentAlertReviewFilter();
  const hasFilter = Object.keys(f).length > 0;
  const onlyTime = hasFilter && Object.keys(f).every((k) => k === 'from' || k === 'to');
  const title = !hasFilter ? `全部消减大屏「疑似成功攻击」（待核查 ${num(pend)} 次）`
    : onlyTime ? '批量消减当前时间段疑似成功' : '按当前筛选条件批量消减疑似成功';
  const msg = !hasFilter
    ? '将对所有待核查的疑似成功告警标记结论，并同步消减因规则节流合并或较早历史淘汰残留的计数，使大屏「疑似成功攻击」与「近 1 小时疑似成功」立即归零；可随时点击“撤销上次核销”恢复。'
    : '将批量核查当前筛选条件下的所有待核查疑似成功告警并同步消减大屏计数。';
  const form = await ui.form({
    title,
    message: msg,
    ok: '确认消减',
    fields: [
      {
        name: 'review', label: '核查结论', type: 'select', value: 'excluded',
        options: [
          ['excluded', '复核排除（如兜底页 / 参数被忽略，攻击未实际成功）'],
          ['false_positive', '标记误报（正常业务请求触发规则）'],
          ['resolved', '确认处置（已完成排查、封禁或漏洞修复）'],
        ],
      },
      { name: 'note', label: '核查 / 处置说明', type: 'textarea', maxlength: 500, placeholder: '可选，如：已完成排查复核，确认无失陷风险' },
      { name: 'link_incident', type: 'checkbox', value: true, label: '同时联动关闭关联的未关闭安全事件（同步消减疑似失陷资产）' },
    ],
  });
  if (!form) return;
  try {
    const r = await api('/api/alerts/review', 'POST', {
      all: true,
      filter: hasFilter ? f : undefined,
      review: form.review,
      note: (form.note || '').trim(),
      link_incident: !!form.link_incident,
    });
    const parts = [];
    if (r.reviewed_count) parts.push(`核查明细 ${num(r.reviewed_count)} 条`);
    if ((r.incidents || []).length) parts.push(`联动关闭事件 ${num(r.incidents.length)} 个`);
    if (r.residual_cleared) parts.push(`核销节流/历史残留 ${num(r.residual_cleared)} 次`);
    ui.toast(`${parts.length ? '已' + parts.join('，') + '，' : ''}大屏「疑似成功攻击」当前剩余 ${num(r.success_pending)} 次`);
    alSel.clear();
    alertSig = '';
    loadAlerts().catch(console.error);
    if (typeof refreshIncBadge === 'function') refreshIncBadge();
  } catch (err) { ui.toast(err.message, 'err'); }
}
$('#alSuccBar')?.addEventListener('click', async (e) => {
  const b = e.target.closest('[data-succ-act]');
  if (!b) return;
  const act = b.dataset.succAct;
  if (act === 'handled' || act === 'pending') {
    $('#alHandled').value = act === 'handled' ? '1' : '0';
    alPg.page = 0;
    alSel.clear();
    alertSig = '';
    loadAlerts().catch(console.error);
  } else if (act === 'clear-all') {
    openAlertReviewAll();
  } else if (act === 'clears') {
    openClearHistoryModal(lastAlertSummary?.success_clears || []);
  } else if (act === 'overview') {
    switchTab('overview');
  }
});
// 告警列表每页 50 条（一次渲染几百行会很长、也会卡顿），分页在前端完成
const alPg = { page: 0 };
function renderAlertRows() {
  const list = alertRows;
  const { from, to } = ui.pager($('#alPager'), alPg, list.length, 50, () => { renderAlertRows(); $('#alTable').scrollIntoView({ block: 'start', behavior: 'smooth' }); });
  const ops = canOperate();
  const hasSucc = ops && ($('#alResult').value === 'success' || list.some((a) => a.result === 'success'));
  const pageSlice = list.slice(from, to);
  const pageSucc = pageSlice.filter((a) => a.result === 'success');
  const allChecked = pageSucc.length > 0 && pageSucc.every((a) => alSel.has(a.id));
  const rows = pageSlice.map((a, j) => {
    const i = from + j;
    const succ = a.result === 'success';
    const handled = succ && isAlertHandled(a);
    const reviewBtn = ops && succ
      ? (!handled
        ? `<button type="button" class="btn primary" data-al="review" data-i="${i}" title="复核排除、标记误报或确认处置，同步消减大屏疑似攻击成功计数">核查消减</button> `
        : (a.review ? `<button type="button" class="btn" data-al="restore" data-i="${i}" title="撤销消减，恢复为待核查并恢复大屏计数">恢复</button> ` : ''))
      : '';
    const reviewMeta = a.review && (a.review_by || a.review_note)
      ? `<div class="al-review-meta" title="${esc([a.review_by, a.review_note].filter(Boolean).join(' · '))}">${esc([a.review_by, a.review_note].filter(Boolean).join(' · '))}</div>`
      : '';
    const fpLabel = succ ? '加抑制规则' : '标记误报';
    const fpTitle = succ ? '创建误报抑制规则（之后同类不再告警），并同步消减匹配的疑似成功计数' : '生成误报抑制规则，之后同类命中不再告警';
    return `<tr class="${handled ? 'al-handled' : ''}">
    ${hasSucc ? `<td class="chk">${succ ? `<input type="checkbox" data-al-sel="${a.id}" ${alSel.has(a.id) ? 'checked' : ''} aria-label="选择告警 #${a.id}">` : ''}</td>` : ''}
    <td class="nowrap muted">${esc(fmtShort(a.time))}</td><td class="nowrap">${badge(a.severity)}</td>
    <td class="al-type"><b>${esc(a.name)}</b><div class="muted">${esc(a.category)} · ${esc(PHASE[a.phase] || a.phase)}</div></td>
    <td class="al-src nowrap">${ipLink(a.src_ip)}<div class="muted">${esc(a.location || '')}</div></td>
    <td class="al-target mono">${a.method ? esc(a.method) + ' ' : ''}${esc(a.target)}${a.status ? ` <span class="muted">[${a.status}]</span>` : ''}${assetLine(a)}</td>
    <td class="al-res nowrap">${resTag(a.result, a.proven)}${alertReviewTag(a)}${a.retracted ? ` <span class="chip" title="${esc(a.retracted)}">已撤销</span>` : ''}${reviewMeta}</td><td class="evidence"><div class="ev-clamp" title="${esc(a.evidence)}">${esc(a.evidence)}</div></td>
    <td class="nowrap">${reviewBtn}${a.incident_id ? `<button type="button" class="btn link" data-al="inc" data-i="${i}" title="打开所属的安全事件">事件 #${a.incident_id}</button>` : ''}
      ${ops ? `<button type="button" class="btn" data-al="fp" data-i="${i}" title="${fpTitle}">${fpLabel}</button>` : ''}
      ${ops && meta.rawlog ? `<button type="button" class="btn" data-al="raw" data-i="${i}" title="检索该来源前后 5 分钟的原始日志">原始日志</button>` : ''}</td></tr>`;
  }).join('');
  const cols = hasSucc ? 9 : 8;
  const none = $('#alResult').value === 'success' && $('#alHandled').value === '0'
    ? '暂无待核查的疑似成功告警（可在上方切换核查状态为“已消减 / 已处置”查看记录或恢复）'
    : (drillState.alerts && meta.archive ? '内存中没有符合条件的告警（只保留最近的告警），可点击上方“在归档库中查询”查看更早的告警' : '暂无符合条件的告警');
  $('#alTable').innerHTML = `<thead><tr>${hasSucc ? `<th class="chk"><input type="checkbox" id="alAll" ${allChecked ? 'checked' : ''} aria-label="全选本页疑似成功告警"></th>` : ''}<th>时间</th><th>等级</th><th>攻击类型</th><th>来源</th><th>目标</th><th>结果研判</th><th>证据 / 载荷</th><th>处置</th></tr></thead><tbody>${rows || empty(cols, none)}</tbody>`;
  renderAlBulk();
}
let alertRows = [];
let alertSig = '';
// 目标资产与关联漏洞（登记了资产台账时显示）
const IMP = { core: '核心', important: '重要', normal: '一般' };
function assetLine(a) {
  if (!a.asset && !a.vuln) return '';
  const imp = a.asset_level ? `<span class="chip ${a.asset_level === 'core' ? 'warn' : ''}">${esc(IMP[a.asset_level] || a.asset_level)}</span>` : '';
  return `<div class="asset-line">${a.asset ? `资产 ${esc(a.asset)} ${imp}${a.owner ? ` <span class="muted">负责人 ${esc(a.owner)}</span>` : ''}` : ''}`
    + `${a.vuln ? `<div class="lv-high">关联漏洞：${esc(a.vuln)}</div>` : ''}</div>`;
}
// 疑似成功告警消减 / 核查（单条或批量），同步更新大屏计数与事件状态
async function openAlertReview(alerts, onDone, presetReview = 'excluded') {
  const list = (alerts || []).filter((a) => a && a.result === 'success');
  if (!list.length) return;
  const single = list.length === 1;
  const activeIncs = [...new Set(list.filter((a) => a.incident_id && !(a.incident_status && INC_CLOSED_LABEL[a.incident_status])).map((a) => a.incident_id))];
  const fields = [
    {
      name: 'review', label: '核查结论', type: 'select', value: presetReview,
      options: [
        ['excluded', '复核排除（如兜底页 / 参数被忽略，攻击未实际成功）'],
        ['false_positive', '标记误报（正常业务请求触发规则）'],
        ['resolved', '确认处置（已完成排查、封禁或漏洞修复）'],
      ],
    },
    { name: 'note', label: '核查 / 处置说明', type: 'textarea', maxlength: 500, placeholder: '可选，如：已核查响应为业务兜底页 / 已封禁攻击源并确认主机无失陷' },
  ];
  if (activeIncs.length) {
    fields.push({
      name: 'link_incident', type: 'checkbox', value: true,
      label: activeIncs.length === 1
        ? `同时联动关闭所属事件 #${activeIncs[0]}（同步消减该事件全部疑似成功计数与节流命中）`
        : `同时联动关闭关联的 ${activeIncs.length} 个未关闭事件（同步消减其全部疑似成功计数与节流命中）`,
    });
  }
  const f = await ui.form({
    title: single ? `消减处置 · ${list[0].name}` : `批量消减 ${list.length} 条疑似成功告警`,
    message: '确认后将同步消减大屏「疑似成功攻击」与「近 1 小时疑似成功」计数，可随时在“查看已消减”中恢复。',
    ok: '确认消减',
    fields,
  });
  if (!f) return;
  try {
    const r = await api('/api/alerts/review', 'POST', {
      ids: list.map((a) => a.id), review: f.review, note: (f.note || '').trim(), link_incident: !!f.link_incident,
    });
    const incMsg = (r.incidents || []).length ? `，并联动关闭 ${r.incidents.length} 个事件` : '';
    ui.toast(`已消减 ${list.length} 条疑似成功告警${incMsg}，大屏当前剩余 ${num(r.success_pending)} 次`);
    alSel.clear();
    alertSig = '';
    if (onDone) await onDone();
    if (currentTab === 'alerts') loadAlerts().catch(console.error);
    if (typeof refreshIncBadge === 'function') refreshIncBadge();
  } catch (err) { ui.toast(err.message, 'err'); }
}
async function restoreAlerts(ids, onDone) {
  if (!ids || !ids.length) return;
  try {
    const r = await api('/api/alerts/review', 'POST', { ids, review: '' });
    ui.toast(`已恢复 ${ids.length} 条告警为待核查，大屏当前待核查 ${num(r.success_pending)} 次`);
    alSel.clear();
    alertSig = '';
    if (onDone) await onDone();
    if (currentTab === 'alerts') loadAlerts().catch(console.error);
  } catch (err) { ui.toast(err.message, 'err'); }
}
$('#alTable').addEventListener('click', (e) => {
  if (e.target.matches('input[type=checkbox]')) {
    if (e.target.id === 'alAll') {
      const from = alPg.page * 50, to = Math.min(alertRows.length, from + 50);
      alertRows.slice(from, to).forEach((a) => {
        if (a.result !== 'success') return;
        if (e.target.checked) alSel.add(a.id); else alSel.delete(a.id);
      });
      $$('#alTable input[data-al-sel]').forEach((c) => { c.checked = e.target.checked; });
    } else {
      const id = +e.target.dataset.alSel;
      if (e.target.checked) alSel.add(id); else alSel.delete(id);
    }
    renderAlBulk();
    return;
  }
  const b = e.target.closest('button[data-al]');
  if (!b) return;
  const a = alertRows[+b.dataset.i];
  if (!a) return;
  if (b.dataset.al === 'inc') openIncident(a.incident_id);
  else if (b.dataset.al === 'fp') openSuppress(a);
  else if (b.dataset.al === 'raw') openRawlogAround(a.src_ip, a.time);
  else if (b.dataset.al === 'review') openAlertReview([a]);
  else if (b.dataset.al === 'restore') restoreAlerts([a.id]);
});
$('#alBulk').addEventListener('click', (e) => {
  const b = e.target.closest('[data-al-bulk]');
  if (!b) return;
  const act = b.dataset.alBulk;
  if (act === 'clear') {
    alSel.clear();
    $$('#alTable input[type=checkbox]').forEach((c) => { c.checked = false; });
    renderAlBulk();
    return;
  }
  const picked = alertRows.filter((a) => alSel.has(a.id) && a.result === 'success');
  if (!picked.length) return;
  if (act === 'restore') {
    const rev = picked.filter((a) => a.review).map((a) => a.id);
    if (!rev.length) { ui.toast('所选告警中没有可恢复的明细核查记录（因事件关闭消减的请在事件中重新打开）', 'info'); return; }
    restoreAlerts(rev);
    return;
  }
  openAlertReview(picked, null, act);
});
let alDebounce;
$('#alSearch').addEventListener('input', () => {
  clearTimeout(alDebounce);
  alertRead++;
  alertLoading = false;
  markAlertStale();
  alDebounce = setTimeout(() => {
    alDebounce = null;
    alPg.page = 0;
    if (currentTab === 'alerts' && alMode === 'live') loadAlerts().catch(console.error);
  }, 250);
});
['#alSev', '#alCat', '#alResult', '#alHandled', '#alKind'].forEach((s) => $(s).addEventListener('change', () => {
  if (s === '#alResult') syncAlHandled();
  alertSig = '';
  alPg.page = 0;
  alSel.clear();
  renderAlBulk();
  loadAlerts().catch(console.error);
}));

// ---------------- 历史告警（PostgreSQL 归档，可选） ----------------
let alMode = 'live';
const HS_PAGE = 100;
const hs = { offset: 0, key: '', stats: null, inited: false, seq: 0 };
// toInput 把时刻转换为 datetime-local 控件的值（按展示时区，与服务端解析时区一致）
const toInput = (d) => { const p = timeParts(d); return `${p.y}-${p.mo}-${p.d}T${p.h}:${p.mi}`; };
function setAlertMode(m) {
  alMode = m === 'history' && meta.archive ? 'history' : 'live';
  $$('#alMode button').forEach((b) => { b.classList.toggle('active', b.dataset.m === alMode); b.setAttribute('aria-selected', b.dataset.m === alMode); });
  $('#alLive').hidden = alMode !== 'live';
  $('#alHistory').hidden = alMode !== 'history';
  $('#alModeHint').textContent = alMode === 'live'
    ? '内存中最近的告警，实时更新'
    : '归档在 PostgreSQL 中的全部告警，可按时间、IP / 网段、规则等条件检索与导出';
}
$$('#alMode button').forEach((b) => b.addEventListener('click', () => {
  setAlertMode(b.dataset.m);
  loaders.alerts();
}));
function hsRange(days) {
  $$('#hsRange button').forEach((b) => b.classList.toggle('active', b.dataset.d === String(days)));
  $('#hsTo').value = '';
  $('#hsFrom').value = days === 'all' ? '' : toInput(new Date(Date.now() - days * 86400e3));
}
function fillHistFilters() {
  const cat = $('#hsCat');
  if (cat.options.length <= 1 && lastOverview) (lastOverview.categories || []).forEach((c) => cat.add(new Option(c.name, c.name)));
  const res = $('#hsResult');
  if (res.options.length <= 1) Object.entries(RESULT).forEach(([k, v]) => res.add(new Option(v, k)));
  const ph = $('#hsPhase');
  if (ph.options.length <= 1) PHASES.forEach((p) => ph.add(new Option(PHASE[p], p)));
  if (!hs.inited) { hs.inited = true; hsRange(7); }
}
// openHistoryFromDrill 按实时告警的下钻条件在归档库中查询（时间段、阶段、目标与列表自带的筛选项）
function openHistoryFromDrill() {
  fillHistFilters();
  const p = drillParams('alerts');
  $('#hsIP').value = '';
  $('#hsRule').value = '';
  $('#hsQ').value = p.target || $('#alSearch').value.trim();
  $('#hsPhase').value = p.phase || '';
  $('#hsSev').value = $('#alSev').value;
  $('#hsCat').value = $('#alCat').value;
  $('#hsResult').value = $('#alResult').value;
  $('#hsKind').value = $('#alKind').value;
  if (p.from) {
    $$('#hsRange button').forEach((b) => b.classList.remove('active'));
    $('#hsFrom').value = toInput(new Date(p.from * 1000));
    // datetime-local 精确到分钟：结束时间向上取整，避免漏掉该分钟内的告警
    $('#hsTo').value = p.to ? toInput(new Date(Math.ceil(p.to / 60) * 60000)) : '';
  } else hsRange(30);
  setAlertMode('history');
  loadHistory(true);
}
function hsParams() {
  const p = new URLSearchParams();
  const from = $('#hsFrom').value;
  // “全部”：从很早的时间开始查询（服务端未指定开始时间时默认最近 7 天）
  p.set('from', from || '2000-01-01T00:00');
  if ($('#hsTo').value) p.set('to', $('#hsTo').value);
  for (const [k, id] of [['ip', '#hsIP'], ['rule', '#hsRule'], ['q', '#hsQ'], ['severity', '#hsSev'], ['category', '#hsCat'], ['result', '#hsResult'], ['kind', '#hsKind'], ['phase', '#hsPhase']]) {
    const v = $(id).value.trim();
    if (v) p.set(k, v);
  }
  return p;
}
// hsCheck 在提交前校验输入，错误时提示并返回 false
function hsCheck() {
  const ip = $('#hsIP').value.trim();
  const bad = ip && !/^[0-9a-fA-F.:]+(\/\d{1,3})?$/.test(ip);
  $('#hsIP').classList.toggle('invalid', !!bad);
  const from = $('#hsFrom').value, to = $('#hsTo').value;
  let msg = bad ? 'IP 或网段格式无效，例如 203.0.113.7、10.0.0.0/8、2001:db8::/32' : '';
  if (!msg && from && to && to <= from) msg = '结束时间必须晚于开始时间';
  $('#hsMsg').textContent = msg;
  return !msg;
}
async function loadHistory(reset) {
  fillHistFilters();
  if (!hsCheck()) return;
  const p = hsParams();
  const key = p.toString();
  if (reset || key !== hs.key) hs.offset = 0;
  const needStats = key !== hs.key || !hs.stats || reset;
  hs.key = key;
  const seq = ++hs.seq; // 只渲染最后一次查询的结果，避免慢查询覆盖新结果
  $('#hsSubmit').setAttribute('disabled', '');
  $('#hsCount').textContent = '查询中…';
  try {
    const page = new URLSearchParams(p);
    page.set('limit', HS_PAGE);
    page.set('offset', hs.offset);
    const [list, st] = await Promise.all([api('/api/archive/alerts?' + page), needStats ? api('/api/archive/stats?' + p) : hs.stats]);
    if (seq !== hs.seq) return;
    hs.stats = st;
    $('#hsMsg').textContent = '';
    renderHistStats(st, p);
    renderHistTable(list);
  } catch (e) {
    if (seq !== hs.seq) return;
    hs.key = ''; // 失败后重新查询时刷新统计
    $('#hsCount').textContent = '';
    $('#hsMsg').textContent = e.code === 'archive_unavailable' ? '归档数据库暂不可用：' + e.message : e.message;
    if (e.code === 'archive_disabled') { meta.archive = false; $('#alModeBar').hidden = true; setAlertMode('live'); }
  } finally {
    if (seq === hs.seq) $('#hsSubmit').removeAttribute('disabled');
  }
}
function renderHistStats(st, p) {
  const sev = st.by_severity || {};
  const from = p.get('from').startsWith('2000-') ? '全部' : p.get('from').replace('T', ' ');
  $('#hsRangeText').textContent = `${from} ~ ${(p.get('to') || '现在').replace('T', ' ')}`;
  const chips = (items, attr, fmt) => (items || []).map((x) => `<span class="chip clickable" ${attr}="${esc(x.name)}" title="点击按此筛选">${fmt(x)}</span>`).join('') || '<span class="muted">-</span>';
  $('#hsSummary').innerHTML = st.total
    ? `<div><span class="hs-total">${num(st.total)}</span>条告警
        <span class="muted">${esc(fmtTime(st.first_seen))} ~ ${esc(fmtTime(st.last_seen))}</span></div>
      <div class="hs-sev">${['critical', 'high', 'medium', 'low', 'info'].filter((l) => sev[l]).map((l) => `<span>${badge(l)} <b>${num(sev[l])}</b></span>`).join('')}</div>
      <div class="hs-sub">来源 IP TOP 10</div><div>${chips(st.top_ips, 'data-hip', (x) => `${esc(x.name)}${x.label ? ` <span class="muted">${esc(x.label)}</span>` : ''} · ${num(x.count)}`)}</div>
      <div class="hs-sub">命中规则 TOP 10</div><div>${chips(st.top_rules, 'data-hrule', (x) => `${esc(x.label || x.name)} · ${num(x.count)}`)}</div>`
    : '<div class="empty">该条件下没有历史告警</div>';
  const days = st.trend || [];
  hs.trend = days;
  hs.bucket = st.bucket;
  $('#hsTrendUnit').textContent = { hour: '按小时', day: '按天', month: '按月' }[st.bucket] || '';
  chart('cHsDay').setOption({
    tooltip: { ...baseTooltip, trigger: 'axis', axisPointer: { type: 'shadow' }, formatter: (ps) => `${esc(days[ps[0].dataIndex]?.name || '')}：${num(ps[0].value)} 条${hintLine('点击缩小到该时段')}` },
    grid: { left: 8, right: 16, top: 12, bottom: 4, containLabel: true },
    xAxis: { type: 'category', triggerEvent: true, data: days.map((d) => (st.bucket === 'month' ? d.name : d.name.slice(5))), axisLabel: { color: TEXT, fontSize: 10 }, axisLine: { lineStyle: { color: GRID_LINE } }, axisTick: { show: false } },
    yAxis: { type: 'value', minInterval: 1, axisLabel: { color: TEXT, fontSize: 10 }, splitLine: { lineStyle: { color: GRID_LINE } } },
    series: [{ type: 'bar', name: '告警数', data: days.map((d) => d.count), barMaxWidth: 18,
      itemStyle: { borderRadius: [3, 3, 0, 0], color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [{ offset: 0, color: '#36cfc9' }, { offset: 1, color: '#1d4f8f' }]) } }],
    graphic: days.length ? [] : [{ type: 'text', left: 'center', top: 'middle', style: { text: '暂无数据', fill: TEXT, fontSize: 12 } }],
  }, true);
}
// 历史趋势图：点击某个时段，把查询时间范围缩小到该小时 / 天 / 月
chartSetup.cHsDay = (c) => c.on('click', (x) => {
  const d = hs.trend?.[x.dataIndex ?? (x.componentType === 'xAxis' ? hs.trend.findIndex((t) => t.name.endsWith(x.value)) : -1)];
  if (!d) return;
  const m = /^(\d{4})-(\d{2})(?:-(\d{2})(?: (\d{2}))?)?/.exec(d.name);
  if (!m) return;
  // 时段名称是展示时区下的本地时间，用 UTC 运算避免浏览器时区影响
  const start = Date.UTC(+m[1], +m[2] - 1, +(m[3] || 1), +(m[4] || 0));
  const e = new Date(start);
  if (hs.bucket === 'hour') e.setUTCHours(e.getUTCHours() + 1);
  else if (hs.bucket === 'month') e.setUTCMonth(e.getUTCMonth() + 1);
  else e.setUTCDate(e.getUTCDate() + 1);
  const fmt = (t) => new Date(t).toISOString().slice(0, 16);
  $('#hsFrom').value = fmt(start);
  $('#hsTo').value = fmt(e.getTime());
  $$('#hsRange button').forEach((b) => b.classList.remove('active'));
  loadHistory(true);
});
function renderHistTable(list) {
  const items = list.items || [];
  const rows = items.map((a) => `<tr>
    <td class="nowrap muted">${esc(fmtTime(a.time))}${a.instance ? `<div style="font-size:12px">${esc(a.instance)}</div>` : ''}</td><td>${badge(a.severity)}</td>
    <td><b>${esc(a.name)}</b><div class="muted">${esc(a.category || '-')}${a.phase ? ' · ' + esc(PHASE[a.phase] || a.phase) : ''}</div><div class="muted mono rule-id">${esc(a.rule_id)}</div></td>
    <td>${ipLink(a.src_ip)}<div class="muted">${esc(a.location || '')}</div></td>
    <td class="mono">${a.method ? esc(a.method) + ' ' : ''}${esc(a.target || '-')}${a.status ? ` <span class="muted">[${a.status}]</span>` : ''}</td>
    <td>${a.result ? resTag(a.result) : '-'}</td><td class="evidence"><div class="ev-clamp" title="${esc(a.evidence || '')}">${esc(a.evidence || '')}</div></td></tr>`).join('');
  $('#hsTable').innerHTML = `<thead><tr><th>时间</th><th>等级</th><th>攻击类型 / 规则</th><th>来源</th><th>目标</th><th>结果研判</th><th>证据 / 载荷</th></tr></thead><tbody>${rows || empty(7, '没有符合条件的历史告警')}</tbody>`;
  const page = Math.floor(hs.offset / HS_PAGE) + 1;
  const total = hs.stats?.total ?? 0;
  const pages = Math.max(1, Math.ceil(Math.min(total, 100000 + HS_PAGE) / HS_PAGE));
  $('#hsCount').textContent = items.length ? `第 ${num(hs.offset + 1)} ~ ${num(hs.offset + items.length)} 条，共 ${num(total)} 条` : '';
  $('#hsPager').innerHTML = `<button type="button" class="btn" id="hsPrev" ${page <= 1 ? 'disabled' : ''}>上一页</button><span class="muted">${page} / ${num(pages)}</span>`
    + `<button type="button" class="btn" id="hsNext" ${list.has_more && hs.offset + HS_PAGE <= 100000 ? '' : 'disabled'}>下一页</button>`;
  $('#hsPrev').onclick = () => { hs.offset = Math.max(0, hs.offset - HS_PAGE); loadHistory(false); };
  $('#hsNext').onclick = () => { hs.offset += HS_PAGE; loadHistory(false); };
}
$('#hsForm').addEventListener('submit', (e) => { e.preventDefault(); loadHistory(true); });
$$('#hsRange button').forEach((b) => b.addEventListener('click', () => { hsRange(b.dataset.d === 'all' ? 'all' : +b.dataset.d); loadHistory(true); }));
['#hsFrom', '#hsTo'].forEach((s) => $(s).addEventListener('change', () => $$('#hsRange button').forEach((b) => b.classList.remove('active'))));
['#hsSev', '#hsCat', '#hsResult', '#hsKind', '#hsPhase'].forEach((s) => $(s).addEventListener('change', () => loadHistory(true)));
$('#hsIP').addEventListener('input', () => { $('#hsIP').classList.remove('invalid'); });
$('#hsReset').addEventListener('click', () => {
  ['#hsIP', '#hsRule', '#hsQ', '#hsSev', '#hsCat', '#hsResult', '#hsKind', '#hsPhase'].forEach((s) => { $(s).value = ''; });
  hsRange(7);
  loadHistory(true);
});
$('#hsSummary').addEventListener('click', (e) => {
  const c = e.target.closest('[data-hip],[data-hrule]');
  if (!c) return;
  if (c.dataset.hip) $('#hsIP').value = c.dataset.hip;
  else $('#hsRule').value = c.dataset.hrule;
  loadHistory(true);
});
$('#hsExport').addEventListener('click', async () => {
  if (!hsCheck()) return;
  const total = hs.stats?.total ?? 0;
  if (total > 200000 && !(await ui.confirm(`符合条件的告警共 ${num(total)} 条，单次最多导出最近的 20 万条。继续导出？`))) return;
  const a = document.createElement('a');
  a.href = '/api/archive/export?' + hsParams();
  a.download = '';
  document.body.appendChild(a);
  a.click();
  a.remove();
});
// openHistory 从 IP 详情等处跳转到历史告警并按 IP 查询最近 90 天
function openHistory(ip) {
  fillHistFilters();
  ['#hsRule', '#hsQ', '#hsSev', '#hsCat', '#hsResult', '#hsKind', '#hsPhase'].forEach((s) => { $(s).value = ''; });
  $('#hsIP').value = ip;
  hsRange(90);
  setAlertMode('history');
  closeDrawer();
  switchTab('alerts');
}

// ---------------- 攻击面分析 ----------------
const SF_STATUS_LABEL = { fixed: '已修复', accepted: '风险接受', false_positive: '误报排除' };
const SF_SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
let lastSurface = null;
let sfStatusFilter = 'open';

async function loadSurface() {
  const s = await api('/api/surface');
  lastSurface = s;
  gauge('cSurfaceGauge', s.score, '风险指数');
  pie('cWaf', [{ name: '已拦截', value: s.exploit_blocked, itemStyle: { color: '#52c41a' } }, { name: '未拦截/到达后端', value: s.exploit_passed, itemStyle: { color: '#ff7a45' } }]);
  barChart('cPorts', (s.top_ports || []).slice(0, 10), ['#7a2a2a', '#ff4d4f']);
  $('#techChips').innerHTML = ((s.tech || []).map((t) => `<span class="chip">${esc(t.name)} · ${t.value}</span>`).join('') || '<span class="muted">暂无</span>')
    + '<br>' + (s.hosts || []).map((h) => `<span class="chip">站点 ${esc(h.name)} · ${num(h.value)} 次</span>`).join('');
  // 填充风险发现分类筛选
  const catSel = $('#sfCatFilter');
  if (catSel) {
    const curCat = catSel.value;
    const cats = [...new Set([...(s.findings || []), ...(s.dismissed_findings || [])].map((f) => f.category).filter(Boolean))];
    catSel.innerHTML = '<option value="">全部分类</option>' + cats.map((c) => `<option value="${esc(c)}"${c === curCat ? ' selected' : ''}>${esc(c)}</option>`).join('');
  }
  renderSurfaceFindings();
  $('#svcTable').innerHTML = `<thead><tr><th>目标</th><th>服务</th><th>风险</th><th>公网放行</th><th class="num">放行/拦截</th><th class="num">来源数</th><th>最近</th></tr></thead><tbody>${
    (s.services || []).map((v) => `<tr><td class="mono">${esc(v.dst_ip || '*')}:${v.port}/${esc(v.proto)}</td><td>${esc(v.name)}</td><td>${badge(v.risk)}</td>
      <td>${v.exposed ? '<span class="res-success">是</span>' : '<span class="muted">否</span>'}</td><td class="num">${num(v.allowed)} / ${num(v.denied)}</td>
      <td class="num">${num(v.sources)}</td><td class="muted nowrap">${esc(fmtShort(v.last_seen))}</td></tr>`).join('') || empty(7)}</tbody>`;
  $('#epTable').innerHTML = `<thead><tr><th>站点</th><th>路径</th><th>方法</th><th class="num">访问</th><th class="num">攻击</th><th class="num">攻击者</th><th>状态码</th><th>标记</th></tr></thead><tbody>${
    (s.endpoints || []).map((e) => `<tr><td>${esc(e.host)}</td><td class="mono">${esc(e.path)}</td><td class="nowrap">${esc(Object.keys(e.methods || {}).join(','))}</td>
      <td class="num">${num(e.hits)}</td><td class="num">${e.attacks ? `<span class="lv-high">${num(e.attacks)}</span>` : 0}</td><td class="num">${num(e.attackers)}</td>
      <td class="nowrap muted">${esc(sortedEntries(e.status, 3).map(([k, v]) => `${k}:${v}`).join(' '))}</td>
      <td>${e.sensitive ? `<span class="chip warn">${esc(e.sensitive)}</span>` : ''}${(e.tech || []).map((t) => `<span class="chip">${esc(t)}</span>`).join('')}</td></tr>`).join('') || empty(8)}</tbody>`;
}

function renderSurfaceFindings() {
  const s = lastSurface;
  if (!s) return;
  const sc = s.severity_count || {};
  const openTotal = s.finding_total ?? (s.findings || []).length;
  const disTotal = s.finding_dismissed || (s.dismissed_findings || []).length;
  $('#findingCount').textContent = `待处置 ${num(openTotal)} 项（严重 ${sc.critical || 0} · 高危 ${sc.high || 0} · 中危 ${sc.medium || 0}）${disTotal ? ` · 已处置 ${num(disTotal)} 项` : ''}`;
  const cat = $('#sfCatFilter')?.value || '';
  const minSev = SF_SEV_RANK[$('#sfSevFilter')?.value || ''] || 0;
  let pool = [];
  if (sfStatusFilter === 'open') pool = s.findings || [];
  else if (sfStatusFilter === 'dismissed') pool = s.dismissed_findings || [];
  else pool = [...(s.findings || []), ...(s.dismissed_findings || [])];
  const list = pool.filter((f) => (!cat || f.category === cat) && (!minSev || (SF_SEV_RANK[f.severity] || 0) >= minSev));
  const ops = canOperate();
  const realOpenCount = (s.findings || []).filter((f) => f.id && f.id !== 'waf' && (!cat || f.category === cat) && (!minSev || (SF_SEV_RANK[f.severity] || 0) >= minSev)).length;
  const allBtn = $('#sfReviewAll');
  if (allBtn) {
    allBtn.hidden = !ops || sfStatusFilter === 'dismissed' || realOpenCount === 0;
    allBtn.textContent = cat || minSev ? `批量消减筛选结果（${realOpenCount}）` : `全部消减（${realOpenCount}）`;
  }
  $('#findings').innerHTML = list.slice(0, 120).map((f) => {
    const dis = !!f.status;
    const tag = dis ? `<span class="chip ips-pill-active">${esc(f.linked ? '处置联动消减' : (SF_STATUS_LABEL[f.status] || f.status))}</span>` : '';
    const actBtn = !ops || !f.id || f.id === 'waf' ? ''
      : !dis
        ? `<button type="button" class="btn sm primary" data-sf-act="review" data-sf-id="${esc(f.id)}" data-sf-title="${esc(f.title)}">处置消减</button>`
        : (f.linked
          ? '<span class="muted" style="font-size:12px" title="随关联事件关闭或疑似成功核销自动消减；如需恢复请重开对应事件或撤销核销">随事件/疑似成功联动消减</span>'
          : `<button type="button" class="btn sm" data-sf-act="restore" data-sf-id="${esc(f.id)}" title="撤销处置，恢复计入攻击面风险指数与安全评估">恢复待处置</button>`);
    const metaLine = dis ? `<div class="sf-meta">${tag}${f.status_by ? `<span>处置人：${esc(f.status_by)}</span>` : ''}${f.status_at && !zero(f.status_at) ? `<span>${esc(fmtShort(f.status_at))}</span>` : ''}${f.status_note ? `<span>说明：${esc(f.status_note)}</span>` : ''}</div>` : '';
    return `<div class="finding${dis ? ' sf-dismissed' : ''}" style="border-left-color:${LV_COLOR[f.severity]}">
      <div class="ft">${badge(f.severity)}<span>${esc(f.title)}</span>${tag}<span class="spacer"></span><span class="muted">${esc(f.category)} · ${num(f.count)} 次</span></div>
      <div class="asset">${esc(f.asset)}</div><div class="ev">${esc(f.evidence)}</div>
      <div class="fix">处置建议：${esc(f.remediation)}</div>
      ${(f.ips || []).length ? `<div class="cell-chips"><span class="muted" style="font-size:12px">${f.category === '失陷迹象' ? '外连地址' : '来源'}</span>${f.ips.map((ip) => `<span class="chip ip clickable" data-ip="${esc(ip)}">${esc(ip)}</span>`).join('')}</div>` : ''}
      ${metaLine}
      <div class="sf-foot"><span class="muted" style="font-size:12px">${esc(fmtShort(f.first_seen))} ~ ${esc(fmtShort(f.last_seen))}</span><span class="spacer"></span>${actBtn}</div></div>`;
  }).join('') || `<div class="empty">${sfStatusFilter === 'dismissed' ? '暂无已处置的风险发现' : '未发现待处置的暴露面风险'}</div>`;
}

$$('#sfStatusSeg button').forEach((b) => b.addEventListener('click', () => {
  sfStatusFilter = b.dataset.s;
  $$('#sfStatusSeg button').forEach((x) => x.classList.toggle('active', x === b));
  renderSurfaceFindings();
}));
['#sfCatFilter', '#sfSevFilter'].forEach((s) => $(s)?.addEventListener('change', renderSurfaceFindings));

$('#findings')?.addEventListener('click', async (e) => {
  const b = e.target.closest('[data-sf-act]');
  if (!b) return;
  const id = b.dataset.sfId;
  if (b.dataset.sfAct === 'restore') {
    try {
      const r = await api('/api/surface/findings/review', 'POST', { ids: [id], status: '' });
      ui.toast(`已恢复为待处置，当前攻击面风险指数 ${r.surface_score}`);
      loadSurface().catch(console.error);
    } catch (err) { ui.toast(err.message, 'err'); }
    return;
  }
  const f = await ui.form({
    title: `处置风险发现 · ${b.dataset.sfTitle || id}`,
    message: '处置后将同步降低大屏「攻击面风险指数」、更新「安全评估」评分并从待处置列表移出（标记已修复后若再次观测到新发生将自动重开）。',
    ok: '确认处置',
    fields: [
      {
        name: 'status', label: '处置结论', type: 'select', value: 'fixed',
        options: [
          ['fixed', '已修复（已关闭端口、删除敏感文件或完成加固，复现自动重开）'],
          ['accepted', '风险接受（业务确需开放或已部署补偿控制）'],
          ['false_positive', '误报排除（正常业务路径，非真实风险）'],
        ],
      },
      { name: 'note', label: '处置说明', type: 'textarea', maxlength: 500, placeholder: '可选，如：已在防火墙收敛端口仅内网访问 / 已删除测试备份文件' },
    ],
  });
  if (!f) return;
  try {
    const r = await api('/api/surface/findings/review', 'POST', { ids: [id], status: f.status, note: (f.note || '').trim() });
    ui.toast(`已处置风险发现，当前攻击面风险指数 ${r.surface_score}（剩余待处置 ${num(r.findings_pending)} 项）`);
    loadSurface().catch(console.error);
  } catch (err) { ui.toast(err.message, 'err'); }
});

$('#sfReviewAll')?.addEventListener('click', async () => {
  const cat = $('#sfCatFilter')?.value || '';
  const sev = $('#sfSevFilter')?.value || '';
  const f = await ui.form({
    title: cat || sev ? '批量消减筛选的风险发现' : '全部消减待处置风险发现',
    message: '确认后将批量更新匹配的待处置风险发现，同步降低大屏「攻击面风险指数」与安全评估扣分，可随时切至“已处置”标签恢复。',
    ok: '确认批量消减',
    fields: [
      {
        name: 'status', label: '处置结论', type: 'select', value: 'fixed',
        options: [['fixed', '已修复'], ['accepted', '风险接受'], ['false_positive', '误报排除']],
      },
      { name: 'note', label: '批量处置说明', type: 'textarea', maxlength: 500, placeholder: '可选，如：已完成本轮暴露面整改闭环' },
    ],
  });
  if (!f) return;
  try {
    const r = await api('/api/surface/findings/review', 'POST', { all: true, category: cat, severity: sev, status: f.status, note: (f.note || '').trim() });
    ui.toast(`已批量消减 ${num(r.updated)} 项风险发现，攻击面风险指数降至 ${r.surface_score}`);
    loadSurface().catch(console.error);
  } catch (err) { ui.toast(err.message, 'err'); }
});

// ---------------- 数据源 ----------------
const SRC_STATUS = { tailing: '实时跟踪', reading: '读取中', done: '已完成', waiting: '等待文件', listening: '监听中', consuming: '消费中', error: '错误', starting: '启动中' };
const SRC_OK_SET = new Set(['tailing', 'reading', 'watching', 'listening', 'consuming', 'done']);
let srcCache = [];
let srcFilterMode = 'all';
window._netsaQueuesCache = null;

window.renderSourceQueueKpis = function renderSourceQueueKpis(r) {
  if (r !== undefined) window._netsaQueuesCache = r;
  const data = window._netsaQueuesCache;
  const qCard = $('#srcKpiQueue');
  const whCard = $('#srcKpiWh');
  if (!qCard && !whCard) return;
  if (!data) {
    if (qCard) {
      qCard.innerHTML = `<div class="kpi-head"><span class="label">队列与云日志通道</span><span class="kpi-tag">Kafka / Redis</span></div><div class="value" style="color:var(--muted)">0</div><div class="sub">支持阿里 SLS · 腾讯 CLS · 华为 LTS</div>`;
    }
    if (whCard) {
      whCard.innerHTML = `<div class="kpi-head"><span class="label">Webhook 批量推送</span><span class="kpi-tag">HTTP GZIP</span></div><div class="value" style="color:var(--purple)">0</div><div class="sub">请求 0 · 失败 0</div>`;
    }
    return;
  }
  const kafka = data.kafka || [], redis = data.redis || [];
  const whs = data.webhook?.stats || {};
  const qTotal = kafka.length + redis.length;
  const qActive = [...kafka, ...redis].filter((x) => x.status === 'consuming' || x.running).length;
  const qErr = [...kafka, ...redis].filter((x) => x.status === 'error' || x.error).length;
  if (qCard) {
    qCard.innerHTML = `<div class="kpi-head"><span class="label">队列与云日志通道</span><span class="kpi-tag ${qErr ? 'risk' : qActive ? 'good' : ''}">${qErr ? `异常 ${qErr}` : qActive ? `消费中 ${qActive}` : '按需接入'}</span></div>`
      + `<div class="value" style="color:${qErr ? 'var(--critical)' : qActive ? 'var(--ok)' : 'var(--text)'}">${num(qTotal)}</div>`
      + `<div class="sub">Kafka/云日志 ${num(kafka.length)} · Redis ${num(redis.length)}</div>`;
  }
  if (whCard) {
    whCard.innerHTML = `<div class="kpi-head"><span class="label">Webhook 批量推送</span><span class="kpi-tag ${whs.rate_limited ? 'warn' : whs.accepted ? 'good' : ''}">${whs.rate_limited ? `限流 ${numShort(whs.rate_limited)}` : 'HTTP GZIP'}</span></div>`
      + `<div class="value" style="color:var(--purple)">${numBig(whs.accepted || 0)}</div>`
      + `<div class="sub">请求 ${numShort(whs.requests || 0)} · 失败 ${numShort(whs.failed || 0)}</div>`;
  }
};

function renderSrcRows() {
  const q = ($('#srcSearch')?.value || '').trim().toLowerCase();
  const isIssue = (s) => !!(s.silent || s.last_error || s.status === 'error' || (s.failed || 0) > 0);
  const isActive = (s) => (s.lines || 0) > 0 || (s.parsed || 0) > 0;
  let rows = srcCache.filter((s) => {
    if (srcFilterMode === 'active' && !isActive(s)) return false;
    if (srcFilterMode === 'issue' && !isIssue(s)) return false;
    if (q && !(`${s.name || ''} ${s.path || ''} ${s.detected || ''} ${s.type || ''}`).toLowerCase().includes(q)) return false;
    return true;
  });
  // 有异常优先置顶，其次按日志行数倒序，让活跃数据源立即可见
  rows = rows.slice().sort((a, b) => {
    const ia = isIssue(a) ? 1 : 0, ib = isIssue(b) ? 1 : 0;
    if (ia !== ib) return ib - ia;
    const la = (a.lines || 0) + (a.parsed || 0), lb = (b.lines || 0) + (b.parsed || 0);
    if (la !== lb) return lb - la;
    return String(a.name || '').localeCompare(String(b.name || ''));
  });
  const stDot = (s) => {
    if (s.silent || s.status === 'error' || s.last_error) return 'st-err';
    if (s.status === 'waiting' || s.status === 'starting') return 'st-warn';
    if (SRC_OK_SET.has(s.status)) return 'st-ok';
    return 'st-idle';
  };
  $('#srcTable').innerHTML = `<thead><tr><th>名称</th><th>路径 / 地址</th><th>类型</th><th>识别格式</th><th>运行状态</th><th class="num">行数</th><th class="num">解析成功</th><th class="num">失败</th><th>最近事件</th><th>最近失败样例</th></tr></thead><tbody>${
    rows.map((s) => `<tr><td class="src-name" title="${esc(s.name)}">${esc(s.name)}</td><td class="src-path" title="${esc(s.path)}">${esc(s.path)}</td><td class="muted">${esc(s.type)}</td><td>${s.detected ? `<span class="chip fmt-chip">${esc(s.detected)}</span>` : '<span class="muted">—</span>'}</td>
      <td>${s.silent ? `<b class="lv-critical" title="超过 ${esc(s.silence)} 没有新日志，已推送断流告警">● 断流</b> <span class="muted">最后 ${esc(fmtShort(s.last_active))}</span><br>` : ''}<span class="src-st ${stDot(s)}"><i></i>${esc(SRC_STATUS[s.status] || s.status)}</span>${s.last_error ? `<div class="lv-high" style="font-size:11.5px">${esc(s.last_error)}</div>` : ''}${s.time_offset
        ? `<div class="lv-medium" style="font-size:11.5px" title="日志时间与实际时间相差整时区，已自动校正（当前时区 ${esc(meta.timezone || '本地时区')}）。">时区已校正 ${esc(s.time_offset)}</div>` : ''}</td>
      <td class="num">${num(s.lines)}</td><td class="num">${num(s.parsed)}</td><td class="num">${s.failed ? `<span class="lv-medium">${num(s.failed)}</span>` : '<span class="muted">0</span>'}</td>
      <td class="nowrap muted">${esc(fmtShort(s.last_event))}</td><td class="src-fail" title="${esc(s.sample_failed || '')}">${s.sample_failed ? esc(s.sample_failed) : '<span class="muted">—</span>'}</td></tr>`).join('') || empty(10, srcCache.length ? '当前筛选条件下无匹配数据源' : '未配置数据源')}</tbody>`;
}
$('#srcFilterSeg')?.addEventListener('click', (e) => {
  const b = e.target.closest('button[data-f]');
  if (!b) return;
  srcFilterMode = b.dataset.f;
  $$('button', $('#srcFilterSeg')).forEach((x) => x.classList.toggle('active', x === b));
  renderSrcRows();
});
$('#srcSearch')?.addEventListener('input', renderSrcRows);

async function loadSources() {
  const r = await api('/api/sources');
  const rt = r.runtime || {};
  const srcs = r.sources || [];
  srcCache = srcs;
  let sumParsed = 0, sumFailed = 0, upCnt = 0, activeFlowCnt = 0, silentCnt = 0, errCnt = 0;
  for (const s of srcs) {
    sumParsed += s.parsed || 0;
    sumFailed += s.failed || 0;
    if (!s.silent && !s.last_error && SRC_OK_SET.has(s.status)) upCnt++;
    if ((s.lines || 0) > 0 || (s.parsed || 0) > 0) activeFlowCnt++;
    if (s.silent) silentCnt++;
    if (s.last_error || s.status === 'error') errCnt++;
  }
  const parseRate = sumParsed + sumFailed > 0 ? ((sumParsed * 100) / (sumParsed + sumFailed)).toFixed(1) + '%' : '100%';
  const issueCnt = srcs.filter((s) => s.silent || s.last_error || s.status === 'error' || (s.failed || 0) > 0).length;
  const fBtns = $$('#srcFilterSeg button');
  if (fBtns.length === 3) {
    fBtns[0].textContent = `全部 (${srcs.length})`;
    fBtns[1].textContent = `有流量 (${activeFlowCnt})`;
    fBtns[2].textContent = issueCnt ? `异常 (${issueCnt})` : '异常';
  }
  const skEl = $('#srcKpis');
  if (skEl) {
    const healthTag = errCnt ? `<span class="kpi-tag risk">异常 ${errCnt}</span>` : silentCnt ? `<span class="kpi-tag warn">断流 ${silentCnt}</span>` : `<span class="kpi-tag good">运行正常</span>`;
    skEl.innerHTML = `
      <div class="kpi" style="--kc:var(--accent)"><div class="kpi-head"><span class="label">日志数据源</span>${healthTag}</div><div class="value" style="color:var(--hl)">${num(upCnt)}<small>/ ${num(srcs.length)}</small></div><div class="sub">有流量 ${num(activeFlowCnt)} · 运行 ${esc(rt.uptime || '-')} · ${rt.heap_mb ?? '-'} MB</div></div>
      <div class="kpi" style="--kc:#3a8bff"><div class="kpi-head"><span class="label">累计解析事件</span><span class="kpi-tag good">成功率 ${parseRate}</span></div><div class="value">${numBig(r.processed)}</div><div class="sub">成功 ${numShort(sumParsed)} · 失败 ${numShort(sumFailed)}</div></div>
      <div class="kpi" style="--kc:#52c41a" id="srcKpiQueue"></div>
      <div class="kpi" style="--kc:#b37feb" id="srcKpiWh"></div>`;
    window.renderSourceQueueKpis();
  }
  $('#procCount').textContent = `${num(srcs.length)} 个数据源 · 已处理 ${num(r.processed)} 条`;
  renderSrcRows();
  renderDataQuality(srcs);
  const sl = r.syslog || {};
  $('#caps').innerHTML = `<div class="kv">
    <div class="k">IP 溯源数据源</div><div>${(meta.geo_providers || []).map((p) => `<span class="chip">${esc(SRC[p] || p)}</span>`).join('') || '<span class="lv-high">未配置</span>'}</div>
    <div class="k">WHOIS / RDAP</div><div>${meta.rdap ? '已启用（IP 详情按需查询）' : '未启用'}</div>
    <div class="k">特征规则</div><div>${meta.rules} 条（本次命中 ${num(meta.rules_hit || 0)} 条）+ 行为检测（CC / 扫描 / 爆破 / 洪水）</div>
    <div class="k">时区</div><div>${esc(meta.timezone || '服务器本地时区')}${meta.time_correction ? ' · <span class="muted">自动校正整时区偏移</span>' : ''}</div>
    <div class="k">Syslog 接收</div><div>${sl.enabled ? `UDP ${esc(sl.udp || '-')} · TCP ${esc(sl.tcp || '-')}${sl.tls ? ` · TLS ${esc(sl.tls)}` : ''}${sl.allowlist ? ' · <span class="nt-on">发送端白名单</span>' : ''}${sl.rate_limit ? ` · 限速 ${num(sl.rate_limit)} 条/秒` : ''}` : '未启用'}</div>
    <div class="k">断流告警</div><div>${esc(r.silence ? r.silence : '未配置')}</div>
    <div class="k">内网网段</div><div>${(meta.intranet || []).length ? (meta.intranet || []).map((n) => `<span class="chip">${esc(n)}</span>`).join('') : '<span class="muted">内置 RFC1918 / 回环 / 链路本地 / CGNAT</span>'}</div>
    <div class="k">对外发布服务</div><div>${meta.exposure
      ? `已启用 · ${num(meta.exposure_rules || 0)} 条映射${meta.exposure_muted ? ` · 已过滤 ${num(meta.exposure_muted)} 次未发布探测` : ''}${meta.exposure_candidates ? ` · <span class="lv-medium">候选 ${num(meta.exposure_candidates)} 个</span>` : ''}`
      : '未启用 <span class="muted">（防火墙日志由会话证据研判自动处理）</span>'}</div>
    <div class="k">反向代理识别</div><div>${(meta.proxies || []).length
      ? (meta.proxies || []).map((p) => p.trusted
        ? `<div><span class="nt-on">已信任</span> <span class="mono">${esc(p.ip)}</span> <span class="muted">${num(p.requests)} 次 · 约 ${num(p.clients)} 客户端</span></div>`
        : `<div><span class="lv-medium">待确认</span> <span class="mono">${esc(p.ip)}</span> <span class="muted">疑似公网 CDN / 代理节点</span></div>`).join('')
      : '<span class="muted">自动识别内网反向代理</span>'}</div>
    <div class="k">会话证据研判</div><div>${meta.exposure_reach
      ? `已开启${meta.exposure_unreached ? ` · 已过滤 ${num(meta.exposure_unreached)} 次无效探测` : ''}${meta.exposure_learned ? ` · <span class="nt-on">自动识别 ${num(meta.exposure_learned)} 个对外服务</span>` : ''}`
        + (meta.exposure_policies || []).map((p) => `<div class="exp-pol"><span class="lv-medium">可疑放行策略</span> 「${esc(p.policy || '未命名')}」 ${esc(p.src_zone || '?')} → ${esc(p.dst_zone || '?')} 放行 ${num(p.permits)} 次 · 端口 ${esc((p.top_ports || []).join('、'))}</div>`).join('')
      : '未开启'}</div>
    <div class="k">告警归档</div><div>${meta.archive ? '<span class="nt-on">PostgreSQL 已启用</span>' : '<span class="muted">未启用（配置 archive.dsn 长期留存）</span>'}</div>
    <div class="k">协议与格式覆盖</div><div><div class="chips"><span class="chip">Web / 代理 / WAF (14)</span><span class="chip">防火墙 / IDS / IPS (14)</span><span class="chip">主机 / 云原生 / DB (18)</span><span class="chip">AI 推理审计 (10)</span><span class="chip">Kafka / Redis / Webhook</span></div><details class="dq-fmt" style="margin-top:4px"><summary>查看 65+ 支持的完整日志格式清单</summary><div class="muted" style="margin-top:6px;line-height:1.7">Web/WAF：nginx、Apache、IIS W3C、HAProxy、Envoy/Istio、APISIX、Kong、NPM、Cloudflare、雷池/云 WAF、ModSecurity、naxsi、OpenResty、netsa-shield；边界/IDS：CEF/LEEF、Suricata/Snort、Zeek、iptables/UFW/firewalld/nftables、pfSense/OPNsense、Windows 防火墙、Cisco ASA/FTD、Palo Alto、FortiGate/华为 USG/H3C/深信服/山石；服务器/云/DB：Linux SSH/sudo/su/cron/journald、Windows AD Kerberos、Sysmon/auditd/Wazuh、K8s API、Falco、CloudTrail/ActionTrail/CloudAudit/CTS、JumpServer、Postfix/Dovecot/Exchange、MySQL/PG/MSSQL/Redis/MongoDB、DNS；AI 审计：阿里云百炼、腾讯云混元、华为云 ModelArts/盘古、Bedrock、Azure OpenAI、One-API、LiteLLM、vLLM、Ollama。</div></details></div>
    <div class="k">版本</div><div>NETSA ${esc(meta.version)} · ${esc(rt.go || '')} · 启动于 ${esc(fmtTime(meta.started))}</div></div>`;
  if (meta.archive) await loadArchiveStatus();
  await loadSenders();
}
// 数据质量：按数据源（通配符 / 自动发现的多个文件合并为一组）汇总解析成功率与 Web 字段覆盖，给出补字段的建议
const DQ_FIELDS = {
  host: ['站点名', '多站点日志无法区分被攻击的站点（记录 $host）'],
  ua: ['User-Agent', '无法按客户端识别扫描器与自动化工具'],
  client_ip: ['代理头', '经 CDN / 反向代理访问时攻击会记在代理地址上（记录 $http_x_forwarded_for；直连的站点可忽略）', true],
  request_time: ['请求耗时', '无法判断慢速攻击与业务受损（记录 $request_time）'],
  upstream: ['后端响应码', '无法用后端响应码复核攻击是否成功（记录 $upstream_status）'],
  request_length: ['请求长度', 'WebShell 交互与上传的识别会变弱（记录 $request_length）'],
  body: ['请求体', '看不到 POST 载荷：接入 WAF 判定，或 JSON 日志记录 $request_body', true],
  tls: ['TLS 指纹', '无法比对轮换出口的同一工具（记录 $ssl_protocol $ssl_cipher）', true],
};
function dqGroups(list) {
  const g = new Map();
  for (const s of list) {
    const key = s.group || s.name;
    const a = g.get(key) || { name: key, files: 0, lines: 0, parsed: 0, failed: 0, skipped: 0, web: 0, fields: {}, silent: false, offset: '' };
    a.files++; a.lines += s.lines || 0; a.parsed += s.parsed || 0; a.failed += s.failed || 0; a.skipped += s.skipped || 0; a.web += s.web || 0;
    for (const [k, v] of Object.entries(s.fields || {})) a.fields[k] = (a.fields[k] || 0) + v;
    a.silent = a.silent || s.silent; a.offset = a.offset || s.time_offset || '';
    g.set(key, a);
  }
  return [...g.values()];
}
function renderDataQuality(list) {
  const groups = dqGroups(list).filter((a) => a.lines > 0);
  $('#dqPanel').hidden = !groups.length;
  if (!groups.length) return;
  const rows = groups.map((a) => {
    const tried = a.lines - a.skipped;
    const rate = tried > 0 ? a.parsed / tried : 1;
    const tips = [];
    if (tried >= 20 && rate < 0.95) tips.push(`<li class="lv-medium">解析失败 ${(100 - rate * 100).toFixed(1)}%：检查日志格式，失败样例见上表；自定义格式可把 log_format 填到数据源的 log_format</li>`);
    if (a.silent) tips.push('<li class="lv-high">已断流：确认日志仍在写入、路径与权限没有变化</li>');
    if (a.offset) tips.push(`<li class="muted">时间已自动校正 ${esc(a.offset)}：日志产生方的时区与配置不一致</li>`);
    let cov = '<span class="muted">—</span>';
    if (a.web > 0) {
      cov = Object.entries(DQ_FIELDS).map(([k, [label, tip, optional]]) => {
        const p = (a.fields[k] || 0) / a.web;
        const cls = p >= 0.95 ? 'dq-on' : p >= 0.05 ? 'dq-part' : 'dq-off';
        if (p < 0.05) tips.push(`<li class="${optional ? 'muted' : ''}">${optional ? '可选：' : ''}缺少${esc(label)}：${esc(tip)}</li>`);
        return `<span class="chip ${cls}" title="${esc(label)}：${(p * 100).toFixed(0)}% 的访问记录了该字段">${p >= 0.95 ? '✓' : p >= 0.05 ? '◐' : '✗'} ${esc(label)}</span>`;
      }).join('');
    }
    return `<tr><td>${esc(a.name)}${a.files > 1 ? ` <span class="muted">（${a.files} 个文件）</span>` : ''}</td>
      <td class="num">${num(a.parsed)}</td><td class="num ${rate < 0.95 && tried >= 20 ? 'lv-medium' : ''}">${tried > 0 ? (rate * 100).toFixed(1) + '%' : '-'}</td>
      <td class="dq-cov">${cov}</td><td>${tips.length ? `<ul class="dq-tips">${tips.join('')}</ul>` : '<span class="nt-on">正常</span>'}</td></tr>`;
  }).join('');
  $('#dqTable').innerHTML = `<thead><tr><th>数据源</th><th class="num">解析成功</th><th class="num">成功率</th><th>Web 日志字段</th><th>建议</th></tr></thead><tbody>${rows}</tbody>`;
}
$('#dqCopy').addEventListener('click', async (e) => {
  try { await navigator.clipboard.writeText($('#dqFormat').textContent); e.currentTarget.textContent = '已复制'; } catch (_) { e.currentTarget.textContent = '复制失败，请手动选择'; }
});

const fmtBytes = (b) => (b >= 1 << 30 ? (b / (1 << 30)).toFixed(2) + ' GB' : b >= 1 << 20 ? (b / (1 << 20)).toFixed(1) + ' MB' : Math.round(b / 1024) + ' KB');
async function loadArchiveStatus() {
  const st = await api('/api/archive/status');
  $('#arcPanel').hidden = false;
  const conn = st.connected ? '<span class="nt-on">● 已连接</span>' : '<span class="lv-high">● 未连接（后台自动重试，期间告警在内存队列中缓冲）</span>';
  $('#arcSummary').textContent = `${st.server || ''} · ${st.retention_years > 0 ? `至少保留最近 ${st.retention_years} 年` : '永久保留'}`;
  const errRecent = st.last_error && !zero(st.last_error_at) && (zero(st.last_write) || st.last_error_at > st.last_write);
  const parts = (st.partitions || []).map((p) => `<tr><td class="mono">${esc(p.name)}</td>
    <td class="nowrap">${p.default ? '<span class="muted">默认分区（超出月分区范围的数据）</span>' : `${esc(fmtTime(p.from).slice(0, 10))} ~ ${esc(fmtTime(p.to).slice(0, 10))}`}</td>
    <td class="num">${num(p.rows)}</td><td class="num">${esc(fmtBytes(p.bytes))}</td></tr>`).join('');
  $('#arcBody').innerHTML = `<div class="arc-grid"><div class="kv">
      <div class="k">连接状态</div><div>${conn}</div>
      <div class="k">已写入</div><div>${num(st.written)} 条 <span class="muted">（本次启动以来）</span></div>
      <div class="k">待写入队列</div><div>${num(st.queued)} 条</div>
      <div class="k">丢弃</div><div>${st.dropped ? `<span class="lv-high">${num(st.dropped)} 条</span> <span class="muted">（队列满或数据无法写入）</span>` : '0'}</div>
      <div class="k">重复跳过</div><div>${num(st.duplicates)} 条 <span class="muted">（同一份日志被重复分析时，已归档的告警不会重复写入）</span></div>
      ${st.retention_years > 0 ? `<div class="k">超出保留期</div><div>${num(st.expired)} 条 <span class="muted">（早于保留期的告警不写入，过期分区每小时自动清理）</span></div>` : ''}
      <div class="k">写入失败批次</div><div>${st.failed_batches ? `<span class="lv-medium">${num(st.failed_batches)}</span>（已自动重试）` : '0'}</div>
      <div class="k">最近写入</div><div>${esc(fmtTime(st.last_write))}</div>
      ${st.last_error ? `<div class="k">最近错误</div><div class="${errRecent ? 'arc-err' : 'muted'}">${esc(fmtTime(st.last_error_at))} ${esc(st.last_error)}${errRecent ? '' : '（已恢复）'}</div>` : ''}
    </div>
    <div class="scroll"><table class="table"><thead><tr><th>分区</th><th>时间范围</th><th class="num">行数（估算）</th><th class="num">占用空间</th></tr></thead><tbody>${parts || empty(4, st.connected ? '暂无分区' : '未连接')}</tbody></table></div></div>`;
}
$$('.exports .btn[data-fmt]').forEach((b) => b.addEventListener('click', () => {
  window.location.href = `/api/export/blocklist?format=${b.dataset.fmt}&level=${$('#blLevel').value}`;
}));

// ---------------- IP 溯源详情 ----------------
const drawer = $('#drawer');
const mask = $('#drawerMask');
let miniChart = null;
function closeDrawer() {
  drawer.classList.remove('open');
  mask.classList.remove('open');
  if (miniChart) { miniChart.dispose(); miniChart = null; } // 小地图的涟漪动画不随抽屉关闭而停止
}
$('#drawerClose').onclick = closeDrawer;
mask.onclick = closeDrawer;
document.addEventListener('keydown', (e) => {
  if (e.key !== 'Escape') return;
  if (!$('#pwModal').hidden) { if (!pwForced) closePasswordForm(); return; }
  if (!$('#userModal').hidden) { closeUserForm(); return; }
  if (!$('#ntModal').hidden) closeRobotForm();
  else closeDrawer();
});

async function openIP(ip) {
  exitMapFull(); // 攻击源详情在地图面板之外，全屏时看不到
  let d;
  try { d = await api('/api/ip/' + encodeURIComponent(ip)); } catch (e) { return; }
  const s = d.summary;
  const p = d.profile;
  const g = p.geo || {};
  drawer.classList.add('open');
  mask.classList.add('open');
  const tags = Object.keys(p.tags || {}).map((t) => `<span class="chip">${esc(t)}</span>`).join('');
  const intel = (p.intel || []).map((t) => `<span class="chip warn">情报: ${esc(t)}</span>`).join('');
  // 失陷迹象：外连恶意地址、安全设备报出的恶意软件、周期性外连（该地址是本方主机，不是外部攻击者）
  const comp = ['恶意外连', '恶意软件/远控', '可疑外连', 'DNS隧道', '带外探测回连', 'DGA域名', '挖矿'].filter((c) => (p.categories || {})[c]);
  const compBanner = comp.length ? `<div class="comp-banner">⚠ 该主机疑似已失陷（${comp.map(esc).join('、')}）：请立即隔离排查，详见“安全评估 → 失陷研判”
    <button type="button" class="btn sm" data-chain-open="${esc(ip)}">查看资产攻击链路 ›</button></div>` : '';
  const wlBtn = isAdmin() ? ` <button type="button" class="btn sm" data-wl-ip="${esc(ip)}" title="信任的来源（自有监控、内部扫描器、合作方接口）：之后只统计流量、不做攻击检测">加入白名单</button>` : '';
  const bk = d.block;
  const bkBadge = bk
    ? (bk.status === 'active'
      ? ` <span class="chip ips-pill-active" title="IPS 封禁生效中，到期 ${esc(fmtShort(bk.expires))}">IPS 已封禁</span>`
      : bk.status === 'pending' ? ' <span class="chip warn">封禁待审批</span>' : ' <span class="chip">IPS 观察记录</span>')
    : '';
  const bkBtn = canOperate() && meta.block && !g.private && (!bk || bk.status === 'observed')
    ? ` <button type="button" class="btn sm danger" data-ip-block="${esc(ip)}" title="通过 IPS 联动封禁该公网来源 IP">${isAdmin() ? '联动封禁' : '申请封禁'}</button>`
    : '';
  $('#drawerTitle').innerHTML = `<div class="ipbig">${esc(ip)} ${badge(s.level)} <span style="font-size:14px">威胁评分 <b style="color:${LV_COLOR[s.level]}">${Math.round(s.score)}</b></span>${bkBadge}${bkBtn}${wlBtn}</div><div>${intel}${tags}</div>${compBanner}`;

  const loc = [g.country, g.province, g.city, g.district].filter(Boolean).filter((v, i, a) => a.indexOf(v) === i).join(' / ') || '未知';
  const coord = g.has_coord
    ? `${(+g.lat || 0).toFixed(4)}, ${(+g.lon || 0).toFixed(4)}${g.accuracy_km ? ` (±${g.accuracy_km} km)` : ''} <span class="muted">${esc(COORD[g.coord_source] || '')}</span>`
    : '<span class="muted">无（定位库中无该地址）</span>';
  const proxies = Object.keys(p.proxies || {});
  const sources = (g.sources || []).map((r) => `<tr><td>${esc(SRC[r.source] || r.source)}</td><td>${esc(r.country)}${r.country_code ? ` (${esc(r.country_code)})` : ''}</td><td>${esc(r.province || '-')}</td><td>${esc(r.city || '-')}${r.district ? ' ' + esc(r.district) : ''}</td><td>${esc(r.isp || r.as_org || '-')}</td><td>${r.asn ? 'AS' + r.asn : '-'}</td><td class="mono">${r.lat || r.lon ? `${r.lat.toFixed(3)}, ${r.lon.toFixed(3)}` : '-'}</td></tr>`).join('');

  const chainSteps = PHASES.map((ph) => {
    const c = (d.chain || []).find((x) => x.phase === ph);
    return `<div class="step ${c ? 'on' : ''}"><div>${PHASE[ph]}</div><div class="n">${c ? num(c.count) : 0}</div><div class="t">${c ? esc(fmtShort(c.first)) : '未出现'}</div></div>`;
  }).join('');
  const rules = (d.rules || []).map((r) => `<tr><td>${esc(r.name)}<div class="muted mono">${esc(r.id)}</div></td><td>${badge(r.severity)}</td><td class="num" title="命中次数，含按规则节流未生成告警的重复命中">${num(r.count)}</td><td class="num" title="同一 IP 同一规则在节流窗口内最多生成的告警条数">${num(r.alerts == null ? r.count : r.alerts)}</td></tr>`).join('');
  const targets = sortedEntries(p.targets, 15).map(([k, v]) => `<tr><td class="mono">${esc(k)}</td><td>${num(v)}</td></tr>`).join('');
  const ports = sortedEntries(p.ports, 30).map(([k, v]) => `<span class="chip">${esc(k)} × ${v}</span>`).join('');
  const status = sortedEntries(p.status, 10).map(([k, v]) => `<span class="chip">${esc(k)} × ${v}</span>`).join('');
  const uas = sortedEntries(p.uas, 8).map(([k, v]) => `<div class="mono">${esc(k)} <span class="muted">× ${v}</span></div>`).join('');
  const recent = (p.recent || []).slice().reverse().map((a) => `<tr><td class="nowrap muted">${esc(fmtShort(a.time))}</td><td>${badge(a.severity)} ${esc(a.name)}</td><td>${resTag(a.result, a.proven)}${alertReviewTag(a)}</td><td class="mono">${esc(a.target)}</td><td class="evidence"><div class="ev-clamp" title="${esc(a.evidence)}">${esc(a.evidence)}</div></td></tr>`).join('');

  const v6 = ip.includes(':');
  const advice = [];
  if (s.success_pending > 0) advice.push('存在待核查的疑似成功攻击，请优先排查被攻击资产是否已失陷（检查进程、计划任务、WebShell 与异常外连）。');
  if ((s.categories || []).includes('暴力破解')) advice.push('存在暴力破解行为：检查相关账号登录记录，启用登录失败锁定与多因素认证。');
  if (g.hosting) advice.push('来源为 IDC/云主机，通常为被控肉鸡或攻击者租用的 VPS，可向其云厂商提交滥用投诉（见 WHOIS 中的 abuse 邮箱）。');
  if (g.proxy) advice.push('来源被标记为代理/VPN 出口，攻击者真实位置可能在其后方，需结合其他线索综合研判。');
  if (proxies.length) advice.push(`该 IP 经 ${proxies.join('、')} 转发，已根据 X-Forwarded-For 还原真实来源，封禁请在 CDN/WAF 或应用层基于真实 IP 进行。`);
  const rel = d.related;
  if (rel && rel.strong > 0) advice.push(`发现 ${rel.strong} 个强关联攻击源（疑似同一攻击者或团伙），建议与该 IP 一并处置。`);
  if (rel && rel.subnet_count >= 2) advice.push(`同网段 ${rel.subnet} 内另有 ${rel.subnet_count} 个攻击源，可考虑按网段封禁。`);
  advice.push(s.level === 'critical' || s.level === 'high' ? '建议立即封禁，并持续关注同网段/同 ASN 的关联攻击。' : '建议加入观察名单，若持续出现攻击行为再进行封禁。');
  const relRows = (rel?.related || []).map((r) => `<tr class="clickable" data-ip="${esc(r.ip)}"><td class="ip nowrap">${esc(r.ip)}</td>`
    + `<td class="nowrap">${scoreBar(r.score, r.score >= 60 ? 'high' : 'medium')}</td><td>${badge(r.level)}</td>`
    + `<td class="reasons">${r.reasons.map((x) => `<span class="chip">${esc(x)}</span>`).join('')}</td><td class="muted">${esc(r.location || '')}</td></tr>`).join('');
  const relHTML = rel ? `
    <h4>同源关联分析 <span class="muted" style="font-weight:400">比对 ${num(rel.scanned)} 个攻击源</span></h4>
    <div class="kv">
      <div class="k">所在网段</div><div><span class="mono">${esc(rel.subnet || '-')}</span> <span class="muted">同网段攻击源 ${num(rel.subnet_count)} 个</span></div>
      <div class="k">自治系统</div><div>${rel.asn ? `AS${rel.asn} <span class="muted">同 ASN 攻击源 ${num(rel.asn_count)} 个</span>` : '-'}</div>
      <div class="k">关联结论</div><div>${rel.strong
        ? `<b style="color:${LV_COLOR.high}">${rel.strong} 个强关联攻击源，疑似同一攻击者或团伙</b>`
        : relRows ? `${num(rel.total)} 个弱关联攻击源，需结合其他线索研判` : '未发现同源攻击者'}${rel.total > rel.related.length ? ` <span class="muted">（共 ${num(rel.total)} 个，列出关联度最高的 ${rel.related.length} 个）</span>` : ''}</div>
    </div>
    ${relRows ? `<div class="scroll"><table class="table"><thead><tr><th>IP</th><th>关联度</th><th>等级</th><th>关联依据</th><th>归属地</th></tr></thead><tbody>${relRows}</tbody></table></div>` : ''}` : '';

  $('#drawerBody').innerHTML = `
    <h4>溯源定位</h4>
    <div class="kv">
      ${g.label ? `<div class="k">所属网段</div><div><span class="chip warn">${esc(g.label)}</span>${g.private ? ' <span class="muted">内网攻击源</span>' : ''}</div>` : ''}
      <div class="k">归属地</div><div><b>${esc(loc)}</b></div>
      <div class="k">运营商</div><div>${esc(g.isp || '-')}</div>
      <div class="k">自治系统</div><div>${g.asn ? `AS${g.asn} ${esc(g.as_org || '')}` : '-'}</div>
      <div class="k">网络类型</div><div>${esc(g.net_type || '-')}</div>
      <div class="k">经纬度</div><div>${coord}</div>
      <div class="k">时区</div><div>${esc(g.timezone || '-')}</div>
      <div class="k">反向解析</div><div class="mono">${esc(g.rdns || '-')}</div>
      <div class="k">定位置信度</div><div>${esc(CONF[g.confidence] || '-')}${g.enriched ? '' : ' <span class="muted">（仅离线库，等级达到阈值后自动进行在线深度溯源）</span>'}</div>
      ${proxies.length ? `<div class="k">转发链路</div><div>经 <span class="mono">${esc(proxies.join(', '))}</span> 转发<div class="mono muted">X-Forwarded-For: ${esc(p.last_xff || '')}</div></div>` : ''}
    </div>
    ${(g.notes || []).map((n) => `<div class="note">• ${esc(n)}</div>`).join('')}
    <h4>多源定位比对</h4>
    <div class="table-wrap"><table class="table"><thead><tr><th>数据源</th><th>国家</th><th>省/州</th><th>城市</th><th>运营商/组织</th><th>ASN</th><th>坐标</th></tr></thead><tbody>${sources || empty(7)}</tbody></table></div>
    ${g.has_coord ? '<div class="chart mini-map" id="cMiniMap"></div>' : ''}
    <div style="margin-top:8px"><button type="button" class="btn" id="rdapBtn">查询 WHOIS / RDAP 注册信息</button></div>
    <div id="rdapBox"></div>

    <h4>攻击画像</h4>
    <div class="kv">
      <div class="k">首次出现</div><div>${esc(fmtTime(p.first_seen))}</div>
      <div class="k">最近活动</div><div>${esc(fmtTime(p.last_seen))}</div>
      <div class="k">事件统计</div><div>总计 ${num(p.events)} · Web 请求 ${num(p.web_reqs)} · 防火墙 ${num(p.fw_events)}（拒绝 ${num(p.denied)}）</div>
      <div class="k">攻击统计</div><div>攻击命中 ${num(p.attacks)} 次 · ${p.successes ? (s.success_pending > 0 ? `<span class="res-success">疑似成功 ${num(s.success_pending)}</span>${s.success_pending < p.successes ? ` <span class="muted">（累计 ${num(p.successes)}，已消减 ${num(p.successes - s.success_pending)}）</span>` : ''}` : `<span class="succ-done">疑似成功 ${num(p.successes)}（已全部消减）</span>`) : '<span class="muted">疑似成功 0</span>'} · 结果分布 ${sortedEntries(p.results, 6).map(([k, v]) => `${esc(RESULT[k] || k)} ${v}`).join(' / ')}</div>
    </div>
    <h4>攻击链</h4><div class="chain">${chainSteps}</div>
    ${(d.techniques || []).length ? `<h4>ATT&amp;CK 技术</h4><div class="chips">${d.techniques.map((t) => `<span class="chip" title="${esc(t.tactic_name)} · ${esc(t.name)}">${esc(t.id)} ${esc(t.name)} <span class="muted">${esc(t.tactic_name)} × ${num(t.hits)}</span></span>`).join('')}</div>` : ''}
    <h4>命中规则 <small style="font-weight:400">同一规则在 10 分钟窗口内只生成前若干条告警，其余重复命中只计次数</small></h4><table class="table"><thead><tr><th>规则</th><th>等级</th><th class="num">命中</th><th class="num">告警</th></tr></thead><tbody>${rules || empty(4)}</tbody></table>
    <h4>攻击目标 TOP</h4><table class="table"><thead><tr><th>目标</th><th>次数</th></tr></thead><tbody>${targets || empty(2)}</tbody></table>
    ${ports ? `<h4>探测端口</h4><div class="chips">${ports}</div>` : ''}
    ${status ? `<h4>响应状态码</h4><div class="chips">${status}</div>` : ''}
    ${uas ? `<h4>User-Agent</h4>${uas}` : ''}
    <h4>最近告警${meta.archive ? ' <button type="button" class="btn" id="hsFromIP" style="margin-left:8px;font-weight:400">查看全部历史告警（归档库）</button>' : ''}${canOperate() && meta.rawlog ? ' <button type="button" class="btn" id="rawFromIP" style="margin-left:8px;font-weight:400">检索原始日志</button>' : ''}</h4><div class="scroll"><table class="table"><thead><tr><th>时间</th><th>规则</th><th>结果</th><th>目标</th><th>证据</th></tr></thead><tbody>${recent || empty(5)}</tbody></table></div>
    ${relHTML}
    <h4>处置建议</h4>
    ${advice.map((a) => `<div class="note" style="color:var(--good-text)">• ${esc(a)}</div>`).join('')}
    <pre class="cmd"># Linux iptables
${v6 ? 'ip6tables' : 'iptables'} -I INPUT -s ${esc(ip)} -j DROP
# nginx
deny ${esc(ip)};
# firewalld
firewall-cmd --permanent --add-rich-rule='rule family="${v6 ? 'ipv6' : 'ipv4'}" source address="${esc(ip)}" drop' &amp;&amp; firewall-cmd --reload
# Windows
netsh advfirewall firewall add rule name="netsa-block-${esc(ip)}" dir=in action=block remoteip=${esc(ip)}</pre>`;

  if (miniChart) { miniChart.dispose(); miniChart = null; }
  if (g.has_coord) {
    // 国内地址使用中国地图（含省界与省名），境外使用世界地图
    const cn = g.world_name === 'China';
    try {
      await (cn ? registerMap('china', '/vendor/china/china.json') : registerMap('world', '/vendor/world.json'));
      miniChart = echarts.init($('#cMiniMap'));
      miniChart.setOption({
        geo: {
          map: cn ? 'china' : 'world', roam: true, center: [g.lon, g.lat], zoom: cn ? 3 : 5, silent: true,
          label: { show: cn, color: 'rgba(170,195,240,.6)', fontSize: 10 }, itemStyle: { areaColor: '#10244a', borderColor: '#2b4a80' },
        },
        series: [{
          type: 'effectScatter', coordinateSystem: 'geo', symbol: isExact(g.coord_source) ? 'circle' : 'emptyCircle',
          data: [{ value: [g.lon, g.lat], label: { show: true, formatter: g.label || g.city || g.province || g.country || '', position: 'right', color: '#fff' } }],
          symbolSize: 12, itemStyle: { color: LV_COLOR[s.level] }, rippleEffect: { scale: 4 },
        }],
      });
    } catch (e) { console.error(e); }
  }
  if ($('#hsFromIP')) $('#hsFromIP').onclick = () => openHistory(ip);
  if ($('#rawFromIP')) $('#rawFromIP').onclick = () => { closeDrawer(); openRawlogAround(ip, p.last_seen, 24 * 60); };
  $('#rdapBtn').onclick = async () => {
    const box = $('#rdapBox');
    box.innerHTML = '<div class="muted">查询中...</div>';
    try {
      const r = await api('/api/ip/' + encodeURIComponent(ip) + '/rdap');
      box.innerHTML = `<div class="kv" style="margin-top:8px">
        <div class="k">网络名称</div><div>${esc(r.name || '-')} <span class="muted">${esc(r.handle || '')}</span></div>
        <div class="k">地址范围</div><div class="mono">${esc(r.range)}</div>
        <div class="k">CIDR</div><div class="mono">${esc((r.cidr || []).join(', ') || '-')}</div>
        <div class="k">注册国家</div><div>${esc(r.country || '-')}</div>
        <div class="k">所属组织</div><div>${esc(r.org || '-')}</div>
        <div class="k">滥用投诉</div><div class="mono">${esc((r.abuse_email || []).join(', ') || '-')}</div>
        <div class="k">注册/更新</div><div>${esc(r.registered || '-')} / ${esc(r.updated || '-')}</div>
        <div class="k">描述</div><div>${esc((r.description || []).join(' '))}</div>
        <div class="k">数据来源</div><div>${esc(r.source)}</div></div>`;
    } catch (e) {
      box.innerHTML = `<div class="note">查询失败：${esc(e.message)}</div>`;
    }
  };
}

// ---------------- 安全评估 ----------------
const PRIO = { P0: '紧急', P1: '高', P2: '中', P3: '低' };
const DIM_LEVEL = { good: '良好', warn: '需关注', risk: '高风险', na: '未接入' };
const DIM_COLOR = { good: '#52c41a', warn: '#ffc53d', risk: '#ff4d4f', na: '#7d8db3' };
const scoreColor = (s) => (s >= 80 ? '#52c41a' : s >= 60 ? '#ffc53d' : s >= 40 ? '#ff7a45' : '#ff4d4f');
let lastAssess = null;
// openDrill 根据评估结果中的下钻描述跳转到对应列表（带上筛选条件）
const PARAM_LABEL = { category: '攻击类型', technique: 'ATT&CK 技术', phase: '攻击链阶段', country: '来源国家/地区', city: '攻击来源城市', target: '被攻击目标' };
function openDrill(d, title) {
  if (!d) return;
  const p = { ...(d.params || {}) };
  // 下钻条件栏显示实际的筛选条件，并注明来自哪条处置建议
  const cond = Object.entries(p).filter(([k]) => PARAM_LABEL[k]).map(([k, v]) => `${PARAM_LABEL[k]} = ${v}`).join('，');
  const label = `${cond}（来自处置建议：${title}）`;
  switch (d.tab) {
    case 'ip': openIP(p.ip); return;
    case 'attackers': {
      const native = { level: p.level, sort: p.sort };
      delete p.level; delete p.sort;
      drillTo('attackers', Object.keys(p).length ? { params: p, label, native } : { native });
      return;
    }
    case 'alerts': {
      const native = { result: p.result, category: p.category, q: p.q };
      delete p.result; delete p.category; delete p.q;
      drillTo('alerts', Object.keys(p).length ? { params: p, label, native } : { native });
      return;
    }
    default: switchTab(d.tab);
  }
}
async function loadAssess() {
  const a = await api('/api/assessment');
  lastAssess = a;
  const c = scoreColor(a.score);
  $('#asTime').textContent = `评估时间 ${fmtTime(a.generated_at)}${zero(a.from) ? '' : ` · 数据范围 ${fmtShort(a.from)} ~ ${fmtShort(a.to)}`}`;
  $('#asScore').innerHTML = `<div class="ring" style="--p:${a.score};--c:${c}"><b style="color:${c}">${a.score}</b><span>${esc(a.grade)} · ${esc(a.grade_label)}</span></div>
    <div class="as-verdict" style="border-left-color:${c}">${esc(a.verdict)}</div>`;
  const ac = a.action_count || {};
  const high = a.compromised_high ?? a.compromised.filter((x) => x.confidence === 'high').length;
  const compTotal = a.compromised_total ?? a.compromised.length;
  $('#asCounts').innerHTML = ['P0', 'P1', 'P2', 'P3'].map((p) => `<button type="button" class="as-count prio-${p}" data-prio="${p}"><b>${ac[p] || 0}</b><span>${p} ${PRIO[p]}</span></button>`).join('')
    + `<button type="button" class="as-count comp" data-jump="asCompPanel"><b>${num(compTotal)}</b><span>疑似失陷资产${high ? `（高置信 ${high}）` : ''}</span></button>`;
  // 雷达图：未接入数据的维度按 0 分显示并在名称中注明
  chart('cRadar').setOption({
    tooltip: { ...baseTooltip, trigger: 'item', formatter: () => a.dimensions.map((d) => `${esc(d.name)}：${d.score < 0 ? '未接入' : d.score + ' 分'}`).join('<br/>') },
    radar: {
      radius: '66%', splitNumber: 4, axisName: { color: TEXT, fontSize: 11 },
      indicator: a.dimensions.map((d) => ({ name: d.score < 0 ? `${d.name}（未接入）` : d.name, max: 100 })),
      splitLine: { lineStyle: { color: GRID_LINE } }, splitArea: { areaStyle: { color: ['rgba(58,139,255,.04)', 'rgba(58,139,255,.08)'] } },
      axisLine: { lineStyle: { color: GRID_LINE } },
    },
    series: [{
      type: 'radar', symbolSize: 4, data: [{ value: a.dimensions.map((d) => Math.max(0, d.score)), name: '安全评分' }],
      lineStyle: { color: c, width: 2 }, itemStyle: { color: c }, areaStyle: { color: c + '33' },
    }],
  }, true);
  renderScoreTrend(a.history || []);
  // 处置建议：P0 / P1 默认展开操作步骤；定时刷新时保留用户手动展开 / 收起的状态
  const opened = new Map($$('#asActions details').map((d) => [d.dataset.key, d.open]));
  const isOpen = (x) => (opened.has(x.priority + x.title) ? opened.get(x.priority + x.title) : x.priority <= 'P1');
  $('#asActCount').textContent = a.actions.length ? `共 ${a.actions.length} 项，按优先级排序` : '';
  $('#asActions').innerHTML = a.actions.map((x, i) => `<details class="as-act prio-${x.priority}" data-prio="${x.priority}" data-key="${esc(x.priority + x.title)}" ${isOpen(x) ? 'open' : ''}>
      <summary><span class="prio prio-${x.priority}">${x.priority} ${PRIO[x.priority]}</span><b>${esc(x.title)}</b><span class="spacer"></span>
        <span class="chip">${esc((a.dimensions.find((d) => d.key === x.dimension) || {}).name || '')}</span>
        ${x.drill ? `<button type="button" class="btn" data-act="${i}">${esc(x.drill.label || '查看明细')} ›</button>` : ''}</summary>
      <div class="as-reason">${esc(x.reason)}</div>
      <ol class="as-steps">${x.steps.filter(Boolean).map((s) => `<li>${esc(s)}</li>`).join('')}</ol></details>`).join('')
    || '<div class="empty">暂无需要处置的事项</div>';
  // 失陷研判
  // 只渲染排在前面的资产：几千行同时渲染会让页面卡住一两秒
  const comp = a.compromised.slice(0, 100);
  const compOps = canOperate();
  $('#asCompCount').textContent = compTotal ? `${num(compTotal)} 个资产，高置信 ${num(high)} 个${compTotal > comp.length ? `，显示前 ${comp.length} 个` : ''}` : '';
  $('#asComp').innerHTML = `<colgroup><col style="width:19%"><col style="width:60px"><col style="width:28%"><col style="width:16%"><col style="width:92px"><col>${compOps ? '<col style="width:136px">' : ''}</colgroup>
    <thead><tr><th>资产</th><th>置信度</th><th>失陷迹象</th><th>相关地址</th><th>时间</th><th>处置建议</th>${compOps ? '<th>处置</th>' : ''}</tr></thead><tbody>${comp.map((x, i) => `
    <tr class="clickable" data-comp="${i}" title="点击查看相关明细"><td class="mono"><span class="chip ${x.kind === 'host' ? 'warn' : ''}">${x.kind === 'host' ? '主机' : 'Web 资产'}</span> ${esc(x.asset)}
      ${x.chain ? `<div><button type="button" class="btn sm" data-chain-open="${esc(x.chain)}" title="以该资产为中心查看侦察、利用、突破、控制、横向的完整链路">攻击链路 ›</button></div>` : ''}</td>
      <td>${x.confidence === 'high' ? '<span class="badge lv-critical bg-critical">高</span>' : '<span class="badge lv-medium bg-medium">中</span>'}</td>
      <td><div class="as-ind">${x.indicators.slice(0, 3).map((s) => `<div title="${esc(s)}">${esc(s)}</div>`).join('')}${x.indicators.length > 3 ? `<div class="muted">另有 ${x.indicators.length - 3} 条</div>` : ''}</div></td>
      <td><div class="cell-chips">${x.ips.map((ip) => `<span class="chip ip clickable" data-ip="${esc(ip)}">${esc(ip)}</span>`).join('')}</div></td>
      <td class="nowrap muted">${esc(fmtShort(x.first_seen))}<br>${esc(fmtShort(x.last_seen))}</td><td class="as-adv">${esc(x.advice)}</td>${compOps ? `<td class="nowrap">
        <button type="button" class="btn sm primary" data-comp-dispose="${i}" title="处置消减该疑似失陷资产，并同步消减大屏失陷计数与安全评估扣分">处置消减</button>${meta.block && (x.ips || []).length ? ` <button type="button" class="btn sm danger" data-comp-block="${esc(x.ips[0])}" title="联动封禁关联外部来源 ${esc(x.ips[0])}">封禁</button>` : ''}</td>` : ''}</tr>`).join('')
    || empty(compOps ? 7 : 6, '未发现攻击成功或外连恶意地址等失陷迹象')}</tbody>`;
  // 各维度
  $('#asDims').innerHTML = a.dimensions.map((d) => `<div class="as-dim lvl-${d.level}">
      <div class="as-dim-head"><b>${esc(d.name)}</b><span class="muted">权重 ${d.weight}</span><span class="spacer"></span>
        <span class="as-dim-score" style="color:${DIM_COLOR[d.level]}">${d.score < 0 ? '—' : d.score}</span><span class="as-dim-lvl" style="color:${DIM_COLOR[d.level]}">${DIM_LEVEL[d.level]}</span></div>
      <div class="scorebar wide"><i style="width:${Math.max(0, d.score)}%;background:${DIM_COLOR[d.level]}"></i></div>
      <div class="as-dim-sum">${esc(d.summary)}</div>
      ${d.metrics && d.metrics.length ? `<div class="as-metrics">${d.metrics.map((m) => `<div><span class="muted">${esc(m.name)}</span><b class="m-${m.level || ''}">${esc(m.value)}</b></div>`).join('')}</div>` : ''}
      ${d.checks ? `<ul class="as-checks">${d.checks.map((k) => `<li class="${k.ok ? 'ok' : 'no'}">${k.ok ? '✓' : '✗'} ${esc(k.name)}</li>`).join('')}</ul>` : ''}
      ${d.advice && d.advice.length && d.key !== 'visibility' ? `<ul class="as-advice">${d.advice.map((s) => `<li>${esc(s)}</li>`).join('')}</ul>` : ''}
    </div>`).join('');
  // ATT&CK 矩阵：按命中量着色，可点击查看对应告警
  const m = a.matrix;
  const maxHits = Math.max(1, ...m.tactics.flatMap((t) => t.techniques.map((x) => x.hits)));
  $('#asMatrix').style.setProperty('--cols', m.tactics.length);
  $('#asMatrixInfo').textContent = `观测到 ${m.observed} / ${m.total} 项技术${m.unmapped ? ` · ${num(m.unmapped)} 次命中来自威胁情报 / 自定义规则，未映射` : ''}`;
  $('#asMatrix').innerHTML = m.tactics.map((t) => `<div class="attck-col"><div class="attck-tac"><b>${esc(t.name)}</b><span>${esc(t.id)} ${esc(t.en)}</span><em>${num(t.hits)}</em></div>
      ${t.techniques.map((x) => {
        // 底色最深 0.55：再深白字的对比度不到 4.5
        const alpha = x.hits ? 0.14 + 0.41 * Math.log10(1 + x.hits) / Math.log10(1 + maxHits) : 0;
        return `<button type="button" class="attck-tech${x.hits ? ' hit' : ''}" ${x.hits ? `data-tech="${esc(x.id)}" data-name="${esc(x.name)}"` : 'disabled'}
          style="${x.hits ? `background:rgba(255,122,69,${alpha.toFixed(2)});border-color:color-mix(in srgb, ${LV_COLOR[x.max_severity] || '#5a7ab8'} 45%, transparent)` : ''}"
          title="${esc(x.id)} ${esc(x.name)}&#10;对应检测：${esc(x.categories.join('、'))}${x.hits ? `&#10;命中 ${num(x.hits)} 次 · 攻击源 ${num(x.attackers)} 个 · 点击查看告警` : '&#10;暂未观测到'}">
          <span class="tid">${esc(x.id)}</span><span class="tname">${esc(x.name)}</span>${x.hits ? `<span class="thits">${num(x.hits)} 次 · ${num(x.attackers)} 源</span>` : ''}</button>`;
      }).join('')}</div>`).join('');
}
// 评分趋势：每小时记录一次，展示整改效果
function renderScoreTrend(h) {
  $('#asHistInfo').textContent = h.length ? `每小时记录一次，共 ${h.length} 次${h.length > 1 ? `，较首次 ${h[h.length - 1].score - h[0].score >= 0 ? '+' : ''}${h[h.length - 1].score - h[0].score} 分` : ''}` : '';
  const labels = h.map((p) => fmtTime(p.t).slice(5, 16));
  chart('cScoreTrend').setOption({
    tooltip: {
      ...baseTooltip, trigger: 'axis',
      formatter: (ps) => { const p = h[ps[0].dataIndex]; return `${esc(fmtTime(p.t))}<br/>安全评分 <b>${p.score}</b>（${esc(p.grade)}）<br/>P0 事项 ${p.p0} · 疑似失陷 ${p.compromised}`; },
    },
    grid: { left: 8, right: 48, top: 16, bottom: 4, containLabel: true },
    xAxis: { type: 'category', data: labels, boundaryGap: false, axisLabel: { color: TEXT, fontSize: 10 }, axisLine: { lineStyle: { color: GRID_LINE } } },
    yAxis: { type: 'value', min: 0, max: 100, interval: 20, axisLabel: { color: TEXT, fontSize: 10 }, splitLine: { lineStyle: { color: GRID_LINE } } },
    visualMap: { show: false, dimension: 1, pieces: [{ lt: 40, color: '#ff4d4f' }, { gte: 40, lt: 60, color: '#ff7a45' }, { gte: 60, lt: 80, color: '#ffc53d' }, { gte: 80, color: '#52c41a' }] },
    series: [{ type: 'line', data: h.map((p) => p.score), showSymbol: h.length < 48, symbolSize: 5, lineStyle: { width: 2 },
      markLine: { silent: true, symbol: 'none', lineStyle: { color: 'rgba(125,141,179,.5)', type: 'dashed' }, label: { color: TEXT, fontSize: 10 }, data: [{ yAxis: 60, label: { formatter: '及格 60' } }, { yAxis: 80, label: { formatter: '良好 80' } }] } }],
    graphic: h.length > 1 ? [] : [{ type: 'text', left: 'center', top: 'middle', style: { text: '评分每小时记录一次，持续运行后显示趋势', fill: TEXT, fontSize: 12 } }],
  }, true);
}
$('#asActions').addEventListener('click', (e) => {
  const b = e.target.closest('[data-act]');
  if (!b || !lastAssess) return;
  e.preventDefault(); // 按钮位于 summary 中，阻止切换展开状态
  const x = lastAssess.actions[+b.dataset.act];
  openDrill(x.drill, x.title);
});
$('#asComp').addEventListener('click', async (e) => {
  const disp = e.target.closest('[data-comp-dispose]');
  if (disp && lastAssess) {
    const x = lastAssess.compromised[+disp.dataset.compDispose];
    if (!x) return;
    const f = await ui.form({
      title: `处置疑似失陷资产 · ${x.asset}`,
      message: '确认后将同步从「失陷研判」与大屏「疑似失陷资产」消减，并恢复安全评估评分。',
      ok: '确认处置',
      fields: [
        {
          name: 'status', label: '处置结论', type: 'select', value: 'fixed',
          options: [
            ['fixed', '已处置修复（已排查清理、隔离或修复漏洞，再次发生自动重开）'],
            ['false_positive', '误报排除（确认正常业务，未发生失陷）'],
            ['accepted', '风险接受（已采取补偿控制）'],
          ],
        },
        { name: 'note', label: '处置说明', type: 'textarea', maxlength: 500, placeholder: '可选，如：已完成主机排查无异常进程与后门 / 已封禁攻击源并修补接口' },
        { name: 'link_incident', type: 'checkbox', value: true, label: '同时联动关闭关联的未关闭安全事件（同步消减大屏疑似成功攻击计数）' },
      ],
    });
    if (!f) return;
    try {
      const r = await api('/api/compromised/dispose', 'POST', {
        asset: x.asset, kind: x.kind, status: f.status, note: (f.note || '').trim(), link_incident: !!f.link_incident,
      });
      const incMsg = (r.incidents || []).length ? `，并联动关闭 ${r.incidents.length} 个事件` : '';
      ui.toast(`已处置失陷资产 ${x.asset}${incMsg}，当前疑似失陷 ${num(r.compromised)} 个`);
      loadAssess().catch(console.error);
      if (typeof refreshIncBadge === 'function') refreshIncBadge();
    } catch (err) { ui.toast(err.message, 'err'); }
    return;
  }
  const blk = e.target.closest('[data-comp-block]');
  if (blk) {
    if (typeof openManualBlockForm === 'function') openManualBlockForm(blk.dataset.compBlock, '失陷研判关联攻击源联动封禁');
    return;
  }
  if (e.target.closest('[data-ip],[data-chain-open]')) return; // 地址、攻击链路交给全局处理
  const tr = e.target.closest('[data-comp]');
  if (!tr || !lastAssess) return;
  const x = lastAssess.compromised[+tr.dataset.comp];
  if (x.kind === 'host') openIP(x.asset);
  else {
    const i = x.asset.indexOf('/');
    openDrill({ tab: 'alerts', params: { q: i >= 0 ? x.asset.slice(i) : x.asset } }, `失陷研判：${x.asset}`);
  }
});
$('#drawerTitle')?.addEventListener('click', (e) => {
  const b = e.target.closest('[data-ip-block]');
  if (!b) return;
  if (typeof openManualBlockForm === 'function') openManualBlockForm(b.dataset.ipBlock, 'IP 溯源研判联动封禁', () => openIP(b.dataset.ipBlock));
});
$('#asCounts').addEventListener('click', (e) => {
  const b = e.target.closest('[data-prio],[data-jump]');
  if (!b) return;
  const target = b.dataset.jump ? $('#' + b.dataset.jump) : $(`#asActions [data-prio="${b.dataset.prio}"]`);
  if (target) { target.scrollIntoView({ behavior: 'smooth', block: 'start' }); if (target.tagName === 'DETAILS') target.open = true; }
});
$('#asMatrix').addEventListener('click', (e) => {
  const b = e.target.closest('[data-tech]');
  if (b) drillTo('alerts', { params: { technique: b.dataset.tech }, label: `ATT&CK 技术 = ${b.dataset.tech} ${b.dataset.name}` });
});
$('#asPrint').addEventListener('click', () => {
  const t = document.title;
  const p = timeParts(new Date());
  document.title = `安全评估报告-${p.y}${p.mo}${p.d}`; // 另存为 PDF 时的默认文件名
  window.print();
  document.title = t;
});

// ---------------- 告警推送 ----------------
const NT_TYPES = {
  dingtalk: {
    label: '钉钉', secret: true, ph: 'https://oapi.dingtalk.com/robot/send?access_token=…',
    help: '钉钉群 → 群设置 → 机器人 → 添加机器人 → 自定义，复制 Webhook 地址。安全设置选择「加签」时填写上方密钥；选择「自定义关键词」时填写“告警”。',
  },
  wecom: {
    label: '企业微信', secret: false, ph: 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=…',
    help: '企业微信群 → 右上角「…」→ 添加群机器人 → 新创建一个机器人，复制 Webhook 地址。企业微信机器人没有加签设置。',
  },
  feishu: {
    label: '飞书', secret: true, ph: 'https://open.feishu.cn/open-apis/bot/v2/hook/…',
    help: '飞书群 → 设置 → 群机器人 → 添加机器人 → 自定义机器人，复制 Webhook 地址。安全设置开启「签名校验」时填写上方密钥；开启「自定义关键词」时填写“告警”。',
  },
};
const ntState = { info: null, editing: null, type: 'dingtalk' };
const levelChips = (levels) => ['critical', 'high', 'medium'].filter((l) => (levels || []).includes(l)).map(badge).join(' ');

async function loadNotify() {
  const info = await api('/api/alert/robots');
  ntState.info = info;
  const on = info.robots.filter((r) => r.enabled).length;
  $('#ntCount').textContent = info.robots.length ? `共 ${info.robots.length} 个 · 启用 ${on} 个` : '';
  const rows = info.robots.map((r) => {
    const st = r.stats || {};
    const failing = !zero(st.last_error_at) && (zero(st.last_ok) || st.last_error_at > st.last_ok);
    const status = (r.enabled ? '<span class="nt-on">● 启用</span>' : '<span class="muted">○ 停用</span>')
      + (failing ? `<div class="nt-err" title="${esc(st.last_error)}">最近失败：${esc(st.last_error)}</div>` : '');
    const stats = `${r.mode === 'alert' ? '<span class="chip">每条告警</span>' : `<span class="chip" title="同一来源的告警归为一个事件，只在事件出现、等级升高、首次疑似成功时推送">按事件</span> 事件 ${num(st.incidents || 0)}${st.merged ? ` · 已合并 ${num(st.merged)} 条告警` : ''}<br>`}`
      + `消息 ${num(st.messages || 0)} · 告警 ${num(st.events || 0)}${st.failed ? ` · <span class="nt-err-inline">失败 ${num(st.failed)}</span>` : ''}`
      + `<div class="muted">${zero(st.last_ok) ? '尚未成功推送' : '最近成功 ' + esc(fmtShort(st.last_ok))}${st.suppressed ? ` · 合并 ${num(st.suppressed)} 条` : ''}${st.queued ? ` · 待发送 ${st.queued}` : ''}</div>`;
    const ui = r.source === 'ui';
    const acts = !isAdmin() ? '<span class="muted">只读</span>' : `<button class="btn" data-act="test" data-id="${esc(r.id)}">测试</button>`
      + ` <button class="btn" data-act="report" data-id="${esc(r.id)}" title="立即向该机器人发送一份安全日报">发送日报</button>`
      + (ui ? ` <button class="btn" data-act="toggle" data-id="${esc(r.id)}">${r.enabled ? '停用' : '启用'}</button>`
        + ` <button class="btn" data-act="edit" data-id="${esc(r.id)}">编辑</button>`
        + ` <button class="btn danger" data-act="del" data-id="${esc(r.id)}">删除</button>`
        : ' <span class="chip" title="来自配置文件 alert.webhooks，请在配置文件中修改">配置文件</span>');
    return `<tr><td><b>${esc(r.name)}</b>${r.has_secret ? '<div class="muted">已启用加签</div>' : ''}</td>
      <td class="nowrap">${esc(r.type_label)}</td><td class="nowrap">${levelChips(r.levels)}${r.report ? ' <span class="chip" title="接收每日安全日报">日报</span>' : ''}</td>
      <td class="mono nt-url" title="${esc(r.url)}">${esc(r.url)}</td><td>${status}</td><td>${stats}</td><td class="nowrap num">${acts}</td></tr>`;
  }).join('');
  $('#ntTable').innerHTML = '<thead><tr><th>名称</th><th>类型</th><th>推送等级</th><th>Webhook</th><th>状态</th><th>推送统计</th><th class="num">操作</th></tr></thead>'
    + `<tbody>${rows || '<tr><td colspan="7" class="empty">尚未添加告警推送机器人，点击右上角「添加机器人」开始配置</td></tr>'}</tbody>`;
  const notes = [info.persist
    ? `界面中添加的机器人保存在 <span class="mono">${esc(info.file)}</span>（含 Webhook 令牌，文件权限 0600）。`
    : '<span class="nt-warn">未配置 storage.snapshot 或 alert.robots_file：界面中添加的机器人只保存在内存中，服务重启后需重新添加。</span>'];
  if (!info.base_url) notes.push('在上方“推送与报告设置”中填写平台访问地址后，告警消息将附带“查看溯源详情”链接。');
  $('#ntNote').innerHTML = notes.join('<br>');
  $('#ntRules').innerHTML = `<ul>
    <li><b>推送内容</b>：等级在所选范围内的告警事件，包括规则名称、研判结果（疑似成功会特别标注）、来源 IP 与归属地、攻击目标、攻击证据与威胁评分；以及攻击源因多次攻击累积导致的威胁等级升级。</li>
    <li><b>去重</b>：同一 IP、同一规则、同一研判结果在 ${esc(fmtDur(info.dedup_window))}内只推送一次（可在“推送与报告设置”中修改）。</li>
    <li><b>合并</b>：2 秒内的多条告警合并为一条消息，最多逐条列出 10 条。</li>
    <li><b>限速</b>：钉钉、企业微信每个机器人每分钟最多 18 条，飞书 60 条（低于平台限制）；超出部分在下一条消息中汇总为“另有 N 条”，不会静默丢失。</li>
    <li><b>安全日报</b>：${info.report_time && info.report_time !== 'off' ? `每天 ${esc(info.report_time)}` : '已关闭'}向勾选了“接收每日安全日报”的机器人推送安全评分、近 24 小时攻击态势、疑似失陷资产与优先处置事项；也可在列表中点击“发送日报”立即发送。</li>
    <li><b>失败重试</b>：网络错误或平台限流时 10 秒后自动重试一次；失败原因显示在机器人状态中。</li>
    <li><b>安全</b>：日志中的攻击载荷与链接已做转义，不会在群聊中显示为可点击的链接或图片；界面只允许填写钉钉、企业微信、飞书的官方 Webhook 地址，令牌与密钥不会回显到页面。</li>
  </ul>`;
  $('#ntHistory').innerHTML = `<thead><tr><th>时间</th><th>机器人</th><th>内容</th><th>结果</th></tr></thead><tbody>${info.history.map((h) => `<tr>
    <td class="nowrap muted">${esc(fmtShort(h.time))}</td><td class="nowrap">${esc(h.robot)}</td><td>${esc(h.title)}${h.events > 1 ? ` <span class="muted">(${h.events} 条)</span>` : ''}</td>
    <td>${h.ok ? '<span class="nt-on">成功</span>' : `<span class="nt-err-inline">失败</span><div class="muted">${esc(h.error)}</div>`}</td></tr>`).join('') || empty(4, '暂无推送记录')}</tbody>`;
}

function ntSetType(t) {
  ntState.type = t;
  const cfg = NT_TYPES[t];
  $$('#ntType button').forEach((b) => b.classList.toggle('active', b.dataset.t === t));
  $('#ntSecretRow').hidden = !cfg.secret;
  $('#ntHelp').textContent = cfg.help;
  const ed = ntState.editing;
  $('#ntUrl').placeholder = ed ? `已保存：${ed.url}（不修改请留空）` : cfg.ph;
  $('#ntUrlHint').textContent = ed ? '' : `只能填写${cfg.label}官方机器人地址；私有化部署等其他地址请在配置文件 alert.webhooks 中配置。`;
}

function ntMsg(text, ok) {
  const m = $('#ntMsg');
  m.textContent = text || '';
  m.className = 'form-msg' + (text ? (ok ? ' ok' : ' err') : '');
}

function openRobotForm(r) {
  rememberFocus();
  ntState.editing = r || null;
  $('#ntFormTitle').textContent = r ? `编辑机器人 · ${r.name}` : '添加告警推送机器人';
  $('#ntName').value = r ? r.name : '';
  $('#ntUrl').value = '';
  $('#ntSecret').value = '';
  $('#ntSecret').placeholder = r && r.has_secret ? '已设置（不修改请留空）' : '机器人安全设置选择“加签”时填写，以 SEC 开头';
  $('#ntClearRow').hidden = !(r && r.has_secret);
  $('#ntClear').checked = false;
  const levels = r ? r.levels : ['critical', 'high'];
  $$('#ntLevels input').forEach((c) => { c.checked = levels.includes(c.value); });
  $('#ntEnabled').checked = r ? r.enabled : true;
  $('#ntReport').checked = r ? !!r.report : false;
  segSet('#ntMode', 'm', r && r.mode === 'alert' ? 'alert' : 'incident');
  const rt = ntState.info && ntState.info.report_time;
  $('#ntReportTime').textContent = rt && rt !== 'off' ? `（每天 ${rt}：安全评分、近 24 小时攻击态势、失陷资产与优先处置事项）` : '（日报已关闭：可在“推送与报告设置”中设置时间）';
  $$('#ntType button').forEach((b) => { b.disabled = !!r; }); // 编辑时不能更改类型
  ntSetType(r ? r.type : 'dingtalk');
  ntMsg('');
  $('#ntModal').hidden = false;
  $('#ntName').focus();
}

function closeRobotForm() {
  $('#ntModal').hidden = true;
  ntState.editing = null;
}

function ntCollect() {
  return {
    name: $('#ntName').value.trim(), type: ntState.type, url: $('#ntUrl').value.trim(),
    secret: NT_TYPES[ntState.type].secret ? $('#ntSecret').value.trim() : '', clear_secret: $('#ntClear').checked,
    levels: $$('#ntLevels input').filter((c) => c.checked).map((c) => c.value), enabled: $('#ntEnabled').checked,
    report: $('#ntReport').checked, mode: segVal('#ntMode', 'm') || 'incident',
  };
}

function ntCheck(f) {
  if (!f.levels.length) return '请至少选择一个推送等级';
  if (!ntState.editing && !f.url) return '请填写 Webhook 地址';
  return '';
}

async function ntBusy(btn, fn) {
  btn.disabled = true;
  try { await fn(); } finally { btn.disabled = false; }
}

$('#ntAdd').addEventListener('click', () => openRobotForm(null));
$('#ntClose').addEventListener('click', closeRobotForm);
$('#ntCancel').addEventListener('click', closeRobotForm);
$('#ntModal').addEventListener('mousedown', (e) => { if (e.target.id === 'ntModal') closeRobotForm(); });
$$('#ntType button').forEach((b) => b.addEventListener('click', () => ntSetType(b.dataset.t)));
$('#ntForm').addEventListener('submit', (e) => {
  e.preventDefault();
  const f = ntCollect();
  const bad = ntCheck(f);
  if (bad) { ntMsg(bad); return; }
  ntBusy($('#ntSave'), async () => {
    try {
      const ed = ntState.editing;
      const r = ed ? await api('/api/alert/robots/' + encodeURIComponent(ed.id), 'PUT', f) : await api('/api/alert/robots', 'POST', f);
      if (r.warning) ui.toast('配置已生效，但' + r.warning, 'warn');
      closeRobotForm();
      loadNotify().catch(console.error);
    } catch (err) { ntMsg(err.message); }
  });
});
$('#ntTest').addEventListener('click', () => {
  const f = ntCollect();
  const bad = ntCheck(f);
  if (bad) { ntMsg(bad); return; }
  ntMsg('正在发送测试消息…', true);
  ntBusy($('#ntTest'), async () => {
    try {
      const ed = ntState.editing;
      const r = await api(ed ? `/api/alert/robots/${encodeURIComponent(ed.id)}/test` : '/api/alert/test', 'POST', f);
      ntMsg(r.ok ? '测试消息已发送，请在群中查看。' : '发送失败：' + r.error, r.ok);
      loadNotify().catch(console.error);
    } catch (err) { ntMsg(err.message); }
  });
});
$('#ntTable').addEventListener('click', async (e) => {
  const b = e.target.closest('button[data-act]');
  const r = b && ntState.info.robots.find((x) => x.id === b.dataset.id);
  if (!r) return;
  const path = '/api/alert/robots/' + encodeURIComponent(r.id);
  try {
    switch (b.dataset.act) {
      case 'edit':
        openRobotForm(r);
        return;
      case 'test':
        await ntBusy(b, async () => {
          const res = await api(path + '/test', 'POST');
          ui.toast(res.ok ? `测试消息已发送到「${r.name}」，请在群中查看。` : `发送到「${r.name}」失败：${res.error}`, res.ok ? 'ok' : 'err');
        });
        break;
      case 'toggle':
        await api(path, 'PUT', { name: r.name, type: r.type, levels: r.levels, enabled: !r.enabled, report: !!r.report, mode: r.mode });
        break;
      case 'report':
        await ntBusy(b, async () => {
          const res = await api(path + '/report', 'POST');
          ui.toast(res.ok ? `安全日报已发送到「${r.name}」，请在群中查看。` : `发送到「${r.name}」失败：${res.error}`, res.ok ? 'ok' : 'err');
        });
        break;
      case 'del':
        if (!(await ui.confirm(`确定删除机器人「${r.name}」？删除后将不再向该群推送告警。`, { danger: true, ok: '删除' }))) return;
        { const res = await api(path, 'DELETE'); if (res && res.warning) await ui.alert('已删除，但' + res.warning + '，重启后会恢复，请检查数据目录是否可写', { title: '删除未能保存' }); }
        break;
      default:
        return;
    }
  } catch (err) { ui.toast(err.message, 'err'); }
  loadNotify().catch(console.error);
});

// ---------------- 账号与登录 ----------------
const ROLE = { admin: '管理员', analyst: '运营分析员', viewer: '只读', metrics: '监控指标' };

function renderUserMenu() {
  if (!me.auth) return; // 未开启登录认证
  $('#userMenu').hidden = false;
  $('#userName').textContent = me.user;
  $('#userRole').textContent = ROLE[me.role] || me.role;
  $('#tabSystem').hidden = !isAdmin();
  $('#ntAdd').hidden = !isAdmin();
  applyRoles();
}
// 按角色显示操作入口（服务端同样按角色校验，这里只是避免显示无权使用的按钮）
function applyRoles() {
  $$('.need-admin').forEach((el) => { el.hidden = !isAdmin(); });
  // 未开启登录时也要能进入系统管理（规则运营、对接状态），账号相关的操作没有意义
  $('#tabSystem').hidden = !isAdmin();
  $('#userAdd').hidden = !me.auth;
  $('#tokAdd').hidden = !me.auth;
  $$('.need-analyst').forEach((el) => { if (!canOperate()) el.hidden = true; });
  $$('.need-admin-enable input').forEach((el) => { el.disabled = !isAdmin(); });
  renderNav(currentTab); // 无权访问的页面从菜单中隐藏后，同步分组与二级菜单
}

function toggleUserDrop(open) {
  const d = $('#userDrop');
  d.hidden = open === undefined ? !d.hidden : !open;
  $('#userBtn').setAttribute('aria-expanded', String(!d.hidden));
}
$('#userBtn').addEventListener('click', (e) => { e.stopPropagation(); toggleUserDrop(); });
document.addEventListener('click', (e) => { if (!e.target.closest('#userMenu')) toggleUserDrop(false); });
$('#menuPassword').addEventListener('click', () => { toggleUserDrop(false); openPasswordForm(false); });
$('#menuLogout').addEventListener('click', async () => {
  toggleUserDrop(false);
  try { await api('/api/auth/logout', 'POST'); } catch (_) { /* 已过期也直接回到登录页 */ }
  leaving = true;
  location.href = '/login.html';
});

// 修改密码；forced 为 true 时（初始密码 / 管理员重置后）不可关闭，修改成功后重新加载页面
let pwForced = false;
function openPasswordForm(forced) {
  if (!$('#pwModal').hidden && pwForced) return;
  rememberFocus();
  pwForced = !!forced;
  $('#pwTitle').textContent = forced ? '请设置新密码' : '修改密码';
  $('#pwForce').hidden = !forced;
  $('#pwClose').hidden = forced;
  $('#pwCancel').hidden = forced;
  $('#pwUser').value = me.user;
  ['#pwCurrent', '#pwNew', '#pwNew2'].forEach((s) => { $(s).value = ''; });
  // 配置文件账号、外部账号不能在页面修改密码：打开时直接说明，不必填完再提交
  const note = forced ? '' : me.password_note;
  $('#pwMsg').textContent = note || '';
  $('#pwMsg').className = 'form-msg' + (note ? ' err' : '');
  ['#pwCurrent', '#pwNew', '#pwNew2'].forEach((s) => { $(s).disabled = !!note; });
  $('#pwModal').querySelector('[type=submit]').disabled = !!note;
  $('#pwModal').hidden = false;
  if (!note) $('#pwCurrent').focus();
}
function closePasswordForm() { $('#pwModal').hidden = true; }
$('#pwClose').addEventListener('click', closePasswordForm);
$('#pwCancel').addEventListener('click', closePasswordForm);
$('#pwForm').addEventListener('submit', (e) => {
  e.preventDefault();
  const cur = $('#pwCurrent').value;
  const next = $('#pwNew').value;
  const msg = (t, ok) => { $('#pwMsg').textContent = t; $('#pwMsg').className = 'form-msg ' + (ok ? 'ok' : 'err'); };
  if (!cur || !next) { msg('请填写当前密码与新密码'); return; }
  if (next !== $('#pwNew2').value) { msg('两次输入的新密码不一致'); return; }
  ntBusy($('#pwSave'), async () => {
    try {
      await api('/api/auth/password', 'POST', { current: cur, new: next });
      if (pwForced) { location.reload(); return; }
      msg('密码已修改，其他设备上的登录已失效', true);
      setTimeout(closePasswordForm, 1200);
    } catch (err) { msg(err.message); }
  });
});

// 系统管理：账号与登录记录（仅管理员）
let users = [];
async function loadSystem() {
  if (!isAdmin()) return;
  const u = await api('/api/auth/users');
  users = u.users || [];
  const by = (r) => users.filter((x) => x.role === r).length;
  const tf = users.filter((x) => x.two_factor).length;
  $('#userCount').textContent = `共 ${users.length} 个 · 管理员 ${by('admin')} · 运营分析员 ${by('analyst')} · 只读 ${by('viewer')} · 已启用双因素 ${tf} 个${meta.require_2fa ? '（已强制双因素认证）' : ''}`;
  const roleChip = (r) => `<span class="chip ${r === 'admin' ? 'warn' : ''}">${esc(ROLE[r] || r)}</span>`;
  $('#userTable').innerHTML = `<thead><tr><th>用户名</th><th>角色</th><th>状态</th><th>双因素认证</th><th>最近登录</th><th>密码修改</th><th>创建时间</th><th class="num">操作</th></tr></thead><tbody>${users.map((x) => {
    const cfg = x.source === 'config';
    const self = x.name === u.me;
    const roleSel = `<select data-uact="role" data-name="${esc(x.name)}" title="修改角色（该账号需重新登录后生效）">${['admin', 'analyst', 'viewer'].map((r) => `<option value="${r}" ${r === x.role ? 'selected' : ''}>${ROLE[r]}</option>`).join('')}</select>`;
    const acts = cfg ? '<span class="chip" title="来自配置文件 server.username，请在配置文件中修改">配置文件</span>'
      : `${roleSel} <button class="btn" data-uact="reset" data-name="${esc(x.name)}">重置密码</button>`
        + (x.two_factor ? ` <button class="btn" data-uact="reset2fa" data-name="${esc(x.name)}" title="用户丢失身份验证器时使用：清除绑定，下次登录只需密码（强制双因素时会要求重新绑定）">重置双因素</button>` : '')
        + ` <button class="btn danger" data-uact="del" data-name="${esc(x.name)}">删除</button>`;
    const tfCell = x.two_factor ? `<span class="nt-on">已启用</span> <span class="muted">恢复码剩余 ${x.recovery_left || 0}</span>`
      : cfg ? '<span class="muted">配置文件账号不支持</span>' : `<span class="${meta.require_2fa ? 'nt-warn' : 'muted'}">未启用</span>`;
    return `<tr><td><b>${esc(x.name)}</b>${self ? ' <span class="muted">（当前账号）</span>' : ''}</td>
      <td>${roleChip(x.role)}</td>
      <td>${x.must_change ? '<span class="nt-warn">待修改初始密码</span>' : '<span class="nt-on">正常</span>'}</td><td class="nowrap">${tfCell}</td>
      <td class="nowrap muted">${esc(fmtShort(x.last_login))}</td><td class="nowrap muted">${esc(fmtShort(x.changed))}</td>
      <td class="nowrap muted">${esc(fmtShort(x.created))}</td><td class="nowrap num">${acts}</td></tr>`;
  }).join('')}</tbody>`;
  await Promise.all([loadTokens(), loadAudit()]);
}

// 账号表单：mode 为 create（新增）或 reset（重置密码）
let ufMode = 'create';
let ufName = '';
let ufRole = 'viewer';
function setUfRole(r) {
  ufRole = r;
  $$('#ufRole button').forEach((b) => b.classList.toggle('active', b.dataset.r === r));
}
function openUserForm(mode, name) {
  rememberFocus();
  ufMode = mode;
  ufName = name || '';
  $('#userFormTitle').textContent = mode === 'create' ? '添加账号' : `重置密码 · ${name}`;
  $('#ufName').value = ufName;
  $('#ufName').disabled = mode !== 'create';
  $('#ufRole').parentElement.hidden = mode !== 'create';
  $('#ufPwLabel').textContent = mode === 'create' ? '初始密码' : '新密码';
  $('#ufHint').textContent = mode === 'create'
    ? '用户首次登录后须修改密码。至少 8 位，包含字母、数字、符号中的至少两类。'
    : '重置后该账号已登录的会话立即失效，下次登录须修改密码。';
  $('#ufPw').value = '';
  $('#ufMsg').textContent = '';
  setUfRole('viewer');
  $('#userModal').hidden = false;
  (mode === 'create' ? $('#ufName') : $('#ufPw')).focus();
}
function closeUserForm() { $('#userModal').hidden = true; }
$('#userAdd').addEventListener('click', () => openUserForm('create'));
$('#userClose').addEventListener('click', closeUserForm);
$('#userCancel').addEventListener('click', closeUserForm);
$$('#ufRole button').forEach((b) => b.addEventListener('click', () => setUfRole(b.dataset.r)));
$('#userForm').addEventListener('submit', (e) => {
  e.preventDefault();
  const pw = $('#ufPw').value;
  const msg = (t) => { $('#ufMsg').textContent = t; $('#ufMsg').className = 'form-msg err'; };
  if (ufMode === 'create' && !$('#ufName').value.trim()) { msg('请填写用户名'); return; }
  if (!pw) { msg('请填写密码'); return; }
  ntBusy($('#userSave'), async () => {
    try {
      if (ufMode === 'create') await api('/api/auth/users', 'POST', { name: $('#ufName').value.trim(), role: ufRole, password: pw });
      else await api('/api/auth/users/' + encodeURIComponent(ufName), 'PUT', { password: pw });
      closeUserForm();
      loadSystem().catch(console.error);
    } catch (err) { msg(err.message); }
  });
});
// 修改角色（下拉框）
$('#userTable').addEventListener('change', async (e) => {
  const sel = e.target.closest('select[data-uact="role"]');
  if (!sel) return;
  const name = sel.dataset.name;
  const u = users.find((x) => x.name === name);
  if (!u || sel.value === u.role) return;
  if (!(await ui.confirm(`确定将「${name}」设为${ROLE[sel.value]}？该账号需重新登录后生效。`))) { sel.value = u.role; return; }
  try { await api('/api/auth/users/' + encodeURIComponent(name), 'PUT', { role: sel.value }); } catch (err) { ui.toast(err.message, 'err'); }
  loadSystem().catch(console.error);
});
$('#userTable').addEventListener('click', async (e) => {
  const b = e.target.closest('button[data-uact]');
  if (!b) return;
  const name = b.dataset.name;
  const u = users.find((x) => x.name === name);
  if (!u) return;
  const path = '/api/auth/users/' + encodeURIComponent(name);
  try {
    if (b.dataset.uact === 'reset') { openUserForm('reset', name); return; }
    if (b.dataset.uact === 'reset2fa') {
      if (!(await ui.confirm(`确定重置「${name}」的双因素认证？其身份验证器绑定与恢复码将被清除，已登录的会话立即失效。`, { danger: true, ok: '重置' }))) return;
      await api(path, 'PUT', { reset_2fa: true });
    }
    if (b.dataset.uact === 'del') {
      if (!(await ui.confirm(`确定删除账号「${name}」？其已登录的会话将立即失效。`, { danger: true, ok: '删除' }))) return;
      await api(path, 'DELETE');
      if (name === me.user) { goLogin(); return; }
    }
  } catch (err) { ui.toast(err.message, 'err'); }
  loadSystem().catch(console.error);
});

// ---------------- 调度 ----------------
// ---------------- 攻击活动 ----------------
// 多个攻击源之间的强关联（同网段且手法相似、共用罕见工具指纹、同一云厂商的地址轮换扫描同一主机……）连成一次活动
async function loadCampaigns() {
  const r = await api('/api/campaigns');
  $('#campSummary').textContent = r.total
    ? `${num(r.total)} 个攻击活动 · 涉及 ${num(r.members)} 个攻击源（参与归并 ${num(r.scanned)} 个） · ${fmtTime(r.generated)} 计算`
    : `参与归并 ${num(r.scanned)} 个攻击源，暂未发现由多个攻击源构成的攻击活动`;
  const row = (k, v) => (v ? `<div><span class="k">${k}</span>${v}</div>` : '');
  $('#campList').innerHTML = (r.campaigns || []).map((c, i) => `<div class="panel camp" data-camp="${esc(c.id)}" style="border-left-color:${LV_COLOR[c.level] || 'var(--border-hi)'}">
      <div class="camp-head">${badge(c.level)}<b>攻击活动 #${i + 1}</b><span class="muted">${num(c.size)} 个攻击源 · ${num(c.attacks)} 次攻击 · ${esc(fmtShort(c.first_seen))} ~ ${esc(fmtShort(c.last_seen))}</span></div>
      <div class="camp-grid">
        ${row('关联依据', (c.reasons || []).map(esc).join('；'))}
        ${row('攻击类型', (c.categories || []).map(esc).join('、'))}
        ${row('来源网段', (c.nets || []).map((n) => `${esc(n.net)}（${num(n.count)}）`).join('、'))}
        ${row('自治系统', (c.asns || []).map(esc).join('、'))}
        ${row('工具指纹', (c.tools || []).map(esc).join('、'))}
        ${row('OAST 关联标识', (c.oast || []).map((k) => `<span class="mono" title="interactsh 关联 ID / dnslog 子域名：同一次扫描任务的载荷中不变">${esc(k)}</span>`).join('、'))}
        ${row('诱饵', (c.decoys || []).map((k) => `<span class="mono" title="只有读过诱饵的人才知道：使用它的地址是同一个攻击者">${esc(k)}</span>`).join('、'))}
        ${row('主要目标', (c.targets || []).map((t) => `<span title="${esc(t)}">${esc(t.length > 60 ? t.slice(0, 60) + '…' : t)}</span>`).join('、'))}
        ${row('建议封禁网段', c.block_nets?.length ? `<span class="mono">${c.block_nets.map(esc).join('、')}</span>` : '')}
      </div>
      <div class="camp-members">${(c.members || []).map((m) => `<button type="button" class="chip" data-ip="${esc(m.ip)}" title="${esc(m.location || '')} · 评分 ${Math.round(m.score)} · ${num(m.attacks)} 次攻击">${esc(m.ip)}</button>`).join('')}${c.size > (c.members || []).length ? `<span class="muted">… 共 ${num(c.size)} 个</span>` : ''}</div>
    </div>`).join('') || '<div class="panel empty">暂无攻击活动</div>';
}
$('#campList').addEventListener('click', (e) => {
  const b = e.target.closest('[data-ip]');
  if (b) openIP(b.dataset.ip);
});
$('#campRefresh').addEventListener('click', () => loadCampaigns().catch(console.error));

// ---------------- 资产攻击链路 ----------------
// 以被攻击的资产为中心，把侦察、利用、突破、植入、控制、横向、窃取、影响按时间串起来；
// 站点与它背后的服务器（Web 日志记录的服务器地址、服务器回连了攻击该站点的地址）合并为同一资产
const CH_KIND = { asset: '台账资产', site: '站点', host: '主机' };
const CH_CONF = {
  high: '<span class="badge lv-critical bg-critical nowrap">已失陷 · 高置信</span>',
  medium: '<span class="badge lv-medium bg-medium nowrap">疑似失陷</span>',
};
let chainDefs = [];
let chainCur = null;
// weak：只有需核实的迹象、不计入研判的阶段（如只有规律外连的“控制”），虚线框显示
const chStrip = (reached, big, weak) => `<span class="ch-strip${big ? ' big' : ''}">${chainDefs.map((d) => {
  const on = reached.includes(d.id);
  const w = !on && (weak || []).includes(d.id);
  return `<i class="${on ? 'on st-' + d.id : w ? 'weak' : ''}" title="${esc(d.name)}：${esc(d.desc)}${on ? '（已出现）' : w ? '（只有需核实的迹象，不计入研判）' : '（未出现）'}">${esc(d.name)}</i>`;
}).join('')}</span>`;
const chKind = (k) => `<span class="chip">${esc(CH_KIND[k] || k)}</span>`;

async function loadChains() {
  const p = new URLSearchParams({ limit: '200' });
  const q = $('#chSearch').value.trim();
  if (q) p.set('q', q);
  if ($('#chStage').value) p.set('stage', $('#chStage').value);
  if ($('#chComp').checked) p.set('compromised', '1');
  const r = await api('/api/chains?' + p);
  chainDefs = r.stage_defs || [];
  const comp = r.compromised || {};
  $('#chSummary').textContent = `${num(r.total)} 个资产${r.total > r.chains.length ? `，显示前 ${r.chains.length} 个` : ''} · 研判失陷：高置信 ${num(comp.high || 0)}、疑似 ${num(comp.medium || 0)}`;
  // 各阶段的资产数（全部资产）：点击按“推进到该阶段及之后”筛选
  $('#chFunnel').innerHTML = chainDefs.map((d) => `<button type="button" class="ch-fn st-${d.id}${r.counts[d.id] ? '' : ' zero'}" data-stage="${esc(d.id)}" title="${esc(d.desc)}">
      <b>${num(r.counts[d.id] || 0)}</b><span>${esc(d.name)}</span></button>`).join('<span class="ch-arrow" aria-hidden="true">›</span>');
  // 结论放在阶段条下方（最多两行，完整内容见提示）：单独一列在窄屏下会被挤成一两个字宽，整行被撑得很高
  $('#chTable').innerHTML = `<colgroup><col class="ch-c-asset"><col class="ch-c-path"><col style="width:112px"><col style="width:64px"><col style="width:56px"><col style="width:104px"></colgroup>
    <thead><tr><th>资产</th><th>攻击链路与结论</th><th>失陷研判</th><th>等级</th><th class="num">来源</th><th>时间</th></tr></thead><tbody>${r.chains.map((c) => {
      const others = c.members.filter((m) => m !== c.name);
      return `<tr class="clickable" data-chain="${esc(c.key)}" title="点击查看完整攻击链路">
        <td><div class="ch-name"><b class="mono" title="${esc(c.name)}">${esc(c.name)}</b> ${chKind(c.kind)}${typeof IMPC === 'function' ? IMPC(c.level) : ''}</div>
          ${others.length ? `<div class="muted mono ch-members" title="${esc(others.join('、'))}">＋ ${esc(others.slice(0, 3).join('、'))}${others.length > 3 ? ` 等 ${others.length} 个` : ''}</div>` : ''}
          ${c.asset ? `<div class="muted ch-members">属于 ${esc(c.asset)}</div>` : ''}</td>
        <td>${chStrip(c.reached, false, c.weak)}<div class="ch-verdict" title="${esc(c.verdict)}">${esc(c.verdict)}</div></td>
        <td>${CH_CONF[c.confidence] || '<span class="muted">未见失陷迹象</span>'}</td><td>${badge(c.severity)}</td>
        <td class="num">${num(c.sources)}</td><td class="nowrap muted">${esc(fmtShort(c.first_seen))}<br>${esc(fmtShort(c.last_seen))}</td></tr>`;
    }).join('') || empty(6, $('#chStage').value ? '没有越过该阶段的资产，可在筛选中选择“全部”查看只被扫描的资产' : '暂无被攻击的资产')}</tbody>`;
}
$('#chTable').addEventListener('click', (e) => {
  const tr = e.target.closest('[data-chain]');
  if (tr) openChain(tr.dataset.chain);
});
$('#chFunnel').addEventListener('click', (e) => {
  const b = e.target.closest('[data-stage]');
  if (!b) return;
  // 侦察是第一个阶段：“推进到侦察及之后”即全部资产
  $('#chStage').value = b.dataset.stage === 'recon' ? '' : b.dataset.stage;
  if (!$('#chStage').value && b.dataset.stage !== 'recon') { // 下拉框里没有的阶段临时加上
    $('#chStage').insertAdjacentHTML('beforeend', `<option value="${esc(b.dataset.stage)}">${esc(b.textContent.replace(/[\d,]+/, '').trim())}及之后</option>`);
    $('#chStage').value = b.dataset.stage;
  }
  loadChains().catch(console.error);
});
let chTimer = 0;
$('#chSearch').addEventListener('input', () => { clearTimeout(chTimer); chTimer = setTimeout(() => loadChains().catch(console.error), 300); });
$('#chStage').addEventListener('change', () => loadChains().catch(console.error));
$('#chComp').addEventListener('change', () => loadChains().catch(console.error));
$('#chRefresh').addEventListener('click', () => loadChains().catch(console.error));

// 一步的展示：时间、阶段、等级、名称、来源 → 目标、证据、ATT&CK 技术，以及跳转到告警 / 事件
function chStepHTML(v, i) {
  const span = v.count > 1 && fmtShort(v.first) !== fmtShort(v.last) ? `${esc(fmtShort(v.first))} ~ ${esc(fmtShort(v.last))}` : esc(fmtShort(v.first));
  const who = v.self
    ? `<span class="mono">${esc(v.src)}</span>${v.peer ? ` → <span class="mono">${esc(v.peer)}</span>` : ''}<span class="muted">（资产自身发起）</span>`
    : `来源 ${ipLink(v.src)}${v.src_label ? ` <span class="muted">${esc(v.src_label)}</span>` : ''} → <span class="mono">${esc(v.target || v.asset)}</span>`;
  const techs = (v.techniques || []).map((t) => `<span class="chip" title="MITRE ATT&CK ${esc(t.id)}">${esc(t.id)} ${esc(t.name)}</span>`).join('');
  return `<li class="ch-step st-${esc(v.stage)}${v.dismissed ? ' dismissed' : ''}${v.weak ? ' weak' : ''}" data-k="${i}">
    <div class="ch-step-head"><span class="ch-stage st-${esc(v.stage)}">${esc(v.stage_name)}</span>${badge(v.severity)} <b>${esc(v.name || v.category)}</b>
      ${v.result ? resTag(v.result, v.proven) : ''}${v.dismissed ? ' <span class="chip">来源事件已标为误报，不计入研判</span>' : ''}${v.weak ? ' <span class="chip warn">需核实，不计入研判</span>' : ''}
      <span class="spacer"></span><span class="muted nowrap">${span}${v.count > 1 ? ` · ${num(v.count)} 次` : ''}</span></div>
    <div class="ch-who">${who}</div>
    ${v.evidence ? `<div class="ch-ev">${esc(v.evidence)}</div>` : ''}
    ${v.weak ? `<div class="ch-weak">${esc(v.weak)}</div>` : ''}
    <div class="ch-foot">${techs}<span class="spacer"></span>
      ${v.incident ? `<button type="button" class="btn sm" data-inc="${v.incident}">事件 #${v.incident}</button>` : ''}
      <button type="button" class="btn sm" data-alerts="${i}">相关告警</button></div></li>`;
}

async function openChain(id) {
  let c;
  try { c = await api('/api/chains/detail?asset=' + encodeURIComponent(id)); } catch (e) { ui.toast(e.message || '没有该资产的攻击记录', 'err'); return; }
  chainCur = c;
  if (!chainDefs.length) chainDefs = c.stages.map((s) => ({ id: s.id, name: s.name, desc: s.desc }));
  if (miniChart) { miniChart.dispose(); miniChart = null; }
  drawer.classList.add('open');
  mask.classList.add('open');
  const others = c.members.filter((m) => m !== c.name);
  $('#drawerTitle').innerHTML = `<div class="ipbig">${esc(c.name)}</div><div class="muted">${esc(CH_KIND[c.kind] || c.kind)}${c.level ? ` · ${esc(IMP[c.level] || c.level)}资产` : ''}${c.owner ? ` · 负责人 ${esc(c.owner)}` : ''}${others.length ? ` · 合并 ${esc(others.join('、'))}` : ''}</div>`;
  const stages = c.stages.map((s) => `<div class="ch-st${s.reached ? ' on st-' + esc(s.id) : s.weak ? ' weak' : ''}" title="${esc(s.desc)}${s.weak ? '&#10;只有需核实的迹象，不计入研判' : ''}">
      <div class="ch-st-name">${esc(s.name)}</div>
      ${s.reached ? `<div class="ch-st-n">${num(s.hits)}<small> 次</small></div><div class="ch-st-t">${esc(fmtShort(s.first))}</div>${s.sources ? `<div class="ch-st-t">${num(s.sources)} 个来源</div>` : ''}`
        : s.weak ? `<div class="ch-st-n">${num(s.hits)}<small> 次</small></div><div class="ch-st-t">需核实</div>` : '<div class="ch-st-t">未出现</div>'}
      ${s.reached && s.techniques ? `<div class="ch-st-tech">${s.techniques.slice(0, 2).map((t) => `<span title="${esc(t.name)}">${esc(t.id)}</span>`).join(' ')}</div>` : ''}</div>`).join('');
  const path = c.path.map((v) => `<li class="st-${esc(v.stage)}"><span class="ch-stage st-${esc(v.stage)}">${esc(v.stage_name)}</span>
      <span class="muted nowrap">${esc(fmtShort(v.first))}</span> <b>${esc(v.name || v.category)}</b>
      <span class="muted">${v.self ? `${esc(v.src)}${v.peer ? ' → ' + esc(v.peer) : ''}` : `${esc(v.src)} → ${esc(v.target || v.asset)}`}</span></li>`).join('');
  // 越过侦察的攻击都来自内网（常是内部漏洞扫描）：内网来源旁给出“登记为授权扫描”，预填后跳到登记表单
  const asnBtn = (x) => (c.internal_only && x.internal && canOperate() ? ` <button type="button" class="btn sm" data-asn-ip="${esc(x.ip)}" title="确认是内部漏洞扫描后登记：时间窗内只记录、不告警，不计入链路">登记为授权扫描</button>` : '');
  const sources = (c.source_list || []).map((x) => `<tr><td>${ipLink(x.ip)}${x.internal ? ' <span class="chip warn">内网主机</span>' : ''}${asnBtn(x)}</td><td class="muted">${esc(x.internal ? '' : x.location || '')}</td>
      <td>${chStrip(x.stages)}</td><td>${badge(x.severity)}</td><td class="num">${num(x.hits)}</td><td class="nowrap muted">${esc(fmtShort(x.first))} ~ ${esc(fmtShort(x.last))}</td></tr>`).join('');
  const members = (c.member_info || []).map((m) => `<tr><td class="mono">${esc(m.key)}</td><td>${esc(CH_KIND[m.kind] || m.kind)}${m.asset ? `（属于 ${esc(m.asset)}）` : ''}</td><td class="num">${num(m.hits)}</td>
      <td class="nowrap muted">${esc(fmtShort(m.first_seen))} ~ ${esc(fmtShort(m.last_seen))}</td></tr>`).join('');
  const links = (c.links || []).map((l) => `<li><span class="mono">${esc(l.a)}</span> ⇄ <span class="mono">${esc(l.b)}</span>：${esc(l.reason)}</li>`).join('');
  // 按阶段筛选时间线：只列出出现过的阶段，按攻击推进的顺序
  const present = new Set(c.steps.map((v) => v.stage));
  const stageBtns = ['', ...chainDefs.map((d) => d.id).filter((id) => present.has(id))].map((s) => `<button type="button" data-f="${esc(s)}" class="${s ? '' : 'active'}">${s ? esc((chainDefs.find((d) => d.id === s) || {}).name || s) : '全部'}</button>`).join('');
  $('#drawerBody').innerHTML = `
    <div class="ch-verdict-box conf-${esc(c.confidence || 'none')}">${CH_CONF[c.confidence] || '<span class="badge lv-low bg-low">未见失陷迹象</span>'} ${esc(c.verdict)}</div>
    <div class="ch-stages">${stages}</div>
    ${path ? `<h4>关键路径 <small class="muted">每个阶段最有代表性的一步，突破成功的攻击者优先</small></h4><ol class="ch-path">${path}</ol>` : ''}
    <h4>处置建议</h4><ol class="as-steps">${c.advice.map((s) => `<li>${esc(s)}</li>`).join('')}</ol>
    <h4>时间线 <small class="muted">${num(c.steps_total)} 步${c.steps_total > c.steps.length ? `，显示更深阶段优先的 ${c.steps.length} 步` : ''}${c.dropped ? `；另有 ${num(c.dropped)} 次侦察命中只计入阶段统计` : ''}</small></h4>
    <div class="seg ch-filter" id="chFilter">${stageBtns}</div>
    <ul class="ch-steps" id="chSteps">${c.steps.map(chStepHTML).join('') || '<li class="empty">暂无</li>'}</ul>
    ${sources ? `<h4>攻击来源 <small class="muted">${num(c.source_list.length)} 个，按推进到的阶段排序</small></h4>
      <div class="table-wrap"><table class="table"><thead><tr><th>来源</th><th>归属地</th><th>推进到的阶段</th><th>等级</th><th>命中</th><th>时间</th></tr></thead><tbody>${sources}</tbody></table></div>` : ''}
    <h4>资产标识</h4>
    <div class="table-wrap"><table class="table"><thead><tr><th>标识</th><th>类型</th><th>命中</th><th>时间</th></tr></thead><tbody>${members}</tbody></table></div>
    ${links ? `<h4>合并依据</h4><ul class="ch-links">${links}</ul>` : ''}`;
}
$('#drawerBody').addEventListener('click', (e) => {
  if (!chainCur || !$('#chSteps')) return;
  const f = e.target.closest('#chFilter [data-f]');
  if (f) {
    $$('#chFilter button').forEach((b) => b.classList.toggle('active', b === f));
    $$('#chSteps .ch-step').forEach((li) => { li.hidden = !!f.dataset.f && !li.classList.contains('st-' + f.dataset.f); });
    return;
  }
  const asn = e.target.closest('[data-asn-ip]');
  if (asn) { // 预填授权扫描登记表单（检测调优页），由分析员确认时间窗后提交
    const name = chainCur.name;
    const ip = asn.dataset.asnIp;
    closeDrawer();
    $('#asnIP').value = ip;
    $('#asnNote').value = `内部漏洞扫描（资产攻击链路：${name}）`;
    $('#asnMsg').textContent = '已预填扫描源，请确认时间窗与说明后提交';
    $('#asnMsg').className = 'form-msg ok';
    // 表单上方的误报抑制列表异步加载，加载完再定位，否则表单会被挤出可视区域
    switchTab('tuning').catch(() => {}).finally(() => {
      $('#asnForm').scrollIntoView({ block: 'center' });
      $('#asnEnd').focus({ preventScroll: true });
    });
    return;
  }
  const inc = e.target.closest('[data-inc]');
  if (inc && typeof openIncident === 'function') { openIncident(+inc.dataset.inc); return; }
  const al = e.target.closest('[data-alerts]');
  if (al) {
    const v = chainCur.steps[+al.dataset.alerts];
    drillTo('alerts', { params: { ip: v.src }, native: { category: v.category }, label: `${chainCur.name} · ${v.stage_name} · ${v.src} · ${v.category}` });
  }
});

const loaders = {
  overview: () => Promise.all([loadOverview(), loadTrend(), loadMap(), loadTopAttackers(), loadSituationAssess()]).catch(console.error),
  attackers: () => loadAttackers().catch(console.error),
  campaigns: () => loadCampaigns().catch(console.error),
  chains: () => loadChains().catch(console.error),
  alerts: () => (alMode === 'history' ? loadHistory(false) : loadAlerts()).catch(console.error),
  surface: () => loadSurface().catch(console.error),
  assess: () => loadAssess().catch(console.error),
  notify: () => loadNotify().catch(console.error),
  system: () => { loadSystem().catch(console.error); if (isAdmin()) loadRuleOps().catch(console.error); },
  sources: () => loadSources().catch(console.error),
};

$('#fullscreen').addEventListener('click', () => {
  if (document.fullscreenElement) document.exitFullscreen();
  else document.documentElement.requestFullscreen().catch(() => {});
});
document.addEventListener('fullscreenchange', () => setTimeout(resizeCharts, 200));

(async function init() {
  // 先确认登录状态：未登录时 api() 会跳转登录页；使用初始密码时先强制修改密码
  try {
    const s = await api('/api/auth/session');
    if (!s.authenticated) { goLogin(); return; }
    me = { user: s.user, role: s.role, auth: s.auth_enabled, must_change: s.must_change, two_factor: s.two_factor, must_enroll: s.must_enroll, password_note: s.password_note || '' };
  } catch (_) { return; }
  renderUserMenu();
  if (!me.auth) applyRoles();
  if (me.must_change) { openPasswordForm(true); return; }
  if (me.must_enroll) { openTwoFactor(true); return; } // 安全策略要求先绑定身份验证器
  try { meta = await api('/api/meta'); } catch (e) { console.error(e); }
  setDisplayTimezone(meta.timezone);
  $('#alModeBar').hidden = !meta.archive;
  $('#clock').title = meta.timezone ? `时区：${meta.timezone}（与服务端配置一致）` : '时区：浏览器本地时区';
  initMapEvents();
  loaders.overview();
  if (typeof loadWarMode === 'function') loadWarMode().catch(console.error);
  if (typeof loadExecutive === 'function') loadExecutive().catch(console.error);
  streamEnabled = true;
  syncStream();
  openFromHash();
})();

// 页面内定位链接中的附加参数（如 incident=12、overdue=1），由各页面读取后清空
let hashParams = new URLSearchParams();
// 告警消息中的“查看溯源详情”链接形如 /#ip=1.2.3.4，打开后直接显示该 IP 的溯源详情
function openFromHash() {
  // #tab=assess：日报消息中的“查看安全评估”链接
  // #tab=incidents&incident=12：事件超时提醒中的链接；#tab=sources：数据源断流通知
  const t = /^#tab=(\w+)((?:&[\w=%.-]*)*)$/.exec(location.hash);
  const parentBtn = t ? $('#tabs [data-tab="' + parentNavOf(t[1]) + '"]') : null;
  if (t && loaders[t[1]] && canViewTab(t[1]) && (!parentBtn || !parentBtn.hidden)) {
    hashParams = new URLSearchParams(t[2].slice(1));
    switchTab(t[1]);
    return;
  }
  const m = /^#ip=(.+)$/.exec(location.hash);
  if (!m) return;
  let ip = '';
  try { ip = decodeURIComponent(m[1]); } catch (_) { return; }
  if (/^[0-9a-fA-F.:]{2,45}$/.test(ip)) openIP(ip);
}
window.addEventListener('hashchange', openFromHash);

// ---------------- 全局搜索（Ctrl+K / “/”） ----------------
// 输入 IP、事件编号、资产、站点、规则或攻击类型，结果按类别分组，键盘选择后直达详情；
// 列表末尾附“在攻击溯源 / 告警 / 原始日志中搜索”的入口，搜不到时也有去处
const GS_KIND = { ip: '攻击源', incident: '事件', chain: '攻击链路', asset: '资产', campaign: '攻击活动', rule: '规则' };
const gs = { items: [], cur: -1, seq: 0, timer: 0, run: null };
const isIP = (s) => /^[0-9a-fA-F.:]{2,45}$/.test(s) && (s.includes('.') || s.includes(':'));
function openSearch() {
  if (!$('#gsModal').hidden) return;
  rememberFocus();
  $('#gsModal').hidden = false;
  const inp = $('#gsInput');
  inp.focus();
  inp.select();
  gs.run = gsRun();
}
function closeSearch() { $('#gsModal').hidden = true; }
// gsActions 是与关键字相关的通用入口（总在结果之后）
function gsActions(q) {
  if (!q) return [];
  const out = [{ act: 'attackers', title: `在攻击溯源中搜索“${q}”`, sub: 'IP、归属地、运营商、攻击类型、标签' },
    { act: 'alerts', title: `在实时告警中搜索“${q}”`, sub: '规则、目标、载荷、IP' }];
  if (canOperate() && meta.rawlog) out.push({ act: 'rawlog', title: isIP(q) ? `在原始日志中检索 ${q}` : `在原始日志中检索关键字“${q}”`, sub: '按时间、IP、关键字回溯原始日志' });
  return out;
}
async function gsRun() {
  const q = $('#gsInput').value.trim();
  const seq = ++gs.seq;
  if (!q) {
    // 没有输入时列出最近的搜索（只保存在本浏览器）
    gs.items = gsRecent().map((t) => ({ type: 'recent', title: t }));
    $('#gsStat').textContent = '';
    $('#gsList').innerHTML = gs.items.length
      ? '<div class="gs-group" role="presentation"><b>最近搜索</b><span class="spacer"></span><button type="button" class="gs-clear" id="gsClear">清除</button></div>'
        + gs.items.map((it, i) => `<button type="button" class="gs-item gs-act" role="option" id="gs-${i}" data-i="${i}"><span class="gs-dot" aria-hidden="true">↺</span><span class="gs-main"><span class="gs-title">${esc(it.title)}</span></span></button>`).join('')
      : '<div class="gs-empty">输入关键字开始搜索<p>例如 <span class="mono">203.0.113.7</span>、<span class="mono">#12</span>、官网、SQL注入、nuclei、learn-</p></div>';
    gsSelect(-1);
    return;
  }
  let r;
  try { r = await api('/api/search?q=' + encodeURIComponent(q)); } catch (e) { if (seq === gs.seq) $('#gsList').innerHTML = `<div class="gs-empty">${esc(e.message || '搜索失败')}</div>`; return; }
  if (seq !== gs.seq || $('#gsModal').hidden) return; // 输入已变化：丢弃过期的结果
  gs.items = [];
  let html = '';
  let total = 0;
  for (const g of r.groups) {
    total += g.total;
    html += `<div class="gs-group" role="presentation"><b>${esc(g.label)}</b><span>${g.total > g.items.length ? `前 ${g.items.length} 项 / 共 ${num(g.total)} 项` : `${num(g.total)} 项`}</span></div>`;
    for (const it of g.items) {
      const i = gs.items.push(it) - 1;
      const mono = it.type === 'ip' || it.type === 'rule' && /^[\w.-]+$/.test(it.title);
      html += `<button type="button" class="gs-item" role="option" id="gs-${i}" data-i="${i}"><span class="gs-dot" style="background:${LV_COLOR[it.level] || 'var(--border-hi)'}"></span>`
        + `<span class="gs-main"><span class="gs-title${mono ? ' mono' : ''}">${esc(it.title)}</span>${it.sub ? `<span class="gs-sub">${esc(it.sub)}</span>` : ''}</span><span class="gs-kind">${esc(GS_KIND[it.type] || '')}</span></button>`;
    }
  }
  if (!r.groups.length) html = `<div class="gs-empty">没有找到与“${esc(q)}”匹配的攻击源、事件、资产或规则</div>`;
  const acts = gsActions(q);
  if (acts.length) html += '<div class="gs-group" role="presentation"><b>更多</b></div>';
  for (const a of acts) {
    const i = gs.items.push({ type: 'act', ...a }) - 1;
    html += `<button type="button" class="gs-item gs-act" role="option" id="gs-${i}" data-i="${i}"><span class="gs-dot" aria-hidden="true">›</span><span class="gs-main"><span class="gs-title">${esc(a.title)}</span><span class="gs-sub">${esc(a.sub)}</span></span></button>`;
  }
  $('#gsList').innerHTML = html;
  $('#gsStat').textContent = r.groups.length ? `共 ${num(total)} 项匹配` : '';
  gsSelect(gs.items.length ? 0 : -1);
}
function gsSelect(i) {
  gs.cur = i;
  $$('#gsList .gs-item').forEach((b) => b.classList.toggle('on', +b.dataset.i === i));
  const el = $('#gs-' + i);
  $('#gsInput').setAttribute('aria-activedescendant', el ? el.id : '');
  el?.scrollIntoView({ block: 'nearest' });
}
// 最近搜索：本浏览器的便利功能，存储不可用（隐私模式、禁用站点数据）时不影响搜索
const GS_RECENT = 'netsa.search.recent';
function gsRecent() {
  try {
    const v = JSON.parse(localStorage.getItem(GS_RECENT) || '[]');
    return Array.isArray(v) ? v.filter((x) => typeof x === 'string').slice(0, 6) : [];
  } catch (_) { return []; }
}
function gsRemember(q) {
  if (!q) return;
  try { localStorage.setItem(GS_RECENT, JSON.stringify([q, ...gsRecent().filter((x) => x !== q)].slice(0, 6))); } catch (_) { /* 存储不可用 */ }
}
async function gsOpenItem(it) {
  if (!it) return;
  if (it.type === 'recent') { // 选中最近的搜索：填入并重新搜索，留在搜索框中
    $('#gsInput').value = it.title;
    gs.run = gsRun();
    return;
  }
  const q = $('#gsInput').value.trim();
  gsRemember(q);
  closeSearch();
  switch (it.type) {
    case 'ip': openIP(it.key); break;
    case 'chain': openChain(it.key); break;
    case 'incident':
      hashParams = new URLSearchParams({ incident: it.key });
      closeDrawer();
      switchTab('incidents');
      break;
    case 'asset':
      closeDrawer();
      if (typeof av !== 'undefined' && av.view !== 'assets') $('#avView button[data-v="assets"]')?.click();
      $('#avSearch').value = it.title;
      switchTab('assets');
      break;
    case 'campaign': {
      closeDrawer();
      await switchTab('campaigns');
      const card = $(`#campList [data-camp="${CSS.escape(it.key)}"]`);
      if (card) { card.scrollIntoView({ block: 'center', behavior: 'smooth' }); card.classList.remove('gs-flash'); void card.offsetWidth; card.classList.add('gs-flash'); }
      break;
    }
    case 'rule': drillTo('alerts', { native: { q: it.title }, label: '' }); break;
    case 'act':
      if (it.act === 'rawlog') {
        closeDrawer();
        await switchTab('rawlog');
        rlRange(1440); // 从搜索进入时看最近 24 小时
        if (isIP(q)) { $('#rlIP').value = q; if ($('#rlQ')) $('#rlQ').value = ''; } else if ($('#rlQ')) { $('#rlQ').value = q; $('#rlIP').value = ''; }
        $('#rlForm').requestSubmit();
      } else {
        drillTo(it.act, { native: { q }, label: '' });
      }
      break;
  }
}
$('#gsOpen').addEventListener('click', openSearch);
if (/Mac|iPhone|iPad/.test(navigator.userAgentData?.platform || navigator.platform || '')) $('#gsOpen kbd').textContent = '⌘K';
$('#gsInput').addEventListener('input', () => {
  clearTimeout(gs.timer);
  gs.timer = setTimeout(() => { gs.timer = 0; gs.run = gsRun(); }, 180);
});
$('#gsInput').addEventListener('keydown', (e) => {
  if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
    e.preventDefault();
    if (!gs.items.length) return;
    const n = gs.items.length;
    gsSelect(((gs.cur < 0 ? (e.key === 'ArrowDown' ? -1 : 0) : gs.cur) + (e.key === 'ArrowDown' ? 1 : -1) + n) % n);
  } else if (e.key === 'Enter') {
    e.preventDefault();
    // 输入后还没来得及搜索、或结果还在路上：先等这次搜索完成，回车打开的是当前关键字的结果
    if (gs.timer) { clearTimeout(gs.timer); gs.timer = 0; gs.run = gsRun(); }
    Promise.resolve(gs.run).then(() => gsOpenItem(gs.items[gs.cur]));
  }
});
$('#gsList').addEventListener('click', (e) => {
  if (e.target.id === 'gsClear') {
    try { localStorage.removeItem(GS_RECENT); } catch (_) { /* 存储不可用 */ }
    gs.run = gsRun();
    $('#gsInput').focus();
    return;
  }
  const b = e.target.closest('.gs-item');
  if (b) gsOpenItem(gs.items[+b.dataset.i]);
});
$('#gsList').addEventListener('mousemove', (e) => {
  const b = e.target.closest('.gs-item');
  if (b && +b.dataset.i !== gs.cur) gsSelect(+b.dataset.i);
});
$('#gsModal').addEventListener('mousedown', (e) => { if (e.target === e.currentTarget) closeSearch(); });
// 捕获阶段：搜索框打开时 Esc 只关闭搜索，不关闭其下的抽屉与对话框
document.addEventListener('keydown', (e) => {
  const open = !$('#gsModal').hidden;
  if (open && e.key === 'Escape') { e.stopImmediatePropagation(); e.preventDefault(); closeSearch(); return; }
  const editing = e.target.closest?.('input, textarea, select, [contenteditable="true"]');
  if ((e.ctrlKey || e.metaKey) && !e.altKey && e.key.toLowerCase() === 'k') {
    if (openDialog() && !open) return; // 其他对话框打开时不叠加
    e.preventDefault();
    if (open) $('#gsInput').select(); else openSearch();
  } else if (e.key === '/' && !editing && !open && !openDialog() && !e.ctrlKey && !e.metaKey && !e.altKey) {
    e.preventDefault();
    openSearch();
  }
}, true);

// 定时刷新不叠加：上一轮没有返回时跳过这一轮，接口变慢时请求不会越积越多。60 秒后不再等待，避免一个卡住的请求让刷新永远停止
const polling = new Set();
function pollOnce(key, fn) {
  if (polling.has(key)) return;
  polling.add(key);
  let timer;
  const expired = new Promise((resolve) => { timer = setTimeout(resolve, 60000); });
  Promise.race([Promise.resolve().then(fn), expired]).catch(console.error).finally(() => {
    clearTimeout(timer);
    polling.delete(key);
  });
}
setInterval(() => {
  if (document.hidden) return;
  if (currentTab === 'overview') {
    pollOnce('overview', () => Promise.all([loadOverview(), loadTrend(), loadTopAttackers()]));
  } else if (currentTab === 'alerts' && alMode === 'live' && $('#alAuto').checked) {
    pollOnce('alerts', () => loadAlerts(true));
  } else if (currentTab === 'notify' && $('#ntModal').hidden) {
    pollOnce('notify', loadNotify);
  } else if (currentTab === 'sources') {
    pollOnce('sources', loadSources);
  }
}, 5000);
setInterval(() => {
  if (document.hidden) return;
  if (currentTab === 'overview') {
    pollOnce('map', () => Promise.all([loadMap(), loadSituationAssess()]));
  } else if (currentTab === 'assess') {
    pollOnce('assess', loadAssess);
  }
}, 15000);
