const { test, expect } = require('@playwright/test');

// 与 console.spec.js 使用相同的隔离实例，统计和列表均为只读的合成快照。
async function login(page) {
  await page.goto('/login.html');
  await page.fill('#username', 'admin');
  await page.fill('#password', 'E2e-admin-pass-1');
  await page.click('#loginBtn');
  await page.waitForURL((u) => !u.pathname.includes('login'));
  await expect(page.locator('#tabs')).toBeVisible();
}

test('攻击脉冲按实际时间桶汇总，峰值支持键盘下钻', async ({ page }) => {
  const errors = [];
  page.on('pageerror', (e) => errors.push(e.message));
  page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
  const t = 1767225600;
  const buckets = Array.from({ length: 16 }, (_, k) => ({
    t: t + k * 60, web: 0, fw: 0, attacks: k === 5 ? 8 : 1,
    sev: k === 5 ? [0, 3, 0, 2, 3] : [0, 1, 0, 0, 0],
  }));
  await page.route(/\/api\/timeline\?/, (route) => route.fulfill({ json: buckets }));
  await login(page);
  await expect(page.locator('#pulseBars button')).toHaveCount(8);
  await expect(page.locator('#pulseTotal')).toHaveText('23');
  await expect(page.locator('#pulseHigh')).toContainText('及以上 5');
  await expect(page.locator('#pulsePeak')).toContainText('9 次');
  await expect(page.locator('#pulseStep')).toHaveText('每 2 分钟');
  await expect(page.locator('#pulseBars button[tabindex="0"]')).toHaveCount(1);
  const points = page.locator('#pulseBars button');
  await expect(points.nth(2)).toHaveAccessibleName(/峰值时段.*攻击 9 次.*高危及以上 5 次/);
  // 峰值共用同一零基线，虚线高度为实线的 5/9，不能各自归一化。
  const ratio = await page.locator('#pulseLine').evaluate((line) => {
    const risk = document.querySelector('#pulseRiskLine').getBBox();
    return risk.height / (risk.y + risk.height - line.getBBox().y);
  });
  expect(ratio).toBeCloseTo(5 / 9);
  await expect(page.locator('#pulseRiskLine')).toHaveCSS('stroke-dasharray', /5.*4/);
  await points.first().hover();
  await expect(page.locator('#pulsePreview')).toContainText('攻击 2 次');
  await points.nth(2).press('ArrowRight');
  await expect(points.nth(3)).toBeFocused();
  await page.keyboard.press('End');
  await expect(points.last()).toBeFocused();
  await page.keyboard.press('Home');
  await expect(points.first()).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(page.locator('#pulsePreview')).toBeHidden();
  await page.locator('#themeToggle').click();
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
  await expect(page.locator('#pulseLine')).toBeVisible();
  const target = page.waitForRequest((req) => {
    const url = new URL(req.url());
    return url.pathname === '/api/alerts' && url.searchParams.has('from');
  });
  await page.locator('#pulsePeak').press('Enter');
  const q = new URL((await target).url()).searchParams;
  expect(q.get('from')).toBe(String(t + 240));
  expect(q.get('to')).toBe(String(t + 360));
  await expect(page.locator('#alDrill')).toContainText('攻击 9 次');
  expect(errors).toEqual([]);
});

test('脉冲和趋势共用窗口，迟到响应、空快照与异常时间桶不会留下可误点的旧数据', async ({ page }) => {
  const errors = [];
  page.on('pageerror', (e) => errors.push(e.message));
  const row = { t: 1767225600, attacks: 3, web: 0, fw: 0, sev: [0, 1, 0, 1, 1] };
  let release, snapshot = [row];
  const pending = new Promise((resolve) => { release = resolve; });
  await page.route(/\/api\/timeline\?/, async (route) => {
    const value = new URL(route.request().url()).searchParams.get('minutes');
    if (value === '60') await pending;
    const json = value === '1440' ? [row, { ...row, t: row.t + 240 }] :
      value === '10080' ? [{ ...row, sev: null }] : value === '60' ? [row] : snapshot;
    await route.fulfill({ json });
  });
  await login(page);
  const window = page.locator('#pulseWindow');
  const points = page.locator('#pulseBars button');
  await expect(page.locator('#pulsePeak')).toContainText('3 次');
  const older = page.waitForRequest('**/api/timeline?minutes=60');
  const finished = page.waitForResponse('**/api/timeline?minutes=60');
  await window.selectOption('60');
  await older;
  await expect(points).toHaveCount(0);
  await expect(page.locator('#pulsePeak')).toBeHidden();
  await expect(page.locator('#trendRange [data-m="60"]')).toHaveAttribute('aria-pressed', 'true');
  await page.locator('#trendRange [data-m="1440"]').click();
  await expect(window).toHaveValue('1440');
  await expect(page.locator('#pulseTotal')).toHaveText('6');
  release();
  await (await finished).finished();
  await page.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))));
  await expect(page.locator('#pulseTotal')).toHaveText('6');
  await expect(points.last()).toHaveAttribute('data-to', String(row.t + 480));
  await window.selectOption('10080');
  await expect(page.locator('#pulseStatus')).toContainText('时间序列异常');
  await expect(points).toHaveCount(0);
  await expect(page.locator('#pulsePeak')).toBeHidden();
  snapshot = [];
  await window.selectOption('360');
  await expect(page.locator('#pulseStatus')).toContainText('暂无日志数据');
  snapshot = [{ ...row, attacks: 0, sev: [0, 0, 0, 0, 0] }];
  await page.locator('#trendRange [data-m="360"]').click();
  await expect(page.locator('#pulsePeak')).toBeDisabled();
  await expect(page.locator('#pulseTotal')).toHaveText('0');
  await expect(points).toHaveCount(1);
  await expect(points.first()).toHaveAttribute('aria-disabled', 'true');
  await expect(page.locator('#pulseRiskLine')).toHaveAttribute('d', '');
  expect(errors).toEqual([]);
});

test.describe('窄屏触控', () => {
  test.use({ hasTouch: true, viewport: { width: 390, height: 844 } });
  test('脉冲单点预览，触摸详情按真实时段下钻，边缘提示不溢出', async ({ page }) => {
    const t = 1767225600;
    const rows = Array.from({ length: 360 }, (_, i) => ({
      t: t + i * 60, web: 0, fw: 0, attacks: 1, sev: [0, 1, 0, 0, 0],
    }));
    await page.route(/\/api\/timeline\?/, (route) => route.fulfill({ json: rows }));
    await login(page);
    const points = page.locator('#pulseBars button');
    await expect(points).toHaveCount(24);
    await expect(page.locator('#pulseStep')).toHaveText('每 15 分钟');
    const preview = page.locator('#pulsePreview');
    for (const point of [points.first(), points.last()]) {
      await point.tap();
      await expect(preview).toContainText('攻击 15 次');
      await expect(point).toHaveClass(/is-current/);
      const overflow = await page.locator('#riskPulse').evaluate((el) => el.scrollWidth - el.clientWidth);
      expect(overflow).toBeLessThanOrEqual(1);
    }
    const target = page.waitForRequest((req) => {
      const url = new URL(req.url());
      return url.pathname === '/api/alerts' && url.searchParams.has('from');
    });
    await preview.tap();
    const query = new URL((await target).url()).searchParams;
    expect(query.get('from')).toBe(String(t + 345 * 60));
    expect(query.get('to')).toBe(String(t + 360 * 60));
  });
});

function snapshot(ids) {
  const incidents = ids.map((id) => ({
    id, status: 'open', severity: id === 2 ? 'high' : 'medium', alerts: 2, overdue: id === 2,
    title: '事件 ' + id + ' · ' + 'edge-node'.repeat(8),
    first_seen: '2026-01-01T00:00:00Z', last_seen: '2026-01-01T01:00:00Z',
    due: id === 2 ? '2026-01-01T01:00:00Z' : '2099-01-01T00:00:00Z',
  }));
  return { incidents, total: ids.length, counts: { open: 2, investigating: 0, resolved: 0, ignored: 0, false_positive: 0, overdue: 1 } };
}

test('事件快捷筛选隔离过期响应和勾选，手机端卡片无需横向滚动', async ({ page }) => {
  let release;
  const wait = new Promise((resolve) => { release = resolve; });
  await page.route(/\/api\/incidents\?/, async (route) => {
    const q = new URL(route.request().url()).searchParams;
    if (q.get('q') === 'older') await wait;
    const ids = q.get('q') === 'older' ? [1] : q.get('severity') === 'high' || q.has('overdue') ? [2] : [1, 2];
    await route.fulfill({ json: snapshot(ids) });
  });
  await login(page);
  await page.evaluate(() => { location.hash = '#tab=incidents'; });
  await expect(page.locator('#incTable tr[data-inc]')).toHaveCount(2);
  await expect(page.locator('#incDueShare')).toContainText('50%');
  await page.check('#incTable [data-sel="1"]');
  await expect(page.locator('#incAll')).toHaveJSProperty('indeterminate', true);
  await expect(page.locator('#incBulk')).toBeVisible();
  await expect(page.locator('#incLive')).toContainText('暂停');
  const earlier = page.waitForRequest((r) => r.url().includes('q=older'));
  const earlierDone = page.waitForResponse((r) => r.url().includes('q=older'));
  await page.fill('#incSearch', 'older');
  await earlier;
  await expect(page.locator('#incBulk')).toBeHidden();
  await page.click('[data-lens="high"]');
  await expect(page.locator('#incSearch')).toHaveValue('');
  await expect(page.locator('#incSev')).toHaveValue('high');
  await expect(page.locator('#incTable [data-inc="1"]')).toHaveCount(0);
  release();
  await (await earlierDone).finished();
  await page.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))));
  await expect(page.locator('#incTable [data-inc="2"]')).toBeVisible();
  await expect(page.locator('#incAll')).not.toBeChecked();
  await page.click('[data-lens="reset"]');
  await expect(page.locator('#incTable tr[data-inc]')).toHaveCount(2);
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(page.locator('#incTable [data-inc="2"]')).toHaveCSS('display', 'grid');
  const width = await page.locator('#incTable').evaluate((el) => el.parentElement.scrollWidth - el.parentElement.clientWidth);
  expect(width).toBeLessThanOrEqual(1);
});
