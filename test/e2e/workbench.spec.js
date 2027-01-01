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
  const target = page.waitForRequest((req) => {
    const url = new URL(req.url());
    return url.pathname === '/api/alerts' && url.searchParams.has('from');
  });
  await page.locator('#pulsePeak').press('Enter');
  const q = new URL((await target).url()).searchParams;
  expect(q.get('from')).toBe(String(t + 240));
  expect(q.get('to')).toBe(String(t + 360));
  await expect(page.locator('#alDrill')).toContainText('攻击 9 次');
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
