// 逐页截图：保存到 SHOTS_DIR（默认 ../../../e2e-artifacts/shots），文件名按页面顺序编号。
const { test } = require('@playwright/test');
const path = require('path');
const fs = require('fs');

const OUT = process.env.SHOTS_DIR || path.resolve(__dirname, '../../../e2e-artifacts/shots');
const TABS = ['overview', 'attackers', 'campaigns', 'chains', 'alerts', 'rawlog', 'surface', 'incidents', 'assess', 'assets', 'aiuse',
  'reports', 'setup', 'protect', 'sources', 'whitelist', 'notify', 'learn', 'system'];
const MOBILE = ['overview', 'alerts', 'incidents'];

async function login(page) {
  await page.goto('/login.html');
  await page.fill('#username', 'admin');
  await page.fill('#password', 'E2e-admin-pass-1');
  await page.click('#loginBtn');
  await page.waitForURL((u) => !u.pathname.includes('login'));
}

async function shoot(page, dir, name) {
  fs.mkdirSync(dir, { recursive: true });
  await page.screenshot({ path: path.join(dir, name + '.png'), fullPage: true });
}

test('页面截图', async ({ browser }) => {
  const errors = [];
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1 });
  const page = await ctx.newPage();
  page.on('pageerror', (e) => errors.push(e.message));
  page.on('dialog', (d) => d.dismiss().catch(() => {}));
  await page.goto('/login.html');
  await page.waitForTimeout(800);
  await shoot(page, path.join(OUT, 'desktop'), '00-login');
  await login(page);
  // 等演示日志处理完、地理位置与评分就绪
  await page.waitForTimeout(20_000);
  let i = 1;
  for (const t of TABS) {
    await page.evaluate((x) => { location.hash = `#tab=${x}`; }, t);
    await page.waitForTimeout(3500);
    await shoot(page, path.join(OUT, 'desktop'), String(i++).padStart(2, '0') + '-' + t);
  }
  // 攻击者详情（第一个攻击来源）
  await page.evaluate(() => { location.hash = '#tab=attackers'; });
  await page.waitForTimeout(2500);
  const first = page.locator('#tab-attackers [data-ip], #tab-attackers a.ip, #tab-attackers .ip-link').first();
  if (await first.count()) {
    await first.click().catch(() => {});
    await page.waitForTimeout(2500);
    await shoot(page, path.join(OUT, 'desktop'), '90-ip-detail');
  }
  await ctx.close();

  const m = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 1, isMobile: true, hasTouch: true });
  const mp = await m.newPage();
  await login(mp);
  await mp.waitForTimeout(3000);
  for (const t of MOBILE) {
    await mp.evaluate((x) => { location.hash = `#tab=${x}`; }, t);
    await mp.waitForTimeout(3000);
    await shoot(mp, path.join(OUT, 'mobile'), t);
  }
  await m.close();
  fs.writeFileSync(path.join(OUT, 'errors.txt'), errors.join('\n'));
});
