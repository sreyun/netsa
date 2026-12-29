// 逐页截图：保存到 SHOTS_DIR（默认 ../../../e2e-artifacts/shots），文件名按页面顺序编号。
const { test } = require('@playwright/test');
const path = require('path');
const fs = require('fs');

const OUT = process.env.SHOTS_DIR || path.resolve(__dirname, '../../../e2e-artifacts/shots');
const TABS = ['overview', 'attackers', 'campaigns', 'chains', 'alerts', 'rawlog', 'surface', 'incidents', 'assess', 'assets', 'aiuse',
  'reports', 'setup', 'protect', 'tuning', 'sources', 'whitelist', 'notify', 'learn', 'system'];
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
    await page.keyboard.press('Escape');
    await page.evaluate(() => document.querySelector('#drawerClose, .drawer .close')?.click());
    await page.waitForTimeout(500);
  }
  // 组件：应用内对话框与提示、收起的导航
  await page.evaluate(() => { location.hash = '#tab=incidents'; });
  await page.waitForTimeout(1500);
  await page.evaluate(() => { ui.toast('已提交封禁申请 #12，等待管理员审批'); ui.toast('网络错误：连接被拒绝', 'err'); });
  await page.evaluate(() => { ui.form({ title: '申请封禁 203.0.113.9', ok: '提交申请', message: '提交后由管理员审批，批准后同步到执行代理与防火墙，到期自动解除。',
    fields: [{ name: 'reason', label: '封禁原因（审批人会看到）', type: 'textarea', value: '事件 #12 WebShell 后门（有证据证明成功）', required: true },
      { name: 'hours', label: '封禁时长（小时）', type: 'number', value: '24', required: true }] }); });
  await page.waitForTimeout(600);
  await page.screenshot({ path: path.join(OUT, 'desktop', '91-dialog.png') });
  await page.keyboard.press('Escape');
  await page.click('#sideCollapse', { force: true });
  await page.waitForTimeout(600);
  await page.screenshot({ path: path.join(OUT, 'desktop', '92-nav-mini.png') });
  await page.click('#sideCollapse', { force: true });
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
  await mp.click('#navToggle');
  await mp.waitForTimeout(500);
  await shoot(mp, path.join(OUT, 'mobile'), 'nav-drawer');
  await m.close();
  fs.writeFileSync(path.join(OUT, 'errors.txt'), errors.join('\n'));
});

// README 截图：1440 宽，按页面内容裁取高度，保存到 OUT/readme（文件名与 docs/images 一致，可直接替换）
const README = [
  ['overview', 'overview', 900], ['assess', 'assess', 900], ['surface', 'surface', 900], ['incidents', 'incidents', 900],
  ['learn', 'learn', 900], ['campaigns', 'campaigns', 900], ['chains', 'chains', 900], ['protect', 'protect', 900],
  ['aiuse', 'aiuse', 900], ['alerts', 'alerts', 900], ['sources', 'sources', 900],
];
test('README 截图', async ({ browser }) => {
  const dir = path.join(OUT, 'readme');
  fs.mkdirSync(dir, { recursive: true });
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1 });
  const page = await ctx.newPage();
  page.on('dialog', (d) => d.dismiss().catch(() => {}));
  await login(page);
  await page.waitForTimeout(15_000);
  for (const [tab, name, h] of README) {
    await page.evaluate((x) => { location.hash = `#tab=${x}`; }, tab);
    await page.waitForTimeout(4000);
    await page.evaluate(() => window.scrollTo(0, 0));
    await page.screenshot({ path: path.join(dir, name + '.png'), fullPage: true, clip: { x: 0, y: 0, width: 1440, height: h } });
  }
  // 浅色航空玻璃模式与降噪漏斗视图
  await page.evaluate(() => { location.hash = '#tab=overview'; window.scrollTo(0, 0); });
  await page.waitForTimeout(2500);
  await page.click('#themeToggle');
  await page.waitForTimeout(1500);
  await page.screenshot({ path: path.join(dir, 'overview-light.png'), clip: { x: 0, y: 0, width: 1440, height: 900 } });
  await page.click('#themeToggle');
  await page.waitForTimeout(1000);
  await page.click('[data-flow-view="funnel"]').catch(() => {});
  await page.waitForTimeout(1000);
  await page.screenshot({ path: path.join(dir, 'funnel.png'), clip: { x: 0, y: 0, width: 1440, height: 900 } });
  await page.click('[data-flow-view="topo"]').catch(() => {});
  // 全局搜索
  await page.evaluate(() => { location.hash = '#tab=overview'; });
  await page.waitForTimeout(3000);
  await page.click('#gsOpen');
  await page.fill('#gsInput', '扫描');
  await page.waitForTimeout(1500);
  await page.screenshot({ path: path.join(dir, 'search.png') });
  await page.keyboard.press('Escape');
  // 全屏攻击地图（不支持浏览器全屏时铺满窗口）
  await page.click('#mapFull');
  await page.waitForTimeout(4000);
  await page.screenshot({ path: path.join(dir, 'map.png') });
  await page.keyboard.press('Escape');
  await ctx.close();

  // 手机
  const m = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 2, isMobile: true, hasTouch: true });
  const mp = await m.newPage();
  await login(mp);
  await mp.waitForTimeout(4000);
  await mp.screenshot({ path: path.join(dir, 'mobile.png') });
  await m.close();
});
