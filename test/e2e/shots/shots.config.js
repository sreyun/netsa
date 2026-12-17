// @ts-check
// 页面截图：生成 6 小时演示日志后启动实例，逐页截图（桌面与手机宽度），供界面评审与改版前后对比。
// 运行：NETSA_E2E_BIN=/tmp/netsa npx playwright test -c shots/shots.config.js
const { defineConfig } = require('@playwright/test');
const path = require('path');

const bin = process.env.NETSA_E2E_BIN || 'netsa';
const web = path.resolve(__dirname, '../../../web/static');
const run = path.resolve(__dirname, '.run');

module.exports = defineConfig({
  testDir: __dirname,
  testMatch: 'shots.spec.js',
  timeout: 600_000,
  workers: 1,
  retries: 0,
  reporter: 'list',
  use: {
    baseURL: 'http://127.0.0.1:18098',
    launchOptions: process.env.NETSA_E2E_CHROME ? { executablePath: process.env.NETSA_E2E_CHROME, args: ['--no-sandbox'] } : {},
  },
  projects: [{ name: 'chromium', use: { browserName: 'chromium' } }],
  webServer: {
    command: `rm -rf ${run} && mkdir -p ${run} && cd ${run} && ${bin} simulate -o demo-logs -hours 6 >/dev/null && ${bin} serve -c ../shots.yaml -web ${web}`,
    url: 'http://127.0.0.1:18098/healthz',
    timeout: 180_000,
    reuseExistingServer: false,
    stdout: 'ignore',
    stderr: 'pipe',
  },
});
