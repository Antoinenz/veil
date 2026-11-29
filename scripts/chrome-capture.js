// Load a page in real Chrome (via Playwright) and keep it open for a few seconds.
// Dev tool for scripts/stealth-compare.sh: it makes Chrome open the WebSocket
// connections that veil-harness fingerprints.
//
//   node scripts/chrome-capture.js URL [seconds]
//
// Needs `playwright-core` (npm i playwright-core, or set PLAYWRIGHT_CORE to its path)
// and a Chromium it can launch (npx playwright-core install chromium, or set CHROME).
const { chromium } = require(process.env.PLAYWRIGHT_CORE || 'playwright-core');

(async () => {
  const url = process.argv[2];
  const secs = Number(process.argv[3]) || 8;
  const browser = await chromium.launch({
    executablePath: process.env.CHROME || undefined,
    args: ['--no-sandbox', '--ignore-certificate-errors'],
  });
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true, locale: 'en-US' });
  const page = await ctx.newPage();
  console.log('chrome', browser.version());
  await page.goto(url, { waitUntil: 'load', timeout: 20000 }).catch((e) => console.log('goto:', e.message.slice(0, 120)));
  await page.waitForTimeout(secs * 1000);
  await browser.close();
})();
