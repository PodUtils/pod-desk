// T8 driver: open the attacker page (another origin of the same site) in Chrome through the test node.
import puppeteer from 'puppeteer-core';
const args = Object.fromEntries(process.argv.slice(2).reduce((a, x, i, arr) => (x.startsWith('--') ? [...a, [x.slice(2), arr[i + 1]]] : a), []));
const browser = await puppeteer.launch({ executablePath: '/usr/bin/google-chrome', headless: true, userDataDir: `/tmp/pd-t8-${process.pid}`, args: ['--no-first-run', `--proxy-server=${args.proxy}`] });
try {
  const page = await browser.newPage();
  const console_ = [];
  page.on('console', (m) => console_.push(m.text().slice(0, 160)));
  await page.goto(`${args.attacker}/attack.html?front=${encodeURIComponent(args.front)}`, { waitUntil: 'load' });
  await page.waitForFunction(() => window.results && window.results.done, { timeout: 40000 });
  await new Promise((r) => setTimeout(r, 6000));
  const results = await page.evaluate(() => window.results);
  // The framed console: Chrome shows its error page (chrome-error://) for a refused frame.
  const frames = page.frames().map((f) => f.url());
  const framed = page.frames().find((f) => f.name() !== 'sink' && f !== page.mainFrame() && f.url() !== 'about:blank' && !f.url().endsWith('/api/ticket'));
  let framedText = null;
  try { framedText = framed ? (await framed.evaluate(() => document.title + '|' + document.body.innerText.slice(0, 80))) : null; } catch (e) { framedText = 'inaccessible: ' + e.message.slice(0, 80); }
  console.log(JSON.stringify({ results, frames, framedText, console: console_.filter((c) => /frame|refused|ancestor/i.test(c)) }));
} finally { await browser.close(); }
