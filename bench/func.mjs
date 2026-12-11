// Functional checks of the session through the page (headless Chrome), spec §3.6 A6 and M1:
//   --mode stuckkey  connect, hold a key down (no key-up), then exit without closing (the caller SIGKILLs
//                    Chrome when it prints HOLDING); the session must release the key at disconnect.
//   --mode resize    connect without ?size, then change the viewport N times (debounce 400 ms in the page),
//                    sampling the server's frames; prints the sizes the server reported and the frames sent
//                    after the last change (the picture must keep coming).
// usage: node func.mjs --url URL --mode stuckkey|resize [--proxy socks5://H:P] [--steps 1600x900,1280x720,...]
import puppeteer from 'puppeteer-core';

const args = Object.fromEntries(process.argv.slice(2).reduce((acc, a, i, arr) => (a.startsWith('--') ? [...acc, [a.slice(2), arr[i + 1]]] : acc), []));
const origin = new URL(args.url).origin;
const log = (...m) => console.log(new Date().toISOString().slice(11, 23), ...m);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const browser = await puppeteer.launch({
    executablePath: '/usr/bin/google-chrome',
    headless: true,
    userDataDir: `/tmp/pd-b1s-func-${process.pid}`,
    args: ['--no-first-run', '--no-default-browser-check', '--window-size=1920,1080', `--unsafely-treat-insecure-origin-as-secure=${origin}`,
        ...(args.proxy ? [`--proxy-server=${args.proxy}`] : [])],
    defaultViewport: { width: 1920, height: 1080 },
});
const page = await browser.newPage();
page.on('pageerror', (e) => log('[pageerror]', String(e).slice(0, 200)));
await page.goto(args.url, { waitUntil: 'load' });
for (const t0 = Date.now(); Date.now() - t0 < 30000; await sleep(100)) {
    const st = await page.evaluate(() => ({ state: h264stats.state, frames: h264stats.frames }));
    if (st.state === 'connected' && st.frames > 0) break;
}
const srv = () => page.evaluate(() => fetch('./api/stats').then((r) => r.json()));
log('connected', JSON.stringify(await srv().then((s) => ({ w: s.width, h: s.height }))));
if (args.mode === 'stuckkey') {
    await page.mouse.click(960, 540);
    await sleep(500);
    await page.keyboard.down('KeyX');
    await sleep(300);
    log('HOLDING');
    await sleep(60000); // the caller kills Chrome now
} else {
    const steps = (args.steps ?? '1600x900,1280x720,1366x768,1920x1080,1280x720').split(',');
    const seen = [];
    for (const s of steps) {
        const [w, h] = s.split('x').map(Number);
        await page.setViewport({ width: w, height: h });
        await sleep(450);
    }
    for (let i = 0; i < 8; i++) {
        await sleep(500);
        const s = await srv();
        seen.push(`${s.width}x${s.height}`);
    }
    const a = await srv();
    // Damage: type into the terminal (the caller puts it under the click).
    await page.mouse.click(300, 250);
    await page.keyboard.type('echo resize-ok ', { delay: 60 });
    await sleep(1500);
    const b = await srv();
    const decoded = await page.evaluate(() => ({ frames: h264stats.frames, decErr: h264stats.decoderErrors, state: h264stats.state }));
    log('RESULT', JSON.stringify({ seen, final: `${b.width}x${b.height}`, framesAfter: b.frames_sent - a.frames_sent, ...decoded }));
    await browser.close();
}
