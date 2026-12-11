// Headless Chrome driver for pod-desk. Samples the page (WebCodecs frames, WebSocket bytes) and the server
// (/api/stats) every second; optional key-to-frame latency probes.
// usage: node v2-drive.mjs --url URL --seconds N --tag NAME --out DIR [--size 1920x1080] [--probes N] [--shot 1] [--proxy socks5://H:P]
// (tests/bed copy of bench/drive-pd.mjs with --proxy, for V2 and the T-tests through the untagged test node)
import puppeteer from 'puppeteer-core';
import fs from 'node:fs';
import path from 'node:path';

const args = Object.fromEntries(process.argv.slice(2).reduce((acc, a, i, arr) => (a.startsWith('--') ? [...acc, [a.slice(2), arr[i + 1]]] : acc), []));
const seconds = Number(args.seconds ?? 30);
const out = args.out ?? '.';
const tag = args.tag ?? 'run';
const [W, H] = (args.size ?? '1920x1080').split('x').map(Number);
const origin = new URL(args.url).origin;
const log = (...m) => console.log(new Date().toISOString().slice(11, 23), ...m);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const browser = await puppeteer.launch({
    executablePath: '/usr/bin/google-chrome',
    headless: true,
    userDataDir: `/tmp/pd-chrome-${process.pid}`,
    args: ['--no-first-run', '--no-default-browser-check', `--window-size=${W},${H}`, '--autoplay-policy=no-user-gesture-required',
        `--unsafely-treat-insecure-origin-as-secure=${origin}`, ...(args.proxy ? [`--proxy-server=${args.proxy}`] : [])],
    defaultViewport: { width: W, height: H },
});
try {
    const ctx = browser.defaultBrowserContext();
    await ctx.overridePermissions(origin, ['clipboard-read', 'clipboard-write', 'clipboard-sanitized-write']).catch(() => {});
    const page = await browser.newPage();
    page.on('console', (m) => { const t = m.text(); if (/error|warn|panic/i.test(t)) log('[page]', m.type(), t.slice(0, 300)); });
    page.on('pageerror', (e) => log('[pageerror]', String(e).slice(0, 300)));
    const t0 = Date.now();
    await page.goto(args.url, { waitUntil: 'load' });
    let st;
    for (;;) {
        st = await page.evaluate(() => ({ state: h264stats.state, frames: h264stats.frames, error: h264stats.error, firstFrameMs: h264stats.firstFrameMs }));
        if ((st.state === 'connected' && st.frames > 0) || Date.now() - t0 > 90000) break;
        await sleep(100);
    }
    log('state', JSON.stringify(st), `page+connect ${Date.now() - t0} ms`);
    if (st.state !== 'connected') throw new Error(`not connected: ${st.error}`);
    await sleep(Number(args.settle ?? 3) * 1000);

    const srv = () => page.evaluate(() => fetch('./api/stats').then((r) => r.json()));
    const pg = () => page.evaluate(() => ({ frames: h264stats.frames, ws: h264stats.wsBytes, audio: h264stats.audioBytes, decErr: h264stats.decoderErrors, keys: h264stats.keyChunks, state: h264stats.state, codecs: h264stats.codecs.slice(-1)[0], connects: h264stats.connects }));
    const s0 = await srv(), p0 = await pg();
    const samples = [];
    const tStart = Date.now();
    let probes = [];
    if (Number(args.probes ?? 0) > 0) {
        // click in the middle of the desktop first so the terminal has focus
        await page.mouse.click(W / 2, H / 2);
        await sleep(1200);
        for (let i = 0; i < Number(args.probes); i++) {
            const r = await page.evaluate(async () => {
                const n0 = h264stats.frameTimes.length;
                const t = performance.now();
                window.dispatchEvent(new Event('pd-probe'));
                return { n0, t };
            });
            await page.keyboard.press(i % 2 ? 'Backspace' : 'x');
            let got = null;
            for (let k = 0; k < 300 && got === null; k++) {
                got = await page.evaluate(({ n0, t }) => { const ft = h264stats.frameTimes.slice(n0).find((x) => x > t); return ft ? ft - t : null; }, r);
                if (got === null) await sleep(5);
            }
            probes.push(got);
            await sleep(1000);
        }
        probes = probes.filter((x) => x !== null).sort((a, b) => a - b);
        log('probes ms', JSON.stringify(probes.map((x) => Math.round(x))));
    } else {
        for (let i = 0; i < seconds; i++) {
            await sleep(1000);
            const p = await pg();
            samples.push({ t: i + 1, ...p });
            if (p.state !== 'connected') break;
        }
    }
    const s1 = await srv(), p1 = await pg();
    const dt = (Date.now() - tStart) / 1000;
    const d = (k) => s1[k] - s0[k];
    const frames = d('frames_sent');
    // largest gap between decoded frames in the window (stall detector)
    const gaps = await page.evaluate((ms) => { const now = performance.now(); const ft = h264stats.frameTimes.filter((x) => x > now - ms); let g = 0; for (let i = 1; i < ft.length; i++) g = Math.max(g, ft[i] - ft[i - 1]); return Math.round(g); }, dt * 1000);
    const summary = {
        tag, seconds: +dt.toFixed(1), firstFrameMs: Math.round(st.firstFrameMs ?? -1),
        decodedFps: +((p1.frames - p0.frames) / dt).toFixed(1), sentFps: +(frames / dt).toFixed(1),
        wsKbit: Math.round(((p1.ws - p0.ws) * 8) / 1000 / dt), audioKbit: Math.round(((p1.audio - p0.audio) * 8) / 1000 / dt),
        videoKbit: Math.round((d('bytes_sent') * 8) / 1000 / dt),
        encodeMs: frames ? +(d('encode_us_total') / frames / 1000).toFixed(2) : null,
        convertMs: frames ? +(d('convert_us_total') / frames / 1000).toFixed(2) : null,
        captureMs: frames ? +(d('capture_us_total') / frames / 1000).toFixed(2) : null,
        windowWaits: d('waits_window'), idr: d('idr_frames'), refine: d('refine_frames'),
        window: s1.window, srttMs: s1.srtt_ms, minRttMs: s1.min_rtt_ms, bitrateKbps: s1.bitrate_kbps,
        clientDecodeUs: s1.client_decode_us, size: `${s1.width}x${s1.height}`, path: s1.path, user: s1.user,
        maxGapMs: gaps, decoderErrors: p1.decErr, codec: p1.codecs, reconnects: p1.connects - p0.connects,
        probesMs: probes.length ? { n: probes.length, min: Math.round(probes[0]), median: Math.round(probes[probes.length >> 1]), p90: Math.round(probes[Math.floor(probes.length * 0.9)]) } : undefined,
    };
    fs.mkdirSync(out, { recursive: true });
    if (args.shot === '1') await page.screenshot({ path: path.join(out, `shot-${tag}.png`) });
    fs.writeFileSync(path.join(out, `drive-${tag}.json`), JSON.stringify({ summary, samples }, null, 1));
    log('SUMMARY', JSON.stringify(summary));
    if (args.hold) await sleep(Number(args.hold) * 1000);
} finally {
    await browser.close();
    fs.rmSync(`/tmp/pd-chrome-${process.pid}`, { recursive: true, force: true });
}
