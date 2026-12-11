// T1/T3 driver (spec §4.6): headless Chrome through the untagged test node's SOCKS5, on the front's own origin.
// usage: node t-term.mjs --url https://FQDN:PORT/ --proxy socks5://127.0.0.1:1055 --probes 30 --phase first|reattach [--tab ID]
// Prints one JSON line: {phase, tab, echo: {n, median, p95, min}, marker, ...}.
import puppeteer from 'puppeteer-core';

const args = Object.fromEntries(process.argv.slice(2).reduce((a, x, i, arr) => (x.startsWith('--') ? [...a, [x.slice(2), arr[i + 1]]] : a), []));
const browser = await puppeteer.launch({
    executablePath: '/usr/bin/google-chrome', headless: true, userDataDir: `/tmp/pd-tterm-${process.pid}`,
    args: ['--no-first-run', `--proxy-server=${args.proxy}`],
});
try {
    const page = await browser.newPage();
    await page.goto(args.url, { waitUntil: 'domcontentloaded' });
    const r = await page.evaluate(async ({ probes, phase, tab }) => {
        const out = { phase };
        const t0 = performance.now();
        const tk = await fetch('/api/ticket', { method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(tab ? { kind: 'term', tab } : { kind: 'term' }) });
        if (!tk.ok) return { ...out, error: `ticket ${tk.status} ${await tk.text()}` };
        const { ticket } = await tk.json();
        const ws = new WebSocket(new URL('/term', location.href).href.replace('https:', 'wss:'));
        ws.binaryType = 'arraybuffer';
        let text = '';
        let waiter = null;
        const dec = new TextDecoder();
        ws.onmessage = (m) => {
            if (typeof m.data === 'string') { const j = JSON.parse(m.data); if (j.type === 'tab') { out.tab = j.id; out.tmux = j.tmux_session; out.attachMs = Math.round(performance.now() - t0); } return; }
            text += dec.decode(m.data, { stream: true });
            if (waiter && waiter.test(text)) { const w = waiter; waiter = null; w.done(); }
        };
        const until = (fn, ms) => new Promise((res, rej) => { waiter = { test: fn, done: res }; setTimeout(() => rej(new Error('timeout')), ms); });
        await new Promise((res, rej) => { ws.onopen = res; ws.onerror = () => rej(new Error('ws error')); });
        ws.send(JSON.stringify({ ticket, tab: tab || undefined, cols: 120, rows: 30 }));
        const enc = new TextEncoder();
        try {
            await until(() => out.tab !== undefined && text.length > 0, 15000);
            await new Promise((r) => setTimeout(r, 1500));
            if (phase === 'reattach') {
                // the marker written before the front restart must still be on tmux's screen
                ws.send(enc.encode('\x0c'));
                await new Promise((r) => setTimeout(r, 1500));
                out.markerSeen = /T3-MARKER/.test(text);
            } else {
                ws.send(enc.encode('clear; echo T3-MARKER\r'));
                await until((t) => /T3-MARKER\r?\n/.test(t), 10000);
            }
            const lat = [];
            for (let i = 0; i < probes; i++) {
                const ch = 'abcdefghij'[i % 10];
                const mark = text.length;
                const t = performance.now();
                ws.send(enc.encode(ch));
                await until((s) => s.slice(mark).includes(ch), 5000);
                lat.push(performance.now() - t);
                ws.send(enc.encode('\x7f'));
                await new Promise((r) => setTimeout(r, 400));
            }
            lat.sort((a, b) => a - b);
            out.echo = { n: lat.length, min: Math.round(lat[0]), median: Math.round(lat[lat.length >> 1]), p95: Math.round(lat[Math.floor(lat.length * 0.95)]) };
            ws.send(JSON.stringify({ type: 'ping' }));
        } catch (e) { out.error = String(e); out.tail = text.slice(-300); }
        ws.close();
        return out;
    }, { probes: Number(args.probes ?? 20), phase: args.phase ?? 'first', tab: args.tab });
    console.log(JSON.stringify(r));
} finally {
    await browser.close();
}
