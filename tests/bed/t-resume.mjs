// T2/T3/T4/T10. Drive the real page and observe only incoming terminal frames.
import puppeteer from 'puppeteer-core';
import { execFileSync } from 'node:child_process';
import { once } from 'node:events';
import { performance } from 'node:perf_hooks';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';

const [origin, proxy] = process.argv.slice(2);
let browser;
async function open() {
    browser = await puppeteer.launch({
        executablePath: '/usr/bin/google-chrome', args: ['--no-first-run', '--proxy-server=' + proxy],
    });
    const page = await browser.newPage();
    await page.evaluateOnNewDocument(() => {
        window.emptyStorage = localStorage.length === 0;
        window.terms = {};
        window.policyErrors = [];
        document.addEventListener('securitypolicyviolation', e => window.policyErrors.push(e.effectiveDirective));
        window.WebSocket = class extends WebSocket {
            constructor(...args) {
                super(...args);
                let t;
                const decoder = new TextDecoder();
                this.addEventListener('message', e => {
                    if (typeof e.data === 'string') {
                        const j = JSON.parse(e.data);
                        if (j.type === 'tab') t = window.terms[j.id] = { text: '', attach: performance.now() };
                    } else if (t) {
                        t.text += decoder.decode(e.data, { stream: true });
                        if (/M2-tab[12]/.test(t.text) && !t.marker) t.marker = performance.now();
                        if (window.probing && t.text.includes('zQ') && !t.echo) t.echo = performance.now();
                    }
                });
            }
        };
    });
    await page.goto(origin + '/#term', { waitUntil: 'load' });
    assert.ok(await page.evaluate(() => window.emptyStorage));
    return page;
}

try {
    const p = await open();
    for (let i = 1; i <= 2; i++) {
        if (i === 2) await p.click('.new');
        await p.waitForFunction(n => Object.values(terms).filter(t => t.text.length).length === n, {}, i);
        // The command line itself does not contain the resulting marker.
        await p.keyboard.type("printf 'M2-%s\\n' tab" + i);
        await p.keyboard.press('Enter');
        await p.waitForFunction(n => Object.values(terms).some(t => t.text.includes('M2-tab' + n)), {}, i);
    }
    const ids = await p.evaluate(() => Object.keys(terms));
    const child = browser.process();
    const exited = once(child, 'exit');
    child.kill('SIGKILL');
    await exited;
    await browser.close().catch(() => {});
    const page = await open();
    await page.waitForFunction(() => document.querySelector('.tab.on:not(.down)'));
    await page.evaluate(() => { window.probing = true; });
    await page.keyboard.sendCharacter('zQ');
    const restored = ids => ids.every((id, i) => terms[id]?.text.includes('M2-tab' + (i + 1)));
    await page.waitForFunction(restored, {}, ids);
    await page.waitForFunction(() => Object.values(terms).some(t => t.echo));
    const times = await page.evaluate(() => {
        const t0 = performance.getEntriesByType('navigation')[0].loadEventEnd;
        return { tabs: Object.values(terms).map(t => Math.round(t.marker - t0)),
            echo: Math.round(Object.values(terms).find(t => t.echo).echo - t0) };
    });
    console.log('T2 fresh Chrome, empty storage, both tmux markers intact, ms from load', times);
    assert.ok(await page.evaluate(() => !window.policyErrors.length && document.querySelectorAll('.tab').length === 2));
    // Leave an unspent ticket on the page. It must be rejected despite being unexpired.
    assert.ok(await page.evaluate(async id => {
        const r = await fetch('/api/ticket', { method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ kind: 'term', tab: id }) });
        window.oldTicket = (await r.json()).ticket;
        window.terms = {};
        return !!window.oldTicket;
    }, ids[0]));
    const start = performance.now();
    execFileSync('sudo', ['-n', 'systemctl', 'restart', 'ra-b1f-front'], { timeout: 10000 });
    await page.waitForFunction(restored, {}, ids);
    const reconnect = Math.round(performance.now() - start);
    console.log('T3 two automatic reconnects, both markers intact, ms from restart', reconnect);
    const code = await page.evaluate(id => new Promise(resolve => {
        const ws = new WebSocket('wss://' + location.host + '/term');
        ws.onopen = () => ws.send(JSON.stringify({ tab: id, ticket: window.oldTicket, cols: 80, rows: 24 }));
        ws.onclose = e => resolve(e.code);
        ws.onmessage = () => { ws.close(); resolve('unexpected data'); };
        setTimeout(() => resolve('timeout'), 5000);
    }), ids[0]);
    assert.equal(code, 4401);
    assert.ok(performance.now() - start < 30000);
    console.log('T10 unexpired pre-restart ticket refused, close', code, 'PASS');
    assert.ok(times.echo > 0 && Math.max(times.echo, ...times.tabs) <= 1500 && reconnect <= 3000);
    console.log('T2/T3 PASS');
    // Verify one complete bracketed paste on the far side of tmux, including both
    // delimiters. Use a CR line break (xterm's native terminal convention).
    const prefix = '\u00e9\u4e2d\ud83d\ude00' + 'x'.repeat(5000) + '\r';
    const payload = prefix + 'y'.repeat(10240 - Buffer.byteLength(prefix));
    const expected = '\x1b[200~' + payload + '\x1b[201~';
    const hash = createHash('sha256').update(expected).digest('hex');
    const reader = [
        'import os,tty,termios,hashlib,select',
        'old=termios.tcgetattr(0)',
        'try:',
        ' tty.setraw(0)',
        ' os.write(1,b"\\x1b[?2004hT4ready")',
        ' data=b""',
        ' while len(data)<10252 and select.select([0],[],[],3)[0]:',
        '  data+=os.read(0,16000)',
        ' print("T4size"+str(len(data))+" T4result"+hashlib.sha256(data).hexdigest(),flush=True)',
        'finally:',
        ' termios.tcsetattr(0,termios.TCSANOW,old)',
    ].join('\n');
    const encoded = Buffer.from(reader).toString('base64');
    await page.keyboard.down('Control');
    await page.keyboard.press('u');
    await page.keyboard.up('Control');
    await page.keyboard.sendCharacter("python3 -c 'import base64;exec(base64.b64decode(\"" + encoded + "\"))'");
    await page.keyboard.press('Enter');
    await page.waitForFunction(() => Object.values(terms).some(t => t.text.includes('T4ready')));
    await browser.defaultBrowserContext().overridePermissions(origin, ['clipboard-read', 'clipboard-write', 'clipboard-sanitized-write']);
    assert.ok(await page.evaluate(async value => {
        await navigator.clipboard.writeText(value);
        return await navigator.clipboard.readText() === value;
    }, payload));
    await page.keyboard.down('Control');
    await page.keyboard.down('Shift');
    await page.keyboard.press('v');
    await page.keyboard.up('Shift');
    await page.keyboard.up('Control');
    await page.waitForFunction(() => Object.values(terms).some(t => t.text.includes('T4result')), { timeout: 8000 });
    console.log('T4 bytes incl brackets', await page.evaluate(() => Object.values(terms).map(t => /T4size(\d+)/.exec(t.text)?.[1])));
    assert.ok(await page.evaluate(digest => Object.values(terms).some(t => t.text.includes('T4result' + digest)), hash));
    console.log('T4 Chrome clipboard to tmux, 10240 UTF-8 bytes, one bracketed two-line paste, SHA-256 matched PASS');
} finally {
    await browser?.close();
}
