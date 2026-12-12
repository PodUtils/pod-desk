// Real browser, real CLIPRDR to X. Never print the clipboard, a ticket or an identity.
import puppeteer from 'puppeteer-core';
import { execFileSync } from 'node:child_process';
import { setTimeout as delay } from 'node:timers/promises';
import { randomUUID } from 'node:crypto';
import assert from 'node:assert/strict';

const [origin, proxy, display, audience] = process.argv.slice(2);
const browser = await puppeteer.launch({
    executablePath: '/usr/bin/google-chrome',
    args: ['--no-first-run', '--proxy-server=' + proxy],
    defaultViewport: { width: 1920, height: 1080 },
});

const privateDesk = audience === 'private';
function hasText(marker) {
    try {
        return execFileSync('sudo', ['-n', '-u', 'agent', 'env', 'DISPLAY=' + display,
            'xclip', '-o', '-selection', 'clipboard'], {
            timeout: 2000, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'],
        }) === marker;
    } catch { return false; }
}
async function checkClipboard(page, attempt) {
    const marker = 'test-' + randomUUID();
    await page.bringToFront();
    const initialReads = await page.evaluate(async (value) => {
        await navigator.clipboard.writeText(value);
        return window.clipReads;
    }, marker);
    if (!privateDesk) {
        assert.equal(initialReads, attempt - 1);
        await delay(1800);
        assert.equal(await page.evaluate(() => window.clipReads), initialReads);
        assert.ok(!hasText(marker));
        await page.click('#btnPaste');
    }
    for (let i = 0; !hasText(marker) && i < 30; i++) await delay(200);
    assert.ok(hasText(marker), 'sentinel missing from the desktop');
    if (!privateDesk) assert.equal(await page.evaluate(() => window.clipReads), attempt);
    console.log(audience, 'clipboard', privateDesk ? 'automatic' : 'Paste only', 'PASS', attempt);
}
async function connected(page, count) {
    try {
        await page.waitForFunction(n => h264stats.connects === n && h264stats.state === 'connected' &&
            h264stats.firstFrameMs !== null, { timeout: 40000 }, count);
    } finally {
        console.log(audience, await page.evaluate(() => {
            const { state, frames, firstFrameMs, decoderErrors, connects } = window.h264stats || {};
            return { state, frames, firstFrameMs, decoderErrors, connects, csp: window.policyErrors };
        }));
    }
    assert.ok(await page.evaluate(() => h264stats.decoderErrors === 0 && !window.policyErrors.length));
}
const requests = new Map();
async function open() {
    const page = await browser.newPage();
    requests.set(page, 0);
    page.on('request', r => {
        if (r.url() === origin + '/api/ticket') requests.set(page, requests.get(page) + 1);
    });
    await page.evaluateOnNewDocument(() => {
        window.policyErrors = [];
        window.WebSocket = class extends WebSocket {
            constructor(...args) {
                super(...args);
                if (new URL(this.url).pathname === '/rdp') window.transport = this;
            }
        };
        window.clipReads = 0;
        document.addEventListener('securitypolicyviolation', e => window.policyErrors.push(e.effectiveDirective));
        for (const name of ['read', 'readText']) {
            const orig = navigator.clipboard[name].bind(navigator.clipboard);
            navigator.clipboard[name] = (...args) => { window.clipReads++; return orig(...args); };
        }
    });
    const response = await page.goto(origin + '/', { waitUntil: 'load' });
    const headers = response.headers();
    assert.match(headers['content-security-policy'], /connect-src 'self';/);
    assert.match(headers['content-security-policy'], /script-src 'self' 'wasm-unsafe-eval';/);
    assert.equal(headers['x-frame-options'], 'DENY');
    await connected(page, 1);
    return page;
}
try {
    await browser.defaultBrowserContext().overridePermissions(origin, ['clipboard-read', 'clipboard-write', 'clipboard-sanitized-write']);
    const first = await open();
    await checkClipboard(first, 1);
    if (privateDesk) {
        const second = await open();
        const displaced = page => page.waitForFunction(() => h264stats.state === 'superseded', { timeout: 12000, polling: 200 });
        await displaced(first);
        await delay(16000); // over three complete reconnect and handshake cycles
        assert.equal(requests.get(first), 1);
        assert.equal(requests.get(second), 1);
        await connected(second, 1);
        await checkClipboard(second, 1);
        console.log('two default viewers: second retains control, no further tickets after 16 s PASS');
        await first.bringToFront();
        await first.click('#btnReconnect');
        await connected(first, 2);
        await displaced(second);
        assert.equal(requests.get(first), 2);
        console.log('explicit takeover PASS');
        execFileSync('sudo', ['-n', 'systemctl', 'restart', 'ra-b1f-front'], { timeout: 10000 });
        await connected(first, 3);
        await checkClipboard(first, 3);
        await displaced(second);
        assert.equal(requests.get(second), 1);
        assert.equal(requests.get(first), 3);
        console.log('automatic recovery after front restart, displaced viewer idle PASS');
        await first.evaluate(() => window.transport.close());
        await connected(first, 4);
        await displaced(second);
        assert.equal(requests.get(first), 4);
        assert.equal(requests.get(second), 1);
        console.log('automatic recovery after transport loss, displaced viewer idle PASS');
    } else {
        await first.click('#btnReconnect');
        await connected(first, 2);
        await checkClipboard(first, 2);
    }
} finally {
    await browser.close();
}
