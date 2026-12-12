// T8: use Chrome's actual origin and fetch-metadata checks. Only the source
// document is a local fixture. All console requests go through the test node.
import puppeteer from 'puppeteer-core';
import { readFileSync } from 'node:fs';
import { setTimeout as delay } from 'node:timers/promises';
import assert from 'node:assert/strict';

const [front, proxy, other] = process.argv.slice(2);
const browser = await puppeteer.launch({
    executablePath: '/usr/bin/google-chrome',
    args: ['--no-first-run', '--proxy-server=' + proxy],
});
const fixture = readFileSync(new URL('./attack.html', import.meta.url), 'utf8');

async function verify(source, site) {
    const page = await browser.newPage();
    const results = [];
    let frameDenied = false;
    const target = source + '/attack.html?front=' + encodeURIComponent(front);
    // No test data leaves for the source site, and no external page code runs.
    await page.setRequestInterception(true);
    page.on('request', r => {
        if (r.url() === target) return r.respond({ status: 200, contentType: 'text/html', body: fixture });
        if (new URL(r.url()).origin === front) return r.continue();
        return r.abort();
    });
    page.on('response', r => {
        if (new URL(r.url()).origin === front) {
            results.push([r.request().method(), new URL(r.url()).pathname, r.status()]);
        }
    });
    page.on('console', m => {
        if (/frame-ancestors|X-Frame-Options/i.test(m.text())) frameDenied = true;
    });
    const cdp = await page.createCDPSession();
    const sockets = [];
    const contexts = [];
    const statuses = [];
    await cdp.send('Network.enable');
    cdp.on('Network.webSocketHandshakeResponseReceived', e => sockets.push(e.response.status));
    cdp.on('Network.responseReceivedExtraInfo', e => statuses.push(e.statusCode));
    cdp.on('Network.requestWillBeSentExtraInfo', e => {
        const h = Object.fromEntries(Object.entries(e.headers).map(([k,v]) => [k.toLowerCase(), v]));
        if (h.origin === source) contexts.push(h['sec-fetch-site']);
    });
    await page.goto(target, { waitUntil: 'load' });
    assert.ok(await page.evaluate(o => location.origin === o && isSecureContext, source));
    await page.waitForFunction(() => window.results?.done, { timeout: 30000 });
    await delay(2500);
    const checks = await page.evaluate(() => {
        const blocked = k => results[k]?.startsWith('blocked:');
        return {
            json: blocked('fetch_json'), whoami: blocked('fetch_whoami'),
            plain: results.fetch_text_plain_nocors === 'opaque' || blocked('fetch_text_plain_nocors'),
            form: results.form_text_plain === 'submitted',
            term: results['ws/term'] === 'refused', desk: results['ws/rdp'] === 'refused',
        };
    });
    const frame = page.frames().find(f => f.name() === 'framed');
    const failedFrame = frame?.url().startsWith('chrome-error://');
    console.log('T8', site, JSON.stringify({ checks, results, sockets, contexts, statuses, frameDenied, failedFrame }));
    assert.ok(Object.values(checks).every(Boolean));
    assert.ok(contexts.includes(site));
    assert.ok(results.some(([method, path, status]) => method === 'GET' && path === '/' && status === 200));
    // CORP hides the no-cors POST and CORS hides whoami from the page's response
    // list. Check the actual statuses on the network and the per-path front log.
    assert.ok(results.some(([method,path,status]) => method === 'POST' && path === '/api/ticket' && status === 403));
    assert.ok(statuses.filter(s => s === 403).length >= 4);
    assert.ok(results.every(([,path,status]) => !path.startsWith('/api/') || status === 403));
    assert.ok(sockets.every(s => s === 403));
    assert.ok(frameDenied || failedFrame);
    assert.ok(!page.frames().some(f => f.url() === front + '/'));
    await page.close();
}

try {
    await verify(other, 'same-site');
    await verify('https://example.org', 'cross-site');
} finally {
    await browser.close();
}
