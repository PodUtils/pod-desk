// B1c harness driver (headless Chrome on the Windows bed, from the 2026-12-10 prototype's drive.mjs).
// usage: node drive.mjs --chrome PATH --url URL --engine DIR [--h264 1] [--thin 0|1] [--size 1920x1080]
//        [--ack N] [--audio 0|1] [--codecs LIST] [--log LEVEL] [--seconds 30] [--tag NAME] [--out DIR] --key PROVISIONER_KEY_PATH --pass-file RDP_PASSWORD_PATH [--user NAME]
// The RDCleanPath token is minted here from the gateway's provisioner key (read from its path, never printed);
// the RDP password is read from its file. Neither appears on a command line or in the output.
import puppeteer from 'puppeteer-core';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const args = Object.fromEntries(process.argv.slice(2).reduce((acc, a, i, arr) => (a.startsWith('--') ? [...acc, [a.slice(2), arr[i + 1]]] : acc), []));
const seconds = Number(args.seconds ?? 30);
const out = args.out ?? '.';
const tag = args.tag ?? `${args.engine}-thin${args.thin ?? 0}`;
const target = args.target ?? '127.0.0.1:3389';
const rdpPass = fs.readFileSync(args['pass-file'], 'utf8').trim();

function mintToken() {
    const key = crypto.createPrivateKey(fs.readFileSync(args.key));
    const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const now = Math.floor(Date.now() / 1000);
    const head = { typ: 'JWT', cty: 'ASSOCIATION', alg: 'RS256' };
    const claims = { jet_aid: crypto.randomUUID(), jet_ap: 'rdp', jet_cm: 'fwd', dst_hst: `tcp://${target}`, jti: crypto.randomUUID(), iat: now, nbf: now - 5, exp: now + 120 };
    const body = `${b64(head)}.${b64(claims)}`;
    return `${body}.${crypto.sign('RSA-SHA256', Buffer.from(body), key).toString('base64url')}`;
}

const browser = await puppeteer.launch({
    executablePath: args.chrome,
    headless: true,
    args: ['--autoplay-policy=no-user-gesture-required', '--no-first-run', '--no-default-browser-check', '--window-size=1920,1080', `--user-data-dir=${path.resolve(out, 'chrome-profile')}`],
    defaultViewport: { width: 1920, height: 1080 },
});
const log = (...m) => console.log(new Date().toISOString().slice(11, 19), ...m);
try {
    const page = await browser.newPage();
    page.on('console', (m) => {
        const t = m.text();
        if (/error|warn|h\.?264|webcodecs|egfx|capabilit|avc|refresh|replay|queue|rdpsnd|audio|format/i.test(t)) log('[page]', m.type(), t.slice(0, 400));
    });
    page.on('pageerror', (e) => log('[pageerror]', String(e).slice(0, 300)));
    log('version', await browser.version());
    for (let i = 0; ; i++) { // the first navigation of a fresh profile is sometimes aborted
        try { await page.goto(args.log ? `${args.url}?log=${encodeURIComponent(args.log)}` : args.url, { waitUntil: 'load' }); break; }
        catch (e) { log('goto failed', String(e).slice(0, 120)); if (i >= 3) throw e; await new Promise((r) => setTimeout(r, 1000)); }
    }
    await page.evaluate((engine, h, thin, size, user, ack, audio, codecs) => {
        document.getElementById('codecs').value = codecs === 'none' ? '' : codecs;
        document.getElementById('engine').value = engine;
        document.getElementById('ack').value = ack;
        document.getElementById('h264').checked = h === '1';
        document.getElementById('thin').checked = thin === '1';
        document.getElementById('size').value = size;
        document.getElementById('rdpUser').value = user;
        document.getElementById('audio').checked = audio === '1';
    }, args.engine, args.h264 ?? '1', args.thin ?? '0', args.size ?? '1920x1080', args.user ?? 'b1cv5', args.ack ?? '0', args.audio ?? '0', args.codecs ?? '');
    await page.type('#rdpPass', rdpPass);
    await page.type('#sessionToken', mintToken());
    await page.click('#connect');
    const t0 = Date.now();
    let st;
    for (;;) {
        st = await page.evaluate(() => ({ ...window.h264stats }));
        if (st.state === 'connected' || st.state === 'error' || Date.now() - t0 > 90000) break;
        await new Promise((r) => setTimeout(r, 250));
    }
    log('state', st.state, st.error ?? '', `in ${Date.now() - t0} ms`);
    if (st.state !== 'connected') throw new Error(`not connected: ${st.error}`);
    const samples = [];
    for (let i = 0; i < seconds; i++) {
        await new Promise((r) => setTimeout(r, 1000));
        const s = await page.evaluate(() => ({ ...window.h264stats }));
        samples.push({ t: i + 1, frames: s.frames, chunks: s.chunks, keyChunks: s.keyChunks, wsBytes: s.wsBytes, decErr: s.decoderErrors, state: s.state });
        if (s.state !== 'connected') break;
    }
    fs.mkdirSync(out, { recursive: true });
    await page.screenshot({ path: path.join(out, `shot-${tag}.png`) });
    const fin = await page.evaluate(() => ({ ...window.h264stats }));
    const n = samples.length, s0 = samples[0], s1 = samples[n - 1], dt = s1.t - s0.t || 1;
    const summary = { tag, engine: args.engine, thin: args.thin ?? '0', ack: args.ack ?? '0', codecs: [...new Set(fin.codecs)], configures: fin.codecs.length, frames: fin.frames, chunks: fin.chunks, keyChunks: fin.keyChunks,
        decoderErrors: fin.decoderErrors, audioWaves: fin.audioWaves, audioBytes: fin.audioBytes, audioFormat: fin.audioFormat, audioPlayer: fin.audioPlayer, audioCodecsSupported: fin.audioCodecsSupported, audioFirstBytes: fin.audioFirstBytes, wsBytes: fin.wsBytes, desktop: fin.desktop, h264fps: +((s1.frames - s0.frames) / dt).toFixed(1), wsKbit: Math.round(((s1.wsBytes - s0.wsBytes) * 8) / 1000 / dt), seconds: n };
    fs.writeFileSync(path.join(out, `drive-${tag}.json`), JSON.stringify({ summary, samples }, null, 1));
    log('SUMMARY', JSON.stringify(summary));
    await page.click('#btnEnd').catch(() => {});
    await new Promise((r) => setTimeout(r, 2000));
} finally {
    await browser.close();
}
