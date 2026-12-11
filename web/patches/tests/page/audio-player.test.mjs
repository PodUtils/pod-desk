// pod-desk C-5 page test: the bundle's AudioPlayer decodes Opus with WebCodecs AudioDecoder and plays it.
// 0.4 s of a 440 Hz tone (inside the player's 0.5 s lead cap: an offline context's clock does not run) is encoded in the page with WebCodecs AudioEncoder (Opus, 48 kHz stereo, 20 ms
// packets), handed to AudioPlayer.callback as `encoded` messages, rendered on an OfflineAudioContext, and the
// output must hold the tone. Also: PCM `wave` messages play, and supportedAudioCodecs lists opus.
// usage: node audio-player.test.mjs --chrome PATH --bundle DIR
import puppeteer from 'puppeteer-core';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';

const args = Object.fromEntries(process.argv.slice(2).reduce((acc, a, i, arr) => (a.startsWith('--') ? [...acc, [a.slice(2), arr[i + 1]]] : acc), []));
const bundle = path.resolve(args.bundle);
const page = `<!doctype html><meta charset="utf-8"><script type="module">
import * as rdp from './iron-remote-desktop-rdp.js';
window.rdp = rdp; window.ready = true;
</script>`;
const server = http.createServer((req, res) => {
    const name = decodeURIComponent(new URL(req.url, 'http://x').pathname.slice(1)) || 'index.html';
    if (name === 'index.html') { res.writeHead(200, { 'content-type': 'text/html' }); return res.end(page); }
    const file = path.join(bundle, path.basename(name));
    if (!fs.existsSync(file)) { res.writeHead(404); return res.end(); }
    res.writeHead(200, { 'content-type': 'text/javascript' });
    fs.createReadStream(file).pipe(res);
}).listen(0, '127.0.0.1');
await new Promise((r) => server.once('listening', r));
const url = `http://127.0.0.1:${server.address().port}/`;

const browser = await puppeteer.launch({ executablePath: args.chrome, headless: true, args: ['--no-first-run', '--autoplay-policy=no-user-gesture-required'] });
let failed = 0;
const check = (name, ok, detail) => { console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}${detail ? ` ${detail}` : ''}`); if (!ok) failed++; };
try {
    const tab = await browser.newPage();
    tab.on('pageerror', (e) => console.log('[pageerror]', String(e).slice(0, 300)));
    await tab.goto(url, { waitUntil: 'load' });
    await tab.waitForFunction(() => window.ready === true, { timeout: 30000 });

    check('exports AudioPlayer, audioCodecs, supportedAudioCodecs', await tab.evaluate(() =>
        typeof rdp.AudioPlayer === 'function' && typeof rdp.audioCodecs === 'function' && typeof rdp.supportedAudioCodecs === 'function'));
    const supported = await tab.evaluate(() => rdp.supportedAudioCodecs());
    check('supportedAudioCodecs lists opus', supported.includes('opus'), JSON.stringify(supported));

    const opus = await tab.evaluate(async () => {
        const rate = 48000, seconds = 0.4, frames = rate * seconds;
        // encode a 440 Hz tone
        const packets = [];
        const encoder = new AudioEncoder({ output: (chunk) => { const d = new Uint8Array(chunk.byteLength); chunk.copyTo(d); packets.push(d); }, error: (e) => { throw e; } });
        encoder.configure({ codec: 'opus', sampleRate: rate, numberOfChannels: 2, bitrate: 96000 });
        const pcm = new Float32Array(frames * 2);
        for (let i = 0; i < frames; i++) { const v = 0.5 * Math.sin((2 * Math.PI * 440 * i) / rate); pcm[2 * i] = v; pcm[2 * i + 1] = v; }
        encoder.encode(new AudioData({ format: 'f32', sampleRate: rate, numberOfFrames: frames, numberOfChannels: 2, timestamp: 0, data: pcm }));
        await encoder.flush();
        // play through AudioPlayer on an offline context
        const ctx = new OfflineAudioContext(2, rate * (seconds + 1), rate);
        const player = new rdp.AudioPlayer(ctx);
        for (const data of packets) player.callback({ type: 'encoded', codec: 'opus', sampleRate: rate, channels: 2, data });
        for (let i = 0; i < 100 && player.stats.decoded < packets.length; i++) await new Promise((r) => setTimeout(r, 20));
        const out = (await ctx.startRendering()).getChannelData(0);
        let sum = 0, crossings = 0, n = 0;
        for (let i = 1; i < out.length; i++) { if (Math.abs(out[i]) > 0.05) { sum += out[i] * out[i]; n++; } if (out[i - 1] < 0 && out[i] >= 0) crossings++; }
        player.close();
        return { packets: packets.length, decoded: player.stats.decoded, errors: player.stats.decodeErrors, rms: Math.sqrt(sum / Math.max(n, 1)), loud: n, crossings };
    });
    check('Opus packets decode without errors', opus.packets >= 20 && opus.decoded === opus.packets && opus.errors === 0, JSON.stringify(opus));
    // 0.4 s at 440 Hz: ~176 upward zero crossings, loud (0.5 amplitude) for ~0.4 s of samples
    check('the output holds the 440 Hz tone', opus.crossings > 160 && opus.crossings < 195 && opus.loud > 15000 && opus.rms > 0.25, JSON.stringify(opus));

    const pcm = await tab.evaluate(async () => {
        const rate = 44100, frames = 4410;
        const ctx = new OfflineAudioContext(2, rate, rate);
        const player = new rdp.AudioPlayer(ctx);
        const data = new Int16Array(frames * 2).fill(16384);
        player.callback({ type: 'wave', sampleRate: rate, channels: 2, data: new Uint8Array(data.buffer) });
        const out = (await ctx.startRendering()).getChannelData(1);
        return { waves: player.stats.waves, max: Math.max(...out) };
    });
    check('PCM waves play', pcm.waves === 1 && Math.abs(pcm.max - 0.5) < 0.01, JSON.stringify(pcm));
} finally {
    await browser.close();
    server.close();
}
if (failed) { console.log(`${failed} FAILED`); process.exit(1); }
console.log('audio-player: all passed');
