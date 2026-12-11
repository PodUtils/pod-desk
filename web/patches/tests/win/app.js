// RDP in the browser with H.264: IronRDP (WASM) + Devolutions Gateway's RDCleanPath endpoint (/jet/rdp).
// B1c harness (from the 2026-12-10 prototype page): the RDCleanPath token is minted on the gateway host by
// mint-token.mjs and typed in by the driver; engines are sub-directories holding the two ES modules.
// Instrumented: window.h264stats counts WebCodecs configs/frames, WebSocket bytes and audio, for automated checks.

const $ = (id) => document.getElementById(id);
const params = new URLSearchParams(location.search);
for (const [k, v] of params) {
    const el = $(k);
    if (!el || k === 'sessionToken' || k === 'rdpPass') continue; // never take passwords from the URL
    if (el.type === 'checkbox') el.checked = v === '1' || v === 'true';
    else el.value = v;
}

// ---- instrumentation (client-side counters) ----
const stats = (window.h264stats = {
    state: 'idle', error: null, engine: null, h264Requested: null,
    codecs: [], decoderErrors: 0, chunks: 0, chunkBytes: 0, keyChunks: 0, frames: 0,
    wsBytes: 0, wsMessages: 0, audioWaves: 0, audioBytes: 0, audioFormat: null, audioVolume: null,
    connectedAt: null, desktop: null,
});
if (window.VideoDecoder) {
    const Native = window.VideoDecoder;
    window.VideoDecoder = class extends Native {
        constructor(init) {
            const output = init.output;
            const error = init.error;
            super({
                ...init,
                output: (frame) => { stats.frames++; output(frame); },
                error: (e) => { stats.decoderErrors++; error(e); },
            });
        }
        configure(config) { stats.codecs.push(config.codec); return super.configure(config); }
        decode(chunk) { stats.chunks++; stats.chunkBytes += chunk.byteLength; if (chunk.type === 'key') stats.keyChunks++; return super.decode(chunk); }
    };
    window.VideoDecoder.isConfigSupported = Native.isConfigSupported.bind(Native);
}
{
    const Native = window.WebSocket;
    window.WebSocket = class extends Native {
        constructor(...args) {
            super(...args);
            this.addEventListener('message', (e) => {
                stats.wsMessages++;
                const d = e.data;
                stats.wsBytes += d.byteLength ?? d.size ?? d.length ?? 0;
            });
        }
    };
}

// ---- audio (RDPSND PCM -> Web Audio) ----
let audioCtx = null;
let audioNext = 0;
function playWave(msg) {
    if (!audioCtx) return;
    const { sampleRate, channels, data } = msg;
    const pcm = new Int16Array(data.buffer, data.byteOffset, data.byteLength >> 1);
    const frames = Math.floor(pcm.length / channels);
    if (frames === 0) return;
    const buf = audioCtx.createBuffer(channels, frames, sampleRate);
    for (let c = 0; c < channels; c++) {
        const out = buf.getChannelData(c);
        for (let i = 0; i < frames; i++) out[i] = pcm[i * channels + c] / 32768;
    }
    const src = audioCtx.createBufferSource();
    src.buffer = buf;
    src.connect(audioCtx.destination);
    const now = audioCtx.currentTime;
    if (audioNext < now + 0.02 || audioNext > now + 0.5) audioNext = now + 0.06; // (re)start with ~60 ms of buffer; drop drift
    src.start(audioNext);
    audioNext += buf.duration;
}
function onAudioStats(msg) {
    if (msg.type === 'wave' || msg.type === 'encoded') {
        stats.audioWaves++;
        stats.audioBytes += msg.data.byteLength;
        stats.audioFormat = `${msg.codec ?? 'pcm'} ${msg.sampleRate} Hz x${msg.channels}`;
        if (msg.type === 'encoded' && !stats.audioFirstBytes) stats.audioFirstBytes = Array.from(msg.data.slice(0, 8));
    }
}
function onAudio(msg) {
    if (msg.type === 'wave') {
        stats.audioWaves++;
        stats.audioBytes += msg.data.byteLength;
        stats.audioFormat = `${msg.sampleRate} Hz x${msg.channels}`;
        playWave(msg);
    } else if (msg.type === 'volume') {
        stats.audioVolume = [msg.left, msg.right];
    } else if (msg.type === 'close') {
        audioNext = 0;
    }
}

// ---- UI ----
function setStatus(text) { $('status').textContent = text; }
function desktopSize() {
    const sel = $('size').value;
    if (sel !== 'window') { const [w, h] = sel.split('x').map(Number); return { width: w, height: h }; }
    const dpr = $('hidpi').checked ? window.devicePixelRatio || 1 : 1;
    let w = Math.round(window.innerWidth * dpr), h = Math.round(window.innerHeight * dpr);
    w -= w % 2;
    return { width: Math.min(Math.max(w, 640), 8192), height: Math.min(Math.max(h, 480), 8192) };
}
let ui = null;
function describe(err) {
    if (err && typeof err.backtrace === 'function') { try { return `${err.kind?.()}: ${err.backtrace()}`; } catch { /* fallthrough */ } }
    return String(err?.message ?? err);
}

$('form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    $('connect').disabled = true;
    const engine = $('engine').value;
    const h264 = $('h264').checked;
    stats.engine = engine; stats.h264Requested = h264; stats.state = 'connecting';
    try {
        if ($('audio').checked) {
            audioCtx = new AudioContext({ latencyHint: 'interactive' });
            await audioCtx.resume().catch(() => {});
        }
        setStatus('Loading the RDP engine…');
        const base = new URL(`./${engine}/`, import.meta.url);
        await import(new URL('iron-remote-desktop.js', base).href);
        const rdp = await import(new URL('iron-remote-desktop-rdp.js', base).href);
        if (typeof rdp.init === 'function') await rdp.init(params.get('log') || 'INFO');

        const target = $('target').value.trim();
        const sessionToken = $('sessionToken').value.trim();
        if (!sessionToken) throw new Error('no session token');

        setStatus('Connecting…');
        const el = document.createElement('iron-remote-desktop');
        el.setAttribute('scale', 'fit');
        el.setAttribute('flexcenter', 'true');
        el.style.cssText = 'display:block;width:100%;height:100%';
        const ready = new Promise((resolve) => el.addEventListener('ready', (e) => resolve(e.detail?.irgUserInteraction ?? e.detail), { once: true }));
        el.module = rdp.Backend;
        $('screen').appendChild(el);
        ui = await ready;

        const size = desktopSize();
        stats.desktop = size;
        const wsUrl = new URL('/jet/rdp', location.href);
        wsUrl.protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
        const rdpUser = $('rdpUser').value, rdpPass = $('rdpPass').value;
        const b = ui.configBuilder()
            .withDestination(target)
            .withProxyAddress(wsUrl.href)
            .withAuthToken(sessionToken)
            .withDesktopSize(size)
            .withExtension(rdp.credentialsCallback(() => ({ username: rdpUser, password: rdpPass })))
            .withExtension(rdp.displayControl(true));
        if (h264 && rdp.gfxH264) b.withExtension(rdp.gfxH264(true));
        stats.thinRequested = $('thin').checked;
        if ($('thin').checked) {
            if (!rdp.gfxThinClient) throw new Error('engine has no gfxThinClient extension');
            b.withExtension(rdp.gfxThinClient(true));
        }
        stats.ackRequested = Number($('ack').value) || 0;
        if (stats.ackRequested > 0) {
            if (!rdp.gfxAckOnArrival) throw new Error('engine has no gfxAckOnArrival extension');
            b.withExtension(rdp.gfxAckOnArrival(stats.ackRequested));
        }
        stats.audioCodecsRequested = $('codecs').value.trim();
        if (audioCtx && rdp.audioPlayback) {
            if (rdp.AudioPlayer) {
                // C-5: the bundle's player (PCM and WebCodecs-decoded Opus/AAC); stats from it
                const player = new rdp.AudioPlayer(audioCtx);
                stats.audioPlayer = player.stats;
                b.withExtension(rdp.audioPlayback((m) => { onAudioStats(m); player.callback(m); }));
                if (stats.audioCodecsRequested) {
                    const wanted = stats.audioCodecsRequested.split(',');
                    const supported = await rdp.supportedAudioCodecs(wanted);
                    stats.audioCodecsSupported = supported;
                    b.withExtension(rdp.audioCodecs(supported));
                }
            } else {
                b.withExtension(rdp.audioPlayback(onAudio));
            }
        }
        const session = await ui.connect(b.build());

        stats.state = 'connected'; stats.connectedAt = Date.now();
        $('login').style.display = 'none';
        $('screen').style.display = 'block';
        $('bar').style.display = 'flex';
        ui.setVisibility(true);
        const end = await session.run();
        stats.state = 'ended';
        setStatus(`Session ended: ${end.reason?.() ?? ''}`);
    } catch (err) {
        stats.state = 'error'; stats.error = describe(err);
        setStatus(`Error: ${stats.error}`);
        console.error(err);
    } finally {
        $('login').style.display = '';
        $('screen').style.display = 'none';
        $('bar').style.display = 'none';
        $('screen').replaceChildren();
        $('connect').disabled = false;
        if (audioCtx) { audioCtx.close().catch(() => {}); audioCtx = null; }
    }
});

$('btnCad').onclick = () => ui?.ctrlAltDel();
$('btnMeta').onclick = () => ui?.metaKey();
$('btnFit').onclick = () => ui?.setScale(1);
$('btnReal').onclick = () => ui?.setScale(3);
$('btnFull').onclick = () => document.documentElement.requestFullscreen?.();
$('btnEnd').onclick = () => ui?.shutdown();

let last = { t: performance.now(), frames: 0, ws: 0 };
setInterval(() => {
    const t = performance.now(), dt = (t - last.t) / 1000;
    const fps = (stats.frames - last.frames) / dt, kbps = ((stats.wsBytes - last.ws) * 8) / 1000 / dt;
    last = { t, frames: stats.frames, ws: stats.wsBytes };
    stats.fpsNow = fps; stats.kbpsNow = kbps;
    if (stats.state === 'connected') {
        const codec = stats.codecs.length ? `H.264 ${stats.codecs[stats.codecs.length - 1]}` : 'no H.264 yet';
        $('stats').textContent = `${codec} | ${fps.toFixed(0)} H.264 frames/s | ${(kbps / 1000).toFixed(1)} Mbit/s${stats.audioFormat ? ' | audio ' + stats.audioFormat : ''}`;
    }
}, 1000);
