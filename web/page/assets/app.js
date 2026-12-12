// pod-desk web client: IronRDP (WASM) + WebCodecs H.264, straight to this host's pod-desk server.
// No login form: the server knows the Tailscale user (tailscale serve headers) and hands out a
// single-use ticket, which travels as the RDCleanPath proxy token. Reconnects by itself, so a
// reload or a browser crash just reattaches to the same running desktop.
// ?hidpi=1  ?size=WxH  ?noauto=1

const $ = (id) => document.getElementById(id);
const params = new URLSearchParams(location.search);
const engine = 'upstream';

// ---- instrumentation (read by the measurement driver) ----
const stats = (window.h264stats = {
    state: 'idle', error: null, engine, codecs: [], decoderErrors: 0, chunks: 0, chunkBytes: 0, keyChunks: 0,
    frames: 0, frameTimes: [], wsBytes: 0, wsMessages: 0, audioWaves: 0, audioBytes: 0, audioFormat: null,
    connects: 0, connectedAt: null, firstFrameMs: null, desktop: null,
});
if (window.VideoDecoder) {
    const Native = window.VideoDecoder;
    window.VideoDecoder = class extends Native {
        constructor(init) {
            const output = init.output;
            const error = init.error;
            super({
                ...init,
                output: (frame) => {
                    stats.frames++;
                    const t = performance.now();
                    stats.frameTimes.push(t);
                    if (stats.frameTimes.length > 4000) stats.frameTimes.splice(0, 2000);
                    if (stats.firstFrameMs === null && stats.connectStart) stats.firstFrameMs = t - stats.connectStart;
                    output(frame);
                },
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
            this.addEventListener('message', (e) => { stats.wsMessages++; const d = e.data; stats.wsBytes += d.byteLength ?? d.size ?? 0; });
        }
    };
}

// ---- audio (RDPSND PCM -> Web Audio) ----
let audioCtx = null;
let audioNext = 0;
function onAudio(msg) {
    if (msg.type !== 'wave') { if (msg.type === 'close') audioNext = 0; return; }
    stats.audioWaves++; stats.audioBytes += msg.data.byteLength; stats.audioFormat = `${msg.sampleRate} Hz x${msg.channels}`;
    if (!audioCtx) return;
    const { sampleRate, channels, data } = msg;
    const pcm = new Int16Array(data.buffer, data.byteOffset, data.byteLength >> 1);
    const frames = Math.floor(pcm.length / channels);
    if (!frames) return;
    const buf = audioCtx.createBuffer(channels, frames, sampleRate);
    for (let c = 0; c < channels; c++) { const out = buf.getChannelData(c); for (let i = 0; i < frames; i++) out[i] = pcm[i * channels + c] / 32768; }
    const src = audioCtx.createBufferSource();
    src.buffer = buf; src.connect(audioCtx.destination);
    const now = audioCtx.currentTime;
    if (audioNext < now + 0.02 || audioNext > now + 0.5) audioNext = now + 0.06;
    src.start(audioNext); audioNext += buf.duration;
}
// Browsers start audio only after a user gesture: the first click or key resumes it.
function armAudio() {
    const go = () => {
        if (!audioCtx) audioCtx = new AudioContext({ latencyHint: 'interactive' });
        audioCtx.resume().catch(() => {});
    };
    window.addEventListener('pointerdown', go, { once: true, capture: true });
    window.addEventListener('keydown', go, { once: true, capture: true });
}
armAudio();

function setStatus(t) { $('status').textContent = t; $('status').style.display = t ? '' : 'none'; }
function desktopSize() {
    const s = params.get('size');
    if (s) { const [w, h] = s.split('x').map(Number); return { width: w, height: h }; }
    const dpr = params.get('hidpi') === '1' ? window.devicePixelRatio || 1 : 1;
    let w = Math.round(window.innerWidth * dpr), h = Math.round(window.innerHeight * dpr);
    return { width: Math.min(Math.max(w - (w % 2), 640), 3840), height: Math.min(Math.max(h - (h % 2), 480), 2160) };
}
function describe(err) {
    if (err && typeof err.backtrace === 'function') { try { return `${err.kind?.()}: ${err.backtrace()}`; } catch { /* */ } }
    return String(err?.message ?? err);
}

let ui = null;
let rdp = null;
async function loadEngine() {
    const base = new URL(`./${engine}/`, import.meta.url);
    await import(new URL('iron-remote-desktop.js', base).href);
    rdp = await import(new URL('iron-remote-desktop-rdp.js', base).href);
    if (typeof rdp.init === 'function') await rdp.init('WARN');
}

// The front changes this generation only when it hands a desktop to the session. A
// disconnected viewer may retry its own desktop, never automatically take a newer one.
let eligible = null;
const superseded = Symbol('superseded');
async function connectOnce() {
    const identity = await fetch('./api/whoami');
    if (!identity.ok) throw new Error('Cannot verify desktop access');
    const me = await identity.json();
    const current = me.desktop_generation;
    if (eligible && !eligible.includes(current)) return superseded;
    const r = await fetch('./api/ticket', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ kind: 'desk', resume: eligible ? current : undefined }),
    });
    if (r.status === 409) return superseded;
    if (!r.ok) throw new Error(`ticket: HTTP ${r.status} ${await r.text()}`);
    const { ticket, user, password, desktop_generation: next } = await r.json();
    // If transport fails during the handshake, its hand-off may or may not have happened.
    if (next) eligible = [current, next];
    $('who').textContent = me.login || '';
    stats.connectStart = performance.now(); stats.firstFrameMs = null;

    const el = document.createElement('iron-remote-desktop');
    // The component registers the clipboard observer before 'ready'. Never mount an older
    // (auto-sync by default) bundle. Only an affirmative decision for this connection opts in.
    if (!('clipboardauto' in el)) throw new Error('This client needs the clipboard policy update');
    el.setAttribute('clipboardauto', me.audience === 'private' ? 'true' : 'false');
    el.setAttribute('scale', 'fit');
    el.setAttribute('flexcenter', 'true');
    el.style.cssText = 'display:block;width:100%;height:100%';
    const ready = new Promise((resolve) => el.addEventListener('ready', (e) => resolve(e.detail?.irgUserInteraction ?? e.detail), { once: true }));
    el.module = rdp.Backend;
    $('screen').replaceChildren(el);
    ui = await ready;

    const size = desktopSize();
    stats.desktop = size;
    const ws = new URL('./rdp', location.href);
    ws.protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const windows = me.os === 'windows';
    if (windows && (!user || !password)) throw new Error('Missing Windows session credentials');
    const b = ui.configBuilder()
        .withDestination('desktop')
        .withProxyAddress(ws.href)
        .withAuthToken(ticket)
        .withDesktopSize(size)
        .withExtension(rdp.credentialsCallback(() => windows ? { username: user, password } : { username: 'agent', password: 'ticket' }))
        .withExtension(rdp.displayControl(true));
    if (rdp.gfxH264) b.withExtension(rdp.gfxH264(true));
    // The client fork's options (web/patches/README.md): Windows (TermService) wants AVC_THIN_CLIENT (C-1);
    // a pod-desk session acknowledges frames on arrival, at most 4 ahead of the decoder (C-4).
    if (me.os === 'windows') { if (rdp.gfxThinClient) b.withExtension(rdp.gfxThinClient(true)); }
    else if (rdp.gfxAckOnArrival) b.withExtension(rdp.gfxAckOnArrival(4));
    // Compressed audio (C-5) when the fork has it and the browser decodes it; else the PCM player below.
    if (rdp.audioCodecs && rdp.supportedAudioCodecs && rdp.AudioPlayer && rdp.audioPlayback) {
        if (!audioCtx) audioCtx = new AudioContext({ latencyHint: 'interactive' });
        b.withExtension(rdp.audioCodecs(await rdp.supportedAudioCodecs()));
        b.withExtension(rdp.audioPlayback(new rdp.AudioPlayer(audioCtx).callback));
    } else if (rdp.audioPlayback) b.withExtension(rdp.audioPlayback(onAudio));
    const session = await ui.connect(b.build());
    if (next) eligible = [next];
    stats.state = 'connected'; stats.connects++; stats.connectedAt = Date.now();
    setStatus('');
    ui.setVisibility(true);
    const end = await session.run();
    return end.reason?.() ?? 'ended';
}

async function loop() {
    setStatus('Loading the RDP engine…');
    try { await loadEngine(); } catch {
        stats.state = 'error';
        setStatus('Could not load the desktop client. Reload or open Terminal.');
        return;
    }
    await reconnect();
}

async function reconnect() {
    for (;;) {
        stats.state = 'connecting';
        setStatus('Connecting…');
        try {
            const why = await connectOnce();
            if (why === superseded) {
                $('btnReconnect').textContent = 'Take control';
                setStatus('Another viewer took control. Click Take control to reconnect.');
                stats.state = 'superseded';
                return;
            }
            stats.state = 'ended';
            setStatus(`Session ended (${why}). Reconnecting…`);
        } catch (err) {
            stats.state = 'error'; stats.error = describe(err);
            setStatus(`Error: ${stats.error}\nRetrying…`);
        }
        ui = null;
        $('screen').replaceChildren();
        if (params.get('noauto') === '1') return;
        await new Promise((r) => setTimeout(r, 1500));
    }
}

$('btnPaste').onclick = () => ui?.sendClipboardData?.().catch((e) => setStatus(`Paste: ${describe(e)}`));
$('btnFull').onclick = () => document.documentElement.requestFullscreen?.();
$('btnReconnect').onclick = () => {
    if (stats.state !== 'superseded') return ui?.shutdown();
    eligible = null;
    $('btnReconnect').textContent = 'Reconnect';
    reconnect();
};
let resizeTimer = null;
window.addEventListener('resize', () => {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(() => { if (ui && !params.get('size')) { const s = desktopSize(); ui.resize(s.width, s.height); } }, 400);
});

let last = { t: performance.now(), frames: 0, ws: 0 };
setInterval(() => {
    const t = performance.now(), dt = (t - last.t) / 1000;
    const fps = (stats.frames - last.frames) / dt, kbps = ((stats.wsBytes - last.ws) * 8) / 1000 / dt;
    last = { t, frames: stats.frames, ws: stats.wsBytes };
    stats.fpsNow = fps; stats.kbpsNow = kbps;
    if (stats.state === 'connected') {
        const codec = stats.codecs.length ? stats.codecs[stats.codecs.length - 1] : 'no H.264 yet';
        $('stats').textContent = `${codec} | ${fps.toFixed(0)} fps | ${(kbps / 1000).toFixed(1)} Mbit/s${stats.audioFormat ? ' | ' + stats.audioFormat : ''}`;
    }
}, 1000);

// The Terminal view (#term) is term.js's; the desktop starts only in the Desktop view.
if (location.hash.startsWith('#term')) {
    $('status').textContent = '';
    $('bar').hidden = true;
} else {
    loop();
}
