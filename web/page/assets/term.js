// pod-desk Terminal view (#term): tmux tabs through /term (spec §3.2, §3.4, §4.1).
// - Tabs come back from the server's registry (/api/tabs) even with no localStorage; they reopen by default.
// - Each tab: POST /api/ticket {kind:"term", tab} (JSON, same origin) -> WebSocket /term, first text frame
//   {ticket, tab, cols, rows}; binary = bytes, text = control (resize, ping/pong, tab).
// - A ping every 25 s; after a close the page did not ask for, it reconnects by itself (fresh ticket, backoff).
// - Credentials never in a URL. No `message` listener. OSC 52 is not enabled (no clipboard addon).
import { Terminal } from './xterm/xterm.mjs';
import { FitAddon } from './xterm/addon-fit.mjs';
import { Unicode11Addon } from './xterm/addon-unicode11.mjs';

const root = document.getElementById('termroot');
const LS = 'pod-desk:tabs:' + location.host;
const tabs = new Map(); // id -> {id, term, fit, ws, el, pane, closing, retry}
let current = null;
let bar, panes, info;

const enc = new TextEncoder();

async function ticket(tab) {
    const r = await fetch('./api/ticket', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(tab ? { kind: 'term', tab } : { kind: 'term' }),
    });
    if (!r.ok) throw new Error(`ticket: HTTP ${r.status} ${await r.text()}`);
    return (await r.json()).ticket;
}

function saveLocal() {
    try { localStorage.setItem(LS, JSON.stringify([...tabs.keys()].filter((k) => !k.startsWith('new-')))); } catch { /* none */ }
}

function select(id) {
    current = id;
    for (const [k, t] of tabs) {
        t.el.classList.toggle('on', k === id);
        t.pane.hidden = k !== id;
    }
    const t = tabs.get(id);
    if (t) { t.fit.fit(); t.term.focus(); }
}

function addTab(id) {
    const key = id || `new-${Math.random().toString(16).slice(2, 10)}`;
    const el = document.createElement('span');
    el.className = 'tab';
    el.textContent = id ? id.slice(0, 6) : 'new';
    const x = document.createElement('span');
    x.className = 'x'; x.textContent = '×'; x.title = 'Close this tab';
    el.append(x);
    bar.insertBefore(el, bar.querySelector('.new'));
    const pane = document.createElement('div');
    pane.className = 'pane';
    panes.append(pane);
    const term = new Terminal({ allowProposedApi: true, cursorBlink: false, scrollback: 5000, fontSize: 14 });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.loadAddon(new Unicode11Addon());
    term.unicode.activeVersion = '11';
    term.open(pane);
    import('./xterm/addon-webgl.mjs').then(({ WebglAddon }) => { try { term.loadAddon(new WebglAddon()); } catch { /* canvas fallback */ } });
    const t = { id, key, term, fit, ws: null, el, pane, closing: false, retry: 0 };
    tabs.set(key, t);
    el.addEventListener('click', (e) => { if (e.target !== x) select(t.key); });
    x.addEventListener('click', () => closeTab(t));
    term.onData((d) => { if (t.ws?.readyState === 1) t.ws.send(enc.encode(d)); });
    term.onResize(({ cols, rows }) => { if (t.ws?.readyState === 1) t.ws.send(JSON.stringify({ type: 'resize', cols, rows })); });
    connect(t);
    return t;
}

async function connect(t) {
    t.el.classList.add('down');
    let tk;
    try { tk = await ticket(t.id); } catch (e) { t.term.writeln(`\r\n[${e.message}]`); return retryLater(t); }
    t.fit.fit();
    const ws = new WebSocket(new URL('./term', location.href).href.replace(/^http/, 'ws'));
    ws.binaryType = 'arraybuffer';
    t.ws = ws;
    let ping = null;
    ws.onopen = () => {
        ws.send(JSON.stringify({ ticket: tk, tab: t.id || undefined, cols: t.term.cols, rows: t.term.rows }));
        ping = setInterval(() => ws.readyState === 1 && ws.send('{"type":"ping"}'), 25000);
    };
    ws.onmessage = (m) => {
        if (typeof m.data !== 'string') { t.term.write(new Uint8Array(m.data)); return; }
        let j; try { j = JSON.parse(m.data); } catch { return; }
        if (j.type === 'tab') {
            t.retry = 0;
            t.el.classList.remove('down');
            if (!t.id) { // a new tab got its id: re-key it
                tabs.delete(t.key); t.id = j.id; t.key = j.id; tabs.set(j.id, t);
                t.el.firstChild.textContent = j.id.slice(0, 6);
                if (current?.startsWith('new-')) current = j.id;
                saveLocal();
            }
        }
    };
    ws.onclose = (e) => {
        clearInterval(ping);
        t.el.classList.add('down');
        if (t.closing) return;
        if (e.code === 4403) { t.term.writeln('\r\n[the console capability is gone: closed]'); return; }
        if (e.code === 4404) { t.term.writeln('\r\n[this tab no longer exists]'); return; }
        retryLater(t);
    };
}

function retryLater(t) {
    if (t.closing) return;
    const ms = Math.min(250 * 2 ** t.retry, 5000);
    t.retry++;
    setTimeout(() => connect(t), ms);
}

async function closeTab(t) {
    const kill = confirm('Close this tab. Also end its tmux session (everything running in it)?');
    t.closing = true;
    t.ws?.close();
    if (t.id) {
        await fetch(`./api/tabs/${t.id}${kill ? '?kill=1' : ''}`, { method: 'DELETE' }).catch(() => {});
    }
    t.term.dispose(); t.pane.remove(); t.el.remove();
    tabs.delete(t.key);
    saveLocal();
    const first = tabs.keys().next().value;
    if (first) select(first);
}

async function start() {
    root.hidden = false;
    root.innerHTML = '<div id="tabs"><span class="new" title="New tab">+</span><span class="link">Desktop</span><span class="info"></span></div><div id="panes"></div>';
    bar = root.querySelector('#tabs');
    panes = root.querySelector('#panes');
    info = root.querySelector('.info');
    bar.querySelector('.new').addEventListener('click', () => select(addTab(null).key));
    bar.querySelector('.link').addEventListener('click', () => { location.hash = ''; location.reload(); });
    const me = await fetch('./api/whoami').then((r) => (r.ok ? r.json() : null)).catch(() => null);
    if (me) info.textContent = `${me.login} · ${me.machine} · ${me.road}`;
    if (me && !me.caps?.terminal) { info.textContent += ' · no terminal right'; return; }
    // Server registry first (a browser with no storage still gets its tabs back), then localStorage leftovers.
    const server = await fetch('./api/tabs').then((r) => (r.ok ? r.json() : [])).catch(() => []);
    const ids = server.filter((x) => x.kind === 'term').map((x) => x.id);
    if (ids.length === 0) select(addTab(null).key);
    for (const id of ids) addTab(id);
    if (ids.length) select(ids[0]);
    saveLocal();
    window.addEventListener('resize', () => tabs.get(current)?.fit.fit());
}

if (location.hash.startsWith('#term')) start();
window.addEventListener('hashchange', () => location.reload());
