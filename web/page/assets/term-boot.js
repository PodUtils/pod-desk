// Start the registry fetch and WebSocket handshakes while the browser loads xterm.
// No terminal bytes can flow until connect() sends the first authenticated frame.
async function ticket(tab) {
    const r = await fetch('./api/ticket', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(tab ? { kind: 'term', tab } : { kind: 'term' }),
    });
    if (!r.ok) throw new Error(`ticket: HTTP ${r.status} ${await r.text()}`);
    return (await r.json()).ticket;
}

export function prepare(tab) {
    const ws = new WebSocket(new URL('./term', location.href).href.replace(/^http/, 'ws'));
    ws.binaryType = 'arraybuffer';
    const token = ticket(tab).catch(() => { ws.close(); return null; });
    return { ws, token };
}

async function bootstrap() {
    const [me, tabs] = await Promise.all(['whoami', 'tabs'].map(async path => {
        const r = await fetch('./api/' + path);
        if (!r.ok) throw new Error('HTTP ' + r.status);
        return r.json();
    }));
    const ids = tabs.filter(x => x.kind === 'term').map(x => x.id);
    if (!ids.length) ids.push(null);
    const pending = me.caps?.terminal ? ids.map(prepare) : [];
    return { me, ids, pending };
}

export const initial = location.hash.startsWith('#term') ? bootstrap().catch(() => null) : null;
