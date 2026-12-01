// agy-gateway WebSocket client (Node 22, package "ws").
//
//   AGY_GATEWAY_URL=http://agy-gateway:8080 AGY_GATEWAY_TOKEN=... node ws-client.mjs "Halo, apa kabar?"
//
// The token goes in the Authorization header of the upgrade request. Never put it in the URL:
// the gateway refuses ?token=... with 400.
import WebSocket from 'ws';

const base = process.env.AGY_GATEWAY_URL ?? 'http://agy-gateway:8080';
const token = process.env.AGY_GATEWAY_TOKEN;
if (!token) throw new Error('set AGY_GATEWAY_TOKEN');
const auth = { authorization: `Bearer ${token}` };

// 1) Create a session (optionally: account, model or tier, effort).
const res = await fetch(`${base}/v1/sessions`, { method: 'POST', headers: { ...auth, 'content-type': 'application/json' }, body: JSON.stringify({ effort: 'low' }) });
if (!res.ok) throw new Error(`create session: ${res.status} ${await res.text()}`);
const session = await res.json();
console.error(`session ${session.id}`);

// 2) Connect. After a disconnect, reconnect with the last event id you saw so nothing is lost:
//    headers: { ...auth, 'last-event-id': String(lastId) }   (or ?after=<lastId>)
let lastId = 0;
const ws = new WebSocket(`${base.replace(/^http/, 'ws')}/v1/sessions/${session.id}/ws`, { headers: auth });
await new Promise((resolve, reject) => {
  ws.once('open', resolve);
  ws.once('unexpected-response', (_req, r) => reject(new Error(`upgrade refused: HTTP ${r.statusCode}`)));
  ws.once('error', reject);
});

const finished = new Promise((resolve) => {
  ws.on('message', (raw) => {
    const ev = JSON.parse(String(raw));
    if (typeof ev.id === 'number') lastId = ev.id;
    switch (ev.type) {
      case 'text.delta':
        process.stdout.write(ev.data.text);
        break;
      case 'tool':
        console.error(`\n[tool] ${ev.data.kind} ${ev.data.title} (${ev.data.status})`);
        break;
      case 'permission':
        console.error(`\n[permission ${ev.data.decision}] ${ev.data.title}`);
        break;
      case 'artifact':
        console.error(`\n[artifact] ${ev.data.name} -> GET ${base}${ev.data.url}`);
        break;
      case 'error':
        console.error(`\n[error] ${ev.data.code}: ${ev.data.message}`);
        break;
      case 'reply': // answer to one of our commands (requestId)
        if (!ev.ok) console.error(`\n[refused] ${ev.error.code}: ${ev.error.message}`);
        break;
      case 'done':
        console.error(`\n[done] ${ev.data.stopReason}`);
        resolve();
        break;
    }
  });
});

// 3) Send a message. While a turn runs, onBusy "queue" (default) waits; "interrupt" stops the
//    running turn and then runs this message, with the conversation kept.
ws.send(JSON.stringify({ type: 'message', requestId: 'm1', text: process.argv[2] ?? 'Halo!', onBusy: 'queue' }));
// To stop the current turn (the session stays usable):  ws.send(JSON.stringify({ type: 'stop' }))
process.once('SIGINT', () => ws.send(JSON.stringify({ type: 'stop', requestId: 'stop' })));

await finished;
ws.close();
// 4) Close the session when done: this kills agy. (Idle sessions are also closed automatically.)
await fetch(`${base}/v1/sessions/${session.id}`, { method: 'DELETE', headers: auth });
