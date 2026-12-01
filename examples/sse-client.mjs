// agy-gateway client for callers that cannot use WebSocket: Server-Sent Events + POST.
// Node 22, no dependencies.
//
//   AGY_GATEWAY_URL=http://agy-gateway:8080 AGY_GATEWAY_TOKEN=... node sse-client.mjs "Halo, apa kabar?"
//
// The event stream is GET /v1/sessions/:id/events with the token in the Authorization header
// (so the browser EventSource API, which cannot send headers, is not suitable; use fetch).
const base = process.env.AGY_GATEWAY_URL ?? 'http://agy-gateway:8080';
const token = process.env.AGY_GATEWAY_TOKEN;
if (!token) throw new Error('set AGY_GATEWAY_TOKEN');
const auth = { authorization: `Bearer ${token}` };
const json = { ...auth, 'content-type': 'application/json' };

const session = await (await fetch(`${base}/v1/sessions`, { method: 'POST', headers: json, body: '{}' })).json();
console.error(`session ${session.id}`);

let lastId = 0;

/** Follows the stream until a "done" event of `turnId`. Reconnects with Last-Event-ID if cut. */
async function follow(turnId) {
  for (;;) {
    const res = await fetch(`${base}/v1/sessions/${session.id}/events`, { headers: { ...auth, 'last-event-id': String(lastId) } });
    if (!res.ok) throw new Error(`events: ${res.status}`);
    const reader = res.body.getReader();
    const dec = new TextDecoder();
    let buf = '';
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break; // dropped (slow consumer, restart): reconnect from lastId
      buf += dec.decode(value, { stream: true });
      for (let i = buf.indexOf('\n\n'); i >= 0; i = buf.indexOf('\n\n')) {
        const block = buf.slice(0, i);
        buf = buf.slice(i + 2);
        const data = block.split('\n').find((l) => l.startsWith('data: '));
        if (!data) continue; // ": ping" heartbeat
        const ev = JSON.parse(data.slice(6));
        if (typeof ev.id === 'number') lastId = ev.id;
        if (ev.type === 'gap') console.error(`[gap] events before ${ev.oldestId} are no longer buffered`);
        if (ev.type === 'text.delta' && ev.turnId === turnId) process.stdout.write(ev.data.text);
        if (ev.type === 'artifact') console.error(`\n[artifact] ${ev.data.name} -> GET ${base}${ev.data.url}`);
        if (ev.type === 'done' && ev.turnId === turnId) {
          await reader.cancel();
          return ev.data.stopReason;
        }
      }
    }
  }
}

// Send with POST; onBusy: "queue" (default) or "interrupt". Stop with POST .../stop.
const sent = await (await fetch(`${base}/v1/sessions/${session.id}/messages`, { method: 'POST', headers: json, body: JSON.stringify({ text: process.argv[2] ?? 'Halo!' }) })).json();
console.error(`turn ${sent.turnId} (${sent.handling})`);
process.once('SIGINT', () => void fetch(`${base}/v1/sessions/${session.id}/stop`, { method: 'POST', headers: json, body: '{}' }));
console.error(`\n[done] ${await follow(sent.turnId)}`);

await fetch(`${base}/v1/sessions/${session.id}`, { method: 'DELETE', headers: auth });
