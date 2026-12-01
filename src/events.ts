import type { Redactor } from './redact.js';

export const EVENT_VERSION = 1;

/** Event model shared by WebSocket and SSE. `id` increases by one per event within a session. */
export type EventData = {
  status: { state: 'starting' | 'idle' | 'queued' | 'running' | 'closed'; reason?: string; queued: number };
  message: { state: 'accepted' | 'started' | 'dropped' };
  'text.delta': { text: string };
  tool: { toolCallId: string; kind: string; title: string; status: string };
  permission: { toolCallId: string; title: string; kind: string; decision: 'allowed' | 'denied'; reason: string };
  artifact: { name: string; mime: string; size: number; url: string };
  /** verificationUrl only with code account_verification_required (Google's link, or null). */
  error: { code: string; message: string; verificationUrl?: string | null };
  done: { stopReason: string; usage: Record<string, number> | null };
};
export type EventType = keyof EventData;
export type SessionEvent = { v: 1; id: number; ts: string; sessionId: string; turnId: string | null; type: EventType; data: object };

/** Bounded event log with live subscribers; supports resuming after a given id. */
export class EventLog {
  private readonly buf: { ev: SessionEvent; size: number }[] = [];
  private bytes = 0;
  private last = 0;
  private readonly subs = new Set<(ev: SessionEvent) => void>();

  constructor(
    private readonly sessionId: string,
    private readonly redactor: Redactor,
    private readonly maxEvents: number,
    private readonly maxBytes: number,
  ) {}

  get lastId(): number {
    return this.last;
  }
  get oldestId(): number {
    return this.buf[0]?.ev.id ?? this.last + 1;
  }
  get subscribers(): number {
    return this.subs.size;
  }

  /**
   * Every string in `data` goes through the redactor here. Only text.delta (already redacted by a
   * StreamRedactor, which needs the context of the whole stream) and `safe` fields built by the
   * gateway itself are taken as they are.
   */
  emit<T extends EventType>(type: T, data: Omit<EventData[T], 'url'>, turnId: string | null = null, safe: object = {}): void {
    const clean = type === 'text.delta' ? data : this.redactor.deep(data);
    const ev: SessionEvent = { v: EVENT_VERSION, id: ++this.last, ts: new Date().toISOString(), sessionId: this.sessionId, turnId, type, data: { ...clean, ...safe } };
    const size = JSON.stringify(ev).length;
    this.buf.push({ ev, size });
    this.bytes += size;
    while (this.buf.length > 1 && (this.buf.length > this.maxEvents || this.bytes > this.maxBytes)) this.bytes -= this.buf.shift()!.size;
    for (const fn of [...this.subs]) fn(ev);
  }

  /** Events after `id`. `gap`: some of them are no longer buffered (or `id` is from another life). */
  since(id: number): { events: SessionEvent[]; gap: boolean } {
    const ahead = id > this.last;
    return { events: this.buf.filter((b) => b.ev.id > (ahead ? 0 : id)).map((b) => b.ev), gap: ahead || id + 1 < this.oldestId };
  }

  subscribe(fn: (ev: SessionEvent) => void): () => void {
    this.subs.add(fn);
    return () => void this.subs.delete(fn);
  }
}
