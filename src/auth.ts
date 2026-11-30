import { createHash, timingSafeEqual } from 'node:crypto';

const digest = (s: string) => createHash('sha256').update(s, 'utf8').digest();

/**
 * Bearer-token checker. Tokens are compared as SHA-256 digests with timingSafeEqual, so the
 * comparison is constant-time and does not leak token length. Every configured token is checked
 * (no early exit) so timing does not reveal which slot matched.
 */
export class TokenAuth {
  private readonly digests: Buffer[];

  constructor(tokens: string[]) {
    this.digests = tokens.map(digest);
  }

  /** Returns a stable, non-secret owner id for the token, or null if it is not valid. */
  verify(header: string | undefined): string | null {
    if (!header) return null;
    const m = /^Bearer\s+(\S+)\s*$/i.exec(header);
    if (!m?.[1]) return null;
    const candidate = digest(m[1]);
    let matched: Buffer | null = null;
    for (const d of this.digests) {
      if (timingSafeEqual(d, candidate)) matched = d;
    }
    return matched ? ownerIdFromDigest(matched) : null;
  }
}

/** Short identifier derived from the token hash: safe to log and to store with tasks. */
function ownerIdFromDigest(d: Buffer): string {
  return createHash('sha256').update('agy-gateway-owner:').update(d).digest('hex').slice(0, 16);
}

/** Fixed-window rate limiter keyed by owner id (or client IP for unauthenticated requests). */
export class RateLimiter {
  private readonly windows = new Map<string, { start: number; count: number }>();

  constructor(
    private readonly limit: number,
    private readonly windowMs = 60_000,
    private readonly now: () => number = Date.now,
  ) {}

  /** Returns 0 if allowed, otherwise the number of seconds until the window resets. */
  hit(key: string): number {
    const t = this.now();
    let w = this.windows.get(key);
    if (!w || t - w.start >= this.windowMs) {
      w = { start: t, count: 0 };
      this.windows.set(key, w);
    }
    w.count++;
    if (w.count <= this.limit) return 0;
    return Math.max(1, Math.ceil((w.start + this.windowMs - t) / 1000));
  }

  prune(): void {
    const t = this.now();
    for (const [k, w] of this.windows) if (t - w.start >= this.windowMs) this.windows.delete(k);
  }
}
