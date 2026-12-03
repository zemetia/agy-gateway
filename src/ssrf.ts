import { lookup as dnsLookup } from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';

export class SsrfError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SsrfError';
  }
}

export type LookupAddress = { address: string; family: 4 | 6 };
export type LookupFn = (hostname: string) => Promise<LookupAddress[]>;

const defaultLookup: LookupFn = async (hostname) => {
  const res = await dnsLookup(hostname, { all: true, verbatim: true });
  return res.map((r) => ({ address: r.address, family: r.family as 4 | 6 }));
};

const BLOCKED_HOST_EXACT = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'host.docker.internal',
  'gateway.docker.internal',
  'metadata',
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
  'agy-gateway',
  'dokploy',
  'dokploy-postgres',
  'dokploy-redis',
  'dokploy-traefik',
]);

const BLOCKED_HOST_SUFFIX = ['.localhost', '.local', '.internal', '.lan', '.corp', '.intranet', '.home.arpa', '.localdomain'];

/** Parses dotted IPv4 into an unsigned 32-bit integer, or null. */
export function parseIpv4(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let out = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p) || (p.length > 1 && p.startsWith('0'))) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    out = (out * 256) + n;
  }
  return out >>> 0;
}

/** Parses IPv6 (with optional zone id or embedded IPv4) into 8 x 16-bit numbers, or null. */
export function parseIpv6(raw: string): number[] | null {
  const ip = raw.split('%')[0]!.toLowerCase();
  const dbl = ip.indexOf('::');
  if (dbl !== -1 && ip.indexOf('::', dbl + 2) !== -1) return null;
  const [leftStr, rightStr] = dbl === -1 ? [ip, null] : [ip.slice(0, dbl), ip.slice(dbl + 2)];
  const parseSide = (s: string, allowIpv4Tail: boolean): number[] | null => {
    if (s === '') return [];
    const segs = s.split(':');
    const out: number[] = [];
    for (let i = 0; i < segs.length; i++) {
      const seg = segs[i]!;
      if (allowIpv4Tail && i === segs.length - 1 && seg.includes('.')) {
        const v4 = parseIpv4(seg);
        if (v4 === null) return null;
        out.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(seg)) return null;
        out.push(parseInt(seg, 16));
      }
    }
    return out;
  };
  const left = parseSide(leftStr, dbl === -1);
  if (!left) return null;
  if (rightStr === null) return left.length === 8 ? left : null;
  const right = parseSide(rightStr, true);
  if (!right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...Array<number>(missing).fill(0), ...right];
}

function isBlockedIpv4Int(n: number): boolean {
  const a = (n >>> 24) & 0xff;
  const b = (n >>> 16) & 0xff;
  const c = (n >>> 8) & 0xff;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 TEST-NET-1
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return true; // multicast + reserved + broadcast
  return false;
}

/** True when `ip` is loopback, private, link-local, CGNAT, metadata, multicast, or otherwise non-public. */
export function isBlockedIp(raw: string): boolean {
  const ip = raw.replace(/^\[|\]$/g, '').split('%')[0]!;
  const kind = net.isIP(ip);
  if (kind === 4) {
    const v4 = parseIpv4(ip);
    return v4 === null || isBlockedIpv4Int(v4);
  }
  if (kind === 6) {
    const g = parseIpv6(ip);
    if (!g) return true;
    const allZero = (from: number, to: number) => g.slice(from, to).every((x) => x === 0);
    // :: (unspecified) and ::1 (loopback)
    if (allZero(0, 7) && (g[7] === 0 || g[7] === 1)) return true;
    // ::ffff:0:0/96 (IPv4-mapped) or ::/96 (IPv4-compatible)
    if (allZero(0, 5) && (g[5] === 0xffff || g[5] === 0)) {
      const v4 = ((g[6]! << 16) | g[7]!) >>> 0;
      return isBlockedIpv4Int(v4);
    }
    // 64:ff9b::/96 and 64:ff9b:1::/48 (NAT64)
    if (g[0] === 0x0064 && g[1] === 0xff9b && (allZero(2, 6) || g[2] === 1)) return true;
    // 100::/64 (discard-only)
    if (g[0] === 0x0100 && allZero(1, 4)) return true;
    // 2001:db8::/32 (documentation)
    if (g[0] === 0x2001 && g[1] === 0x0db8) return true;
    // 2002::/16 (6to4 embedding IPv4)
    if (g[0] === 0x2002) {
      const v4 = ((g[1]! << 16) | g[2]!) >>> 0;
      return isBlockedIpv4Int(v4);
    }
    // fc00::/7 (ULA), fe80::/10 (link-local), ff00::/8 (multicast)
    if ((g[0]! & 0xfe00) === 0xfc00) return true;
    if ((g[0]! & 0xffc0) === 0xfe80) return true;
    if ((g[0]! & 0xff00) === 0xff00) return true;
    return false;
  }
  return true;
}

/** True when `hostname` is an internal, local, single-label (Docker service), or explicitly blocked name/IP. */
export function isBlockedHostname(rawHost: string, extraBlocked: string[] = []): boolean {
  const h = rawHost.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (!h) return true;
  if (net.isIP(h)) return isBlockedIp(h);
  if (BLOCKED_HOST_EXACT.has(h)) return true;
  if (BLOCKED_HOST_SUFFIX.some((s) => h.endsWith(s))) return true;
  // Single-label names (e.g. "agy-gateway", "redis", "postgres", container hostname) resolve on internal Docker networks.
  if (!h.includes('.')) return true;
  const self = os.hostname().toLowerCase().replace(/\.+$/, '');
  if (self && (h === self || h.endsWith(`.${self}`))) return true;
  for (const b of extraBlocked) {
    const clean = b.trim().toLowerCase().replace(/\.+$/, '');
    if (!clean) continue;
    if (h === clean || h.endsWith(`.${clean}`)) return true;
  }
  return false;
}

export type ValidatedUrl = {
  url: URL;
  hostname: string;
  addresses: LookupAddress[];
};

/** Validates that `rawUrl` is a public HTTP(S) URL whose hostname and resolved IPs are not internal. */
export async function validatePublicUrl(
  rawUrl: string,
  opts: { extraBlockedHosts?: string[]; lookup?: LookupFn } = {},
): Promise<ValidatedUrl> {
  let u: URL;
  try {
    u = new URL(rawUrl);
  } catch {
    throw new SsrfError('invalid URL');
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    throw new SsrfError(`unsupported URL scheme "${u.protocol}" (only http/https allowed)`);
  }
  if (u.username || u.password) {
    throw new SsrfError('URL credentials are not allowed');
  }
  const hostname = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (isBlockedHostname(hostname, opts.extraBlockedHosts)) {
    throw new SsrfError(`blocked internal or disallowed host "${hostname}"`);
  }
  if (net.isIP(hostname)) {
    return { url: u, hostname, addresses: [{ address: hostname, family: net.isIP(hostname) as 4 | 6 }] };
  }
  const lookup = opts.lookup ?? defaultLookup;
  let addresses: LookupAddress[];
  try {
    addresses = await lookup(hostname);
  } catch {
    throw new SsrfError(`DNS lookup failed for "${hostname}"`);
  }
  if (!addresses || addresses.length === 0) {
    throw new SsrfError(`no DNS records for "${hostname}"`);
  }
  for (const a of addresses) {
    if (isBlockedIp(a.address)) {
      throw new SsrfError(`host "${hostname}" resolved to blocked IP`);
    }
  }
  return { url: u, hostname, addresses };
}

export type SafeFetchOptions = {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  timeoutMs?: number;
  maxBytes?: number;
  maxRedirects?: number;
  extraBlockedHosts?: string[];
  lookup?: LookupFn;
  /** Testing hook: skips SSRF hostname/IP checks ONLY when explicitly set to false in unit tests. Never expose via config. */
  blockInternal?: boolean;
};

export type SafeFetchResult = {
  status: number;
  statusText: string;
  url: string;
  headers: Record<string, string>;
  body: string;
  truncated: boolean;
};

const REDIRECT_STATUS = new Set([301, 302, 303, 307, 308]);

/**
 * Performs an HTTP(S) request after validating the target (and every redirect hop) against SSRF rules.
 * Pins TCP connection directly to the validated IP(s) so DNS rebinding cannot occur between lookup and connect.
 */
export async function ssrfSafeFetch(rawUrl: string, opts: SafeFetchOptions = {}): Promise<SafeFetchResult> {
  const maxRedirects = opts.maxRedirects ?? 5;
  const timeoutMs = opts.timeoutMs ?? 20_000;
  const maxBytes = opts.maxBytes ?? 2 * 1024 * 1024;
  let currentUrl = rawUrl;
  let method = (opts.method ?? 'GET').toUpperCase();
  let body = opts.body;
  const deadline = Date.now() + timeoutMs;

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const validated =
      opts.blockInternal === false
        ? await bypassValidation(currentUrl, opts.lookup)
        : await validatePublicUrl(currentUrl, { extraBlockedHosts: opts.extraBlockedHosts, lookup: opts.lookup });
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw new SsrfError('request timed out');

    const res = await sendOnce(validated, { method, headers: opts.headers, body, timeoutMs: remaining, maxBytes });
    if (REDIRECT_STATUS.has(res.status) && res.headers.location) {
      if (hop >= maxRedirects) throw new SsrfError('too many redirects');
      currentUrl = new URL(res.headers.location, validated.url).toString();
      if (res.status === 303 || ((res.status === 301 || res.status === 302) && method === 'POST')) {
        method = 'GET';
        body = undefined;
      }
      continue;
    }
    return { ...res, url: validated.url.toString() };
  }
  throw new SsrfError('too many redirects');
}

async function bypassValidation(rawUrl: string, lookup = defaultLookup): Promise<ValidatedUrl> {
  const u = new URL(rawUrl);
  const hostname = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  const addresses = net.isIP(hostname)
    ? [{ address: hostname, family: net.isIP(hostname) as 4 | 6 }]
    : await lookup(hostname);
  return { url: u, hostname, addresses };
}

function sendOnce(
  target: ValidatedUrl,
  opts: { method: string; headers?: Record<string, string>; body?: string; timeoutMs: number; maxBytes: number },
): Promise<Omit<SafeFetchResult, 'url'>> {
  return new Promise((resolve, reject) => {
    const isHttps = target.url.protocol === 'https:';
    const mod = isHttps ? https : http;
    const pinned = target.addresses[0]!;
    const lookup: http.AgentOptions['lookup'] = (_host, options, cb) => {
      const all = typeof options === 'object' && options !== null && 'all' in options && options.all;
      if (all) cb(null, target.addresses as unknown as string, pinned.family);
      else cb(null, pinned.address, pinned.family);
    };
    const reqHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(opts.headers ?? {})) {
      if (!/[\r\n\0]/.test(k) && !/[\r\n\0]/.test(v)) reqHeaders[k] = v;
    }
    const bodyBuf = opts.body !== undefined && opts.method !== 'GET' && opts.method !== 'HEAD' ? Buffer.from(opts.body, 'utf8') : undefined;
    if (bodyBuf && !Object.keys(reqHeaders).some((k) => k.toLowerCase() === 'content-length')) {
      reqHeaders['content-length'] = String(bodyBuf.length);
    }

    let settled = false;
    const done = (fn: () => void) => {
      if (settled) return;
      settled = true;
      fn();
    };

    const req = mod.request(
      target.url,
      {
        method: opts.method,
        headers: reqHeaders,
        lookup,
        timeout: opts.timeoutMs,
        ...(isHttps ? { servername: target.hostname } : {}),
      },
      (res) => {
        const chunks: Buffer[] = [];
        let total = 0;
        let truncated = false;
        const headers: Record<string, string> = {};
        for (const [k, v] of Object.entries(res.headers)) {
          if (typeof v === 'string') headers[k] = v;
          else if (Array.isArray(v)) headers[k] = v.join(', ');
        }
        res.on('data', (chunk: Buffer) => {
          if (total >= opts.maxBytes) {
            truncated = true;
            res.destroy();
            return;
          }
          const left = opts.maxBytes - total;
          if (chunk.length > left) {
            chunks.push(chunk.subarray(0, left));
            total += left;
            truncated = true;
            res.destroy();
          } else {
            chunks.push(chunk);
            total += chunk.length;
          }
        });
        const finish = () =>
          done(() =>
            resolve({
              status: res.statusCode ?? 0,
              statusText: res.statusMessage ?? '',
              headers,
              body: Buffer.concat(chunks).toString('utf8'),
              truncated,
            }),
          );
        res.on('end', finish);
        res.on('close', finish);
        res.on('error', (err) => done(() => reject(err)));
      },
    );
    req.on('timeout', () => {
      req.destroy(new SsrfError('request timed out'));
    });
    req.on('error', (err) => done(() => reject(err)));
    if (bodyBuf) req.write(bodyBuf);
    req.end();
  });
}
