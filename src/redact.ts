import os from 'node:os';
import path from 'node:path';

/**
 * The single redactor for everything that leaves the gateway.
 *
 * Detectors only report spans over the raw text; overlapping spans are merged and replaced in one
 * pass. All work is linear: regexes use bounded quantifiers (or one trailing unbounded character
 * class), everything else is a hand-written scanner with bounded lookahead.
 *
 * Streaming contract: a span is `open` when more input could extend it or change the decision.
 * StreamRedactor never emits past the start of an open span, so feeding the text in any pieces
 * gives exactly the same output as redacting it whole.
 */
/** `hold`: where the context that justifies the span begins (the key of key=value). */
type Span = { start: number; end: number; text: string; open: boolean; pem?: boolean; hold?: number };

export const MASK = '[REDACTED]';
export const PATH_MASK = '[path]';

const UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';

const SECRET_RES: RegExp[] = [
  /AIza[A-Za-z0-9_-]{20,}/g,
  /ya29\.[A-Za-z0-9._-]{10,}/g,
  /1\/\/0[A-Za-z0-9_-]{15,}/g,
  /GOCSPX-[A-Za-z0-9_-]{10,}/g,
  /gh[pousr]_[A-Za-z0-9]{16,}/g,
  /github_pat_[A-Za-z0-9_]{16,}/g,
  /glpat-[A-Za-z0-9_-]{16,}/g,
  /(?<![A-Za-z0-9]|\\[nrt])sk-[A-Za-z0-9_-]{16,}/g,
  /(?<=\\[nrt])sk-[A-Za-z0-9_-]{16,}/g,
  /sk-(?:ant|proj|svcacct|or)-[A-Za-z0-9_-]{10,}/g,
  /[sr]k_(?:live|test)_[A-Za-z0-9]{10,}/g,
  /(?:AKIA|ASIA|AROA|AIDA)[A-Z0-9]{16,}/g,
  /xox[a-z]-[A-Za-z0-9-]{8,}/g,
  /xapp-[A-Za-z0-9-]{8,}/g,
  /hooks\.slack\.com\/services\/[A-Za-z0-9/_-]{8,}/g,
  /npm_[A-Za-z0-9]{20,}/g,
  /hf_[A-Za-z0-9]{20,}/g,
  /eyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]{2,}){0,4}/g,
  /Bearer[ \t]{1,8}[A-Za-z0-9._~+/=-]{8,}/gi,
  /[a-z][a-z0-9+.-]{1,20}:\/\/[^\s/@:"'<>]{0,256}:[^\s"'<>]{1,256}@[^\s"'<>]{0,512}/gi,
  /[a-z][a-z0-9+.-]{1,20}:\/\/[^\s/@:"'<>]{16,256}@[^\s"'<>]{0,512}/gi,
];
const EMAIL_RE = /[A-Za-z0-9._%+-]{1,64}(?:@|%40)(?:[A-Za-z0-9-]{1,63}\.){1,6}[A-Za-z]{2,24}/g;
const NETWORK_RES: RegExp[] = [
  /(?<![\d.])(?:10|127)(?:\.\d{1,3}){3}(?!\d)/g,
  /(?<![\d.])(?:192\.168|169\.254|172\.(?:1[6-9]|2\d|3[01])|100\.(?:6[4-9]|[789]\d|1[01]\d|12[0-7]))(?:\.\d{1,3}){2}(?!\d)/g,
  /(?<![0-9a-f:])(?:f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):[0-9a-f:.]{2,45}/gi,
  /(?<![0-9a-f:])::1(?![0-9a-f:])/gi,
  /(?<![\w.-])(?:[a-z0-9_-]{1,63}\.){1,6}(?:internal|local|lan|corp|intranet|home\.arpa)(?![\w-])/gi,
  /(?<![\w.-])localhost(?![\w-])/gi,
];
const MULTIWORD_OPENERS: RegExp[] = [/Bearer[ \t]{0,8}$/i, /Bearer[ \t]{1,8}[A-Za-z0-9._~+/=-]{1,7}$/i, /-----BEGIN[A-Z0-9 ]{0,40}-{0,5}$/];

const KEYWORD_RE =
  /api[_-]?key|access[_-]?key|private[_-]?key|encryption[_-]?key|secret|passwd|password|passphrase|pwd|token|credential|authorization|cookie|[_-]key(?![a-z])|KEY(?![A-Za-z])/gi;
const SENSITIVE_NAME = /api[_-]?key|access[_-]?key|private[_-]?key|secret|passw|passphrase|pwd|token|credential|authorization|cookie/i;
const BENIGN_VALUE = /^(?:string|number|boolean|null|undefined|true|false|none|required|optional|any|unknown)$/i;

const ROOT_NAMES =
  /^(?:etc|root|home|tmp|var|usr|opt|proc|sys|dev|run|mnt|media|srv|bin|sbin|lib|lib64|boot|data|workspace|app|Users|Applications|Library|Volumes|private)$/;
const PATH_START = /file:|[A-Za-z](?::|%3A)(?:[\\/]|%5C|%2F)|\\{2}|%2F|\//gi;

const isWord = (c: string | undefined) => c !== undefined && /[A-Za-z0-9_]/.test(c);
const isSep = (c: string | undefined) => c === '/' || c === '\\';
const STOP = new Set(['"', '`', '<', '>', '|', '\n', '\r', '\t', '*', '?', '\0']);
const isSpace = (c: string) => c === ' ' || c === '\u00a0';

/** Grammar for REDACT_EXTRA_PATTERNS: literal prefix + one character class + bounded count. */
const EXTRA_RE = /^([A-Za-z0-9_.:/-]{2,64})\[([A-Za-z0-9_-]{1,32})\]\{(\d{1,3})(?:,(\d{0,3}))?\}$/;

export function compileExtraPattern(src: string): RegExp {
  const m = EXTRA_RE.exec(src);
  if (!m) throw new Error('REDACT_EXTRA_PATTERNS: use literal-prefix[class]{min,max}, e.g. ACME-[A-Z0-9]{8,64}');
  const min = Number(m[3]);
  const max = m[4] === undefined ? m[3] : m[4];
  if (min < 1 || min > 256 || (max !== '' && (Number(max) < min || Number(max) > 256))) throw new Error('REDACT_EXTRA_PATTERNS: count must be 1..256');
  return new RegExp(`${m[1]!.replace(/[.\-/]/g, '\\$&')}[${m[2]}]{${min},${max}}`, 'g');
}

export type RedactorOptions = {
  workspaceDirs?: string[];
  secrets?: string[];
  hosts?: string[];
  extraPatterns?: string[];
};

type Mode = { paths: boolean; emails: boolean };
const ALL: Mode = { paths: true, emails: true };

export class Redactor {
  private readonly fixed = new Set<string>();
  private dynamic = new Set<string>();
  private needles: { value: string; prefix: boolean }[] = [];
  private spaced: string[] = [];
  private readonly roots: string[];
  private readonly extra: RegExp[];
  private readonly hostRe: RegExp | null;

  constructor(opts: RedactorOptions = {}) {
    this.roots = (opts.workspaceDirs ?? []).map((d) => normalizePath(d)).filter((d) => d !== '');
    this.extra = (opts.extraPatterns ?? []).map(compileExtraPattern);
    const hosts = (opts.hosts ?? []).filter((h) => /^[A-Za-z0-9._-]{3,253}$/.test(h));
    this.hostRe = hosts.length
      ? new RegExp(`(?<![\\w.-])(?:${hosts.sort((a, b) => b.length - a.length).map((h) => h.replace(/[.-]/g, '\\$&')).join('|')})(?![\\w-])`, 'gi')
      : null;
    for (const s of opts.secrets ?? []) if (s.length >= 8) this.fixed.add(s);
    this.rebuild();
  }

  /** Adds permanent exact-match secret values (e.g. runtime-configured MCP secrets). */
  addSecrets(values: Iterable<string>): void {
    let added = false;
    for (const v of values) {
      if (v.length >= 8 && !this.fixed.has(v)) {
        this.fixed.add(v);
        added = true;
      }
    }
    if (added) this.rebuild();
  }

  /** Replaces the rotating secret values (contents of account token files). */
  setDynamicSecrets(values: Iterable<string>): void {
    const next = new Set([...values].filter((v) => v.length >= 8));
    if (next.size === this.dynamic.size && [...next].every((v) => this.dynamic.has(v))) return;
    // Keep values that just rotated out: text produced with them may still be in flight.
    for (const old of [...this.dynamic].slice(-200)) next.add(old);
    this.dynamic = next;
    this.rebuild();
  }

  redact(text: string): string {
    return this.apply(text, this.spans(text, true, ALL));
  }

  /** Like redact() but keeps e-mail addresses (GET /v1/accounts only). */
  redactKeepEmails(text: string): string {
    return this.apply(text, this.spans(text, true, { paths: true, emails: false }));
  }

  /** Redacts every string (and key) of a JSON-like value. */
  deep<T>(value: T, opts: { keepEmails?: boolean; safe?: (s: string) => boolean } = {}): T {
    const str = (s: string) => (opts.safe?.(s) ? s : opts.keepEmails ? this.redactKeepEmails(s) : this.redact(s));
    const walk = (v: unknown, key: string, depth: number): unknown => {
      if (typeof v === 'string') return v !== '' && SENSITIVE_NAME.test(key) ? MASK : str(v);
      if (depth > 20) return MASK;
      if (Array.isArray(v)) return v.map((x) => walk(x, key, depth + 1));
      if (v !== null && typeof v === 'object') {
        return Object.fromEntries(Object.entries(v).map(([k, x]) => [str(k), walk(x, k, depth + 1)]));
      }
      return v;
    };
    return walk(value, '', 0) as T;
  }

  /** True when raw bytes contain a known secret value (used for binary artifacts). */
  containsSecret(data: Buffer): boolean {
    return this.needles.some((n) => data.includes(n.value));
  }

  stream(): StreamRedactor {
    return new StreamRedactor(this);
  }

  /** @internal */
  apply(text: string, spans: Span[]): string {
    let out = '';
    let pos = 0;
    for (const s of spans) {
      out += text.slice(pos, s.start) + s.text;
      pos = s.end;
    }
    return out + text.slice(pos);
  }

  /** @internal Sorted, merged spans starting at or after `from` (earlier text is only context). */
  spans(text: string, final: boolean, mode: Mode = ALL, from = 0): Span[] {
    const n = text.length;
    const raw: Span[] = [];
    const add = (start: number, end: number, rep = MASK, open = end === n) => raw.push({ start, end, text: rep, open: open && !final });

    for (const re of [...SECRET_RES, ...NETWORK_RES, ...this.extra, ...(mode.emails ? [EMAIL_RE] : []), ...(this.hostRe ? [this.hostRe] : [])]) {
      re.lastIndex = from;
      for (const m of text.matchAll(re)) add(m.index, m.index + m[0].length, re === EMAIL_RE ? '[email]' : MASK);
    }
    for (const { value, prefix } of this.needles) {
      for (let i = text.indexOf(value, from); i >= 0; i = text.indexOf(value, i + 1)) {
        let end = i + value.length;
        if (prefix) while (end < n && /[A-Za-z0-9._~+/=%-]/.test(text[end]!)) end++;
        add(i, end, MASK, prefix && end === n);
      }
    }
    this.pem(text, final, raw, from);
    this.assignments(text, final, raw, from);
    if (mode.paths) this.paths(text, final, raw, mode, from);
    if (!final) {
      const tail = text.slice(-128);
      for (const re of MULTIWORD_OPENERS) {
        const m = re.exec(tail);
        if (m) add(n - tail.length + m.index, n, MASK, true);
      }
      for (const s of this.spaced) {
        for (let k = Math.min(s.length - 1, n); k > 0; k--) {
          if (text.endsWith(s.slice(0, k))) {
            add(n - k, n, MASK, true);
            break;
          }
        }
      }
    }
    return merge(raw);
  }

  private pem(text: string, final: boolean, raw: Span[], from: number): void {
    const re = /-----BEGIN[A-Z0-9 ]{0,40}PRIVATE KEY[A-Z ]{0,10}-----/g;
    re.lastIndex = from;
    for (let m = re.exec(text); m; m = re.exec(text)) {
      const e = text.indexOf('-----END', re.lastIndex);
      const close = e < 0 ? -1 : text.indexOf('-----', e + 8);
      const end = close < 0 ? text.length : close + 5;
      raw.push({ start: m.index, end, text: MASK, open: close < 0 && !final, pem: true });
      if (close < 0) return;
      re.lastIndex = end;
    }
  }

  /** KEY=value, "password": "value", Authorization: ..., in env, JSON, YAML and header syntax. */
  private assignments(text: string, final: boolean, raw: Span[], base: number): void {
    const n = text.length;
    let resume = 0;
    KEYWORD_RE.lastIndex = base;
    for (const m of text.matchAll(KEYWORD_RE)) {
      if (m.index < resume) continue;
      // "key" alone only counts in upper case or with a separator (_key), never in prose.
      if (m[0].length === 3 && m[0].toLowerCase() === 'key' && m[0] !== 'KEY') continue;
      const start = m.index;
      let i = start + m[0].length;
      for (let k = 0; k < 40 && i < n && /[\w.-]/.test(text[i]!); k++) i++;
      while (i < n && (text[i] === '"' || text[i] === "'" || text[i] === '`' || text[i] === '\\')) i++;
      for (let k = 0; k < 8 && i < n && (text[i] === ' ' || text[i] === '\t'); k++) i++;
      if (i >= n) {
        if (!final) raw.push({ start, end: n, text: MASK, open: true });
        continue;
      }
      const sep = text[i]!;
      if (sep !== '=' && sep !== ':') continue;
      i++;
      if (text[i] === '>' || text[i] === '=') i++;
      for (let k = 0; k < 8 && i < n && (text[i] === ' ' || text[i] === '\t'); k++) i++;
      const header = /^(?:authorization|cookie)$/i.test(m[0]);
      let esc = 0;
      while (text[i] === '\\') (i++, esc++);
      const quote = text[i] === '"' || text[i] === "'" || text[i] === '`' ? text[i]! : '';
      if (quote) i++;
      const from = i;
      while (i < n) {
        const c = text[i]!;
        if (c === '\n' || c === '\r') break;
        if (quote ? c === quote && (esc > 0 || text[i - 1] !== '\\') : header ? c === '"' : /[\s"'`,;&<>)}\]]/.test(c)) break;
        i++;
      }
      const ended = i < n;
      const value = text.slice(from, i);
      if (!ended && !final) {
        raw.push({ start, end: n, text: MASK, open: true });
        return;
      }
      resume = i;
      if (value === '' || BENIGN_VALUE.test(value)) continue;
      if (sep === ':' && !quote && !header && value.length < 4) continue;
      if (/tokens$/i.test(text.slice(start, start + 46).split(/[^\w-]/)[0]!) && /^[\d.]+$/.test(value)) continue;
      raw.push({ start: from, end: i, text: MASK, open: false, hold: start });
    }
  }

  private paths(text: string, final: boolean, raw: Span[], mode: Mode, from: number): void {
    const re = new RegExp(PATH_START);
    re.lastIndex = from;
    for (let m = re.exec(text); m; m = re.exec(text)) {
      const hit = scanPath(text, m.index, m[0]);
      if (!hit || (!hit.open && hit.end <= m.index)) {
        re.lastIndex = m.index + 1;
        continue;
      }
      if (hit.open && !final) {
        raw.push({ start: m.index, end: text.length, text: PATH_MASK, open: true });
        return;
      }
      raw.push({ start: m.index, end: hit.end, text: this.pathText(text.slice(m.index, hit.end), mode), open: false });
      re.lastIndex = hit.end;
    }
  }

  /** Paths inside a task/session workspace become relative to it; everything else is masked. */
  private pathText(p: string, mode: Mode): string {
    const norm = normalizePath(p);
    for (const root of this.roots) {
      const ci = /^[a-z]:/i.test(root);
      const a = ci ? norm.toLowerCase() : norm;
      const b = ci ? root.toLowerCase() : root;
      if (!a.startsWith(`${b}/`)) continue;
      // Run folders: <root>/tasks/<id> (old layout), <root>/<app>/tasks/<date>/<id>,
      // <root>/<app>/sessions/<id>; the app library becomes library/...
      const tail = norm.slice(root.length);
      const rest =
        new RegExp(`^(?:/[a-z0-9][a-z0-9-]{0,39})?/(?:tasks(?:/\\d{4}-\\d{2}-\\d{2})?|sessions)/${UUID}(/.*)?$`, 'is').exec(tail) ??
        /^\/[a-z0-9][a-z0-9-]{0,39}(\/library(?:\/.*)?)$/is.exec(tail);
      if (!rest) continue;
      const rel = (rest[1] ?? '').replace(/^\//, '');
      if (rel.split('/').includes('..')) break;
      return rel === '' ? '.' : this.apply(rel, this.spans(rel, true, { ...mode, paths: false }));
    }
    return PATH_MASK;
  }

  private rebuild(): void {
    const seen = new Set<string>();
    this.needles = [];
    for (const v of [...this.fixed, ...this.dynamic]) {
      const variants = [v, JSON.stringify(v).slice(1, -1), encodeURIComponent(v), Buffer.from(v).toString('base64').replace(/=+$/, '')];
      for (const x of variants) {
        const long = x.length > 256;
        const value = long ? x.slice(0, 64) : x;
        if (value.length < 8 || seen.has(value)) continue;
        seen.add(value);
        this.needles.push({ value, prefix: long });
      }
    }
    this.spaced = this.needles.map((x) => x.value).filter((v) => /\s/.test(v));
  }
}

function merge(raw: Span[]): Span[] {
  raw.sort((a, b) => a.start - b.start || b.end - a.end);
  const out: Span[] = [];
  for (const s of raw) {
    const last = out[out.length - 1];
    if (!last || s.start >= last.end) {
      out.push({ ...s });
      continue;
    }
    if (s.end > last.end) {
      last.end = s.end;
      last.text = MASK;
    }
    if (s.hold !== undefined) last.hold = Math.min(last.hold ?? last.start, s.hold);
    last.open ||= s.open;
    last.pem ||= s.pem;
  }
  return out;
}

/** Decodes file:// and percent-encoding, unifies separators, drops the \\?\ prefix. */
function normalizePath(p: string): string {
  let s = p.replace(/^file:/i, '');
  for (let k = 0; k < 3 && /%[0-9a-f]{2}/i.test(s); k++) {
    try {
      const d = decodeURIComponent(s);
      if (d === s) break;
      s = d;
    } catch {
      break;
    }
  }
  s = s.replace(/\\/g, '/').replace(/\/{2,}/g, '/').replace(/^\/[?.]\//, '/').replace(/^\/(?:localhost\/)?(?=[a-z]:)/i, '');
  return s.length > 1 ? s.replace(/\/$/, '') : s;
}

/** Decides whether an absolute path starts at `i` and where it ends. `open`: input ran out first. */
function scanPath(text: string, i: number, token: string): { end: number; open: boolean } | null {
  const n = text.length;
  const prev = text[i - 1];
  const t = token.toLowerCase();
  let pos: number;
  let win = false;

  if (t === 'file:') {
    if (isWord(prev) && !(text[i - 2] === '\\')) return null;
    pos = i + 5;
    if (pos >= n) return { end: n, open: true };
    if (!isSep(text[pos]) && !/^%(?:2f|5c)/i.test(text.slice(pos, pos + 3))) return n - pos < 3 ? { end: n, open: true } : null;
    win = true;
  } else if (/^[a-z](?::|%3a)/.test(t)) {
    if (isWord(prev) && text[i - 2] !== '\\') return null;
    pos = i + token.length;
    // x:// is a URL scheme only with a longer name; single letters are drives.
    win = true;
  } else if (t === '\\\\') {
    if (prev === '\\') return null;
    let j = i;
    while (j < n && text[j] === '\\' && j - i < 8) j++;
    const s = j;
    if (text[s] === '?' || text[s] === '.') j = s + 1;
    else while (j < n && j - s < 64 && /[\w.$-]/.test(text[j]!)) j++;
    if (j >= n) return { end: n, open: true };
    if (text[j] !== '\\' || (j - s < 2 && text[s] !== '?' && text[s] !== '.')) return null;
    if (text[s] === '?' || text[s] === '.') {
      // \\?\C:\... : the drive colon is part of the path.
      while (j < n && text[j] === '\\') j++;
      if (j + 1 >= n) return { end: n, open: true };
      if (text[j + 1] === ':') j += 2;
    }
    pos = j;
    win = true;
  } else {
    const enc = t === '%2f';
    if (enc ? prev === '%' || isWord(prev) : false) return null;
    if (!enc) {
      if (prev !== undefined && prev !== ':') {
        const flag = /[A-Za-z]/.test(prev) && text[i - 2] === '-' && !isWord(text[i - 3]);
        const escaped = /[nrt]/.test(prev) && text[i - 2] === '\\' && text[i - 3] !== ':' && !/[A-Za-z0-9_\\/]/.test(text[i - 3] ?? ' ');
        if ((isWord(prev) && !flag && !escaped) || prev === '/' || prev === '.' || prev === '~' || prev === '<' || prev === '\\') return null;
      }
    }
    let j = i;
    let slashes = 0;
    while (j < n && (enc ? text.slice(j, j + 3).toLowerCase() === '%2f' : text[j] === '/')) {
      j += enc ? 3 : 1;
      slashes++;
    }
    if (j + 1 >= n) return { end: n, open: true };
    if (!enc && slashes === 2 && prev === ':') return null; // https://host
    const s = j;
    while (j < n && j - s < 256 && !isSep(text[j]) && !STOP.has(text[j]!) && !isSpace(text[j]!) && !/[%'(),;:=!{}[\]]/.test(text[j]!)) j++;
    const seg = text.slice(s, j);
    if (/^[A-Za-z]$/.test(seg) && text[j] === ':' && !enc) {
      pos = j + 1; // /C:/...
      win = true;
    } else {
      if (j >= n) return { end: n, open: true };
      if (seg === '') return null;
      const root = ROOT_NAMES.test(seg);
      const next = text[j]!;
      const nextEnc = /^%(?:2f|5c|20)/i.test(text.slice(j, j + 3));
      if (!root) {
        if (next === '%' && n - j < 3) return { end: n, open: true };
        if (!(next === '/' || (next === '%' && nextEnc))) {
          return null;
        }
        if (next === '/' && j + 1 >= n) return { end: n, open: true };
        if (next === '/' && !/[^\s"'`<>|*?)\]]/.test(text[j + 1]!)) return null;
      }
      pos = j;
    }
  }
  return consume(text, pos, prev, win);
}

function consume(text: string, pos: number, prev: string | undefined, win: boolean): { end: number; open: boolean } {
  const n = text.length;
  // A quoted path runs to its closing quote, spaces included.
  if (prev === '"' || prev === "'" || prev === '`') {
    for (let j = pos; ; j++) {
      if (j >= n) return { end: n, open: true };
      if (text[j] === prev) return { end: j, open: false };
      if (text[j] === '\n' || j - pos > 1024) break;
    }
  }
  let depth = 0;
  let j = pos;
  for (; j < n; j++) {
    const c = text[j]!;
    if (STOP.has(c)) break;
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') {
      if (depth === 0) break;
      depth--;
    } else if (c === "'") {
      if (j + 1 >= n) return { end: n, open: true };
      if (!isWord(text[j - 1]) || !isWord(text[j + 1])) break;
    } else if (c === ':') {
      // file:///C:/ , file:///C%3A/ , localhost/C:/ : a drive colon continues the path.
      if (!(win && /[A-Za-z]/.test(text[j - 1] ?? '') && isSep(text[j - 2]))) break;
      if (j + 1 >= n) return { end: n, open: true };
      if (!isSep(text[j + 1])) break;
    } else if (isSpace(c)) {
      const a = absorb(text, j, pos, win);
      if (a === 'open') return { end: n, open: true };
      if (a === 'no') break;
    }
  }
  if (j >= n) return { end: n, open: true };
  return { end: trim(text, pos, j), open: false };
}

const trim = (text: string, from: number, end: number) => {
  let e = end;
  while (e > from && /[.,;!]/.test(text[e - 1]!)) e--;
  return e;
};

/** Should the space at `j` be treated as part of the path? Bounded lookahead of 64 characters. */
function absorb(text: string, j: number, from: number, win: boolean): 'yes' | 'no' | 'open' {
  if (!win && isSep(text[j - 1])) return 'no';
  let b = j;
  while (b > from && j - b < 12 && !isSep(text[b - 1]) && text[b - 1] !== '.') b--;
  const hasExt = text[b - 1] === '.' && b < j && /^[A-Za-z0-9]{1,8}[.,;!]?$/.test(text.slice(b, j));
  if (hasExt && !win) return 'no';
  let words = 0;
  let wordStart = j + 1;
  for (let k = j + 1; ; k++) {
    if (k - j > 64) return 'no';
    if (k >= text.length) return 'open';
    const c = text[k]!;
    const end = STOP.has(c) || isSpace(c) || c === "'" || c === ',' || c === ';';
    if (isSep(c)) {
      if (k === wordStart) return 'no'; // a new absolute path starts here
      return win || c === '/' ? 'yes' : 'no';
    }
    if (c === ':' && k === wordStart + 1) return 'no'; // a drive letter
    if (end || c === ':') {
      if (k > wordStart) {
        if (!hasExt && /[^.]\.[A-Za-z0-9]{1,8}[)\].!]?$/.test(text.slice(wordStart, k))) return 'yes';
        words++;
      }
      if (!isSpace(c) || words >= 3) return 'no';
      wordStart = k + 1;
    }
  }
}

const MAX_PENDING = 16 * 1024;
const LONG_RUN = 2048;
const TAIL = 1024;
const CONTEXT = 8;

/** Incremental redaction with a bounded held-back tail. One instance per text stream. */
export class StreamRedactor {
  private ctx = '';
  private pend = '';
  private swallow: '' | 'line' | 'pem' = '';

  constructor(private readonly r: Redactor) {}

  push(delta: string): string {
    let out = '';
    // Feed large deltas in slices so the pending buffer stays bounded.
    for (let i = 0; i < delta.length; i += MAX_PENDING / 4) out += this.step(delta.slice(i, i + MAX_PENDING / 4));
    return out;
  }

  flush(): string {
    const out = this.swallow ? '' : this.emit(this.pend.length, true);
    this.ctx = '';
    this.pend = '';
    this.swallow = '';
    return out;
  }

  get pending(): number {
    return this.pend.length;
  }

  private step(delta: string): string {
    this.pend += delta;
    if (this.swallow) {
      const m = this.swallow === 'pem' ? /-----END[A-Z0-9 ]{1,60}-----/.exec(this.pend) : /\n/.exec(this.pend);
      if (!m) {
        this.pend = this.swallow === 'pem' ? this.pend.slice(-128) : '';
        return '';
      }
      this.pend = this.pend.slice(m.index + (this.swallow === 'pem' ? m[0].length : 0));
      this.swallow = '';
      this.ctx = '';
    }
    let cut = 0;
    for (let i = this.pend.length; i > 0; i--) {
      if (/\s/.test(this.pend[i - 1]!)) {
        cut = i;
        break;
      }
    }
    // A very long run without whitespace: every detector is recognisable within TAIL characters.
    if (this.pend.length - cut > LONG_RUN) cut = this.pend.length - TAIL;
    if (cut === 0) return '';
    return this.emit(cut, false);
  }

  private emit(limit: number, final: boolean): string {
    const base = this.ctx.length;
    const text = this.ctx + this.pend;
    let cut = base + limit;
    const all = this.r.spans(text, final, undefined, base);
    let pem = false;
    if (!final) {
      for (let moved = true; moved; ) {
        moved = false;
        for (const s of all) {
          const from = Math.min(s.start, s.hold ?? s.start);
          if (from < cut && (s.open || s.end > cut)) {
            cut = from;
            pem = !!s.pem;
            moved = true;
          }
        }
      }
    }
    const spans = all.filter((s) => s.end <= cut);
    let out = '';
    let pos = base;
    for (const s of spans) {
      out += text.slice(pos, s.start) + s.text;
      pos = s.end;
    }
    out += text.slice(pos, cut);
    this.ctx = text.slice(Math.max(0, cut - CONTEXT), cut);
    this.pend = text.slice(cut);
    if (!final && this.pend.length > MAX_PENDING) {
      // Fail closed: mask the oversized candidate and drop input until it clearly ended.
      out += MASK;
      this.swallow = pem ? 'pem' : 'line';
      this.pend = pem ? this.pend.slice(-128) : '';
      this.ctx = '';
    }
    return out;
  }
}

const GENERIC_NAMES = new Set(['node', 'root', 'user', 'app']);

/** Exact values to hide: gateway tokens and secret-looking environment variables. */
export function secretsFromEnv(tokens: string[], env: NodeJS.ProcessEnv): string[] {
  const out = [...tokens];
  for (const [k, v] of Object.entries(env)) {
    if (!v || v.length < 8 || /_FILE$/.test(k) || !(SENSITIVE_NAME.test(k) || /KEY$|AUTH$/i.test(k))) continue;
    if (/^(?:true|false|\d+)$/i.test(v)) continue;
    out.push(v);
  }
  return out;
}

export function defaultHosts(extra: string[] = []): string[] {
  const h = os.hostname();
  return [...new Set([...extra, ...(h.length >= 4 && !GENERIC_NAMES.has(h) ? [h] : [])])];
}

export function workspaceRoots(dir: string, real?: string): string[] {
  return [...new Set([path.resolve(dir), ...(real ? [real] : [])])];
}
