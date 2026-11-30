import { describe, expect, it } from 'vitest';
import { compileExtraPattern, Redactor, secretsFromEnv } from '../src/redact.js';

const ID = '11111111-2222-4333-8444-555555555555';
const GW = 'gw-token-'.padEnd(40, 'x');
const FILE_TOKEN = 'opaque-account-token-value-123456';
// Assembled at run time so the repository contains no string that looks like a live credential.
const j = (...p: string[]) => p.join('');
const A = 'aB3dE5gH7jK9mN1pQ3sT5vX7zB9dF1hJ3lN5';
const SECRETS: Record<string, string> = {
  googleKey: j('AI', 'za', A.slice(0, 35)),
  googleAccess: j('ya', '29.', A),
  googleRefresh: j('1/', '/0', A),
  githubClassic: j('gh', 'p_', A),
  githubFine: j('github', '_pat_', A),
  openai: j('s', 'k-', A),
  openaiProj: j('s', 'k-proj-', A),
  anthropic: j('s', 'k-ant-api03-', A),
  awsId: j('AK', 'IA', 'ABCDEFGHIJKLMNOP'),
  slack: j('xo', 'xb-', '1234567890-', A),
  jwt: j('ey', 'JhbGciOiJIUzI1NiJ9.', 'ey', 'JzdWIiOiIxMjM0NTY3ODkwIn0.', A),
  bearer: `Bearer ${A}`,
  pem: j('-----BEGIN RSA PRIVATE', ' KEY-----\n', `${A}\n${A}\n`, '-----END RSA PRIVATE', ' KEY-----'),
  db: 'postgres://admin:hunter22@db.example.com:5432/app',
  gateway: GW,
  accountFile: FILE_TOKEN,
  email: 'someone.private@example.org',
  ip10: '10.20.30.40',
  ip192: '192.168.1.77',
  ip172: '172.20.5.6',
  ula: 'fd12:3456:789a::1',
  host: 'db01.prod.internal',
};
const KEYVALUES = ['API_KEY=hunter2hunter2', 'PASSWORD=hunter2hunter2', 'SECRET = "hunter2hunter2 x"', 'DB_PASSWORD: hunter2hunter2', '{"client_secret":"hunter2hunter2"}', 'MY_KEY=hunter2hunter2', 'Authorization: Basic hunter2hunter2'];

const PATHS: [string, string][] = [
  ['/etc/passwd', 'passwd'],
  ['/home/budi/.ssh/id_rsa', 'budi'],
  ['/data/accounts/main/.gemini/x', 'accounts'],
  ['/workspace/meta/a.json', 'meta'],
  ['C:\\Users\\PT BUDI\\AppData\\x.txt', 'BUDI'],
  ['C:/Users/PT BUDI/x.txt', 'BUDI'],
  ['C:\\\\Users\\\\PT BUDI\\\\x.txt', 'BUDI'],
  ['C:\\Users\\budi\\my report.docx', 'report'],
  ['C:\\Program Files (x86)\\Rahasia\\a.exe', 'Rahasia'],
  ['\\\\fileserver\\share\\gaji.xlsx', 'gaji'],
  ['\\\\?\\C:\\Users\\budi\\a', 'budi'],
  ['//fileserver/share/gaji.xlsx', 'gaji'],
  ['file:///C:/Users/PT%20BUDI/x.txt', 'BUDI'],
  ['file:///C:/Users/PT BUDI/x.txt', 'BUDI'],
  ['file:///C%3A/Users/budi/x.txt', 'budi'],
  ['file:///home/budi/my%20file.txt', 'budi'],
  ['file://localhost/home/budi/x', 'budi'],
  ['file://nas/share/budi.txt', 'budi'],
  ['%2Fhome%2Fbudi%2Fx', 'budi'],
  ['C%3A%5CUsers%5Cbudi%5Cx', 'budi'],
  ['/c/Users/budi/x', 'budi'],
  ['vscode://file/C:/Users/budi/x', 'budi'],
];

const make = () => {
  const r = new Redactor({ workspaceDirs: ['/workspace', 'C:\\gw data\\ws'], secrets: [GW], hosts: ['agy-gateway'], extraPatterns: ['ACME-[A-Z0-9]{8,64}'] });
  r.setDynamicSecrets([FILE_TOKEN]);
  return r;
};
const streamed = (r: Redactor, parts: string[]) => {
  const s = r.stream();
  return parts.map((p) => s.push(p)).join('') + s.flush();
};

describe('Redactor: secrets', () => {
  const r = make();
  it.each(Object.entries(SECRETS))('masks %s in several contexts', (_n, secret) => {
    const core = secret.replace(/^Bearer /, '');
    for (const t of [secret, `x ${secret} y`, `"${secret}"`, `(${secret})`, `a\n${secret}\nb`, `key: ${secret}.`, JSON.stringify({ a: `\n${secret}` })]) {
      const out = r.redact(t);
      expect(out, t).not.toContain(core);
      expect(out, t).not.toContain(core.slice(0, Math.min(core.length, 20)));
    }
  });

  it.each(KEYVALUES)('masks the value of %s', (t) => {
    expect(r.redact(t)).not.toContain('hunter2');
    expect(r.redact(`before ${t}\nafter`)).toMatch(/^before .*\nafter$/);
  });

  it('masks encoded variants of exact values', () => {
    const s = new Redactor({ secrets: ['p@ss word/with"quotes'] });
    expect(s.redact(`v=${encodeURIComponent('p@ss word/with"quotes')}`)).not.toContain('p%40ss');
    expect(s.redact(Buffer.from('p@ss word/with"quotes').toString('base64'))).toBe('[REDACTED]');
    expect(s.redact(JSON.stringify('p@ss word/with"quotes'))).not.toContain('quotes');
  });

  it('supports extra patterns in a safe grammar only', () => {
    expect(r.redact('id ACME-ABCDEFGH12 ok')).toBe('id [REDACTED] ok');
    for (const bad of ['(a+)+$', 'a.*', 'x[a-z]+', 'ab[a-z]{1,999}', 'ab[a-z]{0,5}', '[a-z]{3}']) expect(() => compileExtraPattern(bad)).toThrow();
  });

  it('collects secret-looking env values but not flags or file names', () => {
    const got = secretsFromEnv(['t1'], { DB_PASSWORD: 'longpassword', MY_API_KEY: 'abcdefgh1', X_TOKEN_FILE: '/run/secrets/x', FORCE_TOKEN: 'true', PATH: '/usr/bin:/bin' });
    expect(got).toEqual(['t1', 'longpassword', 'abcdefgh1']);
  });

  it('keeps e-mail only when asked', () => {
    expect(r.redact('a@example.com')).toBe('[email]');
    expect(r.deep({ email: 'a@example.com', label: SECRETS.googleKey }, { keepEmails: true })).toEqual({ email: 'a@example.com', label: '[REDACTED]' });
  });

  it('deep() covers keys, nested values and sensitive field names', () => {
    expect(r.deep({ password: 'x', list: [{ [SECRETS.slack!]: '/etc/passwd' }], n: 3 })).toEqual({ password: '[REDACTED]', list: [{ '[REDACTED]': '[path]' }], n: 3 });
  });
});

describe('Redactor: paths', () => {
  const r = make();
  it.each(PATHS)('masks %s', (p, leak) => {
    for (const t of [p, `lihat ${p} ya`, `"${p}"`, `\`${p}\``, `[x](${p})`, `(${p})`, `path=${p}`, `path:${p}`, `- ${p}\n- b`, `${p}:12`, `Saved to ${p}.`]) {
      if (p.startsWith('//') && t.startsWith('path:')) continue; // path://host/x is a URL
      const out = r.redact(t);
      expect(out, t).not.toContain(leak);
    }
  });

  it('regression: file:///C:/Users/... from a live run', () => {
    const t = 'Selesai. File: [total.txt](file:///C:/Users/PT%20BUDI/AppData/Local/Temp/run/out/total.txt) sudah dibuat.';
    expect(r.redact(t)).toBe('Selesai. File: [total.txt]([path]) sudah dibuat.');
  });

  it.each([
    [`/workspace/tasks/${ID}/out/total.txt`, 'out/total.txt'],
    [`file:///workspace/sessions/${ID}/out/total.txt`, 'out/total.txt'],
    [`C:\\gw data\\ws\\tasks\\${ID}\\out\\total.txt`, 'out/total.txt'],
    [`C:\\\\gw data\\\\ws\\\\tasks\\\\${ID}\\\\out\\\\total.txt`, 'out/total.txt'],
    [`file:///C:/gw%20data/ws/tasks/${ID}/out/a%20b.txt`, 'out/a b.txt'],
    [`file:///c%3A/gw%20data/ws/tasks/${ID}/out/total.txt`, 'out/total.txt'],
    [`/workspace/tasks/${ID}`, '.'],
    [`/workspace/tasks/${ID}/../x/secret.txt`, '[path]'],
    [`/workspace/tasks/${ID}/out/%2e%2e/%2e%2e/secret`, '[path]'],
  ])('workspace path %s -> %s', (p, want) => {
    expect(r.redact(p)).toBe(want);
    expect(r.redact(`(${p})`)).toBe(`(${want})`);
  });

  it('a secret inside a workspace file name is still masked', () => {
    expect(r.redact(`/workspace/tasks/${ID}/out/${SECRETS.githubClassic}.txt`)).toBe('out/[REDACTED].txt');
  });

  it.each(['https://example.com/a/b?c=d', 'and/or, 1/2/2026, km/h', 'out/total.txt and in/a.png', './src/x.ts ../y', 'text/plain; charset=utf-8', '<b>x</b> </div>', '3 tokens used, 12 total', 'a ratio of 10.5 vs 1.2.3', '// comment'])(
    'leaves %s alone',
    (t) => expect(r.redact(t)).toBe(t),
  );
});

describe('StreamRedactor', () => {
  const r = make();
  const samples = [...Object.values(SECRETS), ...KEYVALUES, ...PATHS.map(([p]) => p), `/workspace/tasks/${ID}/out/total.txt`, `C:\\gw data\\ws\\tasks\\${ID}\\out\\my total.txt`];
  const texts = samples.flatMap((s) => [s, `Halo dunia ${s} lalu teks lain, selesai.\n`, `x "${s}" [a](${s})\n\nend`]);

  it('gives the same output as whole-text redaction at every split position', () => {
    for (const t of texts) {
      const want = r.redact(t);
      for (let i = 0; i <= t.length; i++) expect(streamed(r, [t.slice(0, i), t.slice(i)]), `${t} @${i}`).toBe(want);
      expect(streamed(r, [...t]), `${t} char by char`).toBe(want);
    }
  }, 120_000);

  it('gives the same output for every pair of split positions (short samples)', () => {
    for (const t of [`a ${SECRETS.bearer} b`, `P ${PATHS[4]![0]} q`, 'DB_PASSWORD: hunter2hunter2 z', `k ${SECRETS.githubClassic} z`]) {
      const want = r.redact(t);
      for (let i = 0; i <= t.length; i++) for (let k = i; k <= t.length; k++) expect(streamed(r, [t.slice(0, i), t.slice(i, k), t.slice(k)])).toBe(want);
    }
  }, 120_000);

  it('matches whole-text redaction on seeded random mixtures and chunkings', () => {
    let seed = 42;
    const rnd = (n: number) => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) % n;
    const filler = ['kata ', 'lain, ', '\n', '- ', 'out/a.txt ', '"', ' (', ') ', '/', '\\', ':', '= ', 'file', 'x', ' key ', "'", 'e.g. ', '%20', 'C:', '`'];
    for (let k = 0; k < 1500; k++) {
      let t = '';
      for (let m = 0; m < 25; m++) t += rnd(5) === 0 ? samples[rnd(samples.length)] : filler[rnd(filler.length)];
      const parts: string[] = [];
      for (let i = 0; i < t.length; ) {
        const n = 1 + rnd(30);
        parts.push(t.slice(i, i + n));
        i += n;
      }
      expect(streamed(r, parts), JSON.stringify(t)).toBe(r.redact(t));
    }
  }, 120_000);

  it('streams ordinary prose word by word (small holdback)', () => {
    const s = r.stream();
    expect(s.push('Halo dunia ini ')).toBe('Halo dunia ini ');
    expect(s.push('teks bia')).toBe('teks ');
    expect(s.pending).toBe(3);
  });

  it('bounds the held-back tail and fails closed on an oversized candidate', () => {
    for (const [head, end] of [
      [SECRETS.googleKey!, '\n'],
      [SECRETS.pem!.split('\n')[0]! + '\n', '-----END RSA PRIVATE KEY-----\n'],
    ] as const) {
      const s = r.stream();
      let out = s.push(head);
      for (let i = 0; i < 50; i++) {
        out += s.push('Zq9'.repeat(3000));
        expect(s.pending).toBeLessThan(32_768);
      }
      out += s.push(`${end}selesai\n`) + s.flush();
      expect(out).not.toContain('Zq9');
      expect(out).toContain('[REDACTED]');
      expect(out).toContain('selesai');
    }
  });
});

describe('linear time (no ReDoS)', () => {
  const r = make();
  const bombs: Record<string, string> = {
    a: 'a', at: 'a@', dot: 'a.', dash: '-', slash: '/', bslash: '\\', quote: '"', quotePath: '"/a', spaces: ' ', url: 'a://a:', email: 'a@a.a.', eyJ: 'eyJ', jwt: 'eyJaaaaaaaa.', pem: '-----BEGIN RSA PRIVATE KEY-----', key: 'key', secret: 'secret=', secretq: 'secret="', bearer: 'Bearer ', pct: '%2F', drive: 'C:\\a b ', file: 'file:', sk: 'sk-', ip: '10.', v6: 'fd00:', host: 'a.internal-', paren: '/etc/((', spath: '/etc/a b/',
  };
  it.each(Object.entries(bombs))('%s', (_n, unit) => {
    const time = (n: number) => {
      const t = unit.repeat(Math.ceil(n / unit.length));
      const t0 = performance.now();
      r.redact(t);
      return performance.now() - t0;
    };
    time(20_000);
    const small = Math.max(time(50_000), 2);
    const big = time(400_000); // 8x the input: quadratic work would take 64x
    expect(big).toBeLessThan(Math.max(small * 30, 400));
  }, 60_000);

  it.each(Object.entries(bombs))('streaming %s', (_n, unit) => {
    const s = r.stream();
    const t0 = performance.now();
    const piece = unit.repeat(Math.ceil(64 / unit.length));
    for (let i = 0; i < 1000; i++) s.push(piece);
    s.flush();
    expect(performance.now() - t0).toBeLessThan(20_000);
  }, 60_000);
});
