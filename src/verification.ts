import { open, readdir, stat } from 'node:fs/promises';
import path from 'node:path';

/**
 * Google's account-eligibility block ("Verification Required").
 *
 * What agy 1.5.20 has for it (from the binary): the Cloud Code API answers with an error whose
 * details carry reason VALIDATION_REQUIRED and metadata {validation_url, uiMessage, appeal_url,
 * appeal_url_link_text} (also IneligibleTier.validation_url in loadCodeAssist). The interactive
 * CLI shows "Verification Required" / "Please verify your account in your browser to continue:"
 * plus the link. Headless (ACP and -p) the caller only got the header line "⚠ Verification
 * Required" as the whole answer, with status SUCCESS. The gateway therefore:
 *  - recognises that answer (and the other wordings agy uses) as a failure,
 *  - collects the link from everything agy hands over: every ACP update (non-text content such as
 *    resource links included), stdout/stderr, and agy's own log files of that run,
 *  - only passes links on Google / Antigravity hosts, unredacted.
 */
export const VERIFICATION_CODE = 'account_verification_required';

const MARKERS = [
  /verification required/i,
  /please verify your account/i,
  /complete verification in your browser/i,
  /\bVALIDATION_REQUIRED\b/,
  /terms of service appeal/i,
];

/** True when agy's whole answer is the eligibility block, not a normal reply that mentions it. */
export function isVerificationReply(text: string): boolean {
  const t = text.replace(/[⚠️*_#>`]/g, ' ').replace(/\s+/g, ' ').trim();
  return t.length > 0 && t.length <= 400 && MARKERS.some((m) => m.test(t));
}

/** True when agy's log/stderr reports the block. */
export function mentionsVerification(text: string): boolean {
  return MARKERS.some((m) => m.test(text)) || /validation_(?:url|error_message)|appeal_url|ineligible|verify your account/i.test(text);
}

const HOST_OK = /^(?:accounts|myaccount|support|policies|console\.cloud|cloud|developers|one|workspace|families)\.google\.com$|^(?:[a-z0-9-]+\.)*antigravity\.google$|^goo\.gle$|^g\.co$/i;
const URL_RE = /https:\/\/[A-Za-z0-9.-]{3,253}(?::\d{2,5})?(?:\/[A-Za-z0-9\-._~:/?#[\]@!$&'()*+,;=%]*)?/g;

/** A link that may be handed to the caller unredacted: https, Google/Antigravity host, no user info. */
export function isVerificationUrl(s: string): boolean {
  if (s.length > 2000 || !/^https:\/\//.test(s)) return false;
  let u: URL;
  try {
    u = new URL(s);
  } catch {
    return false;
  }
  return u.protocol === 'https:' && !u.username && !u.password && HOST_OK.test(u.hostname) && !/[\s"'<>`\\]/.test(s);
}

/** Allowlisted links in some text (JSON-escaped text included), best candidates first. */
export function findVerificationUrls(text: string): string[] {
  const unescaped = text.replace(/\\u00([0-9a-f]{2})/gi, (_, h: string) => String.fromCharCode(parseInt(h, 16))).replace(/\\\//g, "/");
  const out: string[] = [];
  const add = (raw: string) => {
    const url = raw.replace(/[.,;:!?)\]}'"]+$/, '');
    // Never hand out the sign-in page itself (that one belongs to the login flow).
    if (isVerificationUrl(url) && !/\/o\/oauth2\//.test(url) && !out.includes(url)) out.push(url);
  };
  // Google's error details name the link: validation_url first, then the appeal link.
  for (const key of ['validation_url', 'validationUrl', 'appeal_url', 'appealUrl']) {
    for (const m of unescaped.matchAll(new RegExp(`"${key}"\\s*:\\s*"(https://[^"\\s]{3,2000})"`, 'g'))) add(m[1]!);
  }
  const keyed = out.length;
  for (const m of unescaped.matchAll(URL_RE)) add(m[0]);
  const score = (u: string) => (/validat|verif|appeal|signin|accountchooser|continue/i.test(u) ? 0 : 1);
  return [...out.slice(0, keyed), ...out.slice(keyed).sort((a, b) => score(a) - score(b))];
}

/** The human-readable reason agy logged (validation_error_message / uiMessage), if any. */
export function findVerificationMessage(text: string): string | null {
  const m =
    /"(?:validation_error_message|validationErrorMessage|uiMessage|ui_message|reason_message|reasonMessage)"\s*:\s*"((?:[^"\\]|\\.){4,400})"/.exec(text) ??
    /Account ineligible: ([^\n"]{4,400})/.exec(text);
  if (!m) return null;
  try {
    return JSON.parse(`"${m[1]}"`) as string;
  } catch {
    return m[1]!;
  }
}

const LOG_TAIL = 512 * 1024;
const logDirs = (home: string) => [path.join(home, '.gemini', 'antigravity-cli', 'log'), path.join(home, '.gemini', 'antigravity-cli')];

/** Sizes of agy's log files right now, so a later scan reads only what one run added. */
export async function snapshotAgyLogs(home: string): Promise<Map<string, number>> {
  const snap = new Map<string, number>();
  for (const dir of logDirs(home)) {
    const names = await readdir(dir).catch(() => [] as string[]);
    for (const name of names) {
      if (!name.endsWith('.log')) continue;
      const st = await stat(path.join(dir, name)).catch(() => null);
      if (st?.isFile()) snap.set(path.join(dir, name), st.size);
    }
  }
  return snap;
}

export type LogFinding = { urls: string[]; message: string | null; seen: boolean };

/**
 * Reads what agy wrote to its own log files (under the account HOME) since `snap`. agy 1.5.x logs
 * Google's full error there (cli.log for -p and probes, log/acp-server-*.log for ACP), link
 * included, while the answer itself only says "Verification Required".
 */
export async function scanAgyLogs(home: string, snap: Map<string, number>): Promise<LogFinding> {
  let text = '';
  for (const dir of logDirs(home)) {
    const names = await readdir(dir).catch(() => [] as string[]);
    for (const name of names) {
      if (!name.endsWith('.log')) continue;
      const file = path.join(dir, name);
      const st = await stat(file).catch(() => null);
      if (!st?.isFile()) continue;
      const from = Math.max(snap.get(file) ?? 0, st.size - LOG_TAIL);
      if (st.size <= from) continue;
      const fh = await open(file, 'r').catch(() => null);
      if (!fh) continue;
      try {
        const buf = Buffer.alloc(st.size - from);
        await fh.read(buf, 0, buf.length, from);
        // Only lines about eligibility: the rest of the log is not ours to look at.
        for (const line of buf.toString('utf8').split('\n')) if (mentionsVerification(line)) text += `${line}\n`;
      } finally {
        await fh.close();
      }
    }
  }
  return { urls: findVerificationUrls(text), message: findVerificationMessage(text), seen: text.length > 0 };
}

export type Verification = { message: string; url: string | null; detectedAt: string };

export const DEFAULT_VERIFICATION_MESSAGE =
  'Google requires this account to be verified before agy can use it ("Verification Required"). Open verificationUrl in a browser signed in to this Google account and complete the steps, then call GET /v1/accounts?refresh=1.';
