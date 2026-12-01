// Stand-in for `agy acp --login` (agy 1.5.20 behaviour, seen live): prints the Google sign-in URL,
// then reads "the authorization code, or the full URL of the page you land on" from stdin.
// A code containing GOOD signs in: the credential is written where agy's file storage keeps it.
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';

const home = process.env.HOME ?? process.cwd();
writeFileSync(path.join(home, 'login.pid'), String(process.pid));
process.stdout.write(
  'Open this link in a browser to log in with Google:\n\n  https://accounts.google.com/o/oauth2/auth?access_type=offline&client_id=123-abc.apps.googleusercontent.com&code_challenge=Zm9vYmFy&code_challenge_method=S256&redirect_uri=https%3A%2F%2Fantigravity.google%2Foauth-callback&response_type=code&scope=openid&state=xyz\n\nThen paste the authorization code, or the full URL of the page you land on, and press Enter:\n',
);
let buf = '';
process.stdin.setEncoding('utf8').on('data', (d) => {
  buf += d;
  const i = buf.indexOf('\n');
  if (i < 0) return;
  const code = buf.slice(0, i).trim();
  if (!code.includes('GOOD')) {
    process.stderr.write('Invalid authorization code. Please copy the code again and retry.\n');
    process.exit(1);
  }
  const dir = path.join(home, '.gemini', 'antigravity-cli');
  mkdirSync(dir, { recursive: true });
  writeFileSync(
    path.join(dir, 'antigravity-oauth-token'),
    JSON.stringify({ token: { access_token: 'ya29.fake-access-from-login', token_type: 'Bearer', refresh_token: '1//0fake-refresh-from-login-abcdef', expiry: '2030-01-01T00:00:00Z', expires_in: 3599 }, auth_method: 'personal', id_token_email: 'signed.in@example.com' }),
  );
  process.exit(0);
});
// Like agy: waits for the code until killed.
setInterval(() => {}, 1000);
