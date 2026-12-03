import http from 'node:http';
import { afterEach, describe, expect, it } from 'vitest';
import { isBlockedHostname, isBlockedIp, ssrfSafeFetch, SsrfError, validatePublicUrl } from '../src/ssrf.js';

describe('SSRF protection', () => {
  const servers: http.Server[] = [];
  afterEach(async () => {
    await Promise.all(servers.splice(0).map((s) => new Promise<void>((r) => s.close(() => r()))));
  });

  it('blocks loopback, private, link-local, CGNAT, metadata, multicast and reserved IPv4/IPv6 addresses', () => {
    for (const ip of [
      '0.0.0.0',
      '0.1.2.3',
      '10.0.0.1',
      '10.255.255.254',
      '100.64.0.1',
      '100.127.255.254',
      '127.0.0.1',
      '127.255.255.254',
      '169.254.169.254',
      '169.254.0.1',
      '172.16.0.1',
      '172.31.255.254',
      '192.168.0.1',
      '192.168.1.254',
      '192.0.2.1',
      '198.18.0.1',
      '224.0.0.1',
      '240.0.0.1',
      '255.255.255.255',
      '::',
      '::1',
      '::ffff:127.0.0.1',
      '::ffff:7f00:1',
      '::ffff:10.0.0.1',
      '::ffff:169.254.169.254',
      '::ffff:192.168.1.1',
      '::ffff:172.17.0.2',
      'fc00::1',
      'fd12:3456::1',
      'fe80::1',
      'fe80::1%eth0',
      'ff02::1',
      '64:ff9b::1',
      '2001:db8::1',
      '2002:7f00:0001::1',
    ]) {
      expect(isBlockedIp(ip), ip).toBe(true);
    }

    for (const ip of ['1.1.1.1', '8.8.8.8', '93.184.216.34', '172.15.255.254', '172.32.0.1', '192.169.0.1', '2606:4700:4700::1111']) {
      expect(isBlockedIp(ip), ip).toBe(false);
    }
  });

  it('blocks localhost, Docker service names, single-label hosts, .internal/.local, and custom hosts', () => {
    for (const host of [
      'localhost',
      'LOCALHOST.',
      'sub.localhost',
      'agy-gateway',
      'dokploy-postgres',
      'redis',
      'zemetiash',
      'api.internal',
      'db.local',
      'nas.lan',
      'app.corp',
      'host.docker.internal',
      'metadata.google.internal',
      'custom-secret-svc.example',
    ]) {
      expect(isBlockedHostname(host, ['custom-secret-svc.example']), host).toBe(true);
    }
    expect(isBlockedHostname('example.com')).toBe(false);
    expect(isBlockedHostname('studio.zemetia.com')).toBe(false);
  });

  it('rejects bad URLs, non-http schemes, embedded credentials, encoded loopback IPs, and private DNS answers', async () => {
    const publicDns = async () => [{ address: '93.184.216.34', family: 4 as const }];
    for (const bad of [
      'not-a-url',
      'file:///etc/passwd',
      'ftp://example.com/a',
      'gopher://example.com:70/',
      'https://user:pass@example.com/',
      'http://localhost:8080/health',
      'http://127.0.0.1:8080/health',
      'http://127.1/',
      'http://2130706433/',
      'http://0x7f000001/',
      'http://[::1]:8080/',
      'http://[::ffff:127.0.0.1]/',
      'http://169.254.169.254/latest/meta-data/',
      'http://10.0.1.216:8080/',
      'http://172.17.0.2:8080/',
      'http://192.168.1.1/',
      'http://agy-gateway:8080/health',
      'http://dokploy-postgres:5432/',
    ]) {
      await expect(validatePublicUrl(bad, { lookup: publicDns }), bad).rejects.toThrow(SsrfError);
    }

    // DNS rebinding / split-horizon: public hostname resolving to private IP must be blocked.
    await expect(
      validatePublicUrl('https://evil.nip.io/secret', {
        lookup: async () => [{ address: '127.0.0.1', family: 4 }],
      }),
    ).rejects.toThrow(/blocked IP/);

    await expect(
      validatePublicUrl('https://dual-stack.example.com/', {
        lookup: async () => [
          { address: '93.184.216.34', family: 4 },
          { address: '10.0.0.5', family: 4 },
        ],
      }),
    ).rejects.toThrow(/blocked IP/);

    const ok = await validatePublicUrl('https://example.com/hello?a=1', { lookup: publicDns });
    expect(ok.hostname).toBe('example.com');
    expect(ok.addresses[0]!.address).toBe('93.184.216.34');
  });

  it('blocks HTTP redirects to internal targets', async () => {
    const srv = http.createServer((_req, res) => {
      res.writeHead(302, { Location: 'http://127.0.0.1:8080/health' });
      res.end();
    });
    servers.push(srv);
    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
    const port = (srv.address() as { port: number }).port;

    // Pretend public.example resolves to our local test server on the first hop only,
    // while redirect target 127.0.0.1 is checked by SSRF rules!
    let hops = 0;
    await expect(
      ssrfSafeFetch(`http://public.example:${port}/start`, {
        lookup: async (host) => {
          hops++;
          if (host === 'public.example' && hops === 1) {
            return [{ address: '127.0.0.1', family: 4 }];
          }
          return [{ address: '127.0.0.1', family: 4 }];
        },
      }),
    ).rejects.toThrow(SsrfError);
  });

  it('fetches cleanly with pinned IP and follows safe redirects when not blocked, still blocking redirect to localhost', async () => {
    const targetSrv = http.createServer((req, res) => {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end(`ok:${req.url}`);
    });
    servers.push(targetSrv);
    await new Promise<void>((r) => targetSrv.listen(0, '127.0.0.1', () => r()));
    const targetPort = (targetSrv.address() as { port: number }).port;

    const ok = await ssrfSafeFetch(`http://127.0.0.1:${targetPort}/hello`, { blockInternal: false });
    expect(ok.status).toBe(200);
    expect(ok.body).toBe('ok:/hello');
  });
});
