import { describe, expect, it } from 'vitest';
import { SsrfError, assertSafeUpstreamUrl, isPrivateIp } from '../ssrf.js';

describe('ssrf: isPrivateIp', () => {
  it('identifies private, loopback, metadata, CGNAT, ULA, and mapped IPv6 addresses', () => {
    const blocked = [
      '0.0.0.0',
      '0.1.2.3',
      '127.0.0.1',
      '127.255.255.254',
      '10.0.0.1',
      '10.255.255.255',
      '172.16.0.1',
      '172.31.255.254',
      '192.168.0.1',
      '192.168.255.254',
      '169.254.169.254', // AWS/GCP/Azure IMDS
      '169.254.0.1',
      '100.64.0.1', // CGNAT
      '100.127.255.254',
      '224.0.0.1',
      '255.255.255.255',
      '::',
      '::1',
      '[::1]',
      'fc00::1',
      'fd12:3456:789a::1',
      'fe80::1',
      'fe80::1%en0',
      '::ffff:127.0.0.1',
      '::ffff:169.254.169.254',
      '::ffff:10.0.0.5',
      '::ffff:7f00:1',
      '::ffff:0:127.0.0.1', // SIIT IPv4-translated (::ffff:0:0:0/96)
      '::ffff:0:169.254.169.254',
      '64:ff9b::169.254.169.254', // Well-known NAT64
      '64:ff9b:1::1', // Local-use NAT64 (64:ff9b:1::/48)
      '64:ff9b:1:ffff::10.0.0.1',
      '2002:7f00:0001::1', // 6to4 (2002::/16)
      '2002:a9fe:a9fe::1',
      '2001:0000:4136:e378::1', // Teredo (2001::/32)
      '2001::1',
      'fec0::1', // Deprecated site-local (fec0::/10)
      'feff::1',
    ];

    for (const ip of blocked) {
      expect(isPrivateIp(ip), `expected ${ip} to be private`).toBe(true);
    }
  });

  it('allows public IPv4 and IPv6 addresses', () => {
    const publicIps = [
      '1.1.1.1',
      '8.8.8.8',
      '93.184.216.34',
      '172.15.255.255',
      '172.32.0.1',
      '100.63.255.255',
      '100.128.0.1',
      '2606:4700:4700::1111',
      '2001:4860:4860::8888',
    ];

    for (const ip of publicIps) {
      expect(isPrivateIp(ip), `expected ${ip} to be public`).toBe(false);
    }
  });
});

describe('ssrf: assertSafeUpstreamUrl', () => {
  it('blocks non-http(s) protocols and embedded URL credentials', async () => {
    await expect(assertSafeUpstreamUrl('file:///etc/passwd')).rejects.toThrow(SsrfError);
    await expect(assertSafeUpstreamUrl('ftp://example.com/file')).rejects.toThrow(SsrfError);
    await expect(
      assertSafeUpstreamUrl('https://user:pass@api.openai.com/v1/models', {
        lookupFn: async () => [{ address: '104.18.7.192', family: 4 }],
      }),
    ).rejects.toThrow(/Embedded credentials/);
  });

  it('blocks direct private IPs, decimal loopback, localhost, and cloud metadata domains', async () => {
    await expect(assertSafeUpstreamUrl('http://169.254.169.254/latest/meta-data/')).rejects.toThrow(
      SsrfError,
    );
    await expect(assertSafeUpstreamUrl('http://127.0.0.1:8080/admin')).rejects.toThrow(SsrfError);
    await expect(assertSafeUpstreamUrl('http://[::1]:8080/')).rejects.toThrow(SsrfError);
    await expect(assertSafeUpstreamUrl('http://2130706433/')).rejects.toThrow(SsrfError);
    await expect(assertSafeUpstreamUrl('http://localhost:4040/api/v1/system')).rejects.toThrow(
      SsrfError,
    );
    await expect(
      assertSafeUpstreamUrl('http://metadata.google.internal/computeMetadata/v1/'),
    ).rejects.toThrow(SsrfError);
  });

  it('blocks post-DNS resolution to private IPs including mixed public+private records', async () => {
    await expect(
      assertSafeUpstreamUrl('https://rebind.attacker.example/api', {
        lookupFn: async () => [
          { address: '93.184.216.34', family: 4 },
          { address: '169.254.169.254', family: 4 },
        ],
      }),
    ).rejects.toThrow(SsrfError);
  });

  it('allows public resolved hosts and private hosts when allowPrivateUpstream is true', async () => {
    const publicRes = await assertSafeUpstreamUrl('https://api.openai.com/v1/models', {
      lookupFn: async () => [{ address: '104.18.7.192', family: 4 }],
    });
    expect(publicRes.url.hostname).toBe('api.openai.com');
    expect(publicRes.resolvedIps).toEqual(['104.18.7.192']);

    const privateAllowed = await assertSafeUpstreamUrl('http://127.0.0.1:11434/api/chat', {
      allowPrivateUpstream: true,
    });
    expect(privateAllowed.resolvedIps).toEqual(['127.0.0.1']);
  });
});
