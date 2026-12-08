import dns from 'node:dns/promises';
import net from 'node:net';

export class KeyveilError extends Error {
  public readonly code: string;
  public readonly statusCode: number;

  constructor(message: string, code: string, statusCode = 400) {
    super(message);
    this.name = 'KeyveilError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

export class SsrfError extends KeyveilError {
  constructor(message: string, code = 'SSRF_BLOCKED') {
    super(message, code, 403);
    this.name = 'SsrfError';
  }
}

/** Strip surrounding IPv6 brackets and optional zone identifier (`%en0`). */
export function normalizeIpString(ip: string): string {
  let clean = ip.trim();
  if (clean.startsWith('[') && clean.endsWith(']')) {
    clean = clean.slice(1, -1);
  }
  const zoneIdx = clean.indexOf('%');
  if (zoneIdx !== -1) {
    clean = clean.slice(0, zoneIdx);
  }
  return clean.toLowerCase();
}

/** Parse dotted IPv4 address into unsigned 32-bit integer, or null if invalid. */
export function parseIpv4(ip: string): number | null {
  if (net.isIPv4(ip) === false) return null;
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    value = ((value << 8) | n) >>> 0;
  }
  return value;
}

/** Parse IPv6 address (including `::` and embedded IPv4) into unsigned 128-bit BigInt, or null. */
export function parseIpv6(ip: string): bigint | null {
  const clean = normalizeIpString(ip);
  if (net.isIPv6(clean) === false) return null;

  // Handle embedded IPv4 suffix like `::ffff:127.0.0.1`
  let working = clean;
  const lastColon = working.lastIndexOf(':');
  if (lastColon !== -1 && working.slice(lastColon + 1).includes('.')) {
    const v4Part = working.slice(lastColon + 1);
    const v4 = parseIpv4(v4Part);
    if (v4 === null) return null;
    const hi = ((v4 >>> 16) & 0xffff).toString(16);
    const lo = (v4 & 0xffff).toString(16);
    working = `${working.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const halves = working.split('::');
  if (halves.length > 2) return null;

  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = halves.length === 2 ? 8 - (left.length + right.length) : 0;
  if (missing < 0 || (halves.length === 1 && left.length !== 8)) {
    return null;
  }

  const groups = [...left, ...Array<string>(missing).fill('0'), ...right];
  if (groups.length !== 8) return null;

  let result = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    result = (result << 16n) | BigInt(parseInt(g, 16));
  }
  return result;
}

function ipv4InCidr(ipv4: number, network: number, prefixLen: number): boolean {
  if (prefixLen === 0) return true;
  const mask = (~0 << (32 - prefixLen)) >>> 0;
  return (ipv4 & mask) === (network & mask);
}

function ipv6InCidr(ipv6: bigint, network: bigint, prefixLen: number): boolean {
  if (prefixLen === 0) return true;
  const shift = BigInt(128 - prefixLen);
  return (ipv6 >> shift) === (network >> shift);
}

const PRIVATE_IPV4_RANGES: Array<[number, number]> = [
  [0x00000000, 8], // 0.0.0.0/8 (unspecified / this network)
  [0x0a000000, 8], // 10.0.0.0/8 (RFC 1918)
  [0x64400000, 10], // 100.64.0.0/10 (CGNAT / RFC 6598)
  [0x7f000000, 8], // 127.0.0.0/8 (loopback)
  [0xa9fe0000, 16], // 169.254.0.0/16 (link-local + cloud metadata IMDS)
  [0xac100000, 12], // 172.16.0.0/12 (RFC 1918)
  [0xc0000000, 24], // 192.0.0.0/24 (IETF protocol assignments)
  [0xc0000200, 24], // 192.0.2.0/24 (TEST-NET-1)
  [0xc0a80000, 16], // 192.168.0.0/16 (RFC 1918)
  [0xc6120000, 15], // 198.18.0.0/15 (benchmarking)
  [0xc6336400, 24], // 198.51.100.0/24 (TEST-NET-2)
  [0xcb007100, 24], // 203.0.113.0/24 (TEST-NET-3)
  [0xe0000000, 4], // 224.0.0.0/4 (multicast)
  [0xf0000000, 4], // 240.0.0.0/4 (reserved / broadcast)
];

const IPV6_V4MAPPED_PREFIX = 0x00000000000000000000ffff00000000n; // ::ffff:0:0/96
const IPV6_SIIT_TRANSLATED_PREFIX = 0x0000000000000000ffff000000000000n; // ::ffff:0:0:0/96
const IPV6_NAT64_PREFIX = 0x0064ff9b000000000000000000000000n; // 64:ff9b::/96
const IPV6_LOCAL_NAT64_PREFIX = 0x0064ff9b000100000000000000000000n; // 64:ff9b:1::/48
const IPV6_TEREDO_PREFIX = 0x20010000000000000000000000000000n; // 2001::/32
const IPV6_6TO4_PREFIX = 0x20020000000000000000000000000000n; // 2002::/16
const IPV6_ULA_PREFIX = 0xfc000000000000000000000000000000n; // fc00::/7
const IPV6_LINK_LOCAL_PREFIX = 0xfe800000000000000000000000000000n; // fe80::/10
const IPV6_SITE_LOCAL_PREFIX = 0xfec00000000000000000000000000000n; // fec0::/10
const IPV6_MULTICAST_PREFIX = 0xff000000000000000000000000000000n; // ff00::/8
const IPV6_DISCARD_PREFIX = 0x01000000000000000000000000000000n; // 100::/64
const IPV6_DOC_PREFIX = 0x20010db8000000000000000000000000n; // 2001:db8::/32

function isPrivateIpv4Int(ipv4: number): boolean {
  for (const [network, prefix] of PRIVATE_IPV4_RANGES) {
    if (ipv4InCidr(ipv4, network, prefix)) {
      return true;
    }
  }
  return false;
}

/**
 * Determine whether an IPv4 or IPv6 address belongs to a private, loopback,
 * link-local, metadata, CGNAT, unspecified, ULA, tunnel, or mapped internal range.
 */
export function isPrivateIp(ip: string): boolean {
  const clean = normalizeIpString(ip);
  const v4 = parseIpv4(clean);
  if (v4 !== null) {
    return isPrivateIpv4Int(v4);
  }

  const v6 = parseIpv6(clean);
  if (v6 !== null) {
    // ::/128 (unspecified), ::1/128 (loopback), and deprecated ::/96 IPv4-compatible
    if (ipv6InCidr(v6, 0n, 96)) {
      return true;
    }
    // ::ffff:0:0/96 (IPv4-mapped IPv6)
    if (ipv6InCidr(v6, IPV6_V4MAPPED_PREFIX, 96)) {
      return true;
    }
    // ::ffff:0:0:0/96 (SIIT IPv4-translated)
    if (ipv6InCidr(v6, IPV6_SIIT_TRANSLATED_PREFIX, 96)) {
      return true;
    }
    // 64:ff9b:1::/48 (Local-use NAT64)
    if (ipv6InCidr(v6, IPV6_LOCAL_NAT64_PREFIX, 48)) {
      return true;
    }
    // 64:ff9b::/96 (Well-known NAT64 — check embedded IPv4)
    if (ipv6InCidr(v6, IPV6_NAT64_PREFIX, 96)) {
      const embeddedV4 = Number(v6 & 0xffffffffn);
      return isPrivateIpv4Int(embeddedV4);
    }
    // 2001::/32 (Teredo tunneling)
    if (ipv6InCidr(v6, IPV6_TEREDO_PREFIX, 32)) {
      return true;
    }
    // 2002::/16 (6to4 tunneling)
    if (ipv6InCidr(v6, IPV6_6TO4_PREFIX, 16)) {
      return true;
    }
    // fc00::/7 (Unique Local Address)
    if (ipv6InCidr(v6, IPV6_ULA_PREFIX, 7)) {
      return true;
    }
    // fe80::/10 (Link-local)
    if (ipv6InCidr(v6, IPV6_LINK_LOCAL_PREFIX, 10)) {
      return true;
    }
    // fec0::/10 (Deprecated site-local)
    if (ipv6InCidr(v6, IPV6_SITE_LOCAL_PREFIX, 10)) {
      return true;
    }
    // ff00::/8 (Multicast)
    if (ipv6InCidr(v6, IPV6_MULTICAST_PREFIX, 8)) {
      return true;
    }
    // 100::/64 (Discard-only)
    if (ipv6InCidr(v6, IPV6_DISCARD_PREFIX, 64)) {
      return true;
    }
    // 2001:db8::/32 (Documentation)
    if (ipv6InCidr(v6, IPV6_DOC_PREFIX, 32)) {
      return true;
    }
    return false;
  }

  return false;
}

export type DnsLookupFn = (
  hostname: string,
) => Promise<Array<{ address: string; family?: number }>>;

export interface AssertSafeUpstreamOptions {
  allowPrivateUpstream?: boolean;
  lookupFn?: DnsLookupFn;
}

export interface SafeUpstreamResult {
  url: URL;
  resolvedIps: string[];
}

const BLOCKED_INTERNAL_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
]);

function isBlockedHostname(hostname: string): boolean {
  const lower = hostname.toLowerCase().replace(/\.$/, '');
  if (BLOCKED_INTERNAL_HOSTNAMES.has(lower)) return true;
  if (lower.endsWith('.localhost') || lower.endsWith('.local') || lower.endsWith('.internal')) {
    return true;
  }
  return false;
}

/**
 * Post-DNS SSRF guard.
 * Validates protocol (`http:`/`https:`), forbids embedded credentials, resolves DNS,
 * and rejects loopback/RFC1918/link-local/metadata/CGNAT/ULA IPs unless explicitly
 * permitted via `allowPrivateUpstream: true`.
 */
export async function assertSafeUpstreamUrl(
  urlString: string,
  options: AssertSafeUpstreamOptions = {},
): Promise<SafeUpstreamResult> {
  let url: URL;
  try {
    url = new URL(urlString);
  } catch {
    throw new SsrfError('Invalid upstream URL', 'INVALID_UPSTREAM_URL');
  }

  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new SsrfError(
      `Unsupported upstream protocol "${url.protocol}": only http and https are allowed`,
      'UNSUPPORTED_PROTOCOL',
    );
  }

  if (url.username !== '' || url.password !== '') {
    throw new SsrfError(
      'Embedded credentials in upstream URL are forbidden',
      'EMBEDDED_URL_CREDENTIALS',
    );
  }

  const rawHost = normalizeIpString(url.hostname);
  if (!rawHost) {
    throw new SsrfError('Upstream URL is missing a hostname', 'INVALID_UPSTREAM_URL');
  }

  const allowPrivate = Boolean(options.allowPrivateUpstream);

  // Direct IP literal check
  if (net.isIP(rawHost) !== 0) {
    if (!allowPrivate && isPrivateIp(rawHost)) {
      throw new SsrfError(
        `Upstream IP "${rawHost}" is in a blocked private/internal range`,
        'SSRF_BLOCKED',
      );
    }
    return { url, resolvedIps: [rawHost] };
  }

  if (!allowPrivate && isBlockedHostname(rawHost)) {
    throw new SsrfError(
      `Upstream hostname "${rawHost}" resolves to a restricted internal domain`,
      'SSRF_BLOCKED',
    );
  }

  // Post-DNS resolution check
  const lookupFn: DnsLookupFn =
    options.lookupFn ??
    (async (host: string) => dns.lookup(host, { all: true, verbatim: true }));

  let records: Array<{ address: string; family?: number }>;
  try {
    records = await lookupFn(rawHost);
  } catch (err) {
    throw new SsrfError(
      `DNS lookup failed for "${rawHost}": ${err instanceof Error ? err.message : String(err)}`,
      'DNS_RESOLUTION_FAILED',
    );
  }

  if (!Array.isArray(records) || records.length === 0) {
    throw new SsrfError(
      `DNS lookup returned no addresses for "${rawHost}"`,
      'DNS_RESOLUTION_FAILED',
    );
  }

  const resolvedIps: string[] = [];
  for (const rec of records) {
    const addr = normalizeIpString(rec.address);
    if (net.isIP(addr) === 0) {
      throw new SsrfError(
        `DNS lookup returned invalid IP address "${rec.address}" for "${rawHost}"`,
        'SSRF_BLOCKED',
      );
    }
    if (!allowPrivate && isPrivateIp(addr)) {
      throw new SsrfError(
        `Upstream host "${rawHost}" resolved to blocked private/internal IP "${addr}"`,
        'SSRF_BLOCKED',
      );
    }
    resolvedIps.push(addr);
  }

  return { url, resolvedIps };
}
