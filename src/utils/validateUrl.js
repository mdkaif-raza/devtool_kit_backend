const dns = require('node:dns/promises');
const net = require('node:net');

const MAX_URL_LENGTH = 4096;

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata',
  'metadata.google.internal',
  'instance-data',
]);

const BLOCKED_HOSTNAME_SUFFIXES = [
  '.localhost',
  '.local',
  '.internal',
  '.localdomain',
];

/**
 * Custom error class for HTTP errors with a status code.
 */
class HttpError extends Error {
  constructor(statusCode, message) {
    super(message);
    this.statusCode = statusCode;
    this.name = 'HttpError';
  }
}

/**
 * Converts a dotted-quad IPv4 string into a 32-bit unsigned integer.
 * @param {string} ip
 * @returns {number}
 */
function ipv4ToInt(ip) {
  const parts = ip.split('.').map(Number);
  return (
    ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0
  );
}

/**
 * Checks if an IPv4 address falls within private, loopback, link-local,
 * cloud metadata, or other reserved ranges.
 * @param {string} ip
 * @returns {boolean}
 */
function isPrivateOrReservedIpv4(ip) {
  const num = ipv4ToInt(ip);

  const blockedRanges = [
    // 0.0.0.0/8 ("this" network)
    [0x00000000, 0x00ffffff],
    // 10.0.0.0/8 (private)
    [0x0a000000, 0x0affffff],
    // 100.64.0.0/10 (CGNAT / shared address space)
    [0x64400000, 0x647fffff],
    // 127.0.0.0/8 (loopback)
    [0x7f000000, 0x7fffffff],
    // 169.254.0.0/16 (link-local & cloud metadata 169.254.169.254)
    [0xa9fe0000, 0xa9feffff],
    // 172.16.0.0/12 (private)
    [0xac100000, 0xac1fffff],
    // 192.0.0.0/24 (IETF protocol assignments)
    [0xc0000000, 0xc00000ff],
    // 192.0.2.0/24 (TEST-NET-1)
    [0xc0000200, 0xc00002ff],
    // 192.88.99.0/24 (6to4 relay anycast)
    [0xc0586300, 0xc05863ff],
    // 192.168.0.0/16 (private)
    [0xc0a80000, 0xc0a8ffff],
    // 198.18.0.0/15 (benchmarking)
    [0xc6120000, 0xc613ffff],
    // 198.51.100.0/24 (TEST-NET-2)
    [0xc6336400, 0xc63364ff],
    // 203.0.113.0/24 (TEST-NET-3)
    [0xcb007100, 0xcb0071ff],
    // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved / broadcast)
    [0xe0000000, 0xffffffff],
  ];

  return blockedRanges.some(([start, end]) => num >= start && num <= end);
}

/**
 * Extracts an embedded IPv4 address from an IPv4-mapped IPv6 address if present.
 * Handles both "::ffff:127.0.0.1" and URL-normalized "::ffff:7f00:1".
 * @param {string} ip
 * @returns {string | null}
 */
function extractMappedIpv4(ip) {
  const lower = ip.toLowerCase();

  // Dotted-quad form: ::ffff:127.0.0.1
  if (lower.startsWith('::ffff:')) {
    const tail = lower.slice(7);
    if (net.isIPv4(tail)) {
      return tail;
    }

    // Hex form normalized by WHATWG URL: ::ffff:7f00:1
    const hexMatch = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(tail);
    if (hexMatch) {
      const high = parseInt(hexMatch[1], 16);
      const low = parseInt(hexMatch[2], 16);
      return [
        (high >> 8) & 0xff,
        high & 0xff,
        (low >> 8) & 0xff,
        low & 0xff,
      ].join('.');
    }
  }

  return null;
}

/**
 * Checks whether an IPv4 or IPv6 address is private, loopback, link-local,
 * or otherwise unsafe for outbound proxy requests.
 * @param {string} ip
 * @returns {boolean}
 */
function isPrivateOrReservedIp(ip) {
  const ipVersion = net.isIP(ip);

  if (ipVersion === 4) {
    return isPrivateOrReservedIpv4(ip);
  }

  if (ipVersion === 6) {
    const lower = ip.toLowerCase();

    // Check IPv4-mapped IPv6 addresses first
    const mappedIpv4 = extractMappedIpv4(lower);
    if (mappedIpv4) {
      return isPrivateOrReservedIpv4(mappedIpv4);
    }

    // Unspecified (::) or loopback (::1)
    if (lower === '::' || lower === '::1' || lower === '0:0:0:0:0:0:0:0' || lower === '0:0:0:0:0:0:0:1') {
      return true;
    }

    const segments = lower.split(':');
    const firstSegment = parseInt(segments[0] || '0', 16);
    const secondSegment = parseInt(segments[1] || '0', 16);

    // fc00::/7 — Unique local addresses (fc00..fdff)
    if ((firstSegment & 0xfe00) === 0xfc00) {
      return true;
    }

    // fe80::/10 — Link-local addresses (fe80..febf)
    if ((firstSegment & 0xffc0) === 0xfe80) {
      return true;
    }

    // fec0::/10 — Deprecated site-local addresses
    if ((firstSegment & 0xffc0) === 0xfec0) {
      return true;
    }

    // ff00::/8 — Multicast
    if ((firstSegment & 0xff00) === 0xff00) {
      return true;
    }

    // 2002::/16 — 6to4 tunneling (can embed private IPv4 addresses)
    if (firstSegment === 0x2002) {
      return true;
    }

    // 64:ff9b::/96 — NAT64 well-known prefix
    if (firstSegment === 0x0064 && secondSegment === 0xff9b) {
      return true;
    }

    // 2001:db8::/32 — Documentation
    if (lower.startsWith('2001:db8:') || lower.startsWith('2001:0db8:')) {
      return true;
    }

    // 100::/64 — Discard-only
    if (lower.startsWith('100::') || lower.startsWith('0100::')) {
      return true;
    }

    return false;
  }

  // Unknown IP format: fail closed
  return true;
}

function isLoopbackHostOrIp(value) {
  const normalized = value.replace(/\.$/, '').toLowerCase();
  return (
    normalized === 'localhost' ||
    normalized === '127.0.0.1' ||
    normalized === '::1' ||
    normalized === '0:0:0:0:0:0:0:1'
  );
}

/**
 * Checks if a hostname is a known local/internal/metadata domain.
 * @param {string} hostname
 * @returns {boolean}
 */
function isBlockedHostname(hostname) {
  const normalized = hostname.replace(/\.$/, '').toLowerCase();
  if (!normalized) {
    return true;
  }

  if (BLOCKED_HOSTNAMES.has(normalized)) {
    return true;
  }

  return BLOCKED_HOSTNAME_SUFFIXES.some((suffix) => normalized.endsWith(suffix));
}

/**
 * Parses and validates a target URL, appends query parameters, and checks
 * both literal IPs and DNS-resolved IPs against SSRF blocklists.
 *
 * @param {string} rawUrl
 * @param {Record<string, unknown>} [params]
 * @returns {Promise<URL>}
 */
async function validateAndResolveUrl(rawUrl, params) {
  if (typeof rawUrl !== 'string' || rawUrl.trim() === '') {
    throw new HttpError(400, 'A valid URL string is required.');
  }

  const trimmedUrl = rawUrl.trim();
  if (trimmedUrl.length > MAX_URL_LENGTH) {
    throw new HttpError(400, `URL exceeds maximum length of ${MAX_URL_LENGTH} characters.`);
  }

  let parsedUrl;
  try {
    parsedUrl = new URL(trimmedUrl);
  } catch {
    throw new HttpError(400, 'Invalid URL format.');
  }

  if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
    throw new HttpError(400, 'Only HTTP and HTTPS URLs are supported.');
  }

  if (parsedUrl.username || parsedUrl.password) {
    throw new HttpError(400, 'URLs containing embedded credentials are not allowed.');
  }

  // Append query parameters if provided
  if (params !== undefined && params !== null) {
    if (typeof params !== 'object' || Array.isArray(params)) {
      throw new HttpError(400, 'Query params must be a JSON object.');
    }

    for (const [key, value] of Object.entries(params)) {
      if (key.trim() === '' || value === undefined || value === null) {
        continue;
      }

      if (Array.isArray(value)) {
        for (const item of value) {
          if (item !== undefined && item !== null) {
            parsedUrl.searchParams.append(key, String(item));
          }
        }
      } else if (typeof value === 'object') {
        throw new HttpError(400, `Query parameter "${key}" must be a primitive value or array.`);
      } else {
        parsedUrl.searchParams.append(key, String(value));
      }
    }
  }

  // Strip brackets from IPv6 literals (e.g. "[::1]" -> "::1")
  const hostname = parsedUrl.hostname.replace(/^\[|\]$/g, '');
  const allowLocalhost =
    process.env.ALLOW_LOCALHOST_PROXY === 'true' && process.env.NODE_ENV !== 'production';

  if (allowLocalhost && isLoopbackHostOrIp(hostname)) {
    return parsedUrl;
  }

  if (isBlockedHostname(hostname)) {
    throw new HttpError(403, 'Access to localhost or internal hostnames is blocked.');
  }

  // If hostname is already an IP literal, validate it directly
  if (net.isIP(hostname) !== 0) {
    if (isPrivateOrReservedIp(hostname)) {
      throw new HttpError(403, 'Access to private, loopback, or reserved IP addresses is blocked.');
    }
    return parsedUrl;
  }

  // Resolve DNS and validate every returned IP address
  let records;
  try {
    records = await dns.lookup(hostname, { all: true, verbatim: true });
  } catch {
    throw new HttpError(502, `Could not resolve hostname "${hostname}".`);
  }

  if (!records || records.length === 0) {
    throw new HttpError(502, `No DNS records found for "${hostname}".`);
  }

  for (const record of records) {
    if (isPrivateOrReservedIp(record.address)) {
      throw new HttpError(403, 'Target hostname resolves to a blocked private or internal IP address.');
    }
  }

  return parsedUrl;
}

module.exports = {
  HttpError,
  validateAndResolveUrl,
  isPrivateOrReservedIp,
};
