/**
 * Zero-dependency outbound SSRF, DNS-rebinding, and unsafe redirect guard
 * for KiteAI Passport agents communicating with external x402 services.
 */

import { lookup as dnsLookup } from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import { isIP } from 'node:net';
import { stripDangerousUnicode } from './response-sanitizer.mjs';

export const MAX_OUTBOUND_URL_LENGTH = 4096;

export const SENSITIVE_REDIRECT_HEADERS = Object.freeze([
  'authorization',
  'cookie',
  'payment-signature',
  'proxy-authorization',
  'x-payment',
]);

export const DEFAULT_OUTBOUND_POLICY = Object.freeze({
  allowHttp: false,
  allowPrivateNetworks: false,
  allowFragments: false,
  disallowIpLiterals: false,
  allowSingleLabelHosts: false,
  allowedPorts: Object.freeze([443]),
  allowedOrigins: Object.freeze([]),
  allowedHosts: Object.freeze([]),
  blockedHosts: Object.freeze([]),
  followRedirects: false,
  maxRedirects: 3,
  allowCrossOriginRedirects: false,
  maxUrlLength: MAX_OUTBOUND_URL_LENGTH,
  timeoutMs: 8000,
  maxResponseBytes: 256 * 1024,
});

const REDIRECT_STATUS_CODES = new Set([301, 302, 303, 307, 308]);
const DEFAULT_ALLOWED_METHODS = new Set(['GET', 'HEAD', 'POST']);
const SENSITIVE_HEADER_SET = new Set(SENSITIVE_REDIRECT_HEADERS);
const ASCII_CONTROL_OR_SPACE_RE = /[\u0000-\u0020\u007f]/;
const HEADER_CONTROL_RE = /[\r\n\u0000]/;
const SCHEME_PREFIX_RE = /^[A-Za-z][A-Za-z0-9+.-]*:\/\//;
const LOCAL_SUFFIXES = Object.freeze([
  '.localhost',
  '.local',
  '.internal',
  '.home.arpa',
  '.localdomain',
  '.arpa',
]);
const LOCAL_EXACT_HOSTS = new Set(['localhost', 'instance-data']);
const HOST_PATTERN_RE = /^(?:\*\.)?[a-z0-9.-]+$/;

function isPlainObject(value) {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function makeViolation(code, field, message) {
  return { code, field, message };
}

function invalidIpClassification() {
  return {
    valid: false,
    family: 0,
    normalized: '',
    isPublic: false,
    category: 'INVALID_IP',
    embeddedIpv4: null,
  };
}

function ipv4ToBigInt(address) {
  const parts = address.split('.');
  if (parts.length !== 4) return null;
  let value = 0n;
  for (const part of parts) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return null;
    const octet = Number(part);
    if (octet < 0 || octet > 255) return null;
    value = (value << 8n) | BigInt(octet);
  }
  return value;
}

function bigIntToIpv4(value) {
  const v = value & 0xffffffffn;
  const a = Number((v >> 24n) & 0xffn);
  const b = Number((v >> 16n) & 0xffn);
  const c = Number((v >> 8n) & 0xffn);
  const d = Number(v & 0xffn);
  return `${a}.${b}.${c}.${d}`;
}

function parseIpv6ToBigInt(address) {
  const lower = address.toLowerCase();
  const doubleColonParts = lower.split('::');
  if (doubleColonParts.length > 2) return null;

  const parseGroups = (segment) => {
    if (!segment) return [];
    const tokens = segment.split(':');
    const groups = [];
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i];
      if (token.includes('.')) {
        if (i !== tokens.length - 1) return null;
        const v4 = ipv4ToBigInt(token);
        if (v4 === null) return null;
        groups.push(Number((v4 >> 16n) & 0xffffn));
        groups.push(Number(v4 & 0xffffn));
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(token)) return null;
        groups.push(Number.parseInt(token, 16));
      }
    }
    return groups;
  };

  let groups;
  if (doubleColonParts.length === 2) {
    const left = parseGroups(doubleColonParts[0]);
    const right = parseGroups(doubleColonParts[1]);
    if (left === null || right === null) return null;
    const missing = 8 - left.length - right.length;
    if (missing < 1) return null;
    groups = [...left, ...new Array(missing).fill(0), ...right];
  } else {
    groups = parseGroups(lower);
    if (groups === null || groups.length !== 8) return null;
  }

  let value = 0n;
  for (const group of groups) {
    value = (value << 16n) | BigInt(group);
  }
  return value;
}

function matchesCidr(value, prefix, prefixBits, totalBits) {
  const shift = BigInt(totalBits - prefixBits);
  return (value >> shift) === (prefix >> shift);
}

const IPV4_SPECIAL_RANGES = Object.freeze([
  ['0.0.0.0', 8, 'THIS_NETWORK_IPV4'],
  ['10.0.0.0', 8, 'PRIVATE_RFC1918'],
  ['100.64.0.0', 10, 'CGNAT_SHARED'],
  ['127.0.0.0', 8, 'LOOPBACK_IPV4'],
  ['169.254.0.0', 16, 'LINK_LOCAL_METADATA'],
  ['172.16.0.0', 12, 'PRIVATE_RFC1918'],
  ['192.0.0.0', 24, 'IETF_PROTOCOL_IPV4'],
  ['192.0.2.0', 24, 'DOCUMENTATION_IPV4'],
  ['192.88.99.0', 24, 'RELAY_6TO4_ANYCAST'],
  ['192.168.0.0', 16, 'PRIVATE_RFC1918'],
  ['198.18.0.0', 15, 'BENCHMARKING_IPV4'],
  ['198.51.100.0', 24, 'DOCUMENTATION_IPV4'],
  ['203.0.113.0', 24, 'DOCUMENTATION_IPV4'],
  ['224.0.0.0', 4, 'MULTICAST_IPV4'],
  ['240.0.0.0', 4, 'RESERVED_IPV4'],
].map(([prefix, bits, category]) => Object.freeze({
  prefix: ipv4ToBigInt(prefix),
  bits,
  category,
})));

const IPV6_GLOBAL_UNICAST_PREFIX = parseIpv6ToBigInt('2000::');
const IPV6_MAPPED_PREFIX = parseIpv6ToBigInt('::ffff:0:0');
const IPV6_SIIT_PREFIX = parseIpv6ToBigInt('::ffff:0:0:0');
const IPV6_NAT64_WELL_KNOWN_PREFIX = parseIpv6ToBigInt('64:ff9b::');
const IPV6_NAT64_LOCAL_PREFIX = parseIpv6ToBigInt('64:ff9b:1::');
const IPV6_DISCARD_PREFIX = parseIpv6ToBigInt('100::');
const IPV6_ULA_PREFIX = parseIpv6ToBigInt('fc00::');
const IPV6_LINK_LOCAL_PREFIX = parseIpv6ToBigInt('fe80::');
const IPV6_SITE_LOCAL_PREFIX = parseIpv6ToBigInt('fec0::');
const IPV6_MULTICAST_PREFIX = parseIpv6ToBigInt('ff00::');
const IPV6_6TO4_PREFIX = parseIpv6ToBigInt('2002::');
const IPV6_TEREDO_PREFIX = parseIpv6ToBigInt('2001::');
const IPV6_DOC_2001_PREFIX = parseIpv6ToBigInt('2001:db8::');
const IPV6_DOC_3FFF_PREFIX = parseIpv6ToBigInt('3fff::');

/**
 * Classify an IPv4 or IPv6 literal strictly by exact BigInt CIDR bitmasking,
 * flagging private, loopback, link-local/metadata, documentation, multicast,
 * reserved, NAT64, SIIT, IPv4-mapped, IPv4-compatible, 6to4, and Teredo ranges.
 */
export function classifyIpAddress(rawAddress) {
  if (typeof rawAddress !== 'string' || rawAddress.length === 0) {
    return invalidIpClassification();
  }
  if (rawAddress !== rawAddress.trim() || rawAddress.includes('%')) {
    return invalidIpClassification();
  }

  const family = isIP(rawAddress);
  if (family === 4) {
    const val32 = ipv4ToBigInt(rawAddress);
    if (val32 === null) return invalidIpClassification();
    const normalized = bigIntToIpv4(val32);
    for (const range of IPV4_SPECIAL_RANGES) {
      if (matchesCidr(val32, range.prefix, range.bits, 32)) {
        return {
          valid: true,
          family: 4,
          normalized,
          isPublic: false,
          category: range.category,
          embeddedIpv4: null,
        };
      }
    }
    return {
      valid: true,
      family: 4,
      normalized,
      isPublic: true,
      category: 'PUBLIC_UNICAST',
      embeddedIpv4: null,
    };
  }

  if (family === 6) {
    const val128 = parseIpv6ToBigInt(rawAddress);
    if (val128 === null) return invalidIpClassification();
    const normalized = rawAddress.toLowerCase();

    if (val128 === 0n) {
      return {
        valid: true,
        family: 6,
        normalized,
        isPublic: false,
        category: 'UNSPECIFIED_IPV6',
        embeddedIpv4: null,
      };
    }
    if (val128 === 1n) {
      return {
        valid: true,
        family: 6,
        normalized,
        isPublic: false,
        category: 'LOOPBACK_IPV6',
        embeddedIpv4: null,
      };
    }
    if (matchesCidr(val128, IPV6_MAPPED_PREFIX, 96, 128)) {
      return {
        valid: true,
        family: 6,
        normalized,
        isPublic: false,
        category: 'IPV4_MAPPED_IPV6',
        embeddedIpv4: bigIntToIpv4(val128 & 0xffffffffn),
      };
    }
    if (matchesCidr(val128, IPV6_SIIT_PREFIX, 96, 128)) {
      return {
        valid: true,
        family: 6,
        normalized,
        isPublic: false,
        category: 'SIIT_TRANSLATED_IPV6',
        embeddedIpv4: bigIntToIpv4(val128 & 0xffffffffn),
      };
    }
    if (matchesCidr(val128, IPV6_NAT64_WELL_KNOWN_PREFIX, 96, 128)) {
      return {
        valid: true,
        family: 6,
        normalized,
        isPublic: false,
        category: 'NAT64_TRANSLATION',
        embeddedIpv4: bigIntToIpv4(val128 & 0xffffffffn),
      };
    }
    if (matchesCidr(val128, IPV6_NAT64_LOCAL_PREFIX, 48, 128)) {
      return {
        valid: true,
        family: 6,
        normalized,
        isPublic: false,
        category: 'NAT64_TRANSLATION',
        embeddedIpv4: null,
      };
    }
    if (matchesCidr(val128, 0n, 96, 128)) {
      return {
        valid: true,
        family: 6,
        normalized,
        isPublic: false,
        category: 'IPV4_COMPATIBLE_IPV6',
        embeddedIpv4: bigIntToIpv4(val128 & 0xffffffffn),
      };
    }
    if (matchesCidr(val128, IPV6_DISCARD_PREFIX, 64, 128)) {
      return {
        valid: true,
        family: 6,
        normalized,
        isPublic: false,
        category: 'DISCARD_ONLY_IPV6',
        embeddedIpv4: null,
      };
    }
    if (matchesCidr(val128, IPV6_ULA_PREFIX, 7, 128)) {
      return {
        valid: true,
        family: 6,
        normalized,
        isPublic: false,
        category: 'UNIQUE_LOCAL_IPV6',
        embeddedIpv4: null,
      };
    }
    if (matchesCidr(val128, IPV6_LINK_LOCAL_PREFIX, 10, 128)) {
      return {
        valid: true,
        family: 6,
        normalized,
        isPublic: false,
        category: 'LINK_LOCAL_IPV6',
        embeddedIpv4: null,
      };
    }
    if (matchesCidr(val128, IPV6_SITE_LOCAL_PREFIX, 10, 128)) {
      return {
        valid: true,
        family: 6,
        normalized,
        isPublic: false,
        category: 'SITE_LOCAL_IPV6',
        embeddedIpv4: null,
      };
    }
    if (matchesCidr(val128, IPV6_MULTICAST_PREFIX, 8, 128)) {
      return {
        valid: true,
        family: 6,
        normalized,
        isPublic: false,
        category: 'MULTICAST_IPV6',
        embeddedIpv4: null,
      };
    }
    if (matchesCidr(val128, IPV6_6TO4_PREFIX, 16, 128)) {
      return {
        valid: true,
        family: 6,
        normalized,
        isPublic: false,
        category: 'IPV6_6TO4_TUNNEL',
        embeddedIpv4: bigIntToIpv4((val128 >> 80n) & 0xffffffffn),
      };
    }
    if (matchesCidr(val128, IPV6_TEREDO_PREFIX, 32, 128)) {
      return {
        valid: true,
        family: 6,
        normalized,
        isPublic: false,
        category: 'TEREDO_TUNNEL',
        embeddedIpv4: bigIntToIpv4((~val128) & 0xffffffffn),
      };
    }
    if (matchesCidr(val128, IPV6_DOC_2001_PREFIX, 32, 128) || matchesCidr(val128, IPV6_DOC_3FFF_PREFIX, 20, 128)) {
      return {
        valid: true,
        family: 6,
        normalized,
        isPublic: false,
        category: 'DOCUMENTATION_IPV6',
        embeddedIpv4: null,
      };
    }
    if (matchesCidr(val128, IPV6_TEREDO_PREFIX, 23, 128)) {
      return {
        valid: true,
        family: 6,
        normalized,
        isPublic: false,
        category: 'IETF_PROTOCOL_IPV6',
        embeddedIpv4: null,
      };
    }
    if (!matchesCidr(val128, IPV6_GLOBAL_UNICAST_PREFIX, 3, 128)) {
      return {
        valid: true,
        family: 6,
        normalized,
        isPublic: false,
        category: 'RESERVED_IPV6',
        embeddedIpv4: null,
      };
    }

    return {
      valid: true,
      family: 6,
      normalized,
      isPublic: true,
      category: 'PUBLIC_UNICAST',
      embeddedIpv4: null,
    };
  }

  return invalidIpClassification();
}

/**
 * Convenience predicate returning true only for globally routable public IPs.
 */
export function isPublicIpAddress(rawAddress) {
  return classifyIpAddress(rawAddress).isPublic;
}

function normalizeHostPatternList(list, fieldName) {
  if (!Array.isArray(list)) {
    throw new TypeError(`Policy "${fieldName}" must be an array of strings`);
  }
  const normalized = [];
  for (const item of list) {
    if (typeof item !== 'string') {
      throw new TypeError(`Policy "${fieldName}" entries must be strings`);
    }
    const clean = item.trim().toLowerCase();
    if (!clean) {
      throw new RangeError(`Policy "${fieldName}" entries cannot be empty`);
    }
    const bare = clean.startsWith('[') && clean.endsWith(']') ? clean.slice(1, -1) : clean;
    if (bare.startsWith('*.')) {
      const suffix = bare.slice(2);
      if (!suffix || suffix.includes('*') || !HOST_PATTERN_RE.test(suffix) || suffix.startsWith('.') || suffix.endsWith('.')) {
        throw new RangeError(`Invalid wildcard host pattern "${item}" in policy "${fieldName}"`);
      }
    } else if (!isIP(bare) && (!HOST_PATTERN_RE.test(bare) || bare.includes('*'))) {
      throw new RangeError(`Invalid host entry "${item}" in policy "${fieldName}"`);
    }
    normalized.push(bare);
  }
  return normalized;
}

function normalizeOriginList(list) {
  if (!Array.isArray(list)) {
    throw new TypeError('Policy "allowedOrigins" must be an array of origin strings');
  }
  const normalized = [];
  for (const item of list) {
    if (typeof item !== 'string' || !item.trim()) {
      throw new RangeError('Policy "allowedOrigins" entries must be non-empty origin strings');
    }
    let parsed;
    try {
      parsed = new URL(item.trim());
    } catch {
      throw new RangeError(`Invalid origin "${item}" in policy "allowedOrigins"`);
    }
    if ((parsed.protocol !== 'https:' && parsed.protocol !== 'http:') || parsed.origin === 'null') {
      throw new RangeError(`Origin "${item}" must use http or https`);
    }
    normalized.push(parsed.origin);
  }
  return normalized;
}

function normalizePolicy(policyInput = {}) {
  if (!isPlainObject(policyInput)) {
    throw new TypeError('Outbound policy must be a plain object');
  }
  const merged = { ...DEFAULT_OUTBOUND_POLICY, ...policyInput };

  for (const key of [
    'allowHttp',
    'allowPrivateNetworks',
    'allowFragments',
    'disallowIpLiterals',
    'allowSingleLabelHosts',
    'followRedirects',
    'allowCrossOriginRedirects',
  ]) {
    if (typeof merged[key] !== 'boolean') {
      throw new TypeError(`Policy "${key}" must be a boolean`);
    }
  }

  if (!Array.isArray(merged.allowedPorts) || merged.allowedPorts.length === 0) {
    throw new TypeError('Policy "allowedPorts" must be a non-empty array of valid port integers');
  }
  const allowedPorts = merged.allowedPorts.map((port) => {
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new RangeError(`Invalid port "${port}" in policy "allowedPorts"`);
    }
    return port;
  });

  if (!Number.isSafeInteger(merged.maxRedirects) || merged.maxRedirects < 0) {
    throw new RangeError('Policy "maxRedirects" must be a non-negative safe integer');
  }
  if (!Number.isSafeInteger(merged.maxUrlLength) || merged.maxUrlLength < 1) {
    throw new RangeError('Policy "maxUrlLength" must be a positive safe integer');
  }
  if (!Number.isSafeInteger(merged.timeoutMs) || merged.timeoutMs < 1) {
    throw new RangeError('Policy "timeoutMs" must be a positive safe integer');
  }
  if (!Number.isSafeInteger(merged.maxResponseBytes) || merged.maxResponseBytes < 1) {
    throw new RangeError('Policy "maxResponseBytes" must be a positive safe integer');
  }

  return {
    allowHttp: merged.allowHttp,
    allowPrivateNetworks: merged.allowPrivateNetworks,
    allowFragments: merged.allowFragments,
    disallowIpLiterals: merged.disallowIpLiterals,
    allowSingleLabelHosts: merged.allowSingleLabelHosts,
    allowedPorts,
    allowedOrigins: normalizeOriginList(merged.allowedOrigins),
    allowedHosts: normalizeHostPatternList(merged.allowedHosts, 'allowedHosts'),
    blockedHosts: normalizeHostPatternList(merged.blockedHosts, 'blockedHosts'),
    followRedirects: merged.followRedirects,
    maxRedirects: merged.maxRedirects,
    allowCrossOriginRedirects: merged.allowCrossOriginRedirects,
    maxUrlLength: merged.maxUrlLength,
    timeoutMs: merged.timeoutMs,
    maxResponseBytes: merged.maxResponseBytes,
  };
}

function stripIpv6Brackets(hostname) {
  return hostname.startsWith('[') && hostname.endsWith(']')
    ? hostname.slice(1, -1)
    : hostname;
}

function hostMatchesPattern(bareHost, pattern) {
  if (pattern.startsWith('*.')) {
    const suffix = pattern.slice(1);
    return bareHost.endsWith(suffix) && bareHost.length > suffix.length;
  }
  return bareHost === pattern;
}

function extractRawAuthority(rawUrl) {
  const match = rawUrl.match(SCHEME_PREFIX_RE);
  if (!match) return null;
  const rest = rawUrl.slice(match[0].length);
  const stopIdx = rest.search(/[/?#\\]/);
  return stopIdx === -1 ? rest : rest.slice(0, stopIdx);
}

function hasUnsafeUrlChars(value) {
  if (ASCII_CONTROL_OR_SPACE_RE.test(value)) {
    return true;
  }
  const uni = stripDangerousUnicode(value);
  return (
    uni.bidiCharsRemoved > 0 ||
    uni.invisibleCharsRemoved > 0 ||
    uni.unicodeTagCharsRemoved > 0 ||
    uni.controlCharsRemoved > 0
  );
}

function isLocalOrInternalHostname(bareHost, allowSingleLabelHosts) {
  if (LOCAL_EXACT_HOSTS.has(bareHost)) return true;
  for (const suffix of LOCAL_SUFFIXES) {
    if (bareHost.endsWith(suffix)) return true;
  }
  if (!allowSingleLabelHosts && !bareHost.includes('.')) {
    return true;
  }
  return false;
}

function emptyUrlVerdict(violations) {
  return {
    allowed: false,
    normalizedUrl: null,
    origin: null,
    protocol: null,
    hostname: null,
    port: null,
    isIpLiteral: false,
    ipClassification: null,
    violations,
  };
}

/**
 * Inspect an outbound URL string statically against SSRF, scheme downgrade,
 * credential smuggling, authority confusion, port, and host/origin policies.
 */
export function inspectOutboundUrl(rawUrl, policyInput = {}) {
  const policy = normalizePolicy(policyInput);
  const violations = [];

  if (typeof rawUrl !== 'string' || rawUrl.length === 0) {
    violations.push(makeViolation('MALFORMED_URL', 'url', 'Outbound URL must be a non-empty string'));
    return emptyUrlVerdict(violations);
  }
  if (rawUrl.length > policy.maxUrlLength) {
    violations.push(
      makeViolation('URL_TOO_LONG', 'url', `URL length (${rawUrl.length}) exceeds maxUrlLength (${policy.maxUrlLength})`)
    );
    return emptyUrlVerdict(violations);
  }
  if (hasUnsafeUrlChars(rawUrl)) {
    violations.push(
      makeViolation('UNSAFE_URL_CHARACTERS', 'url', 'URL contains whitespace, control, invisible, or bidi characters')
    );
  }

  const queryOrHashIdx = rawUrl.search(/[?#]/);
  const beforeQueryOrHash = queryOrHashIdx === -1 ? rawUrl : rawUrl.slice(0, queryOrHashIdx);
  if (beforeQueryOrHash.includes('\\')) {
    violations.push(
      makeViolation('AMBIGUOUS_URL_AUTHORITY', 'url', 'URL contains backslashes before query or fragment')
    );
  }

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    violations.push(makeViolation('MALFORMED_URL', 'url', 'Unable to parse outbound URL'));
    return emptyUrlVerdict(violations);
  }

  if (parsed.protocol === 'http:') {
    if (!policy.allowHttp) {
      violations.push(
        makeViolation('INSECURE_HTTP_SCHEME', 'protocol', 'Plaintext HTTP is forbidden; HTTPS is required')
      );
    }
  } else if (parsed.protocol !== 'https:') {
    violations.push(
      makeViolation('UNSUPPORTED_URL_SCHEME', 'protocol', `URL scheme "${parsed.protocol}" is not permitted`)
    );
  }

  const rawAuthority = extractRawAuthority(rawUrl);
  if (parsed.username !== '' || parsed.password !== '' || (rawAuthority !== null && rawAuthority.includes('@'))) {
    violations.push(
      makeViolation('URL_CREDENTIALS_FORBIDDEN', 'authority', 'Embedded URL credentials or "@" authority markers are forbidden')
    );
  }

  if (!policy.allowFragments && (parsed.hash !== '' || rawUrl.includes('#'))) {
    violations.push(
      makeViolation('URL_FRAGMENT_FORBIDDEN', 'hash', 'URL fragments are forbidden on outbound requests')
    );
  }

  const effectivePort = parsed.port
    ? Number.parseInt(parsed.port, 10)
    : (parsed.protocol === 'https:' ? 443 : 80);
  if (!Number.isInteger(effectivePort) || !policy.allowedPorts.includes(effectivePort)) {
    violations.push(
      makeViolation('DISALLOWED_PORT', 'port', `Port ${effectivePort} is not in allowedPorts [${policy.allowedPorts.join(', ')}]`)
    );
  }

  const hostname = parsed.hostname.toLowerCase();
  const bareHost = stripIpv6Brackets(hostname);
  if (!bareHost || bareHost.endsWith('.')) {
    violations.push(
      makeViolation('INVALID_HOSTNAME', 'hostname', 'Hostname is empty or ends with a trailing dot')
    );
  }

  const ipFamily = bareHost ? isIP(bareHost) : 0;
  const isIpLiteral = ipFamily === 4 || ipFamily === 6;
  let ipClassification = null;

  if (bareHost && !bareHost.endsWith('.')) {
    if (isIpLiteral) {
      if (policy.disallowIpLiterals) {
        violations.push(
          makeViolation('IP_LITERAL_FORBIDDEN', 'hostname', 'Direct IP literal targets are disallowed by policy')
        );
      }
      ipClassification = classifyIpAddress(bareHost);
      if (!ipClassification.isPublic && !policy.allowPrivateNetworks) {
        violations.push(
          makeViolation(
            'NON_PUBLIC_IP_LITERAL',
            'hostname',
            `IP literal "${bareHost}" belongs to non-public range ${ipClassification.category}`
          )
        );
      }
    } else if (!policy.allowPrivateNetworks && isLocalOrInternalHostname(bareHost, policy.allowSingleLabelHosts)) {
      violations.push(
        makeViolation(
          'LOCAL_OR_INTERNAL_HOSTNAME',
          'hostname',
          `Hostname "${bareHost}" resolves to a local, internal, or single-label scope`
        )
      );
    }

    if (policy.blockedHosts.some((pattern) => hostMatchesPattern(bareHost, pattern))) {
      violations.push(
        makeViolation('HOST_BLOCKED', 'hostname', `Hostname "${bareHost}" is explicitly blocked by policy`)
      );
    }
    if (policy.allowedHosts.length > 0 && !policy.allowedHosts.some((pattern) => hostMatchesPattern(bareHost, pattern))) {
      violations.push(
        makeViolation('HOST_NOT_ALLOWED', 'hostname', `Hostname "${bareHost}" is not in allowedHosts`)
      );
    }
  }

  const origin = parsed.origin === 'null' ? null : parsed.origin;
  if (policy.allowedOrigins.length > 0 && (origin === null || !policy.allowedOrigins.includes(origin))) {
    violations.push(
      makeViolation('ORIGIN_NOT_ALLOWED', 'origin', `Origin "${origin ?? 'null'}" is not in allowedOrigins`)
    );
  }

  return {
    allowed: violations.length === 0,
    normalizedUrl: parsed.href,
    origin,
    protocol: parsed.protocol,
    hostname,
    port: effectivePort,
    isIpLiteral,
    ipClassification,
    violations,
  };
}

/**
 * Validate a redirect response hop against redirect count limits, HTTPS
 * downgrade, cross-origin credential-leakage rules, and full target SSRF checks.
 */
export function validateOutboundRedirect(
  currentUrl,
  statusCode,
  locationHeader,
  policyInput = {},
  hopCount = 0
) {
  const policy = normalizePolicy(policyInput);
  const violations = [];
  let stripSensitiveHeaders = false;
  let headersToStrip = [];
  let targetUrl = null;
  let sameOrigin = false;

  if (!Number.isInteger(statusCode) || !REDIRECT_STATUS_CODES.has(statusCode)) {
    violations.push(
      makeViolation('INVALID_REDIRECT_STATUS', 'statusCode', `HTTP status ${String(statusCode)} is not a redirect status`)
    );
  }
  if (!Number.isSafeInteger(hopCount) || hopCount < 0) {
    violations.push(
      makeViolation('INVALID_REDIRECT_HOP', 'hopCount', 'Redirect hopCount must be a non-negative safe integer')
    );
  }
  if (!policy.followRedirects) {
    violations.push(
      makeViolation('REDIRECTS_DISABLED', 'redirect', 'Following HTTP redirects is disabled by policy')
    );
  } else if (Number.isSafeInteger(hopCount) && hopCount >= policy.maxRedirects) {
    violations.push(
      makeViolation('TOO_MANY_REDIRECTS', 'hopCount', `Redirect hop ${hopCount + 1} exceeds maxRedirects (${policy.maxRedirects})`)
    );
  }

  let currentParsed;
  try {
    currentParsed = new URL(currentUrl);
  } catch {
    violations.push(
      makeViolation('MALFORMED_URL', 'currentUrl', 'Current URL is invalid and cannot resolve redirect target')
    );
    return {
      allowed: false,
      statusCode,
      hopCount,
      targetUrl: null,
      sameOrigin: false,
      stripSensitiveHeaders: false,
      headersToStrip: [],
      violations,
    };
  }

  if (
    typeof locationHeader !== 'string' ||
    locationHeader.length === 0 ||
    hasUnsafeUrlChars(locationHeader) ||
    locationHeader.includes('\\')
  ) {
    violations.push(
      makeViolation('INVALID_REDIRECT_LOCATION', 'location', 'Redirect Location header is missing or contains unsafe characters')
    );
    return {
      allowed: false,
      statusCode,
      hopCount,
      targetUrl: null,
      sameOrigin: false,
      stripSensitiveHeaders: false,
      headersToStrip: [],
      violations,
    };
  }

  let nextParsed;
  try {
    nextParsed = new URL(locationHeader, currentParsed);
  } catch {
    violations.push(
      makeViolation('INVALID_REDIRECT_LOCATION', 'location', 'Redirect Location header cannot be resolved to a valid URL')
    );
    return {
      allowed: false,
      statusCode,
      hopCount,
      targetUrl: null,
      sameOrigin: false,
      stripSensitiveHeaders: false,
      headersToStrip: [],
      violations,
    };
  }

  targetUrl = nextParsed.href;
  sameOrigin = nextParsed.origin === currentParsed.origin;

  if (currentParsed.protocol === 'https:' && nextParsed.protocol === 'http:') {
    violations.push(
      makeViolation('REDIRECT_HTTPS_DOWNGRADE', 'protocol', 'Redirect downgrades HTTPS target to plaintext HTTP')
    );
  }

  if (!sameOrigin) {
    stripSensitiveHeaders = true;
    headersToStrip = [...SENSITIVE_REDIRECT_HEADERS];
    if (!policy.allowCrossOriginRedirects) {
      violations.push(
        makeViolation(
          'REDIRECT_CROSS_ORIGIN_FORBIDDEN',
          'origin',
          `Cross-origin redirect from "${currentParsed.origin}" to "${nextParsed.origin}" is forbidden by policy`
        )
      );
    }
  }

  const targetVerdict = inspectOutboundUrl(targetUrl, policyInput);
  for (const v of targetVerdict.violations) {
    violations.push(v);
  }

  return {
    allowed: violations.length === 0,
    statusCode,
    hopCount,
    targetUrl,
    sameOrigin,
    stripSensitiveHeaders,
    headersToStrip,
    violations,
  };
}

function createPinnedLookup(expectedHost, pinnedAddresses) {
  const expectedLower = expectedHost.toLowerCase();
  const frozen = Object.freeze(pinnedAddresses.map((entry) => Object.freeze({
    address: entry.address,
    family: entry.family,
  })));

  return function pinnedLookup(requestedHost, optionsOrCallback, maybeCallback) {
    const callback = typeof optionsOrCallback === 'function' ? optionsOrCallback : maybeCallback;
    const options = typeof optionsOrCallback === 'number'
      ? { family: optionsOrCallback }
      : (optionsOrCallback && typeof optionsOrCallback === 'object' ? optionsOrCallback : {});

    const cleanRequested = typeof requestedHost === 'string'
      ? stripIpv6Brackets(requestedHost.toLowerCase())
      : '';
    if (cleanRequested !== expectedLower) {
      const err = new Error(`Pinned lookup hostname mismatch: expected "${expectedLower}", got "${cleanRequested}"`);
      err.code = 'ENOTFOUND';
      callback(err);
      return;
    }

    const familyFilter = options.family === 4 || options.family === 6 ? options.family : 0;
    const matches = familyFilter === 0
      ? frozen
      : frozen.filter((entry) => entry.family === familyFilter);
    if (matches.length === 0) {
      const err = new Error(`No pinned IPv${familyFilter} address available for "${expectedLower}"`);
      err.code = 'ENOTFOUND';
      callback(err);
      return;
    }

    if (options.all) {
      callback(null, matches.map((entry) => ({ address: entry.address, family: entry.family })));
    } else {
      callback(null, matches[0].address, matches[0].family);
    }
  };
}

/**
 * Inspect an outbound URL, resolve DNS exactly once for domain hosts, reject
 * if any returned record is non-public (unless allowPrivateNetworks is set),
 * and return a pinned socket lookup function to defeat TOCTOU DNS rebinding.
 */
export async function resolveAndValidateOutboundTarget(rawUrl, options = {}) {
  const policy = normalizePolicy(options);
  const verdict = inspectOutboundUrl(rawUrl, options);
  if (!verdict.allowed) {
    return {
      ...verdict,
      resolvedAddresses: [],
      pinnedLookup: null,
    };
  }

  const bareHost = stripIpv6Brackets(verdict.hostname);
  if (verdict.isIpLiteral) {
    const resolvedAddresses = [{ address: bareHost, family: verdict.ipClassification.family }];
    return {
      ...verdict,
      resolvedAddresses,
      pinnedLookup: createPinnedLookup(bareHost, resolvedAddresses),
    };
  }

  const lookupImpl = options.lookupImpl ?? dnsLookup;
  if (typeof lookupImpl !== 'function') {
    throw new TypeError('options.lookupImpl must be a function');
  }

  let rawRecords;
  try {
    rawRecords = await lookupImpl(bareHost, { all: true, verbatim: true });
  } catch (err) {
    return {
      ...verdict,
      allowed: false,
      violations: [
        makeViolation('DNS_RESOLUTION_FAILED', 'dns', `DNS resolution failed for "${bareHost}": ${err.message}`),
      ],
      resolvedAddresses: [],
      pinnedLookup: null,
    };
  }

  if (!Array.isArray(rawRecords) || rawRecords.length === 0) {
    return {
      ...verdict,
      allowed: false,
      violations: [
        makeViolation('DNS_RESOLUTION_FAILED', 'dns', `DNS resolution returned no addresses for "${bareHost}"`),
      ],
      resolvedAddresses: [],
      pinnedLookup: null,
    };
  }

  const resolvedAddresses = [];
  const violations = [];
  for (const record of rawRecords) {
    const address = record && typeof record.address === 'string' ? record.address : '';
    const classification = classifyIpAddress(address);
    if (!classification.valid) {
      violations.push(
        makeViolation('DNS_RESOLUTION_FAILED', 'dns', `DNS returned invalid IP address "${address}" for "${bareHost}"`)
      );
      continue;
    }
    if (!classification.isPublic && !policy.allowPrivateNetworks) {
      violations.push(
        makeViolation(
          'DNS_RESOLVED_NON_PUBLIC_IP',
          'dns',
          `Hostname "${bareHost}" resolved to non-public address "${classification.normalized}" (${classification.category})`
        )
      );
    }
    resolvedAddresses.push({ address: classification.normalized, family: classification.family });
  }

  if (violations.length > 0) {
    return {
      ...verdict,
      allowed: false,
      violations,
      resolvedAddresses,
      pinnedLookup: null,
    };
  }

  return {
    ...verdict,
    resolvedAddresses,
    pinnedLookup: createPinnedLookup(bareHost, resolvedAddresses),
  };
}

function createGuardError(message, violations = []) {
  const err = new Error(message);
  err.code = 'OUTBOUND_GUARD_BLOCKED';
  err.violations = violations;
  return err;
}

function sanitizeRequestHeaders(rawHeaders) {
  if (rawHeaders === undefined) return {};
  if (!isPlainObject(rawHeaders)) {
    throw new TypeError('Request headers must be a plain object');
  }
  const clean = {};
  for (const [key, value] of Object.entries(rawHeaders)) {
    if (HEADER_CONTROL_RE.test(key)) {
      throw new RangeError(`Header name "${key}" contains forbidden control characters`);
    }
    if (typeof value === 'string') {
      if (HEADER_CONTROL_RE.test(value)) {
        throw new RangeError(`Header "${key}" value contains forbidden CR/LF/NUL characters`);
      }
      clean[key] = value;
    } else if (Array.isArray(value) && value.every((v) => typeof v === 'string')) {
      for (const item of value) {
        if (HEADER_CONTROL_RE.test(item)) {
          throw new RangeError(`Header "${key}" array value contains forbidden CR/LF/NUL characters`);
        }
      }
      clean[key] = [...value];
    } else {
      throw new TypeError(`Header "${key}" value must be a string or array of strings`);
    }
  }
  return clean;
}

function stripHeadersByName(headers, namesToStrip) {
  const stripSet = new Set(namesToStrip.map((n) => n.toLowerCase()));
  const next = {};
  for (const [key, value] of Object.entries(headers)) {
    if (!stripSet.has(key.toLowerCase())) {
      next[key] = value;
    }
  }
  return next;
}

function performSingleRequest(target, method, headers, body, policy, requestImpl, remainingMs) {
  const parsed = new URL(target.normalizedUrl);
  const bareHost = stripIpv6Brackets(target.hostname);
  const impl = requestImpl ?? (parsed.protocol === 'https:' ? https.request : http.request);
  if (typeof impl !== 'function') {
    throw new TypeError('options.requestImpl must be a function');
  }

  return new Promise((resolve, reject) => {
    let settled = false;
    let req;

    const fail = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (req && typeof req.destroy === 'function') {
        req.destroy();
      }
      reject(err);
    };

    const timer = setTimeout(() => {
      fail(new Error(`Outbound request timed out after ${policy.timeoutMs}ms`));
    }, Math.max(1, remainingMs));

    const reqOptions = {
      protocol: parsed.protocol,
      hostname: bareHost,
      port: target.port,
      path: `${parsed.pathname}${parsed.search}`,
      method,
      headers,
      lookup: target.pinnedLookup,
    };
    if (parsed.protocol === 'https:' && !target.isIpLiteral) {
      reqOptions.servername = bareHost;
    }

    try {
      req = impl(reqOptions, (res) => {
        const statusCode = res.statusCode ?? 502;
        const responseHeaders = {};
        if (res.headers && typeof res.headers === 'object') {
          for (const [k, v] of Object.entries(res.headers)) {
            if (typeof v === 'string' || Array.isArray(v)) {
              responseHeaders[k.toLowerCase()] = v;
            }
          }
        }

        if (REDIRECT_STATUS_CODES.has(statusCode)) {
          if (typeof res.resume === 'function') res.resume();
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          resolve({ statusCode, headers: responseHeaders, body: Buffer.alloc(0) });
          return;
        }

        const chunks = [];
        let totalBytes = 0;

        res.on('data', (chunk) => {
          if (settled) return;
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          totalBytes += buf.length;
          if (totalBytes > policy.maxResponseBytes) {
            if (typeof res.destroy === 'function') res.destroy();
            fail(
              createGuardError(
                `Upstream response exceeded maxResponseBytes (${policy.maxResponseBytes})`,
                [
                  makeViolation(
                    'RESPONSE_TOO_LARGE',
                    'body',
                    `Response exceeded ${policy.maxResponseBytes} bytes limit`
                  ),
                ]
              )
            );
            return;
          }
          chunks.push(buf);
        });
        res.on('error', fail);
        res.on('aborted', () => fail(new Error('Upstream response aborted before completion')));
        res.on('end', () => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          resolve({ statusCode, headers: responseHeaders, body: Buffer.concat(chunks) });
        });
      });
    } catch (err) {
      fail(err);
      return;
    }

    req.on('error', fail);
    if (body !== undefined && body !== null) {
      req.write(body);
    }
    req.end();
  });
}

/**
 * Execute an outbound HTTP/HTTPS request guarded against SSRF, TOCTOU DNS
 * rebinding, unsafe redirects, cross-origin credential leakage, and oversized bodies.
 */
export async function guardedRequest(rawUrl, options = {}) {
  const {
    method: rawMethod = 'GET',
    headers: rawHeaders,
    body: rawBody,
    allowedMethods,
    lookupImpl,
    requestImpl,
    ...policyInput
  } = options;

  const policy = normalizePolicy(policyInput);
  const method = typeof rawMethod === 'string' ? rawMethod.toUpperCase() : '';
  const methodSet = allowedMethods === undefined
    ? DEFAULT_ALLOWED_METHODS
    : new Set(Array.from(allowedMethods, (m) => String(m).toUpperCase()));
  if (!method || !methodSet.has(method)) {
    throw createGuardError(`HTTP method "${String(rawMethod)}" is not permitted`, [
      makeViolation('DISALLOWED_HTTP_METHOD', 'method', `Method "${String(rawMethod)}" is not permitted`),
    ]);
  }

  let headers = sanitizeRequestHeaders(rawHeaders);
  let body = rawBody;
  if (body !== undefined && body !== null && method !== 'POST') {
    throw createGuardError('Request body is only permitted for POST requests', [
      makeViolation('UNEXPECTED_REQUEST_BODY', 'body', `Body is not permitted for HTTP ${method}`),
    ]);
  }

  const deadline = Date.now() + policy.timeoutMs;
  const redirectChain = [];
  let currentUrl = rawUrl;
  let currentMethod = method;
  let hopCount = 0;

  while (true) {
    const remainingMs = deadline - Date.now();
    if (remainingMs <= 0) {
      throw new Error(`Outbound request timed out after ${policy.timeoutMs}ms`);
    }

    const target = await resolveAndValidateOutboundTarget(currentUrl, {
      ...policyInput,
      lookupImpl,
    });
    if (!target.allowed) {
      const codes = target.violations.map((v) => v.code).join(', ');
      throw createGuardError(`Outbound target blocked: ${codes}`, target.violations);
    }

    const hopRemainingMs = deadline - Date.now();
    if (hopRemainingMs <= 0) {
      throw new Error(`Outbound request timed out after ${policy.timeoutMs}ms`);
    }

    const response = await performSingleRequest(
      target,
      currentMethod,
      headers,
      body,
      policy,
      requestImpl,
      hopRemainingMs
    );

    if (!REDIRECT_STATUS_CODES.has(response.statusCode)) {
      return {
        statusCode: response.statusCode,
        headers: response.headers,
        body: response.body,
        finalUrl: target.normalizedUrl,
        redirectChain,
        resolvedAddresses: target.resolvedAddresses,
      };
    }

    const rawLocation = response.headers.location;
    const locationHeader = Array.isArray(rawLocation) ? rawLocation[0] : rawLocation;
    const redirectVerdict = validateOutboundRedirect(
      target.normalizedUrl,
      response.statusCode,
      locationHeader,
      policyInput,
      hopCount
    );
    if (!redirectVerdict.allowed) {
      const codes = redirectVerdict.violations.map((v) => v.code).join(', ');
      throw createGuardError(`Outbound redirect blocked: ${codes}`, redirectVerdict.violations);
    }

    if (redirectVerdict.stripSensitiveHeaders) {
      headers = stripHeadersByName(headers, redirectVerdict.headersToStrip);
    }
    if (response.statusCode === 303 && currentMethod === 'POST') {
      currentMethod = 'GET';
      body = undefined;
      headers = stripHeadersByName(headers, ['content-length', 'content-type']);
    }

    redirectChain.push({
      from: target.normalizedUrl,
      to: redirectVerdict.targetUrl,
      statusCode: response.statusCode,
      sameOrigin: redirectVerdict.sameOrigin,
      headersStripped: redirectVerdict.stripSensitiveHeaders,
    });
    currentUrl = redirectVerdict.targetUrl;
    hopCount += 1;
  }
}
