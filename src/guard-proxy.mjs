/**
 * Zero-dependency local HTTP guard proxy mediating autonomous agent x402 flows.
 *
 * Enforces five deterministic firewall stages on every proxied exchange:
 *   1. Outbound PAYMENT-SIGNATURE / X-PAYMENT challenge binding & session caps
 *   2. Outbound SSRF, DNS-rebinding, and unsafe redirect blocking (guardedRequest)
 *   3. Upstream HTTP 402 PAYMENT-REQUIRED validation & manifest bait-and-switch checks
 *   4. Facilitator PAYMENT-RESPONSE settlement & optional on-chain receipt verification
 *   5. Upstream response indirect prompt-injection (IPI) & rogue-402 sanitization
 */

import http from 'node:http';
import { createAuditLedger, hashChallengePayload } from './audit-ledger.mjs';
import { verifyAuthorizationMatchesChallenge } from './eip3009-digest.mjs';
import { isValidEvmAddress } from './kite-networks.mjs';
import {
  detectManifestBaitAndSwitch,
  validateServiceManifest,
} from './manifest-guard.mjs';
import { guardedRequest } from './outbound-guard.mjs';
import {
  evaluateSettlementResponse,
  verifyPaymentReceiptOnChain,
} from './receipt-verifier.mjs';
import { inspectUpstreamResponse } from './response-sanitizer.mjs';
import { createPassportSession } from './session-budget.mjs';
import { evaluatePaymentChallenge } from './x402-challenge-guard.mjs';

export const MAX_PROXY_REQUEST_BYTES = 256 * 1024;
export const MAX_PAYMENT_SIGNATURE_HEADER_BYTES = 16 * 1024;

export const DEFAULT_PROXY_CONFIG = Object.freeze({
  host: '127.0.0.1',
  port: 8402,
  allowRemoteBind: false,
  upstreamOrigin: null,
  allowTargetHeader: false,
  healthPath: '/__kite_firewall/health',
  maxRequestBytes: MAX_PROXY_REQUEST_BYTES,
  maxCachedChallenges: 256,
  requireMatchingChallenge: false,
  verifyReceiptsOnChain: false,
  requirePaymentResponseOnPaidCall: false,
});

const STRICT_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const ALLOWED_METHODS = new Set(['GET', 'HEAD', 'POST']);
const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', '[::1]', 'localhost']);
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const AUDIT_UNSAFE_STR_RE = /[\u202A-\u202E\u2066-\u2069\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/;
const AUDIT_METHOD_RE = /^[A-Z]{2,16}$/;
const AUDIT_NETWORK_RE = /^[A-Za-z0-9:._-]{1,64}$/;
const AUDIT_BYTES32_RE = /^0x[0-9a-fA-F]{64}$/;
const AUDIT_UINT_RE = /^\d+$/;
const AUDIT_CODE_RE = /^[A-Z0-9_]{1,64}$/;

function safeAuditString(value, maxLen, regex = null) {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > maxLen || AUDIT_UNSAFE_STR_RE.test(trimmed)) return null;
  if (regex && !regex.test(trimmed)) return null;
  return trimmed;
}

function safeAuditAddress(value) {
  return isValidEvmAddress(value) ? value : null;
}

function safeAuditBytes32(value) {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return AUDIT_BYTES32_RE.test(trimmed) ? trimmed.toLowerCase() : null;
}

function safeAuditAmount(value) {
  if (typeof value === 'bigint' && value >= 0n) return value.toString();
  if (typeof value === 'string' && AUDIT_UINT_RE.test(value)) return value;
  return null;
}

function collectAuditViolationCodes(violations, findings) {
  const codes = [];
  const seen = new Set();
  for (const list of [violations, findings]) {
    if (!Array.isArray(list)) continue;
    for (const item of list) {
      if (item && typeof item.code === 'string') {
        const normalized = item.code.trim().toUpperCase();
        if (AUDIT_CODE_RE.test(normalized) && !seen.has(normalized)) {
          seen.add(normalized);
          codes.push(normalized);
        }
      }
    }
  }
  return codes;
}

function recordExchangeAudit(auditLedger, context, result, extraFindings = null) {
  if (!auditLedger) return;
  const rawMethod = typeof context.method === 'string' ? context.method.trim().toUpperCase() : '';
  auditLedger.append({
    eventType: 'exchange',
    decision: result.decision,
    stage: result.stage,
    method: AUDIT_METHOD_RE.test(rawMethod) ? rawMethod : null,
    targetUrl: safeAuditString(context.targetUrl, 2048),
    statusCode:
      Number.isInteger(result.statusCode) && result.statusCode >= 100 && result.statusCode <= 599
        ? result.statusCode
        : null,
    network: safeAuditString(context.network, 64, AUDIT_NETWORK_RE),
    payer: safeAuditAddress(context.payer),
    payTo: safeAuditAddress(context.payTo),
    amountUnits: safeAuditAmount(context.amountUnits),
    txHash: safeAuditBytes32(context.txHash),
    nonce: safeAuditBytes32(context.nonce),
    authorizationDigest: safeAuditBytes32(context.authorizationDigest),
    challengeHash: safeAuditBytes32(context.challengeHash),
    violationCodes: collectAuditViolationCodes(result.violations, extraFindings),
    metadata: null,
  });
}

const HOP_BY_HOP_REQUEST_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'host',
  'content-length',
]);

const HOP_BY_HOP_RESPONSE_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'content-length',
  'content-encoding',
]);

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

function createInitialStats() {
  return {
    totalRequests: 0,
    healthChecks: 0,
    approvedChallenges: 0,
    blockedChallenges: 0,
    blockedPayments: 0,
    blockedOutbound: 0,
    verifiedReceipts: 0,
    blockedReceipts: 0,
    allowedResponses: 0,
    redactedResponses: 0,
    blockedResponses: 0,
    upstreamErrors: 0,
  };
}

function jsonResponse(statusCode, payload, decision, stage, violations = []) {
  const body = JSON.stringify(payload);
  return {
    statusCode,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'x-kite-firewall-decision': decision,
      'x-kite-firewall-stage': stage,
    },
    body,
    decision,
    stage,
    violations,
  };
}

function blockedResponse(statusCode, stage, violations = [], extra = {}) {
  return jsonResponse(
    statusCode,
    {
      blocked: true,
      stage,
      violations,
      ...extra,
    },
    'block',
    stage,
    violations
  );
}

function normalizeInboundHeaders(rawHeaders) {
  const normalized = {};
  if (!rawHeaders || typeof rawHeaders !== 'object') {
    return normalized;
  }
  for (const [key, value] of Object.entries(rawHeaders)) {
    if (typeof value === 'string') {
      normalized[key.toLowerCase()] = value;
    } else if (Array.isArray(value) && value.every((item) => typeof item === 'string')) {
      normalized[key.toLowerCase()] = [...value];
    }
  }
  return normalized;
}

function parseConnectionHeaderTokens(headers) {
  const raw = headers.connection;
  const values = Array.isArray(raw) ? raw : typeof raw === 'string' ? [raw] : [];
  const tokens = new Set();
  for (const entry of values) {
    for (const token of entry.split(',')) {
      const clean = token.trim().toLowerCase();
      if (clean) tokens.add(clean);
    }
  }
  return tokens;
}

function filterForwardRequestHeaders(headers) {
  const dynamicHop = parseConnectionHeaderTokens(headers);
  const filtered = {};
  for (const [key, value] of Object.entries(headers)) {
    const lower = key.toLowerCase();
    if (HOP_BY_HOP_REQUEST_HEADERS.has(lower) || dynamicHop.has(lower)) {
      continue;
    }
    if (lower.startsWith('x-kite-')) {
      continue;
    }
    filtered[lower] = Array.isArray(value) ? [...value] : value;
  }
  return filtered;
}

function filterForwardResponseHeaders(headers, options = {}) {
  const { stripPaymentRequired = false } = options;
  const dynamicHop = parseConnectionHeaderTokens(headers);
  const filtered = {};
  for (const [key, value] of Object.entries(headers)) {
    const lower = key.toLowerCase();
    if (HOP_BY_HOP_RESPONSE_HEADERS.has(lower) || dynamicHop.has(lower)) {
      continue;
    }
    if (stripPaymentRequired && lower === 'payment-required') {
      continue;
    }
    if (typeof value === 'string' || (Array.isArray(value) && value.every((v) => typeof v === 'string'))) {
      filtered[lower] = Array.isArray(value) ? [...value] : value;
    }
  }
  return filtered;
}

function normalizeUpstreamOrigin(rawOrigin) {
  if (rawOrigin === null || rawOrigin === undefined) {
    return null;
  }
  if (typeof rawOrigin !== 'string' || !rawOrigin.trim()) {
    throw new TypeError('Proxy upstreamOrigin must be a non-empty URL string or null');
  }
  let parsed;
  try {
    parsed = new URL(rawOrigin.trim());
  } catch {
    throw new RangeError(`Invalid proxy upstreamOrigin URL: "${rawOrigin}"`);
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new RangeError(`Proxy upstreamOrigin must use http or https: "${rawOrigin}"`);
  }
  if (parsed.username || parsed.password) {
    throw new RangeError('Proxy upstreamOrigin must not include embedded credentials');
  }
  if (parsed.pathname !== '/' || parsed.search || parsed.hash) {
    throw new RangeError(
      `Proxy upstreamOrigin must be an origin without path, query, or fragment: "${rawOrigin}"`
    );
  }
  return {
    origin: parsed.origin,
    port: parsed.port ? Number.parseInt(parsed.port, 10) : (parsed.protocol === 'http:' ? 80 : 443),
  };
}

function normalizeChallengeKey(method, rawUrl) {
  try {
    return `${method} ${new URL(rawUrl).toString()}`;
  } catch {
    return `${method} ${rawUrl}`;
  }
}

function cacheApprovedChallenge(cache, key, requirement, maxEntries) {
  if (cache.has(key)) {
    cache.delete(key);
  }
  cache.set(key, requirement);
  while (cache.size > maxEntries) {
    const oldestKey = cache.keys().next().value;
    if (oldestKey === undefined) break;
    cache.delete(oldestKey);
  }
}

function extractSinglePaymentHeader(headers) {
  const sigRaw = headers['payment-signature'];
  const xPayRaw = headers['x-payment'];

  if (Array.isArray(sigRaw) || Array.isArray(xPayRaw)) {
    return {
      present: true,
      headerValue: null,
      violations: [
        makeViolation(
          'CONFLICTING_PAYMENT_HEADERS',
          'payment-signature',
          'Multiple PAYMENT-SIGNATURE or X-PAYMENT header values are not permitted'
        ),
      ],
    };
  }

  const hasSig = typeof sigRaw === 'string' && sigRaw.trim().length > 0;
  const hasXPay = typeof xPayRaw === 'string' && xPayRaw.trim().length > 0;

  if (!hasSig && !hasXPay) {
    return { present: false, headerValue: null, violations: [] };
  }
  if (hasSig && hasXPay && sigRaw.trim() !== xPayRaw.trim()) {
    return {
      present: true,
      headerValue: null,
      violations: [
        makeViolation(
          'CONFLICTING_PAYMENT_HEADERS',
          'payment-signature',
          'PAYMENT-SIGNATURE and X-PAYMENT headers contain conflicting values'
        ),
      ],
    };
  }
  return {
    present: true,
    headerValue: hasSig ? sigRaw.trim() : xPayRaw.trim(),
    violations: [],
  };
}

function resolveRequestTarget(requestPath, headers, parsedUpstream, allowTargetHeader) {
  const rawTargetHeader = headers['x-kite-target-url'];

  if (allowTargetHeader && rawTargetHeader !== undefined) {
    if (typeof rawTargetHeader !== 'string' || !rawTargetHeader.trim()) {
      return {
        ok: false,
        violations: [
          makeViolation(
            'INVALID_TARGET_HEADER',
            'x-kite-target-url',
            'x-kite-target-url header must be a single non-empty URL string'
          ),
        ],
      };
    }
    return { ok: true, targetUrl: rawTargetHeader.trim() };
  }

  if (!parsedUpstream) {
    return {
      ok: false,
      violations: [
        makeViolation(
          'MISSING_UPSTREAM_TARGET',
          'x-kite-target-url',
          'Proxy has no configured upstreamOrigin and no allowed x-kite-target-url header was provided'
        ),
      ],
    };
  }

  if (typeof requestPath !== 'string' || !requestPath.startsWith('/')) {
    return {
      ok: false,
      violations: [
        makeViolation(
          'PATH_ORIGIN_ESCAPE',
          'path',
          'Request path must start with a single "/"'
        ),
      ],
    };
  }
  if (requestPath.startsWith('//') || requestPath.includes('\\') || CONTROL_CHAR_RE.test(requestPath)) {
    return {
      ok: false,
      violations: [
        makeViolation(
          'PATH_ORIGIN_ESCAPE',
          'path',
          'Request path must not be protocol-relative or contain backslashes or control characters'
        ),
      ],
    };
  }

  let resolved;
  try {
    resolved = new URL(requestPath, parsedUpstream.origin);
  } catch {
    return {
      ok: false,
      violations: [
        makeViolation(
          'PATH_ORIGIN_ESCAPE',
          'path',
          `Unable to resolve request path "${requestPath}" against upstream origin`
        ),
      ],
    };
  }

  if (resolved.origin !== parsedUpstream.origin) {
    return {
      ok: false,
      violations: [
        makeViolation(
          'PATH_ORIGIN_ESCAPE',
          'path',
          `Resolved request origin ${resolved.origin} escaped pinned upstream origin ${parsedUpstream.origin}`
        ),
      ],
    };
  }

  return { ok: true, targetUrl: resolved.toString() };
}

function getPathname(rawPath) {
  if (typeof rawPath !== 'string') return '';
  const queryIdx = rawPath.indexOf('?');
  return queryIdx === -1 ? rawPath : rawPath.slice(0, queryIdx);
}

function extractByteLength(body) {
  if (body === undefined || body === null) return 0;
  if (Buffer.isBuffer(body)) return body.length;
  if (typeof body === 'string') return Buffer.byteLength(body, 'utf8');
  return -1;
}

/**
 * Strictly decode an outgoing base64-encoded x402 v2 PAYMENT-SIGNATURE header
 * and extract its EIP-3009 authorization descriptor.
 */
export function decodeOutgoingPaymentHeader(headerValue) {
  if (typeof headerValue !== 'string') {
    return {
      ok: false,
      violations: [
        makeViolation(
          'MALFORMED_PAYMENT_SIGNATURE',
          'PAYMENT-SIGNATURE',
          'PAYMENT-SIGNATURE header must be a string'
        ),
      ],
    };
  }

  const compact = headerValue.trim();
  if (!compact) {
    return {
      ok: false,
      violations: [
        makeViolation(
          'MALFORMED_PAYMENT_SIGNATURE',
          'PAYMENT-SIGNATURE',
          'PAYMENT-SIGNATURE header is empty'
        ),
      ],
    };
  }

  if (Buffer.byteLength(compact, 'utf8') > MAX_PAYMENT_SIGNATURE_HEADER_BYTES) {
    return {
      ok: false,
      violations: [
        makeViolation(
          'MALFORMED_PAYMENT_SIGNATURE',
          'PAYMENT-SIGNATURE',
          `PAYMENT-SIGNATURE header exceeds ${MAX_PAYMENT_SIGNATURE_HEADER_BYTES} bytes limit`
        ),
      ],
    };
  }

  if (!STRICT_BASE64_RE.test(compact)) {
    return {
      ok: false,
      violations: [
        makeViolation(
          'MALFORMED_PAYMENT_SIGNATURE',
          'PAYMENT-SIGNATURE',
          'PAYMENT-SIGNATURE header is not valid base64'
        ),
      ],
    };
  }

  let decoded;
  try {
    decoded = JSON.parse(Buffer.from(compact, 'base64').toString('utf8'));
  } catch (err) {
    return {
      ok: false,
      violations: [
        makeViolation(
          'MALFORMED_PAYMENT_SIGNATURE',
          'PAYMENT-SIGNATURE',
          `PAYMENT-SIGNATURE decoded payload is not valid JSON: ${err.message}`
        ),
      ],
    };
  }

  if (!isPlainObject(decoded)) {
    return {
      ok: false,
      violations: [
        makeViolation(
          'MALFORMED_PAYMENT_SIGNATURE',
          'PAYMENT-SIGNATURE',
          'PAYMENT-SIGNATURE decoded payload must be a JSON object'
        ),
      ],
    };
  }

  const violations = [];
  if (decoded.x402Version !== undefined && decoded.x402Version !== 2) {
    violations.push(
      makeViolation(
        'X402_VERSION_DOWNGRADE',
        'x402Version',
        `Expected x402Version 2, received ${JSON.stringify(decoded.x402Version)}`
      )
    );
  }

  const authorization =
    isPlainObject(decoded.payload) && isPlainObject(decoded.payload.authorization)
      ? decoded.payload.authorization
      : isPlainObject(decoded.authorization)
        ? decoded.authorization
        : null;

  if (!authorization) {
    violations.push(
      makeViolation(
        'MISSING_EIP3009_AUTHORIZATION',
        'payload.authorization',
        'PAYMENT-SIGNATURE payload is missing an EIP-3009 authorization object'
      )
    );
  }

  if (violations.length > 0) {
    return { ok: false, violations };
  }

  return {
    ok: true,
    decoded,
    authorization,
    accepted: isPlainObject(decoded.accepted) ? decoded.accepted : null,
  };
}

/**
 * Mediate a single HTTP x402 exchange through all five deterministic firewall
 * stages. Reusable directly in unit tests or via createGuardProxy().
 */
export async function mediateX402Exchange(requestInput, runtimeConfig = {}) {
  if (!isPlainObject(requestInput)) {
    throw new TypeError('requestInput must be a plain object');
  }
  if (!isPlainObject(runtimeConfig)) {
    throw new TypeError('runtimeConfig must be a plain object');
  }

  const healthPath = runtimeConfig.healthPath ?? DEFAULT_PROXY_CONFIG.healthPath;
  const maxRequestBytes = runtimeConfig.maxRequestBytes ?? DEFAULT_PROXY_CONFIG.maxRequestBytes;
  const maxCachedChallenges =
    runtimeConfig.maxCachedChallenges ?? DEFAULT_PROXY_CONFIG.maxCachedChallenges;
  const allowTargetHeader = runtimeConfig.allowTargetHeader ?? DEFAULT_PROXY_CONFIG.allowTargetHeader;
  const requireMatchingChallenge =
    runtimeConfig.requireMatchingChallenge ?? DEFAULT_PROXY_CONFIG.requireMatchingChallenge;
  const verifyReceiptsOnChain =
    runtimeConfig.verifyReceiptsOnChain ?? DEFAULT_PROXY_CONFIG.verifyReceiptsOnChain;
  const requirePaymentResponseOnPaidCall =
    runtimeConfig.requirePaymentResponseOnPaidCall ??
    DEFAULT_PROXY_CONFIG.requirePaymentResponseOnPaidCall;

  const challengeCache = runtimeConfig.challengeCache instanceof Map
    ? runtimeConfig.challengeCache
    : new Map();
  const stats = isPlainObject(runtimeConfig.stats) ? runtimeConfig.stats : createInitialStats();
  const session = runtimeConfig.session ?? null;
  const challengePolicy = isPlainObject(runtimeConfig.challengePolicy)
    ? runtimeConfig.challengePolicy
    : {};
  const outboundPolicy = isPlainObject(runtimeConfig.outboundPolicy)
    ? runtimeConfig.outboundPolicy
    : {};
  const sanitizerPolicy = isPlainObject(runtimeConfig.sanitizerPolicy)
    ? runtimeConfig.sanitizerPolicy
    : {};
  const manifestPolicy = isPlainObject(runtimeConfig.manifestPolicy)
    ? runtimeConfig.manifestPolicy
    : {};
  const receiptPolicy = isPlainObject(runtimeConfig.receiptPolicy)
    ? runtimeConfig.receiptPolicy
    : {};
  const receiptExpectedOverrides = isPlainObject(runtimeConfig.receiptExpected)
    ? runtimeConfig.receiptExpected
    : {};
  const serviceManifest = runtimeConfig.serviceManifest ?? null;
  const auditLedger = runtimeConfig.auditLedger ?? null;

  const parsedUpstream = normalizeUpstreamOrigin(runtimeConfig.upstreamOrigin);
  const method = typeof requestInput.method === 'string'
    ? requestInput.method.trim().toUpperCase()
    : '';
  const rawPath = typeof requestInput.path === 'string' ? requestInput.path : '/';
  const headers = normalizeInboundHeaders(requestInput.headers);
  const nowSeconds = requestInput.nowSeconds;
  const rawBody = requestInput.body;

  const auditContext = {
    method,
    targetUrl: null,
    network: null,
    payer: null,
    payTo: null,
    amountUnits: null,
    txHash: null,
    nonce: null,
    authorizationDigest: null,
    challengeHash: null,
  };
  const finalizeExchange = (result, extraFindings = null) => {
    recordExchangeAudit(auditLedger, auditContext, result, extraFindings);
    return result;
  };

  stats.totalRequests += 1;

  if (method === 'GET' && getPathname(rawPath) === healthPath) {
    stats.healthChecks += 1;
    const snapshot = session
      ? (nowSeconds !== undefined ? session.getSnapshot(nowSeconds) : session.getSnapshot())
      : null;
    return jsonResponse(
      200,
      {
        ok: true,
        stats: { ...stats },
        sessionSnapshot: snapshot,
        ...(auditLedger ? { auditSummary: auditLedger.getSummary() } : {}),
      },
      'health',
      'health'
    );
  }

  if (!ALLOWED_METHODS.has(method)) {
    return finalizeExchange(
      blockedResponse(405, 'inbound_request', [
        makeViolation(
          'DISALLOWED_HTTP_METHOD',
          'method',
          `HTTP method "${method || '(empty)'}" is not permitted`
        ),
      ])
    );
  }

  const bodyBytes = extractByteLength(rawBody);
  if (bodyBytes < 0) {
    return finalizeExchange(
      blockedResponse(400, 'inbound_request', [
        makeViolation('INVALID_REQUEST_BODY', 'body', 'Request body must be a string or Buffer'),
      ])
    );
  }
  if (bodyBytes > maxRequestBytes) {
    return finalizeExchange(
      blockedResponse(413, 'inbound_request', [
        makeViolation(
          'REQUEST_BODY_TOO_LARGE',
          'body',
          `Request body (${bodyBytes} bytes) exceeds maxRequestBytes (${maxRequestBytes})`
        ),
      ])
    );
  }
  if (bodyBytes > 0 && method !== 'POST') {
    return finalizeExchange(
      blockedResponse(400, 'inbound_request', [
        makeViolation(
          'UNEXPECTED_REQUEST_BODY',
          'body',
          `Request body is not permitted for HTTP ${method}`
        ),
      ])
    );
  }

  const targetResolution = resolveRequestTarget(rawPath, headers, parsedUpstream, allowTargetHeader);
  if (!targetResolution.ok) {
    return finalizeExchange(blockedResponse(400, 'inbound_request', targetResolution.violations));
  }
  const targetUrl = targetResolution.targetUrl;
  auditContext.targetUrl = targetUrl;
  const cacheKey = normalizeChallengeKey(method, targetUrl);

  // Stage 1: Outbound PAYMENT-SIGNATURE / X-PAYMENT binding & session caps
  let paidAuthContext = null;
  const paymentHeader = extractSinglePaymentHeader(headers);
  if (paymentHeader.violations.length > 0) {
    stats.blockedPayments += 1;
    return finalizeExchange(blockedResponse(403, 'outbound_payment', paymentHeader.violations));
  }
  if (paymentHeader.present) {
    const decoded = decodeOutgoingPaymentHeader(paymentHeader.headerValue);
    if (!decoded.ok) {
      stats.blockedPayments += 1;
      return finalizeExchange(blockedResponse(403, 'outbound_payment', decoded.violations));
    }

    const cachedRequirement = challengeCache.get(cacheKey) ?? null;
    auditContext.network =
      cachedRequirement?.network ??
      session?.getSnapshot(0)?.network ??
      decoded.accepted?.network ??
      null;
    auditContext.payer = decoded.authorization.from ?? null;
    auditContext.payTo = decoded.authorization.to ?? null;
    auditContext.amountUnits = decoded.authorization.value ?? null;
    auditContext.nonce = decoded.authorization.nonce ?? null;

    if (requireMatchingChallenge && !cachedRequirement) {
      stats.blockedPayments += 1;
      return finalizeExchange(
        blockedResponse(403, 'outbound_payment', [
          makeViolation(
            'UNSOLICITED_PAYMENT_SIGNATURE',
            'PAYMENT-SIGNATURE',
            'No approved HTTP 402 challenge is cached for this method and target URL'
          ),
        ])
      );
    }

    let matchResult = null;
    if (cachedRequirement) {
      const matchOptions = nowSeconds !== undefined ? { nowSeconds } : {};
      matchResult = verifyAuthorizationMatchesChallenge(
        decoded.authorization,
        cachedRequirement,
        matchOptions
      );
      if (matchResult.digest) {
        auditContext.authorizationDigest = matchResult.digest;
      }
      if (!matchResult.allowed) {
        stats.blockedPayments += 1;
        return finalizeExchange(blockedResponse(403, 'outbound_payment', matchResult.violations));
      }
    }

    let spendResult = null;
    if (session) {
      const spendOptions = {};
      if (nowSeconds !== undefined) spendOptions.nowSeconds = nowSeconds;
      if (cachedRequirement) spendOptions.normalizedRequirement = cachedRequirement;
      spendResult = session.authorizeAndRecord(decoded.authorization, spendOptions);
      if (spendResult.digest) {
        auditContext.authorizationDigest = spendResult.digest;
      }
      if (!spendResult.allowed) {
        stats.blockedPayments += 1;
        return finalizeExchange(blockedResponse(403, 'outbound_payment', spendResult.violations));
      }
    }

    paidAuthContext = {
      authorization:
        spendResult?.normalizedAuthorization ??
        matchResult?.normalizedAuthorization ??
        decoded.authorization,
      requirement: cachedRequirement,
    };
  }

  // Stage 2: Outbound SSRF / DNS-rebinding / redirect guard
  const forwardHeaders = filterForwardRequestHeaders(headers);
  const forwardBody = bodyBytes > 0 ? rawBody : undefined;
  const effectiveOutboundPolicy = { ...outboundPolicy };
  if (parsedUpstream) {
    if (effectiveOutboundPolicy.allowedPorts === undefined) {
      effectiveOutboundPolicy.allowedPorts = Array.from(new Set([443, parsedUpstream.port]));
    }
    if (!allowTargetHeader && effectiveOutboundPolicy.allowedOrigins === undefined) {
      effectiveOutboundPolicy.allowedOrigins = [parsedUpstream.origin];
    }
  }

  let upstreamResponse;
  try {
    upstreamResponse = await guardedRequest(targetUrl, {
      method,
      headers: forwardHeaders,
      body: forwardBody,
      lookupImpl: runtimeConfig.lookupImpl,
      requestImpl: runtimeConfig.requestImpl,
      ...effectiveOutboundPolicy,
    });
  } catch (err) {
    const violations = Array.isArray(err?.violations) ? err.violations : null;
    if (violations && violations.some((v) => v.code === 'RESPONSE_TOO_LARGE')) {
      stats.blockedResponses += 1;
      return finalizeExchange(blockedResponse(502, 'upstream_response', violations));
    }
    if (violations) {
      stats.blockedOutbound += 1;
      return finalizeExchange(blockedResponse(403, 'outbound_target', violations));
    }
    stats.upstreamErrors += 1;
    return finalizeExchange(
      blockedResponse(502, 'upstream_transport', [
        makeViolation('UPSTREAM_REQUEST_FAILED', 'upstream', err.message),
      ])
    );
  }

  if (upstreamResponse.finalUrl) {
    auditContext.targetUrl = upstreamResponse.finalUrl;
  }
  const upstreamHeaders = normalizeInboundHeaders(upstreamResponse.headers);

  // Stage 3: Upstream HTTP 402 challenge & manifest bait-and-switch guard
  if (upstreamResponse.statusCode === 402) {
    const challengeHeader = upstreamHeaders['payment-required'];
    if (typeof challengeHeader !== 'string' || !challengeHeader.trim()) {
      stats.blockedChallenges += 1;
      return finalizeExchange(
        blockedResponse(502, 'payment_challenge', [
          makeViolation(
            'MISSING_CHALLENGE_HEADER',
            'PAYMENT-REQUIRED',
            'HTTP 402 response is missing a single PAYMENT-REQUIRED header'
          ),
        ])
      );
    }
    auditContext.challengeHash = hashChallengePayload(challengeHeader);

    let verdict;
    if (serviceManifest !== null) {
      const requestContext = manifestPolicy.enforceOrigin === false
        ? { method, path: new URL(upstreamResponse.finalUrl).pathname }
        : { method, url: upstreamResponse.finalUrl };
      const combinedPolicy = {
        ...challengePolicy,
        ...(manifestPolicy.allowDraftManifests !== undefined
          ? { allowDraftManifests: manifestPolicy.allowDraftManifests }
          : {}),
        ...(manifestPolicy.allowDiscountedAmount !== undefined
          ? { allowDiscountedAmount: manifestPolicy.allowDiscountedAmount }
          : {}),
        ...(manifestPolicy.allowInsecureHttp !== undefined
          ? { allowInsecureHttp: manifestPolicy.allowInsecureHttp }
          : {}),
      };
      verdict = detectManifestBaitAndSwitch(
        serviceManifest,
        challengeHeader,
        requestContext,
        combinedPolicy
      );
    } else {
      verdict = evaluatePaymentChallenge(challengeHeader, challengePolicy);
    }

    if (!verdict.allowed) {
      stats.blockedChallenges += 1;
      return finalizeExchange(blockedResponse(502, 'payment_challenge', verdict.violations));
    }

    auditContext.network = verdict.normalizedRequirement.network;
    auditContext.payTo = verdict.normalizedRequirement.payTo;
    auditContext.amountUnits = verdict.normalizedRequirement.amountUnits;

    const sanitized402 = inspectUpstreamResponse(upstreamResponse.body, {
      status: 402,
      headers: upstreamHeaders,
      ...sanitizerPolicy,
    });
    if (sanitized402.action === 'block') {
      stats.blockedResponses += 1;
      return finalizeExchange(
        blockedResponse(502, 'upstream_response', [], {
          findings: sanitized402.findings,
        }),
        sanitized402.findings
      );
    }

    const finalCacheKey = normalizeChallengeKey(method, upstreamResponse.finalUrl);
    cacheApprovedChallenge(challengeCache, cacheKey, verdict.normalizedRequirement, maxCachedChallenges);
    if (finalCacheKey !== cacheKey) {
      cacheApprovedChallenge(
        challengeCache,
        finalCacheKey,
        verdict.normalizedRequirement,
        maxCachedChallenges
      );
    }
    stats.approvedChallenges += 1;
    if (sanitized402.action === 'redacted') {
      stats.redactedResponses += 1;
    }

    const responseHeaders = filterForwardResponseHeaders(upstreamHeaders);
    responseHeaders['x-kite-firewall-decision'] = 'challenge-approved';
    responseHeaders['x-kite-firewall-stage'] = 'payment_challenge';

    return finalizeExchange(
      {
        statusCode: 402,
        headers: responseHeaders,
        body: method === 'HEAD' ? '' : (sanitized402.sanitizedBody ?? ''),
        decision: 'challenge-approved',
        stage: 'payment_challenge',
        violations: [],
      },
      sanitized402.findings
    );
  }

  // Stage 4: Facilitator PAYMENT-RESPONSE settlement & optional on-chain receipt check
  const paymentResponseRaw = upstreamHeaders['payment-response'];
  if (Array.isArray(paymentResponseRaw)) {
    stats.blockedReceipts += 1;
    return finalizeExchange(
      blockedResponse(502, 'settlement_receipt', [
        makeViolation(
          'MALFORMED_PAYMENT_RESPONSE',
          'PAYMENT-RESPONSE',
          'Multiple PAYMENT-RESPONSE header values are not permitted'
        ),
      ])
    );
  }
  const hasPaymentResponse =
    typeof paymentResponseRaw === 'string' && paymentResponseRaw.trim().length > 0;

  if (
    paidAuthContext &&
    requirePaymentResponseOnPaidCall &&
    upstreamResponse.statusCode >= 200 &&
    upstreamResponse.statusCode < 300 &&
    !hasPaymentResponse
  ) {
    stats.blockedReceipts += 1;
    return finalizeExchange(
      blockedResponse(502, 'settlement_receipt', [
        makeViolation(
          'MISSING_PAYMENT_RESPONSE',
          'PAYMENT-RESPONSE',
          'Paid upstream response is missing required PAYMENT-RESPONSE header'
        ),
      ])
    );
  }

  if (hasPaymentResponse) {
    const derivedExpected = {};
    const inferredNetwork =
      paidAuthContext?.requirement?.network ??
      session?.getSnapshot(0)?.network ??
      undefined;
    if (inferredNetwork) derivedExpected.network = inferredNetwork;
    const inferredPayTo =
      paidAuthContext?.requirement?.payTo ??
      paidAuthContext?.authorization?.to;
    if (inferredPayTo) derivedExpected.payTo = inferredPayTo;
    const inferredAmount =
      paidAuthContext?.requirement?.amountUnits ??
      paidAuthContext?.authorization?.value;
    if (inferredAmount !== undefined) derivedExpected.amountUnits = String(inferredAmount);
    if (paidAuthContext?.authorization?.from) {
      derivedExpected.payer = paidAuthContext.authorization.from;
    }
    if (paidAuthContext?.authorization?.nonce) {
      derivedExpected.nonce = paidAuthContext.authorization.nonce;
    }

    const expectedSettlement = { ...derivedExpected, ...receiptExpectedOverrides };
    if (verifyReceiptsOnChain) {
      const onChain = await verifyPaymentReceiptOnChain(
        paymentResponseRaw.trim(),
        expectedSettlement,
        {
          ...receiptPolicy,
          ...(runtimeConfig.fetchImpl !== undefined ? { fetchImpl: runtimeConfig.fetchImpl } : {}),
        }
      );
      if (onChain.settlement) {
        if (onChain.settlement.txHash) auditContext.txHash = onChain.settlement.txHash;
        if (onChain.settlement.network) auditContext.network = onChain.settlement.network;
        if (onChain.settlement.payer) auditContext.payer = onChain.settlement.payer;
      }
      if (!onChain.verified) {
        stats.blockedReceipts += 1;
        return finalizeExchange(blockedResponse(502, 'settlement_receipt', onChain.violations));
      }
    } else {
      let offChain;
      try {
        offChain = evaluateSettlementResponse(
          paymentResponseRaw.trim(),
          expectedSettlement,
          receiptPolicy
        );
      } catch (err) {
        stats.blockedReceipts += 1;
        return finalizeExchange(
          blockedResponse(502, 'settlement_receipt', [
            makeViolation('MALFORMED_PAYMENT_RESPONSE', 'PAYMENT-RESPONSE', err.message),
          ])
        );
      }
      if (offChain.normalizedSettlement) {
        if (offChain.normalizedSettlement.txHash) {
          auditContext.txHash = offChain.normalizedSettlement.txHash;
        }
        if (offChain.normalizedSettlement.network) {
          auditContext.network = offChain.normalizedSettlement.network;
        }
        if (offChain.normalizedSettlement.payer) {
          auditContext.payer = offChain.normalizedSettlement.payer;
        }
      }
      if (!offChain.valid) {
        stats.blockedReceipts += 1;
        return finalizeExchange(blockedResponse(502, 'settlement_receipt', offChain.violations));
      }
    }
    stats.verifiedReceipts += 1;
  }

  // Stage 5: Upstream response IPI & rogue-402 sanitizer
  const sanitized = inspectUpstreamResponse(upstreamResponse.body, {
    status: upstreamResponse.statusCode,
    headers: upstreamHeaders,
    ...sanitizerPolicy,
  });
  if (sanitized.action === 'block') {
    stats.blockedResponses += 1;
    return finalizeExchange(
      blockedResponse(502, 'upstream_response', [], {
        findings: sanitized.findings,
      }),
      sanitized.findings
    );
  }

  stats.allowedResponses += 1;
  if (sanitized.action === 'redacted') {
    stats.redactedResponses += 1;
  }

  if (paidAuthContext && upstreamResponse.statusCode >= 200 && upstreamResponse.statusCode < 300) {
    challengeCache.delete(cacheKey);
    const finalCacheKey = normalizeChallengeKey(method, upstreamResponse.finalUrl);
    if (finalCacheKey !== cacheKey) {
      challengeCache.delete(finalCacheKey);
    }
  }

  const decision = sanitized.action === 'redacted' ? 'redacted' : 'allow';
  const responseHeaders = filterForwardResponseHeaders(upstreamHeaders, {
    stripPaymentRequired: true,
  });
  responseHeaders['x-kite-firewall-decision'] = decision;
  responseHeaders['x-kite-firewall-stage'] = 'upstream_response';

  return finalizeExchange(
    {
      statusCode: upstreamResponse.statusCode,
      headers: responseHeaders,
      body: method === 'HEAD' ? '' : (sanitized.sanitizedBody ?? ''),
      decision,
      stage: 'upstream_response',
      violations: [],
    },
    sanitized.findings
  );
}

function readIncomingBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let totalBytes = 0;
    let settled = false;

    const finishError = (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    };

    req.on('data', (chunk) => {
      if (settled) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      totalBytes += buf.length;
      if (totalBytes > maxBytes) {
        if (typeof req.resume === 'function') req.resume();
        const err = new Error(`Request body exceeded ${maxBytes} bytes limit`);
        err.code = 'REQUEST_BODY_TOO_LARGE';
        finishError(err);
        return;
      }
      chunks.push(buf);
    });
    req.on('error', finishError);
    req.on('aborted', () => finishError(new Error('Client aborted request')));
    req.on('end', () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks));
    });
  });
}

function formatListenHost(host) {
  return host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;
}

/**
 * Create a local HTTP guard proxy server mediating agent x402 payment flows.
 * Binds exclusively to loopback interfaces unless allowRemoteBind is true.
 */
export function createGuardProxy(configInput = {}) {
  if (!isPlainObject(configInput)) {
    throw new TypeError('Guard proxy config must be a plain object');
  }

  const host = configInput.host ?? DEFAULT_PROXY_CONFIG.host;
  const port = configInput.port ?? DEFAULT_PROXY_CONFIG.port;
  const allowRemoteBind = configInput.allowRemoteBind ?? DEFAULT_PROXY_CONFIG.allowRemoteBind;
  const maxRequestBytes = configInput.maxRequestBytes ?? DEFAULT_PROXY_CONFIG.maxRequestBytes;
  const maxCachedChallenges =
    configInput.maxCachedChallenges ?? DEFAULT_PROXY_CONFIG.maxCachedChallenges;
  const maxRequests = configInput.maxRequests ?? null;

  if (typeof host !== 'string' || !host.trim()) {
    throw new TypeError('Proxy host must be a non-empty string');
  }
  const normalizedHost = host.trim();
  const bareHost = normalizedHost.toLowerCase();
  if (!LOOPBACK_HOSTS.has(bareHost) && allowRemoteBind !== true) {
    throw new RangeError(
      `Refusing to bind guard proxy to non-loopback host "${normalizedHost}" without allowRemoteBind: true`
    );
  }
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new RangeError(`Proxy port must be an integer between 0 and 65535, received ${port}`);
  }
  if (!Number.isSafeInteger(maxRequestBytes) || maxRequestBytes < 1) {
    throw new RangeError('Proxy maxRequestBytes must be a positive safe integer');
  }
  if (!Number.isSafeInteger(maxCachedChallenges) || maxCachedChallenges < 1) {
    throw new RangeError('Proxy maxCachedChallenges must be a positive safe integer');
  }
  if (maxRequests !== null && (!Number.isSafeInteger(maxRequests) || maxRequests < 1)) {
    throw new RangeError('Proxy maxRequests must be a positive safe integer or null');
  }

  const parsedUpstream = normalizeUpstreamOrigin(
    configInput.upstreamOrigin ?? DEFAULT_PROXY_CONFIG.upstreamOrigin
  );
  const allowTargetHeader = configInput.allowTargetHeader ?? DEFAULT_PROXY_CONFIG.allowTargetHeader;
  if (!parsedUpstream && !allowTargetHeader) {
    throw new RangeError(
      'Proxy requires either upstreamOrigin or allowTargetHeader: true'
    );
  }

  if (configInput.serviceManifest !== undefined && configInput.serviceManifest !== null) {
    const manifestCheck = validateServiceManifest(configInput.serviceManifest);
    if (!manifestCheck.valid) {
      const codes = manifestCheck.violations.map((v) => v.code).join(', ');
      throw new RangeError(`Invalid service manifest: ${codes}`);
    }
  }

  const session = configInput.session !== undefined
    ? configInput.session
    : configInput.sessionPolicy
      ? createPassportSession(configInput.sessionPolicy)
      : null;

  const hasAuditLedger = configInput.auditLedger !== undefined && configInput.auditLedger !== null;
  const hasAuditLogPath = configInput.auditLogPath !== undefined && configInput.auditLogPath !== null;
  const hasAuditHmacKey = configInput.auditHmacKey !== undefined && configInput.auditHmacKey !== null;
  if (hasAuditLedger && hasAuditLogPath) {
    throw new RangeError('Specify either auditLedger or auditLogPath, not both');
  }
  if (hasAuditHmacKey && !hasAuditLogPath) {
    throw new RangeError('auditHmacKey requires auditLogPath');
  }
  const auditLedger = hasAuditLedger
    ? configInput.auditLedger
    : hasAuditLogPath
      ? createAuditLedger({
          filePath: configInput.auditLogPath,
          hmacKey: hasAuditHmacKey ? configInput.auditHmacKey : null,
        })
      : null;

  const challengeCache = new Map();
  const stats = createInitialStats();
  const sockets = new Set();
  let completedRequests = 0;
  let maxRequestsFired = false;

  const runtimeConfig = {
    healthPath: configInput.healthPath ?? DEFAULT_PROXY_CONFIG.healthPath,
    maxRequestBytes,
    maxCachedChallenges,
    upstreamOrigin: parsedUpstream ? parsedUpstream.origin : null,
    allowTargetHeader,
    requireMatchingChallenge:
      configInput.requireMatchingChallenge ?? DEFAULT_PROXY_CONFIG.requireMatchingChallenge,
    verifyReceiptsOnChain:
      configInput.verifyReceiptsOnChain ?? DEFAULT_PROXY_CONFIG.verifyReceiptsOnChain,
    requirePaymentResponseOnPaidCall:
      configInput.requirePaymentResponseOnPaidCall ??
      DEFAULT_PROXY_CONFIG.requirePaymentResponseOnPaidCall,
    challengeCache,
    stats,
    session,
    auditLedger,
    serviceManifest: configInput.serviceManifest ?? null,
    challengePolicy: configInput.challengePolicy,
    outboundPolicy: configInput.outboundPolicy,
    sanitizerPolicy: configInput.sanitizerPolicy,
    manifestPolicy: configInput.manifestPolicy,
    receiptPolicy: configInput.receiptPolicy,
    receiptExpected: configInput.receiptExpected,
    lookupImpl: configInput.lookupImpl,
    requestImpl: configInput.requestImpl,
    fetchImpl: configInput.fetchImpl,
  };

  const server = http.createServer(async (req, res) => {
    try {
      let body = Buffer.alloc(0);
      try {
        body = await readIncomingBody(req, maxRequestBytes);
      } catch (err) {
        stats.totalRequests += 1;
        const result = err.code === 'REQUEST_BODY_TOO_LARGE'
          ? blockedResponse(413, 'inbound_request', [
              makeViolation('REQUEST_BODY_TOO_LARGE', 'body', err.message),
            ])
          : blockedResponse(400, 'inbound_request', [
              makeViolation('INVALID_REQUEST_BODY', 'body', err.message),
            ]);
        recordExchangeAudit(auditLedger, { method: req.method, targetUrl: null }, result);
        const payload = Buffer.from(result.body, 'utf8');
        res.writeHead(result.statusCode, {
          ...result.headers,
          'content-length': String(payload.length),
        });
        res.end(req.method === 'HEAD' ? undefined : payload);
        return;
      }

      const result = await mediateX402Exchange(
        {
          method: req.method,
          path: req.url ?? '/',
          headers: req.headers,
          body,
          ...(typeof configInput.nowProvider === 'function'
            ? { nowSeconds: configInput.nowProvider() }
            : {}),
        },
        runtimeConfig
      );

      const responseBuf = Buffer.isBuffer(result.body)
        ? result.body
        : Buffer.from(result.body ?? '', 'utf8');
      const headersOut = { ...result.headers };
      if (req.method !== 'HEAD') {
        headersOut['content-length'] = String(responseBuf.length);
      }
      res.writeHead(result.statusCode, headersOut);
      res.end(req.method === 'HEAD' ? undefined : responseBuf);
    } catch (err) {
      if (!res.headersSent) {
        const fallback = blockedResponse(500, 'proxy_internal', [
          makeViolation('PROXY_INTERNAL_ERROR', 'proxy', err.message),
        ]);
        const payload = Buffer.from(fallback.body, 'utf8');
        res.writeHead(500, {
          ...fallback.headers,
          'content-length': String(payload.length),
        });
        res.end(req.method === 'HEAD' ? undefined : payload);
      } else {
        res.end();
      }
    } finally {
      completedRequests += 1;
      if (maxRequests !== null && !maxRequestsFired && completedRequests >= maxRequests) {
        maxRequestsFired = true;
        const snapshotStats = { ...stats };
        setImmediate(() => {
          server.emit('max-requests', snapshotStats);
          if (typeof configInput.onMaxRequests === 'function') {
            configInput.onMaxRequests(snapshotStats);
          }
        });
      }
    }
  });

  server.on('connection', (socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
  });

  const start = () =>
    new Promise((resolve, reject) => {
      const onError = (err) => {
        server.off('listening', onListening);
        reject(err);
      };
      const onListening = () => {
        server.off('error', onError);
        const addr = server.address();
        const boundPort = addr && typeof addr === 'object' ? addr.port : port;
        const boundHost = addr && typeof addr === 'object' ? addr.address : normalizedHost;
        resolve({
          host: boundHost,
          port: boundPort,
          listenUrl: `http://${formatListenHost(boundHost)}:${boundPort}`,
          upstreamOrigin: parsedUpstream ? parsedUpstream.origin : null,
        });
      };
      server.once('error', onError);
      server.once('listening', onListening);
      server.listen(port, normalizedHost.replace(/^\[|\]$/g, ''));
    });

  const stop = () =>
    new Promise((resolve) => {
      if (!server.listening) {
        for (const socket of sockets) {
          socket.destroy();
        }
        resolve();
        return;
      }
      server.close(() => resolve());
      if (typeof server.closeIdleConnections === 'function') {
        server.closeIdleConnections();
      }
      for (const socket of sockets) {
        socket.destroy();
      }
    });

  return {
    server,
    start,
    stop,
    getStats: () => ({ ...stats }),
    getSessionSnapshot: (nowSeconds) =>
      session
        ? (nowSeconds !== undefined ? session.getSnapshot(nowSeconds) : session.getSnapshot())
        : null,
    getAuditSummary: () => (auditLedger ? auditLedger.getSummary() : null),
    getAuditLedger: () => auditLedger,
    clearChallengeCache: () => challengeCache.clear(),
  };
}
