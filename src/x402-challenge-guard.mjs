/**
 * Deterministic x402 v2 PAYMENT-REQUIRED challenge decoder and security policy guard.
 *
 * Defends autonomous Kite Passport agents against downgraded protocol versions,
 * spoofed EIP-712 domains, rogue settlement tokens, price inflation beyond
 * BigInt ceilings, burn/unapproved recipients, and extreme authorization timeouts.
 */

import {
  KITE_CHAINS_BY_NETWORK,
  formatKiteAssetUnits,
  isSafePayToAddress,
  isValidEvmAddress,
  usdToKiteAssetUnits,
} from './kite-networks.mjs';

export const MAX_CHALLENGE_HEADER_BYTES = 16 * 1024;
const STRICT_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const INTEGER_STRING_RE = /^\d+$/;

export const DEFAULT_FIREWALL_POLICY = Object.freeze({
  allowedNetworks: Object.freeze(['eip155:2366', 'eip155:2368']),
  maxPerCallUsd: '1.00',
  allowedPayTo: null,
  minTimeoutSeconds: 10,
  maxTimeoutSeconds: 300,
});

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Decode a raw base64-encoded PAYMENT-REQUIRED header value with strict bounds
 * and encoding validation.
 */
export function decodePaymentRequiredHeader(headerValue) {
  if (typeof headerValue !== 'string') {
    throw new TypeError('PAYMENT-REQUIRED header must be a string');
  }
  const compact = headerValue.trim();
  if (!compact) {
    throw new RangeError('PAYMENT-REQUIRED header is empty');
  }
  if (Buffer.byteLength(compact, 'utf8') > MAX_CHALLENGE_HEADER_BYTES) {
    throw new RangeError(
      `PAYMENT-REQUIRED header exceeds ${MAX_CHALLENGE_HEADER_BYTES} bytes limit`
    );
  }
  if (!STRICT_BASE64_RE.test(compact)) {
    throw new SyntaxError('PAYMENT-REQUIRED header is not valid base64');
  }
  const jsonText = Buffer.from(compact, 'base64').toString('utf8');
  let parsed;
  try {
    parsed = JSON.parse(jsonText);
  } catch (err) {
    throw new SyntaxError(`PAYMENT-REQUIRED decoded payload is not valid JSON: ${err.message}`);
  }
  if (!isPlainObject(parsed)) {
    throw new SyntaxError('PAYMENT-REQUIRED decoded payload must be a JSON object');
  }
  return parsed;
}

function normalizePolicy(policyInput = {}) {
  const merged = { ...DEFAULT_FIREWALL_POLICY, ...policyInput };
  if (!Array.isArray(merged.allowedNetworks) || merged.allowedNetworks.length === 0) {
    throw new TypeError('Policy allowedNetworks must be a non-empty array');
  }
  const allowedNetworks = merged.allowedNetworks.map((n) => {
    if (typeof n !== 'string' || !n.trim()) {
      throw new TypeError('Policy allowedNetworks entries must be non-empty strings');
    }
    return n.trim();
  });
  let allowedPayTo = null;
  if (merged.allowedPayTo !== null && merged.allowedPayTo !== undefined) {
    if (!Array.isArray(merged.allowedPayTo)) {
      throw new TypeError('Policy allowedPayTo must be an array of EVM addresses or null');
    }
    allowedPayTo = new Set(
      merged.allowedPayTo.map((addr) => {
        if (!isValidEvmAddress(addr)) {
          throw new RangeError(`Invalid address in policy allowedPayTo: ${addr}`);
        }
        return addr.toLowerCase();
      })
    );
  }
  if (
    !Number.isSafeInteger(merged.minTimeoutSeconds) ||
    !Number.isSafeInteger(merged.maxTimeoutSeconds) ||
    merged.minTimeoutSeconds < 1 ||
    merged.maxTimeoutSeconds < merged.minTimeoutSeconds
  ) {
    throw new RangeError('Policy timeout bounds must be valid positive safe integers');
  }
  return {
    allowedNetworks: new Set(allowedNetworks),
    maxPerCallUsd: merged.maxPerCallUsd,
    allowedPayTo,
    minTimeoutSeconds: merged.minTimeoutSeconds,
    maxTimeoutSeconds: merged.maxTimeoutSeconds,
  };
}

/**
 * Evaluate a single x402 v2 accept entry against Kite Chain invariants and policy.
 */
function evaluateAcceptEntry(entry, policy) {
  const violations = [];
  const add = (code, field, message) => violations.push({ code, field, message });

  if (!isPlainObject(entry)) {
    add('MALFORMED_ACCEPT_ENTRY', 'accepts[]', 'Accept entry must be a JSON object');
    return { allowed: false, violations, normalizedRequirement: null };
  }

  if (entry.scheme !== 'exact') {
    add(
      'UNSUPPORTED_SCHEME',
      'scheme',
      `Expected scheme "exact", received ${JSON.stringify(entry.scheme)}`
    );
  }

  const network = typeof entry.network === 'string' ? entry.network.trim() : '';
  const chain = Object.prototype.hasOwnProperty.call(KITE_CHAINS_BY_NETWORK, network)
    ? KITE_CHAINS_BY_NETWORK[network]
    : null;
  if (!chain || !policy.allowedNetworks.has(network)) {
    add(
      'UNTRUSTED_NETWORK',
      'network',
      `Network ${JSON.stringify(entry.network)} is not an allowed Kite network`
    );
  }

  const asset = typeof entry.asset === 'string' ? entry.asset.trim() : '';
  if (chain) {
    if (!isValidEvmAddress(asset) || asset.toLowerCase() !== chain.assetAddress.toLowerCase()) {
      add(
        'ROGUE_SETTLEMENT_ASSET',
        'asset',
        `Asset ${JSON.stringify(entry.asset)} does not match official ${chain.assetSymbol} (${chain.assetAddress}) on ${chain.network}`
      );
    }

    const extra = entry.extra;
    if (
      !isPlainObject(extra) ||
      extra.name !== chain.eip712Domain.name ||
      String(extra.version) !== chain.eip712Domain.version ||
      typeof extra.version !== 'string'
    ) {
      add(
        'EIP712_DOMAIN_SPOOF',
        'extra',
        `EIP-712 domain must match { name: "${chain.eip712Domain.name}", version: "${chain.eip712Domain.version}" }`
      );
    }
  } else if (!isValidEvmAddress(asset)) {
    add('ROGUE_SETTLEMENT_ASSET', 'asset', 'Settlement asset must be a valid EVM address');
  }

  const amountRaw = entry.amount;
  let amountUnits = null;
  if (typeof amountRaw !== 'string' || !INTEGER_STRING_RE.test(amountRaw)) {
    add('INVALID_AMOUNT', 'amount', 'Amount must be a non-empty base-10 integer string');
  } else {
    amountUnits = BigInt(amountRaw);
    if (amountUnits <= 0n) {
      add('INVALID_AMOUNT', 'amount', 'Amount must be strictly greater than zero');
    } else if (chain) {
      const ceilingUnits = usdToKiteAssetUnits(policy.maxPerCallUsd, chain);
      if (amountUnits > ceilingUnits) {
        add(
          'AMOUNT_EXCEEDS_CEILING',
          'amount',
          `Requested ${formatKiteAssetUnits(amountUnits, chain)} ${chain.assetSymbol} exceeds policy ceiling $${policy.maxPerCallUsd}`
        );
      }
    }
  }

  const payTo = typeof entry.payTo === 'string' ? entry.payTo.trim() : '';
  if (!isSafePayToAddress(payTo)) {
    add(
      'UNSAFE_PAY_TO',
      'payTo',
      `Recipient ${JSON.stringify(entry.payTo)} is invalid or a burn address`
    );
  } else if (policy.allowedPayTo && !policy.allowedPayTo.has(payTo.toLowerCase())) {
    add(
      'UNSAFE_PAY_TO',
      'payTo',
      `Recipient ${payTo} is not in policy allowedPayTo allowlist`
    );
  }

  const timeout = entry.maxTimeoutSeconds;
  if (
    typeof timeout !== 'number' ||
    !Number.isSafeInteger(timeout) ||
    timeout < policy.minTimeoutSeconds ||
    timeout > policy.maxTimeoutSeconds
  ) {
    add(
      'UNSAFE_TIMEOUT_WINDOW',
      'maxTimeoutSeconds',
      `maxTimeoutSeconds (${JSON.stringify(timeout)}) must be an integer within [${policy.minTimeoutSeconds}, ${policy.maxTimeoutSeconds}]`
    );
  }

  const allowed = violations.length === 0;
  const normalizedRequirement = allowed && chain && amountUnits !== null
    ? {
        x402Version: 2,
        scheme: 'exact',
        network: chain.network,
        chainId: chain.chainId,
        asset: chain.assetAddress,
        assetSymbol: chain.assetSymbol,
        amountUnits: amountUnits.toString(),
        amountFormatted: formatKiteAssetUnits(amountUnits, chain),
        payTo,
        maxTimeoutSeconds: timeout,
        eip712Domain: { ...chain.eip712Domain },
      }
    : null;

  return { allowed, violations, normalizedRequirement };
}

/**
 * Evaluate an x402 PAYMENT-REQUIRED challenge (raw base64 header string or
 * already-decoded JSON object) against KiteAI firewall policy.
 */
export function evaluatePaymentChallenge(input, policyInput = {}) {
  const policy = normalizePolicy(policyInput);
  let payload = input;

  if (typeof input === 'string') {
    try {
      payload = decodePaymentRequiredHeader(input);
    } catch (err) {
      return {
        allowed: false,
        violations: [
          {
            code: 'MALFORMED_CHALLENGE_HEADER',
            field: 'PAYMENT-REQUIRED',
            message: err.message,
          },
        ],
        normalizedRequirement: null,
      };
    }
  }

  if (!isPlainObject(payload)) {
    return {
      allowed: false,
      violations: [
        {
          code: 'MALFORMED_CHALLENGE_HEADER',
          field: 'payload',
          message: 'Payment challenge must be a JSON object or base64 header string',
        },
      ],
      normalizedRequirement: null,
    };
  }

  const topViolations = [];
  if (payload.x402Version !== 2) {
    topViolations.push({
      code: 'X402_VERSION_DOWNGRADE',
      field: 'x402Version',
      message: `Expected x402Version 2, received ${JSON.stringify(payload.x402Version)}`,
    });
  }

  if (!Array.isArray(payload.accepts) || payload.accepts.length === 0) {
    topViolations.push({
      code: 'MISSING_ACCEPTS',
      field: 'accepts',
      message: 'Payment challenge must provide at least one accept entry',
    });
    return { allowed: false, violations: topViolations, normalizedRequirement: null };
  }

  if (topViolations.length > 0) {
    return { allowed: false, violations: topViolations, normalizedRequirement: null };
  }

  let firstViolations = null;
  for (const entry of payload.accepts) {
    const result = evaluateAcceptEntry(entry, policy);
    if (result.allowed) {
      return result;
    }
    if (!firstViolations) {
      firstViolations = result.violations;
    }
  }

  return {
    allowed: false,
    violations: firstViolations ?? [],
    normalizedRequirement: null,
  };
}
