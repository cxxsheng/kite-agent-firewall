/**
 * Kite Passport spending session policy engine.
 *
 * Enforces deterministic per-call, per-merchant, rolling time-window, and
 * lifetime session spending caps (all in exact BigInt base units), monotonic
 * clock checks, EIP-3009 validAfter/validBefore skew guards, persistent
 * (authorizer, nonce) replay prevention, and optional challenge binding.
 */

import {
  formatKiteAssetUnits,
  isSafePayToAddress,
  isValidEvmAddress,
  resolveKiteChain,
  usdToKiteAssetUnits,
} from './kite-networks.mjs';
import {
  computeTransferWithAuthorizationDigest,
  verifyAuthorizationMatchesChallenge,
} from './eip3009-digest.mjs';

const ZERO_ADDRESS = '0x0000000000000000000000000000000000000000';
const BYTES32_HEX_RE = /^0x[0-9a-fA-F]{64}$/;

export const DEFAULT_SESSION_POLICY = Object.freeze({
  network: 'eip155:2368',
  perCallMaxUsd: '0.25',
  windowMaxUsd: '1.00',
  sessionMaxUsd: '5.00',
  perMerchantMaxUsd: '0.50',
  merchantCapsUsd: null,
  windowSeconds: 3600,
  allowedMerchants: null,
  payerAddress: null,
  maxValidityWindowSeconds: 300,
  maxValidAfterSkewSeconds: 60,
  maxValidAfterPastSkewSeconds: 300,
  minRemainingValiditySeconds: 5,
});

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isNonZeroAddress(address) {
  return isValidEvmAddress(address) && address.toLowerCase() !== ZERO_ADDRESS;
}

function isNonNegativeSafeInteger(value) {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

/**
 * Validate and normalize a Kite Passport session policy into exact BigInt
 * asset base units and immutable lookup structures.
 */
export function normalizeSessionPolicy(policyInput = {}) {
  if (!isPlainObject(policyInput)) {
    throw new TypeError('Session policy must be a plain object');
  }
  const merged = { ...DEFAULT_SESSION_POLICY, ...policyInput };
  const chain = resolveKiteChain(merged.network);

  const perCallMaxUnits = usdToKiteAssetUnits(merged.perCallMaxUsd, chain);
  const windowMaxUnits = usdToKiteAssetUnits(merged.windowMaxUsd, chain);
  const sessionMaxUnits = usdToKiteAssetUnits(merged.sessionMaxUsd, chain);

  if (perCallMaxUnits > windowMaxUnits) {
    throw new RangeError(
      `perCallMaxUsd ($${merged.perCallMaxUsd}) cannot exceed windowMaxUsd ($${merged.windowMaxUsd})`
    );
  }
  if (windowMaxUnits > sessionMaxUnits) {
    throw new RangeError(
      `windowMaxUsd ($${merged.windowMaxUsd}) cannot exceed sessionMaxUsd ($${merged.sessionMaxUsd})`
    );
  }

  let perMerchantMaxUnits = null;
  if (merged.perMerchantMaxUsd !== null && merged.perMerchantMaxUsd !== undefined) {
    perMerchantMaxUnits = usdToKiteAssetUnits(merged.perMerchantMaxUsd, chain);
  }

  const merchantCapsUnits = new Map();
  if (merged.merchantCapsUsd !== null && merged.merchantCapsUsd !== undefined) {
    if (!isPlainObject(merged.merchantCapsUsd)) {
      throw new TypeError('Policy merchantCapsUsd must be a plain object mapping payTo to USD string');
    }
    for (const [merchant, capUsd] of Object.entries(merged.merchantCapsUsd)) {
      if (!isSafePayToAddress(merchant)) {
        throw new RangeError(`Invalid merchant address in merchantCapsUsd: ${merchant}`);
      }
      merchantCapsUnits.set(merchant.toLowerCase(), usdToKiteAssetUnits(capUsd, chain));
    }
  }

  let allowedMerchants = null;
  if (merged.allowedMerchants !== null && merged.allowedMerchants !== undefined) {
    if (!Array.isArray(merged.allowedMerchants) || merged.allowedMerchants.length === 0) {
      throw new TypeError('Policy allowedMerchants must be a non-empty array of addresses or null');
    }
    allowedMerchants = new Set(
      merged.allowedMerchants.map((addr) => {
        if (!isSafePayToAddress(addr)) {
          throw new RangeError(`Invalid address in policy allowedMerchants: ${addr}`);
        }
        return addr.toLowerCase();
      })
    );
  }

  let payerAddress = null;
  if (merged.payerAddress !== null && merged.payerAddress !== undefined) {
    if (!isNonZeroAddress(merged.payerAddress)) {
      throw new RangeError(`Invalid policy payerAddress: ${merged.payerAddress}`);
    }
    payerAddress = merged.payerAddress;
  }

  if (!Number.isSafeInteger(merged.windowSeconds) || merged.windowSeconds < 1) {
    throw new RangeError('Policy windowSeconds must be a positive safe integer');
  }
  if (
    !Number.isSafeInteger(merged.maxValidityWindowSeconds) ||
    merged.maxValidityWindowSeconds < 1
  ) {
    throw new RangeError('Policy maxValidityWindowSeconds must be a positive safe integer');
  }
  if (!isNonNegativeSafeInteger(merged.maxValidAfterSkewSeconds)) {
    throw new RangeError('Policy maxValidAfterSkewSeconds must be a non-negative safe integer');
  }
  let maxValidAfterPastSkewSeconds = null;
  if (
    merged.maxValidAfterPastSkewSeconds !== null &&
    merged.maxValidAfterPastSkewSeconds !== undefined
  ) {
    if (!isNonNegativeSafeInteger(merged.maxValidAfterPastSkewSeconds)) {
      throw new RangeError(
        'Policy maxValidAfterPastSkewSeconds must be a non-negative safe integer or null'
      );
    }
    maxValidAfterPastSkewSeconds = merged.maxValidAfterPastSkewSeconds;
  }
  if (
    !Number.isSafeInteger(merged.minRemainingValiditySeconds) ||
    merged.minRemainingValiditySeconds < 1 ||
    merged.minRemainingValiditySeconds > merged.maxValidityWindowSeconds
  ) {
    throw new RangeError(
      'Policy minRemainingValiditySeconds must be within [1, maxValidityWindowSeconds]'
    );
  }

  return Object.freeze({
    chain,
    network: chain.network,
    perCallMaxUnits,
    windowMaxUnits,
    sessionMaxUnits,
    perMerchantMaxUnits,
    merchantCapsUnits,
    windowSeconds: merged.windowSeconds,
    allowedMerchants,
    payerAddress,
    maxValidityWindowSeconds: merged.maxValidityWindowSeconds,
    maxValidAfterSkewSeconds: merged.maxValidAfterSkewSeconds,
    maxValidAfterPastSkewSeconds,
    minRemainingValiditySeconds: merged.minRemainingValiditySeconds,
  });
}

function nonceKey(authorizer, nonce) {
  return `${authorizer.toLowerCase()}:${nonce.toLowerCase()}`;
}

/**
 * Stateful spending session enforcing Kite Passport guardrails across a
 * sequence of EIP-3009 TransferWithAuthorization requests.
 */
export class KitePassportSession {
  #policy;
  #lastTimestampSeconds = null;
  #revoked = false;
  #revocationReason = null;
  #totalSpentUnits = 0n;
  #merchantSpentByAddress = new Map();
  #usedNonces = new Set();
  #entries = [];

  constructor(policyInput = {}) {
    this.#policy = normalizeSessionPolicy(policyInput);
  }

  get policy() {
    return this.#policy;
  }

  get isRevoked() {
    return this.#revoked;
  }

  get revocationReason() {
    return this.#revocationReason;
  }

  revoke(reason = 'Session revoked') {
    if (!this.#revoked) {
      this.#revoked = true;
      this.#revocationReason = typeof reason === 'string' && reason.trim()
        ? reason.trim()
        : 'Session revoked';
    }
    return this;
  }

  isNonceUsed(authorizer, nonce) {
    if (!isNonZeroAddress(authorizer)) {
      throw new RangeError('Authorizer must be a valid non-zero EVM address');
    }
    if (typeof nonce !== 'string' || !BYTES32_HEX_RE.test(nonce)) {
      throw new RangeError('Nonce must be a 32-byte hex string');
    }
    return this.#usedNonces.has(nonceKey(authorizer, nonce));
  }

  #rollingWindowSpent(nowSeconds) {
    if (!isNonNegativeSafeInteger(nowSeconds)) {
      return 0n;
    }
    let total = 0n;
    for (const entry of this.#entries) {
      if (nowSeconds - entry.timestampSeconds < this.#policy.windowSeconds) {
        total += entry.amountUnits;
      }
    }
    return total;
  }

  #evaluate(authorization, options, commit) {
    if (!isPlainObject(options)) {
      throw new TypeError('Evaluation options must be a plain object');
    }
    const policy = this.#policy;
    const chain = policy.chain;
    const violations = [];
    const add = (code, field, message) => violations.push({ code, field, message });

    if (this.#revoked) {
      add('SESSION_REVOKED', 'session', this.#revocationReason ?? 'Session revoked');
    }

    const nowSeconds = options.nowSeconds === undefined
      ? Math.floor(Date.now() / 1000)
      : options.nowSeconds;
    const nowValid = isNonNegativeSafeInteger(nowSeconds);
    if (!nowValid) {
      add(
        'INVALID_TIMESTAMP',
        'nowSeconds',
        `Timestamp must be a non-negative safe integer, received ${JSON.stringify(nowSeconds)}`
      );
    } else if (this.#lastTimestampSeconds !== null && nowSeconds < this.#lastTimestampSeconds) {
      add(
        'CLOCK_ROLLBACK_DETECTED',
        'nowSeconds',
        `Clock moved backward from ${this.#lastTimestampSeconds} to ${nowSeconds}`
      );
    }

    let computed;
    try {
      computed = computeTransferWithAuthorizationDigest(chain, authorization);
    } catch (err) {
      add('MALFORMED_AUTHORIZATION', 'authorization', err.message);
      return {
        allowed: false,
        committed: false,
        violations,
        digest: null,
        domainSeparator: null,
        structHash: null,
        normalizedAuthorization: null,
        snapshot: this.getSnapshot(nowValid ? nowSeconds : this.#lastTimestampSeconds ?? 0),
      };
    }

    const auth = computed.authorization;
    const fromLower = auth.from.toLowerCase();
    const toLower = auth.to.toLowerCase();
    const valueUnits = BigInt(auth.value);
    const validAfter = BigInt(auth.validAfter);
    const validBefore = BigInt(auth.validBefore);

    if (options.normalizedRequirement !== undefined) {
      if (
        !isPlainObject(options.normalizedRequirement) ||
        options.normalizedRequirement.network !== chain.network
      ) {
        add(
          'CHALLENGE_NETWORK_MISMATCH',
          'normalizedRequirement.network',
          `Challenge network ${JSON.stringify(options.normalizedRequirement?.network)} does not match session network ${chain.network}`
        );
      } else {
        const challengeCheck = verifyAuthorizationMatchesChallenge(
          authorization,
          options.normalizedRequirement
        );
        for (const v of challengeCheck.violations) {
          violations.push(v);
        }
      }
    }

    if (policy.payerAddress && fromLower !== policy.payerAddress.toLowerCase()) {
      add(
        'PAYER_MISMATCH',
        'from',
        `Authorization payer ${auth.from} does not match pinned session payer ${policy.payerAddress}`
      );
    }

    if (policy.allowedMerchants && !policy.allowedMerchants.has(toLower)) {
      add(
        'MERCHANT_NOT_ALLOWED',
        'to',
        `Merchant ${auth.to} is not in session allowedMerchants allowlist`
      );
    }

    const key = nonceKey(auth.from, auth.nonce);
    if (this.#usedNonces.has(key)) {
      add(
        'NONCE_REPLAY_DETECTED',
        'nonce',
        `Authorization nonce ${auth.nonce} was already used by ${auth.from}`
      );
    }

    if (nowValid) {
      const nowBig = BigInt(nowSeconds);
      if (validBefore < nowBig + BigInt(policy.minRemainingValiditySeconds)) {
        add(
          'AUTHORIZATION_EXPIRED_OR_EXPIRING',
          'validBefore',
          `Authorization validBefore (${auth.validBefore}) leaves fewer than ${policy.minRemainingValiditySeconds}s remaining at ${nowSeconds}`
        );
      }
      if (validBefore - validAfter > BigInt(policy.maxValidityWindowSeconds)) {
        add(
          'VALIDITY_WINDOW_TOO_WIDE',
          'validBefore',
          `Authorization validity window (${(validBefore - validAfter).toString()}s) exceeds session max (${policy.maxValidityWindowSeconds}s)`
        );
      }
      if (validAfter > nowBig + BigInt(policy.maxValidAfterSkewSeconds)) {
        add(
          'VALID_AFTER_FUTURE_SKEW',
          'validAfter',
          `Authorization validAfter (${auth.validAfter}) exceeds future skew limit (${policy.maxValidAfterSkewSeconds}s) beyond ${nowSeconds}`
        );
      }
      if (
        policy.maxValidAfterPastSkewSeconds !== null &&
        nowBig > validAfter + BigInt(policy.maxValidAfterPastSkewSeconds)
      ) {
        add(
          'VALID_AFTER_PAST_SKEW',
          'validAfter',
          `Authorization validAfter (${auth.validAfter}) exceeds past skew limit (${policy.maxValidAfterPastSkewSeconds}s) before ${nowSeconds}`
        );
      }
    }

    if (valueUnits > policy.perCallMaxUnits) {
      add(
        'PER_CALL_CAP_EXCEEDED',
        'value',
        `Amount ${formatKiteAssetUnits(valueUnits, chain)} ${chain.assetSymbol} exceeds per-call cap ${formatKiteAssetUnits(policy.perCallMaxUnits, chain)}`
      );
    }

    const merchantSpent = this.#merchantSpentByAddress.get(toLower) ?? 0n;
    const merchantCap = policy.merchantCapsUnits.has(toLower)
      ? policy.merchantCapsUnits.get(toLower)
      : policy.perMerchantMaxUnits;
    if (merchantCap !== null && merchantSpent + valueUnits > merchantCap) {
      add(
        'PER_MERCHANT_CAP_EXCEEDED',
        'to',
        `Cumulative spend for ${auth.to} (${formatKiteAssetUnits(merchantSpent + valueUnits, chain)} ${chain.assetSymbol}) exceeds merchant cap ${formatKiteAssetUnits(merchantCap, chain)}`
      );
    }

    const windowSpent = nowValid ? this.#rollingWindowSpent(nowSeconds) : 0n;
    if (nowValid && windowSpent + valueUnits > policy.windowMaxUnits) {
      add(
        'ROLLING_WINDOW_CAP_EXCEEDED',
        'value',
        `Rolling ${policy.windowSeconds}s window spend (${formatKiteAssetUnits(windowSpent + valueUnits, chain)} ${chain.assetSymbol}) exceeds window cap ${formatKiteAssetUnits(policy.windowMaxUnits, chain)}`
      );
    }

    if (this.#totalSpentUnits + valueUnits > policy.sessionMaxUnits) {
      add(
        'SESSION_CAP_EXCEEDED',
        'value',
        `Lifetime session spend (${formatKiteAssetUnits(this.#totalSpentUnits + valueUnits, chain)} ${chain.assetSymbol}) exceeds session cap ${formatKiteAssetUnits(policy.sessionMaxUnits, chain)}`
      );
    }

    const allowed = violations.length === 0;
    let committed = false;
    if (allowed && commit) {
      this.#lastTimestampSeconds = nowSeconds;
      this.#totalSpentUnits += valueUnits;
      this.#merchantSpentByAddress.set(toLower, merchantSpent + valueUnits);
      this.#usedNonces.add(key);
      this.#entries.push({
        timestampSeconds: nowSeconds,
        from: fromLower,
        to: toLower,
        amountUnits: valueUnits,
        nonce: auth.nonce,
        digest: computed.digest,
      });
      committed = true;
    }

    return {
      allowed,
      committed,
      violations,
      digest: computed.digest,
      domainSeparator: computed.domainSeparator,
      structHash: computed.structHash,
      normalizedAuthorization: auth,
      snapshot: this.getSnapshot(nowValid ? nowSeconds : this.#lastTimestampSeconds ?? 0),
    };
  }

  evaluateAuthorization(authorization, options = {}) {
    return this.#evaluate(authorization, options, false);
  }

  authorizeAndRecord(authorization, options = {}) {
    return this.#evaluate(authorization, options, true);
  }

  getSnapshot(nowSeconds = Math.floor(Date.now() / 1000)) {
    const policy = this.#policy;
    const chain = policy.chain;
    const effectiveNow = isNonNegativeSafeInteger(nowSeconds)
      ? nowSeconds
      : this.#lastTimestampSeconds ?? 0;
    const windowSpentUnits = this.#rollingWindowSpent(effectiveNow);
    const remainingWindowUnits = policy.windowMaxUnits > windowSpentUnits
      ? policy.windowMaxUnits - windowSpentUnits
      : 0n;
    const remainingSessionUnits = policy.sessionMaxUnits > this.#totalSpentUnits
      ? policy.sessionMaxUnits - this.#totalSpentUnits
      : 0n;

    return {
      network: chain.network,
      assetSymbol: chain.assetSymbol,
      revoked: this.#revoked,
      totalSpentUnits: this.#totalSpentUnits.toString(),
      totalSpentFormatted: formatKiteAssetUnits(this.#totalSpentUnits, chain),
      remainingSessionUnits: remainingSessionUnits.toString(),
      remainingSessionFormatted: formatKiteAssetUnits(remainingSessionUnits, chain),
      rollingWindowSpentUnits: windowSpentUnits.toString(),
      rollingWindowSpentFormatted: formatKiteAssetUnits(windowSpentUnits, chain),
      remainingWindowUnits: remainingWindowUnits.toString(),
      remainingWindowFormatted: formatKiteAssetUnits(remainingWindowUnits, chain),
      recordedSpendCount: this.#entries.length,
      usedNonceCount: this.#usedNonces.size,
    };
  }
}

export function createPassportSession(policyInput = {}) {
  return new KitePassportSession(policyInput);
}
