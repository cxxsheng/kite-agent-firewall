/**
 * Pure-Node Ethereum Keccak-256 (Keccak-f[1600], 0x01 domain padding) and
 * EIP-712 / EIP-3009 TransferWithAuthorization digest calculator & verifier.
 *
 * Zero external runtime dependencies. Matches live on-chain DOMAIN_SEPARATOR()
 * values for KiteAI Mainnet USDC.e (eip155:2366) and Testnet pieUSD (eip155:2368).
 */

import {
  isSafePayToAddress,
  isValidEvmAddress,
  resolveKiteChain,
} from './kite-networks.mjs';

export const EIP712_DOMAIN_TYPEHASH =
  '0x8b73c3c69bb8fe3d512ecc4cf759cc79239f7b179b0ffacaa9a75d522b39400f';
export const TRANSFER_WITH_AUTHORIZATION_TYPEHASH =
  '0x7c7c6cdb67a18743f49ec6fa9b35f50d52ed05cbed4cc592e13b44501c1a2267';

// Verified against eth_call DOMAIN_SEPARATOR() (0x3644e515) on official Kite contracts.
export const KITE_MAINNET_DOMAIN_SEPARATOR =
  '0x5d955afb663de40bd0780e115f3d5fa9ad612419f55c0c4a177f40b4f0f69a6d';
export const KITE_TESTNET_DOMAIN_SEPARATOR =
  '0x05232467797ecde6282391272b5d100ae7d753bdd45f3ff4f895b5c32e76b182';

export const MAX_UINT256 = (1n << 256n) - 1n;

const ZERO_ADDRESS = '0x0000000000000000000000000000000000000000';
const EVEN_HEX_RE = /^0x(?:[0-9a-fA-F]{2})*$/;
const BYTES32_HEX_RE = /^0x[0-9a-fA-F]{64}$/;
const ZERO_BYTES32_RE = /^0x0{64}$/i;
const INTEGER_STRING_RE = /^\d+$/;

const KECCAK_RATE_BYTES = 136;
const KECCAK_RATE_LANES = KECCAK_RATE_BYTES / 8;
const MASK64 = 0xffffffffffffffffn;

const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const KECCAK_ROTC = [
  1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
  27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];
const KECCAK_PILN = [
  10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
  15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

function rotl64(value, shift) {
  const s = BigInt(shift);
  return ((value << s) | (value >> (64n - s))) & MASK64;
}

function keccakF1600(state) {
  const bc = new Array(5);
  for (let round = 0; round < 24; round++) {
    for (let i = 0; i < 5; i++) {
      bc[i] = state[i] ^ state[i + 5] ^ state[i + 10] ^ state[i + 15] ^ state[i + 20];
    }
    for (let i = 0; i < 5; i++) {
      const t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
      for (let j = 0; j < 25; j += 5) {
        state[j + i] ^= t;
      }
    }
    let t = state[1];
    for (let i = 0; i < 24; i++) {
      const j = KECCAK_PILN[i];
      const tmp = state[j];
      state[j] = rotl64(t, KECCAK_ROTC[i]);
      t = tmp;
    }
    for (let j = 0; j < 25; j += 5) {
      for (let i = 0; i < 5; i++) {
        bc[i] = state[j + i];
      }
      for (let i = 0; i < 5; i++) {
        state[j + i] ^= (~bc[(i + 1) % 5] & MASK64) & bc[(i + 2) % 5];
      }
    }
    state[0] ^= KECCAK_RC[round];
  }
}

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Decode an even-length 0x-prefixed hexadecimal string into a Buffer.
 */
export function hexToBytes(hex) {
  if (typeof hex !== 'string') {
    throw new TypeError('Hex input must be a string');
  }
  if (!EVEN_HEX_RE.test(hex)) {
    throw new SyntaxError('Hex input must be a 0x-prefixed even-length hexadecimal string');
  }
  return Buffer.from(hex.slice(2), 'hex');
}

/**
 * Compute raw 32-byte Ethereum Keccak-256 digest (Keccak padding byte 0x01,
 * distinct from NIST SHA3-256's 0x06 padding).
 */
export function keccak256Bytes(input) {
  let bytes;
  if (typeof input === 'string') {
    bytes = Buffer.from(input, 'utf8');
  } else if (input instanceof Uint8Array) {
    bytes = Buffer.from(input.buffer, input.byteOffset, input.byteLength);
  } else {
    throw new TypeError('keccak256 input must be a UTF-8 string or Uint8Array');
  }

  const state = new Array(25).fill(0n);
  const paddedLen = bytes.length + (KECCAK_RATE_BYTES - (bytes.length % KECCAK_RATE_BYTES));
  const buf = Buffer.alloc(paddedLen);
  bytes.copy(buf);
  buf[bytes.length] = 0x01;
  buf[paddedLen - 1] |= 0x80;

  for (let offset = 0; offset < paddedLen; offset += KECCAK_RATE_BYTES) {
    for (let i = 0; i < KECCAK_RATE_LANES; i++) {
      state[i] ^= buf.readBigUInt64LE(offset + i * 8);
    }
    keccakF1600(state);
  }

  const out = Buffer.alloc(32);
  for (let i = 0; i < 4; i++) {
    out.writeBigUInt64LE(state[i], i * 8);
  }
  return out;
}

/**
 * Compute 0x-prefixed lowercase hex Ethereum Keccak-256 digest.
 */
export function keccak256(input) {
  return `0x${keccak256Bytes(input).toString('hex')}`;
}

function encodeUint256Word(value) {
  return Buffer.from(value.toString(16).padStart(64, '0'), 'hex');
}

function encodeAddressWord(address) {
  return Buffer.from(address.slice(2).toLowerCase().padStart(64, '0'), 'hex');
}

function parseUint256(value, field, { allowNumber = false, min = 0n } = {}) {
  let parsed;
  if (typeof value === 'bigint') {
    parsed = value;
  } else if (typeof value === 'string') {
    if (!INTEGER_STRING_RE.test(value)) {
      throw new RangeError(`${field} must be a canonical base-10 integer string`);
    }
    parsed = BigInt(value);
  } else if (allowNumber && typeof value === 'number') {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new RangeError(`${field} must be a non-negative safe integer`);
    }
    parsed = BigInt(value);
  } else {
    const allowed = allowNumber ? 'BigInt, safe integer, or integer string' : 'BigInt or integer string';
    throw new TypeError(`${field} must be a ${allowed}`);
  }

  if (parsed < min || parsed > MAX_UINT256) {
    throw new RangeError(`${field} must be within [${min.toString()}, 2^256 - 1]`);
  }
  return parsed;
}

function normalizeDomain(domainOrNetwork) {
  let candidate;
  if (typeof domainOrNetwork === 'string') {
    const chain = resolveKiteChain(domainOrNetwork);
    candidate = {
      name: chain.eip712Domain.name,
      version: chain.eip712Domain.version,
      chainId: chain.chainId,
      verifyingContract: chain.assetAddress,
    };
  } else if (isPlainObject(domainOrNetwork) && isPlainObject(domainOrNetwork.eip712Domain)) {
    candidate = {
      name: domainOrNetwork.eip712Domain.name,
      version: domainOrNetwork.eip712Domain.version,
      chainId: domainOrNetwork.chainId,
      verifyingContract: domainOrNetwork.assetAddress,
    };
  } else if (isPlainObject(domainOrNetwork)) {
    candidate = domainOrNetwork;
  } else {
    throw new TypeError('Domain must be a Kite network identifier, chain descriptor, or EIP-712 domain object');
  }

  if (typeof candidate.name !== 'string' || candidate.name.length === 0) {
    throw new TypeError('EIP-712 domain name must be a non-empty string');
  }
  if (typeof candidate.version !== 'string' || candidate.version.length === 0) {
    throw new TypeError('EIP-712 domain version must be a non-empty string');
  }
  const chainId = parseUint256(candidate.chainId, 'chainId', { allowNumber: true, min: 1n });
  if (
    !isValidEvmAddress(candidate.verifyingContract) ||
    candidate.verifyingContract.toLowerCase() === ZERO_ADDRESS
  ) {
    throw new RangeError('EIP-712 verifyingContract must be a valid non-zero EVM address');
  }

  return {
    name: candidate.name,
    version: candidate.version,
    chainId,
    verifyingContract: candidate.verifyingContract,
  };
}

function normalizeAuthorization(authorization) {
  if (!isPlainObject(authorization)) {
    throw new TypeError('Authorization must be a plain object');
  }
  if (!isValidEvmAddress(authorization.from) || authorization.from.toLowerCase() === ZERO_ADDRESS) {
    throw new RangeError('Authorization from must be a valid non-zero EVM address');
  }
  if (!isSafePayToAddress(authorization.to)) {
    throw new RangeError('Authorization to must be a valid non-burn EVM address');
  }
  const value = parseUint256(authorization.value, 'value', { allowNumber: false, min: 1n });
  const validAfter = parseUint256(authorization.validAfter, 'validAfter', { allowNumber: true, min: 0n });
  const validBefore = parseUint256(authorization.validBefore, 'validBefore', { allowNumber: true, min: 0n });
  if (validBefore <= validAfter) {
    throw new RangeError('Authorization validBefore must be strictly greater than validAfter');
  }
  if (
    typeof authorization.nonce !== 'string' ||
    !BYTES32_HEX_RE.test(authorization.nonce) ||
    ZERO_BYTES32_RE.test(authorization.nonce)
  ) {
    throw new RangeError('Authorization nonce must be a non-zero 32-byte hex string');
  }

  return {
    from: authorization.from,
    to: authorization.to,
    value,
    validAfter,
    validBefore,
    nonce: authorization.nonce.toLowerCase(),
  };
}

/**
 * Compute the EIP-712 DOMAIN_SEPARATOR hash for a Kite network identifier,
 * chain descriptor, or explicit { name, version, chainId, verifyingContract } object.
 */
export function computeEip712DomainSeparator(domainOrNetwork) {
  const domain = normalizeDomain(domainOrNetwork);
  const encoded = Buffer.concat([
    hexToBytes(EIP712_DOMAIN_TYPEHASH),
    keccak256Bytes(domain.name),
    keccak256Bytes(domain.version),
    encodeUint256Word(domain.chainId),
    encodeAddressWord(domain.verifyingContract),
  ]);
  return `0x${keccak256Bytes(encoded).toString('hex')}`;
}

/**
 * Compute the EIP-712 struct hash for an EIP-3009 TransferWithAuthorization message.
 */
export function computeTransferWithAuthorizationStructHash(authorization) {
  const auth = normalizeAuthorization(authorization);
  const encoded = Buffer.concat([
    hexToBytes(TRANSFER_WITH_AUTHORIZATION_TYPEHASH),
    encodeAddressWord(auth.from),
    encodeAddressWord(auth.to),
    encodeUint256Word(auth.value),
    encodeUint256Word(auth.validAfter),
    encodeUint256Word(auth.validBefore),
    hexToBytes(auth.nonce),
  ]);
  return `0x${keccak256Bytes(encoded).toString('hex')}`;
}

/**
 * Compute the full EIP-712 signing digest keccak256(0x1901 || domainSeparator || structHash)
 * for an EIP-3009 TransferWithAuthorization message.
 */
export function computeTransferWithAuthorizationDigest(domainOrNetwork, authorization) {
  const domain = normalizeDomain(domainOrNetwork);
  const auth = normalizeAuthorization(authorization);
  const domainSeparator = computeEip712DomainSeparator(domain);
  const structHash = computeTransferWithAuthorizationStructHash(auth);
  const digest = `0x${keccak256Bytes(
    Buffer.concat([
      Buffer.from([0x19, 0x01]),
      hexToBytes(domainSeparator),
      hexToBytes(structHash),
    ])
  ).toString('hex')}`;

  return {
    digest,
    domainSeparator,
    structHash,
    domain: {
      name: domain.name,
      version: domain.version,
      chainId:
        domain.chainId <= BigInt(Number.MAX_SAFE_INTEGER)
          ? Number(domain.chainId)
          : domain.chainId.toString(),
      verifyingContract: domain.verifyingContract,
    },
    authorization: {
      from: auth.from,
      to: auth.to,
      value: auth.value.toString(),
      validAfter: auth.validAfter.toString(),
      validBefore: auth.validBefore.toString(),
      nonce: auth.nonce,
    },
  };
}

/**
 * Verify that an outgoing EIP-3009 TransferWithAuthorization exactly matches a
 * firewall-approved normalizedRequirement from evaluatePaymentChallenge().
 */
export function verifyAuthorizationMatchesChallenge(
  authorization,
  normalizedRequirement,
  options = {}
) {
  if (
    !isPlainObject(normalizedRequirement) ||
    typeof normalizedRequirement.network !== 'string' ||
    !isSafePayToAddress(normalizedRequirement.payTo) ||
    normalizedRequirement.amountUnits === undefined ||
    !Number.isSafeInteger(normalizedRequirement.maxTimeoutSeconds) ||
    normalizedRequirement.maxTimeoutSeconds < 1
  ) {
    throw new TypeError('Valid normalizedRequirement from evaluatePaymentChallenge is required');
  }

  const requiredAmount = parseUint256(normalizedRequirement.amountUnits, 'amountUnits', {
    allowNumber: false,
    min: 1n,
  });
  const violations = [];
  const add = (code, field, message) => violations.push({ code, field, message });

  let computed;
  try {
    computed = computeTransferWithAuthorizationDigest(
      normalizedRequirement.network,
      authorization
    );
  } catch (err) {
    add('MALFORMED_AUTHORIZATION', 'authorization', err.message);
    return {
      allowed: false,
      violations,
      digest: null,
      domainSeparator: null,
      structHash: null,
      normalizedAuthorization: null,
    };
  }

  const auth = computed.authorization;
  if (auth.to.toLowerCase() !== normalizedRequirement.payTo.toLowerCase()) {
    add(
      'PAY_TO_MISMATCH',
      'to',
      `Authorization recipient ${auth.to} does not match challenge payTo ${normalizedRequirement.payTo}`
    );
  }

  if (BigInt(auth.value) !== requiredAmount) {
    add(
      'AMOUNT_MISMATCH',
      'value',
      `Authorization value ${auth.value} does not match challenge amount ${requiredAmount.toString()}`
    );
  }

  const windowSeconds = BigInt(auth.validBefore) - BigInt(auth.validAfter);
  if (windowSeconds > BigInt(normalizedRequirement.maxTimeoutSeconds)) {
    add(
      'TIMEOUT_WINDOW_EXCEEDED',
      'validBefore',
      `Authorization validity window (${windowSeconds.toString()}s) exceeds challenge maxTimeoutSeconds (${normalizedRequirement.maxTimeoutSeconds}s)`
    );
  }

  if (options.nowSeconds !== undefined) {
    const nowSeconds = parseUint256(options.nowSeconds, 'nowSeconds', {
      allowNumber: true,
      min: 0n,
    });
    const maxClockSkewSeconds = parseUint256(
      options.maxClockSkewSeconds ?? 60,
      'maxClockSkewSeconds',
      { allowNumber: true, min: 0n }
    );
    if (BigInt(auth.validBefore) <= nowSeconds) {
      add(
        'AUTHORIZATION_EXPIRED',
        'validBefore',
        `Authorization validBefore (${auth.validBefore}) is not after current time (${nowSeconds.toString()})`
      );
    }
    if (BigInt(auth.validAfter) > nowSeconds + maxClockSkewSeconds) {
      add(
        'VALID_AFTER_TOO_FAR_IN_FUTURE',
        'validAfter',
        `Authorization validAfter (${auth.validAfter}) exceeds allowed skew beyond ${nowSeconds.toString()}`
      );
    }
  }

  return {
    allowed: violations.length === 0,
    violations,
    digest: computed.digest,
    domainSeparator: computed.domainSeparator,
    structHash: computed.structHash,
    normalizedAuthorization: auth,
  };
}
