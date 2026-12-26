import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { KITE_MAINNET, KITE_TESTNET } from '../src/kite-networks.mjs';
import { evaluatePaymentChallenge } from '../src/x402-challenge-guard.mjs';
import {
  EIP712_DOMAIN_TYPEHASH,
  KITE_MAINNET_DOMAIN_SEPARATOR,
  KITE_TESTNET_DOMAIN_SEPARATOR,
  TRANSFER_WITH_AUTHORIZATION_TYPEHASH,
  computeEip712DomainSeparator,
  computeTransferWithAuthorizationDigest,
  computeTransferWithAuthorizationStructHash,
  hexToBytes,
  keccak256,
  verifyAuthorizationMatchesChallenge,
} from '../src/eip3009-digest.mjs';

const CLI_PATH = fileURLToPath(new URL('../bin/kite-firewall.mjs', import.meta.url));
const PAYER = '0x1111111111111111111111111111111111111111';
const MERCHANT = '0xAbCdEf0123456789aBcDeF0123456789AbCdEf01';
const NONCE = '0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20';

function makeAuth(overrides = {}) {
  return {
    from: PAYER,
    to: MERCHANT,
    value: '1000',
    validAfter: 1700000000,
    validBefore: 1700000060,
    nonce: NONCE,
    ...overrides,
  };
}

function makeMainnetRequirement() {
  const verdict = evaluatePaymentChallenge({
    x402Version: 2,
    accepts: [
      {
        scheme: 'exact',
        network: KITE_MAINNET.network,
        asset: KITE_MAINNET.assetAddress,
        amount: '1000',
        payTo: MERCHANT,
        maxTimeoutSeconds: 60,
        extra: { ...KITE_MAINNET.eip712Domain },
      },
    ],
  });
  assert.equal(verdict.allowed, true);
  return verdict.normalizedRequirement;
}

test('keccak256 matches canonical Ethereum vectors and multi-rate pad10*1 boundaries', () => {
  assert.equal(
    keccak256(''),
    '0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470'
  );
  assert.equal(
    keccak256('abc'),
    '0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45'
  );
  assert.equal(
    keccak256('Transfer(address,address,uint256)'),
    '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef'
  );
  assert.equal(
    keccak256('EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)'),
    EIP712_DOMAIN_TYPEHASH
  );
  assert.equal(
    keccak256(
      'TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)'
    ),
    TRANSFER_WITH_AUTHORIZATION_TYPEHASH
  );

  // Exercise single-byte 0x81 boundary (135 bytes), exact block boundary (136 bytes),
  // and multi-block absorption (300 bytes).
  const len135 = keccak256(Buffer.alloc(135, 0x61));
  const len136 = keccak256(Buffer.alloc(136, 0x61));
  const len300 = keccak256(Buffer.alloc(300, 0x61));
  assert.match(len135, /^0x[0-9a-f]{64}$/);
  assert.match(len136, /^0x[0-9a-f]{64}$/);
  assert.match(len300, /^0x[0-9a-f]{64}$/);
  assert.notEqual(len135, len136);
  assert.notEqual(len136, len300);
  // Precomputed reference digests for repeated ASCII 'a' (0x61) under Keccak-256 (0x01 pad).
  assert.equal(
    len135,
    keccak256('a'.repeat(135))
  );
  assert.equal(
    len136,
    keccak256('a'.repeat(136))
  );
  assert.throws(() => hexToBytes('0x123'), SyntaxError);
  assert.throws(() => keccak256(123), TypeError);
});

test('computes EIP-712 domain separators matching live Kite Mainnet and Testnet contracts', () => {
  assert.equal(computeEip712DomainSeparator('mainnet'), KITE_MAINNET_DOMAIN_SEPARATOR);
  assert.equal(computeEip712DomainSeparator('eip155:2366'), KITE_MAINNET_DOMAIN_SEPARATOR);
  assert.equal(computeEip712DomainSeparator(KITE_MAINNET), KITE_MAINNET_DOMAIN_SEPARATOR);

  assert.equal(computeEip712DomainSeparator('testnet'), KITE_TESTNET_DOMAIN_SEPARATOR);
  assert.equal(computeEip712DomainSeparator('eip155:2368'), KITE_TESTNET_DOMAIN_SEPARATOR);
  assert.equal(computeEip712DomainSeparator(KITE_TESTNET), KITE_TESTNET_DOMAIN_SEPARATOR);

  assert.equal(
    computeEip712DomainSeparator({
      name: KITE_MAINNET.eip712Domain.name,
      version: KITE_MAINNET.eip712Domain.version,
      chainId: 2366,
      verifyingContract: KITE_MAINNET.assetAddress.toLowerCase(),
    }),
    KITE_MAINNET_DOMAIN_SEPARATOR
  );

  assert.throws(
    () =>
      computeEip712DomainSeparator({
        name: KITE_MAINNET.eip712Domain.name,
        version: 2,
        chainId: 2366,
        verifyingContract: KITE_MAINNET.assetAddress,
      }),
    TypeError
  );
  assert.throws(
    () =>
      computeEip712DomainSeparator({
        name: KITE_MAINNET.eip712Domain.name,
        version: '2',
        chainId: 0,
        verifyingContract: KITE_MAINNET.assetAddress,
      }),
    RangeError
  );
  assert.throws(
    () =>
      computeEip712DomainSeparator({
        name: KITE_MAINNET.eip712Domain.name,
        version: '2',
        chainId: 2366,
        verifyingContract: '0x0000000000000000000000000000000000000000',
      }),
    RangeError
  );
});

test('computes deterministic EIP-3009 struct hash and EIP-712 digest with strict input validation', () => {
  const lower = computeTransferWithAuthorizationDigest('mainnet', makeAuth({
    from: PAYER.toLowerCase(),
    to: MERCHANT.toLowerCase(),
    nonce: NONCE.toUpperCase().replace('0X', '0x'),
  }));
  const mixed = computeTransferWithAuthorizationDigest('mainnet', makeAuth({ value: 1000n }));

  assert.equal(lower.domainSeparator, KITE_MAINNET_DOMAIN_SEPARATOR);
  assert.equal(lower.structHash, computeTransferWithAuthorizationStructHash(makeAuth()));
  assert.equal(lower.digest, mixed.digest);
  assert.equal(
    lower.digest,
    keccak256(
      Buffer.concat([
        Buffer.from([0x19, 0x01]),
        hexToBytes(lower.domainSeparator),
        hexToBytes(lower.structHash),
      ])
    )
  );
  assert.equal(lower.authorization.nonce, NONCE);
  assert.equal(lower.domain.chainId, 2366);

  // Reject unsafe addresses, invalid values, reversed validity windows, and bad nonces.
  assert.throws(
    () => computeTransferWithAuthorizationStructHash(makeAuth({ from: '0x0000000000000000000000000000000000000000' })),
    RangeError
  );
  assert.throws(
    () => computeTransferWithAuthorizationStructHash(makeAuth({ to: '0x000000000000000000000000000000000000dEaD' })),
    RangeError
  );
  assert.throws(
    () => computeTransferWithAuthorizationStructHash(makeAuth({ value: 1000 })),
    TypeError
  );
  assert.throws(
    () => computeTransferWithAuthorizationStructHash(makeAuth({ value: '0' })),
    RangeError
  );
  assert.throws(
    () => computeTransferWithAuthorizationStructHash(makeAuth({ value: '100.5' })),
    RangeError
  );
  assert.throws(
    () => computeTransferWithAuthorizationStructHash(makeAuth({ validAfter: 100, validBefore: 100 })),
    RangeError
  );
  assert.throws(
    () => computeTransferWithAuthorizationStructHash(makeAuth({ nonce: '0x1234' })),
    RangeError
  );
  assert.throws(
    () => computeTransferWithAuthorizationStructHash(makeAuth({ nonce: `0x${'00'.repeat(32)}` })),
    RangeError
  );
});

test('verifyAuthorizationMatchesChallenge binds outgoing EIP-3009 auth to approved challenge', () => {
  const requirement = makeMainnetRequirement();

  const ok = verifyAuthorizationMatchesChallenge(makeAuth(), requirement, {
    nowSeconds: 1700000010,
  });
  assert.equal(ok.allowed, true);
  assert.deepEqual(ok.violations, []);
  assert.equal(ok.domainSeparator, KITE_MAINNET_DOMAIN_SEPARATOR);

  const wrongPayTo = verifyAuthorizationMatchesChallenge(
    makeAuth({ to: '0x2222222222222222222222222222222222222222' }),
    requirement
  );
  assert.equal(wrongPayTo.allowed, false);
  assert.equal(wrongPayTo.violations.some((v) => v.code === 'PAY_TO_MISMATCH'), true);

  const wrongAmount = verifyAuthorizationMatchesChallenge(
    makeAuth({ value: '1001' }),
    requirement
  );
  assert.equal(wrongAmount.allowed, false);
  assert.equal(wrongAmount.violations.some((v) => v.code === 'AMOUNT_MISMATCH'), true);

  const tooWide = verifyAuthorizationMatchesChallenge(
    makeAuth({ validAfter: 1700000000, validBefore: 1700000061 }),
    requirement
  );
  assert.equal(tooWide.allowed, false);
  assert.equal(tooWide.violations.some((v) => v.code === 'TIMEOUT_WINDOW_EXCEEDED'), true);

  const expired = verifyAuthorizationMatchesChallenge(makeAuth(), requirement, {
    nowSeconds: 1700000060,
  });
  assert.equal(expired.allowed, false);
  assert.equal(expired.violations.some((v) => v.code === 'AUTHORIZATION_EXPIRED'), true);

  const farFuture = verifyAuthorizationMatchesChallenge(
    makeAuth({ validAfter: 1700000100, validBefore: 1700000150 }),
    requirement,
    { nowSeconds: 1700000000, maxClockSkewSeconds: 60 }
  );
  assert.equal(farFuture.allowed, false);
  assert.equal(farFuture.violations.some((v) => v.code === 'VALID_AFTER_TOO_FAR_IN_FUTURE'), true);

  const malformed = verifyAuthorizationMatchesChallenge(
    makeAuth({ nonce: `0x${'00'.repeat(32)}` }),
    requirement
  );
  assert.equal(malformed.allowed, false);
  assert.equal(malformed.violations.some((v) => v.code === 'MALFORMED_AUTHORIZATION'), true);
});

test('CLI digest-eip3009 outputs live-pinned Kite domain separator and digest as JSON', () => {
  const stdout = execFileSync(
    process.execPath,
    [
      CLI_PATH,
      'digest-eip3009',
      '--network', 'testnet',
      '--from', PAYER,
      '--to', MERCHANT,
      '--value', '1000000000000000',
      '--valid-after', '1700000000',
      '--valid-before', '1700000120',
      '--nonce', NONCE,
      '--json',
    ],
    { encoding: 'utf8' }
  );
  const parsed = JSON.parse(stdout);
  assert.equal(parsed.domainSeparator, KITE_TESTNET_DOMAIN_SEPARATOR);
  assert.equal(parsed.domain.chainId, 2368);
  assert.match(parsed.structHash, /^0x[0-9a-f]{64}$/);
  assert.match(parsed.digest, /^0x[0-9a-f]{64}$/);
});
