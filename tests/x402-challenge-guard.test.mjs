import assert from 'node:assert/strict';
import test from 'node:test';
import { KITE_MAINNET, KITE_TESTNET } from '../src/kite-networks.mjs';
import {
  MAX_CHALLENGE_HEADER_BYTES,
  decodePaymentRequiredHeader,
  evaluatePaymentChallenge,
} from '../src/x402-challenge-guard.mjs';

const VALID_PAY_TO = '0xAbCdEf0123456789aBcDeF0123456789AbCdEf01';

function makeMainnetChallenge(overrides = {}, acceptOverrides = {}) {
  return {
    x402Version: 2,
    accepts: [
      {
        scheme: 'exact',
        network: KITE_MAINNET.network,
        asset: KITE_MAINNET.assetAddress,
        amount: '1000',
        payTo: VALID_PAY_TO,
        maxTimeoutSeconds: 60,
        extra: { ...KITE_MAINNET.eip712Domain },
        ...acceptOverrides,
      },
    ],
    ...overrides,
  };
}

function encodeHeader(obj) {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64');
}

function hasViolation(result, code) {
  return result.violations.some((v) => v.code === code);
}

test('allows a valid Kite mainnet USDC.e x402 v2 base64 header', () => {
  const header = encodeHeader(makeMainnetChallenge());
  const verdict = evaluatePaymentChallenge(header, {
    maxPerCallUsd: '0.01',
    allowedPayTo: [VALID_PAY_TO.toLowerCase()],
  });
  assert.equal(verdict.allowed, true);
  assert.deepEqual(verdict.violations, []);
  assert.equal(verdict.normalizedRequirement.network, 'eip155:2366');
  assert.equal(verdict.normalizedRequirement.amountFormatted, '0.001');
  assert.equal(verdict.normalizedRequirement.assetSymbol, 'USDC.e');
});

test('allows a valid Kite testnet pieUSD x402 v2 challenge', () => {
  const challenge = {
    x402Version: 2,
    accepts: [
      {
        scheme: 'exact',
        network: KITE_TESTNET.network,
        asset: KITE_TESTNET.assetAddress,
        amount: '1000000000000000',
        payTo: VALID_PAY_TO,
        maxTimeoutSeconds: 120,
        extra: { ...KITE_TESTNET.eip712Domain },
      },
    ],
  };
  const verdict = evaluatePaymentChallenge(challenge, {
    allowedNetworks: ['eip155:2368'],
    maxPerCallUsd: '0.001',
  });
  assert.equal(verdict.allowed, true);
  assert.equal(verdict.normalizedRequirement.amountFormatted, '0.001');
  assert.equal(verdict.normalizedRequirement.assetSymbol, 'pieUSD');
});

test('blocks x402 version downgrade and unsupported payment scheme', () => {
  const v1 = evaluatePaymentChallenge(makeMainnetChallenge({ x402Version: 1 }));
  assert.equal(v1.allowed, false);
  assert.equal(hasViolation(v1, 'X402_VERSION_DOWNGRADE'), true);

  const badScheme = evaluatePaymentChallenge(
    makeMainnetChallenge({}, { scheme: 'streaming' })
  );
  assert.equal(badScheme.allowed, false);
  assert.equal(hasViolation(badScheme, 'UNSUPPORTED_SCHEME'), true);
});

test('blocks untrusted network and rogue settlement asset swap', () => {
  const wrongNet = evaluatePaymentChallenge(
    makeMainnetChallenge({}, { network: 'eip155:8453' })
  );
  assert.equal(wrongNet.allowed, false);
  assert.equal(hasViolation(wrongNet, 'UNTRUSTED_NETWORK'), true);

  const rogueAsset = evaluatePaymentChallenge(
    makeMainnetChallenge(
      {},
      { asset: '0x9999999999999999999999999999999999999999' }
    )
  );
  assert.equal(rogueAsset.allowed, false);
  assert.equal(hasViolation(rogueAsset, 'ROGUE_SETTLEMENT_ASSET'), true);
});

test('blocks EIP-712 domain spoofing (name/version mismatch or numeric version)', () => {
  const spoofName = evaluatePaymentChallenge(
    makeMainnetChallenge({}, { extra: { name: 'Fake USDC', version: '2' } })
  );
  assert.equal(spoofName.allowed, false);
  assert.equal(hasViolation(spoofName, 'EIP712_DOMAIN_SPOOF'), true);

  const numericVersion = evaluatePaymentChallenge(
    makeMainnetChallenge(
      {},
      { extra: { name: KITE_MAINNET.eip712Domain.name, version: 2 } }
    )
  );
  assert.equal(numericVersion.allowed, false);
  assert.equal(hasViolation(numericVersion, 'EIP712_DOMAIN_SPOOF'), true);
});

test('enforces exact BigInt ceiling boundary and rejects invalid amounts', () => {
  const atCeiling = evaluatePaymentChallenge(
    makeMainnetChallenge({}, { amount: '1000000' }),
    { maxPerCallUsd: '1.00' }
  );
  assert.equal(atCeiling.allowed, true);

  const overByOneUnit = evaluatePaymentChallenge(
    makeMainnetChallenge({}, { amount: '1000001' }),
    { maxPerCallUsd: '1.00' }
  );
  assert.equal(overByOneUnit.allowed, false);
  assert.equal(hasViolation(overByOneUnit, 'AMOUNT_EXCEEDS_CEILING'), true);

  const zero = evaluatePaymentChallenge(makeMainnetChallenge({}, { amount: '0' }));
  assert.equal(zero.allowed, false);
  assert.equal(hasViolation(zero, 'INVALID_AMOUNT'), true);

  const floatAmt = evaluatePaymentChallenge(
    makeMainnetChallenge({}, { amount: '100.5' })
  );
  assert.equal(floatAmt.allowed, false);
  assert.equal(hasViolation(floatAmt, 'INVALID_AMOUNT'), true);
});

test('blocks zero address, burn address, and unapproved payTo recipients', () => {
  for (const addr of [
    '0x0000000000000000000000000000000000000000',
    '0x000000000000000000000000000000000000dead',
  ]) {
    const res = evaluatePaymentChallenge(makeMainnetChallenge({}, { payTo: addr }));
    assert.equal(res.allowed, false);
    assert.equal(hasViolation(res, 'UNSAFE_PAY_TO'), true);
  }

  const unlisted = evaluatePaymentChallenge(makeMainnetChallenge(), {
    allowedPayTo: ['0x1111111111111111111111111111111111111111'],
  });
  assert.equal(unlisted.allowed, false);
  assert.equal(hasViolation(unlisted, 'UNSAFE_PAY_TO'), true);
});

test('blocks unsafe timeout windows', () => {
  const tooShort = evaluatePaymentChallenge(
    makeMainnetChallenge({}, { maxTimeoutSeconds: 5 })
  );
  assert.equal(tooShort.allowed, false);
  assert.equal(hasViolation(tooShort, 'UNSAFE_TIMEOUT_WINDOW'), true);

  const tooLong = evaluatePaymentChallenge(
    makeMainnetChallenge({}, { maxTimeoutSeconds: 3600 })
  );
  assert.equal(tooLong.allowed, false);
  assert.equal(hasViolation(tooLong, 'UNSAFE_TIMEOUT_WINDOW'), true);
});

test('rejects malformed, non-base64, oversized, and non-object headers', () => {
  assert.throws(() => decodePaymentRequiredHeader('not!base64'), SyntaxError);
  assert.throws(
    () => decodePaymentRequiredHeader('A'.repeat(MAX_CHALLENGE_HEADER_BYTES + 4)),
    RangeError
  );
  assert.throws(
    () => decodePaymentRequiredHeader(Buffer.from('[]').toString('base64')),
    SyntaxError
  );

  const badHeader = evaluatePaymentChallenge('%%%invalid%%%');
  assert.equal(badHeader.allowed, false);
  assert.equal(hasViolation(badHeader, 'MALFORMED_CHALLENGE_HEADER'), true);
});

test('accepts challenge if a later accept entry satisfies policy', () => {
  const challenge = {
    x402Version: 2,
    accepts: [
      {
        scheme: 'exact',
        network: 'eip155:1',
        asset: '0x1111111111111111111111111111111111111111',
        amount: '1000',
        payTo: VALID_PAY_TO,
        maxTimeoutSeconds: 60,
        extra: { name: 'USD Coin', version: '2' },
      },
      makeMainnetChallenge().accepts[0],
    ],
  };
  const verdict = evaluatePaymentChallenge(challenge);
  assert.equal(verdict.allowed, true);
  assert.equal(verdict.normalizedRequirement.network, 'eip155:2366');
});
