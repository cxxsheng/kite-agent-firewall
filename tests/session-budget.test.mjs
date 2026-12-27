import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { KITE_MAINNET, KITE_TESTNET } from '../src/kite-networks.mjs';
import { evaluatePaymentChallenge } from '../src/x402-challenge-guard.mjs';
import {
  DEFAULT_SESSION_POLICY,
  KitePassportSession,
  createPassportSession,
  normalizeSessionPolicy,
} from '../src/session-budget.mjs';

const CLI_PATH = fileURLToPath(new URL('../bin/kite-firewall.mjs', import.meta.url));
const PAYER = '0x1111111111111111111111111111111111111111';
const OTHER_PAYER = '0x2222222222222222222222222222222222222222';
const MERCHANT_A = '0xAbCdEf0123456789aBcDeF0123456789AbCdEf01';
const MERCHANT_B = '0x3333333333333333333333333333333333333333';

const nonceHex = (n) => `0x${n.toString(16).padStart(64, '0')}`;

function makeAuth(overrides = {}) {
  return {
    from: PAYER,
    to: MERCHANT_A,
    value: '100000000000000000', // 0.1 pieUSD
    validAfter: 1700000000,
    validBefore: 1700000120,
    nonce: nonceHex(1),
    ...overrides,
  };
}

test('normalizeSessionPolicy validates cap hierarchy, network units, and timing bounds', () => {
  const mainnet = normalizeSessionPolicy({
    network: 'mainnet',
    perCallMaxUsd: '0.10',
    windowMaxUsd: '0.50',
    sessionMaxUsd: '2.00',
    perMerchantMaxUsd: '0.40',
    merchantCapsUsd: { [MERCHANT_A]: '0.25' },
  });
  assert.equal(mainnet.network, KITE_MAINNET.network);
  assert.equal(mainnet.perCallMaxUnits, 100000n);
  assert.equal(mainnet.windowMaxUnits, 500000n);
  assert.equal(mainnet.sessionMaxUnits, 2000000n);
  assert.equal(mainnet.perMerchantMaxUnits, 400000n);
  assert.equal(mainnet.merchantCapsUnits.get(MERCHANT_A.toLowerCase()), 250000n);

  const def = normalizeSessionPolicy();
  assert.equal(def.network, DEFAULT_SESSION_POLICY.network);
  assert.equal(def.perCallMaxUnits, 250000000000000000n);

  assert.throws(
    () => normalizeSessionPolicy({ perCallMaxUsd: '2.00', windowMaxUsd: '1.00', sessionMaxUsd: '5.00' }),
    RangeError
  );
  assert.throws(
    () => normalizeSessionPolicy({ perCallMaxUsd: '0.50', windowMaxUsd: '6.00', sessionMaxUsd: '5.00' }),
    RangeError
  );
  assert.throws(
    () => normalizeSessionPolicy({ allowedMerchants: ['0x000000000000000000000000000000000000dEaD'] }),
    RangeError
  );
  assert.throws(
    () => normalizeSessionPolicy({ allowedMerchants: [] }),
    TypeError
  );
  assert.throws(
    () => normalizeSessionPolicy({ payerAddress: '0x0000000000000000000000000000000000000000' }),
    RangeError
  );
  assert.throws(
    () => normalizeSessionPolicy({ minRemainingValiditySeconds: 301, maxValidityWindowSeconds: 300 }),
    RangeError
  );
  assert.throws(
    () => normalizeSessionPolicy({ merchantCapsUsd: { [MERCHANT_A]: 0.5 } }),
    TypeError
  );
});

test('enforces per-call cap, per-merchant cap/override, merchant allowlist, and pinned payer', () => {
  const session = createPassportSession({
    network: 'mainnet',
    perCallMaxUsd: '0.20',
    windowMaxUsd: '1.00',
    sessionMaxUsd: '2.00',
    perMerchantMaxUsd: '0.30',
    merchantCapsUsd: { [MERCHANT_A]: '0.25' },
    allowedMerchants: [MERCHANT_A, MERCHANT_B],
    payerAddress: PAYER,
  });

  const wrongPayer = session.authorizeAndRecord(
    makeAuth({ from: OTHER_PAYER, value: '100000', nonce: nonceHex(1) }),
    { nowSeconds: 1700000010 }
  );
  assert.equal(wrongPayer.allowed, false);
  assert.equal(wrongPayer.committed, false);
  assert.ok(wrongPayer.violations.some((v) => v.code === 'PAYER_MISMATCH'));

  const blockedMerchant = session.authorizeAndRecord(
    makeAuth({ to: '0x4444444444444444444444444444444444444444', value: '100000', nonce: nonceHex(2) }),
    { nowSeconds: 1700000010 }
  );
  assert.equal(blockedMerchant.allowed, false);
  assert.ok(blockedMerchant.violations.some((v) => v.code === 'MERCHANT_NOT_ALLOWED'));

  const tooBig = session.authorizeAndRecord(
    makeAuth({ value: '200001', nonce: nonceHex(3) }),
    { nowSeconds: 1700000010 }
  );
  assert.equal(tooBig.allowed, false);
  assert.ok(tooBig.violations.some((v) => v.code === 'PER_CALL_CAP_EXCEEDED'));

  const okA = session.authorizeAndRecord(
    makeAuth({ value: '150000', nonce: nonceHex(4) }),
    { nowSeconds: 1700000010 }
  );
  assert.equal(okA.allowed, true);
  assert.equal(okA.committed, true);

  // Merchant A override cap is $0.25 -> 0.15 + 0.11 = 0.26 exceeds override.
  const exceedOverride = session.authorizeAndRecord(
    makeAuth({ to: MERCHANT_A.toLowerCase(), value: '110000', nonce: nonceHex(5) }),
    { nowSeconds: 1700000020 }
  );
  assert.equal(exceedOverride.allowed, false);
  assert.ok(exceedOverride.violations.some((v) => v.code === 'PER_MERCHANT_CAP_EXCEEDED'));

  // Merchant B uses default perMerchantMaxUsd ($0.30).
  const okB = session.authorizeAndRecord(
    makeAuth({ to: MERCHANT_B, value: '200000', nonce: nonceHex(6) }),
    { nowSeconds: 1700000020 }
  );
  assert.equal(okB.allowed, true);
  assert.equal(okB.snapshot.totalSpentFormatted, '0.35');
});

test('enforces rolling window expiry, lifetime session cap, and monotonic clock rollback guard', () => {
  const session = new KitePassportSession({
    network: 'testnet',
    perCallMaxUsd: '0.50',
    windowMaxUsd: '0.60',
    sessionMaxUsd: '1.00',
    perMerchantMaxUsd: null,
    windowSeconds: 100,
  });

  const s1 = session.authorizeAndRecord(
    makeAuth({ value: '400000000000000000', validAfter: 1000, validBefore: 1120, nonce: nonceHex(1) }),
    { nowSeconds: 1000 }
  );
  assert.equal(s1.allowed, true);

  // At t=1099 the first spend (t=1000) is still inside the 100s rolling window.
  const blockedWindow = session.authorizeAndRecord(
    makeAuth({ value: '300000000000000000', validAfter: 1090, validBefore: 1200, nonce: nonceHex(2) }),
    { nowSeconds: 1099 }
  );
  assert.equal(blockedWindow.allowed, false);
  assert.ok(blockedWindow.violations.some((v) => v.code === 'ROLLING_WINDOW_CAP_EXCEEDED'));

  // Backward clock input relative to committed t=1000 is rejected.
  const rollback = session.authorizeAndRecord(
    makeAuth({ value: '100000000000000000', validAfter: 990, validBefore: 1100, nonce: nonceHex(3) }),
    { nowSeconds: 999 }
  );
  assert.equal(rollback.allowed, false);
  assert.ok(rollback.violations.some((v) => v.code === 'CLOCK_ROLLBACK_DETECTED'));

  // Non-integer / negative timestamps fail cleanly with INVALID_TIMESTAMP.
  const badClock = session.authorizeAndRecord(
    makeAuth({ value: '100000000000000000', validAfter: 1000, validBefore: 1120, nonce: nonceHex(4) }),
    { nowSeconds: -1 }
  );
  assert.equal(badClock.allowed, false);
  assert.ok(badClock.violations.some((v) => v.code === 'INVALID_TIMESTAMP'));

  // At t=1100 the spend from t=1000 rolls out of the window.
  const s2 = session.authorizeAndRecord(
    makeAuth({ value: '400000000000000000', validAfter: 1090, validBefore: 1200, nonce: nonceHex(5) }),
    { nowSeconds: 1100 }
  );
  assert.equal(s2.allowed, true);
  assert.equal(s2.snapshot.rollingWindowSpentFormatted, '0.4');
  assert.equal(s2.snapshot.totalSpentFormatted, '0.8');

  // Lifetime cap ($1.00) still blocks 0.30 even after window rolls over.
  const blockedLifetime = session.authorizeAndRecord(
    makeAuth({ value: '300000000000000000', validAfter: 1290, validBefore: 1400, nonce: nonceHex(6) }),
    { nowSeconds: 1300 }
  );
  assert.equal(blockedLifetime.allowed, false);
  assert.ok(blockedLifetime.violations.some((v) => v.code === 'SESSION_CAP_EXCEEDED'));

  const s3 = session.authorizeAndRecord(
    makeAuth({ value: '200000000000000000', validAfter: 1290, validBefore: 1400, nonce: nonceHex(7) }),
    { nowSeconds: 1300 }
  );
  assert.equal(s3.allowed, true);
  assert.equal(s3.snapshot.remainingSessionFormatted, '0');
});

test('enforces validAfter/validBefore skew guards and minimum remaining validity', () => {
  const session = createPassportSession({
    network: 'testnet',
    maxValidityWindowSeconds: 120,
    maxValidAfterSkewSeconds: 30,
    maxValidAfterPastSkewSeconds: 60,
    minRemainingValiditySeconds: 10,
  });

  const expiring = session.evaluateAuthorization(
    makeAuth({ validAfter: 1000, validBefore: 1009, nonce: nonceHex(1) }),
    { nowSeconds: 1000 }
  );
  assert.equal(expiring.allowed, false);
  assert.ok(expiring.violations.some((v) => v.code === 'AUTHORIZATION_EXPIRED_OR_EXPIRING'));

  const tooWide = session.evaluateAuthorization(
    makeAuth({ validAfter: 1000, validBefore: 1121, nonce: nonceHex(2) }),
    { nowSeconds: 1005 }
  );
  assert.equal(tooWide.allowed, false);
  assert.ok(tooWide.violations.some((v) => v.code === 'VALIDITY_WINDOW_TOO_WIDE'));

  const futureSkew = session.evaluateAuthorization(
    makeAuth({ validAfter: 1031, validBefore: 1090, nonce: nonceHex(3) }),
    { nowSeconds: 1000 }
  );
  assert.equal(futureSkew.allowed, false);
  assert.ok(futureSkew.violations.some((v) => v.code === 'VALID_AFTER_FUTURE_SKEW'));

  const pastSkew = session.evaluateAuthorization(
    makeAuth({ validAfter: 939, validBefore: 1040, nonce: nonceHex(4) }),
    { nowSeconds: 1000 }
  );
  assert.equal(pastSkew.allowed, false);
  assert.ok(pastSkew.violations.some((v) => v.code === 'VALID_AFTER_PAST_SKEW'));

  const boundaryOk = session.evaluateAuthorization(
    makeAuth({ validAfter: 1030, validBefore: 1150, nonce: nonceHex(5) }),
    { nowSeconds: 1000 }
  );
  assert.equal(boundaryOk.allowed, true);
  assert.equal(boundaryOk.committed, false);
});

test('prevents (authorizer, nonce) replay across rolling windows while scoping per authorizer', () => {
  const session = createPassportSession({
    network: 'testnet',
    perCallMaxUsd: '0.20',
    windowMaxUsd: '1.00',
    sessionMaxUsd: '2.00',
    perMerchantMaxUsd: null,
    windowSeconds: 60,
  });
  const sharedNonce = nonceHex(42);

  const first = session.authorizeAndRecord(
    makeAuth({ from: PAYER, value: '100000000000000000', validAfter: 1000, validBefore: 1100, nonce: sharedNonce }),
    { nowSeconds: 1000 }
  );
  assert.equal(first.allowed, true);
  assert.equal(session.isNonceUsed(PAYER.toLowerCase(), sharedNonce.toUpperCase().replace('0X', '0x')), true);
  assert.equal(session.isNonceUsed(OTHER_PAYER, sharedNonce), false);

  // Even long after rolling window expires (t=5000), same (payer, nonce) stays blocked.
  const replay = session.authorizeAndRecord(
    makeAuth({ from: PAYER.toLowerCase(), value: '100000000000000000', validAfter: 4990, validBefore: 5100, nonce: sharedNonce.toUpperCase().replace('0X', '0x') }),
    { nowSeconds: 5000 }
  );
  assert.equal(replay.allowed, false);
  assert.ok(replay.violations.some((v) => v.code === 'NONCE_REPLAY_DETECTED'));

  // Distinct authorizer may use the same nonce value per EIP-3009 scope.
  const otherSender = session.authorizeAndRecord(
    makeAuth({ from: OTHER_PAYER, value: '100000000000000000', validAfter: 4990, validBefore: 5100, nonce: sharedNonce }),
    { nowSeconds: 5000 }
  );
  assert.equal(otherSender.allowed, true);
});

test('binds authorizations to x402 challenges, enforces revocation, and isolates dry runs', () => {
  const challenge = evaluatePaymentChallenge({
    x402Version: 2,
    accepts: [
      {
        scheme: 'exact',
        network: KITE_TESTNET.network,
        asset: KITE_TESTNET.assetAddress,
        amount: '100000000000000000',
        payTo: MERCHANT_A,
        maxTimeoutSeconds: 120,
        extra: { ...KITE_TESTNET.eip712Domain },
      },
    ],
  });
  assert.equal(challenge.allowed, true);

  const session = createPassportSession({ network: 'testnet' });

  // Dry run must not record spend or consume nonce.
  const dry = session.evaluateAuthorization(
    makeAuth({ validAfter: 1000, validBefore: 1120, nonce: nonceHex(9) }),
    { nowSeconds: 1000, normalizedRequirement: challenge.normalizedRequirement }
  );
  assert.equal(dry.allowed, true);
  assert.equal(dry.committed, false);
  assert.equal(dry.snapshot.recordedSpendCount, 0);
  assert.equal(session.isNonceUsed(PAYER, nonceHex(9)), false);

  // Mismatched challenge network is blocked.
  const mainnetSession = createPassportSession({ network: 'mainnet' });
  const netMismatch = mainnetSession.evaluateAuthorization(
    makeAuth({ value: '100000', validAfter: 1000, validBefore: 1120, nonce: nonceHex(9) }),
    { nowSeconds: 1000, normalizedRequirement: challenge.normalizedRequirement }
  );
  assert.equal(netMismatch.allowed, false);
  assert.ok(netMismatch.violations.some((v) => v.code === 'CHALLENGE_NETWORK_MISMATCH'));

  // Challenge amount mismatch is blocked.
  const amountMismatch = session.authorizeAndRecord(
    makeAuth({ value: '100000000000000001', validAfter: 1000, validBefore: 1120, nonce: nonceHex(9) }),
    { nowSeconds: 1000, normalizedRequirement: challenge.normalizedRequirement }
  );
  assert.equal(amountMismatch.allowed, false);
  assert.ok(amountMismatch.violations.some((v) => v.code === 'AMOUNT_MISMATCH'));

  // Revoking session blocks future spends even if otherwise valid.
  session.revoke('emergency stop');
  assert.equal(session.isRevoked, true);
  assert.equal(session.revocationReason, 'emergency stop');
  const afterRevoke = session.authorizeAndRecord(
    makeAuth({ validAfter: 1000, validBefore: 1120, nonce: nonceHex(10) }),
    { nowSeconds: 1000, normalizedRequirement: challenge.normalizedRequirement }
  );
  assert.equal(afterRevoke.allowed, false);
  assert.ok(afterRevoke.violations.some((v) => v.code === 'SESSION_REVOKED'));
});

test('CLI simulate-session evaluates spend batches as JSON and sets exit status', () => {
  const allowedBatch = JSON.stringify([
    {
      from: PAYER,
      to: MERCHANT_A,
      value: '100000000000000000',
      validAfter: 1000,
      validBefore: 1120,
      nonce: nonceHex(1),
      nowSeconds: 1000,
    },
    {
      from: PAYER,
      to: MERCHANT_A,
      value: '150000000000000000',
      validAfter: 1000,
      validBefore: 1120,
      nonce: nonceHex(2),
      nowSeconds: 1010,
    },
  ]);

  const okOut = execFileSync(
    process.execPath,
    [
      CLI_PATH,
      'simulate-session',
      '--network', 'testnet',
      '--call-max-usd', '0.20',
      '--window-max-usd', '0.30',
      '--session-max-usd', '1.00',
      '--spends', allowedBatch,
      '--json',
    ],
    { encoding: 'utf8' }
  );
  const okParsed = JSON.parse(okOut);
  assert.equal(okParsed.ok, true);
  assert.equal(okParsed.snapshot.totalSpentFormatted, '0.25');
  assert.equal(okParsed.snapshot.recordedSpendCount, 2);

  const blockedBatch = JSON.stringify([
    {
      from: PAYER,
      to: MERCHANT_A,
      value: '100000000000000000',
      validAfter: 1000,
      validBefore: 1120,
      nonce: nonceHex(1),
      nowSeconds: 1000,
    },
    {
      from: PAYER,
      to: MERCHANT_A,
      value: '100000000000000000',
      validAfter: 1000,
      validBefore: 1120,
      nonce: nonceHex(1),
      nowSeconds: 1010,
    },
  ]);
  const blocked = spawnSync(
    process.execPath,
    [CLI_PATH, 'simulate-session', '--network', 'testnet', '--spends', blockedBatch, '--json'],
    { encoding: 'utf8' }
  );
  assert.equal(blocked.status, 1);
  const blockedParsed = JSON.parse(blocked.stdout);
  assert.equal(blockedParsed.ok, false);
  assert.equal(blockedParsed.results[1].violations[0].code, 'NONCE_REPLAY_DETECTED');
  assert.equal(blockedParsed.snapshot.recordedSpendCount, 1);
});
