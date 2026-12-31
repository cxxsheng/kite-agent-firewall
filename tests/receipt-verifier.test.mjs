import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { KITE_MAINNET, KITE_TESTNET } from '../src/kite-networks.mjs';
import {
  DEFAULT_RECEIPT_POLICY,
  EIP3009_AUTHORIZATION_USED_TOPIC,
  ERC20_TRANSFER_TOPIC,
  MAX_PAYMENT_RESPONSE_HEADER_BYTES,
  decodePaymentResponseHeader,
  evaluateSettlementResponse,
  inspectTransactionReceipt,
  verifyPaymentReceiptOnChain,
} from '../src/receipt-verifier.mjs';

const CLI_PATH = fileURLToPath(new URL('../bin/kite-firewall.mjs', import.meta.url));

const PAYER = '0x1111111111111111111111111111111111111111';
const PAYEE = '0xAbCdEf0123456789aBcDeF0123456789AbCdEf01';
const OTHER = '0x2222222222222222222222222222222222222222';
const ROGUE_TOKEN = '0x9999999999999999999999999999999999999999';
const TX_HASH = '0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
const OTHER_TX_HASH = '0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
const BLOCK_HASH = '0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc';
const NONCE = '0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20';
const OTHER_NONCE = '0x9999999999999999999999999999999999999999999999999999999999999999';

function padAddress(address) {
  return `0x${address.slice(2).toLowerCase().padStart(64, '0')}`;
}

function encodeUint256(value) {
  return `0x${BigInt(value).toString(16).padStart(64, '0')}`;
}

function encodeHeader(obj) {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64');
}

function hasViolation(result, code) {
  return result.violations.some((v) => v.code === code);
}

function buildValidReceipt({
  chain = KITE_TESTNET,
  txHash = TX_HASH,
  blockNumber = '0x64',
  status = '0x1',
  from = PAYER,
  to = PAYEE,
  amountUnits = 1000000000000000n,
  nonce = NONCE,
  assetAddress = chain.assetAddress,
  includeAuthLog = true,
  nonIndexedNonce = false,
  extraLogs = [],
} = {}) {
  const logs = [...extraLogs];
  if (includeAuthLog) {
    logs.push(
      nonIndexedNonce
        ? {
            address: assetAddress,
            topics: [EIP3009_AUTHORIZATION_USED_TOPIC, padAddress(from)],
            data: nonce,
            logIndex: '0x0',
          }
        : {
            address: assetAddress,
            topics: [EIP3009_AUTHORIZATION_USED_TOPIC, padAddress(from), nonce],
            data: '0x',
            logIndex: '0x0',
          }
    );
  }
  logs.push({
    address: assetAddress,
    topics: [ERC20_TRANSFER_TOPIC, padAddress(from), padAddress(to)],
    data: encodeUint256(amountUnits),
    logIndex: `0x${logs.length.toString(16)}`,
  });
  return {
    transactionHash: txHash,
    blockHash: BLOCK_HASH,
    blockNumber,
    status,
    logs,
  };
}

function createMockFetch(routes) {
  return async (url, init) => {
    const body = JSON.parse(init.body);
    const handler = routes[body.method];
    if (!handler) {
      throw new Error(`Unexpected RPC method: ${body.method}`);
    }
    const outcome = await handler(body.params, url, init);
    return {
      ok: outcome.ok ?? true,
      status: outcome.status ?? 200,
      json: async () =>
        outcome.envelope ?? { jsonrpc: '2.0', id: body.id, result: outcome.result },
    };
  };
}

test('exposes canonical topic0 constants and decodes strict PAYMENT-RESPONSE headers', () => {
  assert.equal(MAX_PAYMENT_RESPONSE_HEADER_BYTES, 16 * 1024);
  assert.equal(DEFAULT_RECEIPT_POLICY.minConfirmations, 1);
  assert.equal(
    ERC20_TRANSFER_TOPIC,
    '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef'
  );
  assert.equal(
    EIP3009_AUTHORIZATION_USED_TOPIC,
    '0x98de503528ee59b575ef0c0a2576a82497bfc029a5685b209e9ec333479b10a5'
  );

  const payload = {
    success: true,
    transaction: TX_HASH,
    network: KITE_TESTNET.network,
    payer: PAYER,
  };
  assert.deepEqual(decodePaymentResponseHeader(encodeHeader(payload)), payload);

  assert.throws(() => decodePaymentResponseHeader(123), TypeError);
  assert.throws(() => decodePaymentResponseHeader('   '), RangeError);
  assert.throws(
    () => decodePaymentResponseHeader('A'.repeat(MAX_PAYMENT_RESPONSE_HEADER_BYTES + 4)),
    RangeError
  );
  assert.throws(() => decodePaymentResponseHeader('not-valid-base64!'), SyntaxError);
  assert.throws(() => decodePaymentResponseHeader(Buffer.from('not-json').toString('base64')), SyntaxError);
  assert.throws(() => decodePaymentResponseHeader(Buffer.from('[1,2,3]').toString('base64')), SyntaxError);
});

test('evaluateSettlementResponse validates success, conflicts, networks, and expected bindings', () => {
  const validHeader = encodeHeader({
    success: true,
    transaction: TX_HASH.toUpperCase().replace('0X', '0x'),
    txHash: TX_HASH,
    network: KITE_MAINNET.network,
    payer: PAYER,
  });
  const ok = evaluateSettlementResponse(validHeader, {
    network: KITE_MAINNET.network,
    txHash: TX_HASH,
    payer: PAYER,
  });
  assert.equal(ok.valid, true);
  assert.equal(ok.normalizedSettlement.txHash, TX_HASH);
  assert.equal(ok.normalizedSettlement.assetSymbol, 'USDC.e');
  assert.equal(ok.normalizedSettlement.payer, PAYER.toLowerCase());

  const badBase64 = evaluateSettlementResponse('%%%invalid%%%');
  assert.equal(badBase64.valid, false);
  assert.equal(hasViolation(badBase64, 'MALFORMED_PAYMENT_RESPONSE'), true);

  const failed = evaluateSettlementResponse({
    success: false,
    errorReason: 'insufficient_funds',
    transaction: TX_HASH,
    network: KITE_TESTNET.network,
  });
  assert.equal(failed.valid, false);
  assert.equal(hasViolation(failed, 'FACILITATOR_SETTLEMENT_FAILED'), true);
  assert.match(failed.violations[0].message, /insufficient_funds/);

  const conflictTx = evaluateSettlementResponse({
    success: true,
    transaction: TX_HASH,
    txHash: OTHER_TX_HASH,
    network: KITE_TESTNET.network,
  });
  assert.equal(conflictTx.valid, false);
  assert.equal(hasViolation(conflictTx, 'CONFLICTING_TX_HASH_FIELDS'), true);

  const conflictNet = evaluateSettlementResponse({
    success: true,
    transaction: TX_HASH,
    network: KITE_TESTNET.network,
    networkId: KITE_MAINNET.network,
  });
  assert.equal(conflictNet.valid, false);
  assert.equal(hasViolation(conflictNet, 'CONFLICTING_SETTLEMENT_FIELDS'), true);

  const conflictPayer = evaluateSettlementResponse({
    success: true,
    transaction: TX_HASH,
    network: KITE_TESTNET.network,
    payer: PAYER,
    from: OTHER,
  });
  assert.equal(conflictPayer.valid, false);
  assert.equal(hasViolation(conflictPayer, 'CONFLICTING_SETTLEMENT_FIELDS'), true);

  const zeroTx = evaluateSettlementResponse({
    success: true,
    transaction: `0x${'0'.repeat(64)}`,
    network: KITE_TESTNET.network,
  });
  assert.equal(zeroTx.valid, false);
  assert.equal(hasViolation(zeroTx, 'INVALID_SETTLEMENT_TX_HASH'), true);

  const badNet = evaluateSettlementResponse({
    success: true,
    transaction: TX_HASH,
    network: 'eip155:1',
  });
  assert.equal(badNet.valid, false);
  assert.equal(hasViolation(badNet, 'UNTRUSTED_SETTLEMENT_NETWORK'), true);

  const mismatches = evaluateSettlementResponse(
    {
      success: true,
      transaction: TX_HASH,
      network: KITE_TESTNET.network,
      payer: OTHER,
    },
    {
      network: KITE_MAINNET.network,
      txHash: OTHER_TX_HASH,
      payer: PAYER,
    }
  );
  assert.equal(mismatches.valid, false);
  assert.equal(hasViolation(mismatches, 'SETTLEMENT_NETWORK_MISMATCH'), true);
  assert.equal(hasViolation(mismatches, 'SETTLEMENT_TX_HASH_MISMATCH'), true);
  assert.equal(hasViolation(mismatches, 'SETTLEMENT_PAYER_MISMATCH'), true);
});

test('inspectTransactionReceipt verifies authentic Kite Mainnet and Testnet receipts and confirmation math', () => {
  const mainnetReceipt = buildValidReceipt({
    chain: KITE_MAINNET,
    amountUnits: 25000n, // 0.025 USDC.e
    blockNumber: '0x100',
    extraLogs: [
      {
        address: ROGUE_TOKEN,
        topics: ['0x1111111111111111111111111111111111111111111111111111111111111111'],
        data: '0x',
        logIndex: '0x9',
      },
    ],
  });
  const mainnetResult = inspectTransactionReceipt(
    mainnetReceipt,
    {
      network: KITE_MAINNET.network,
      payTo: PAYEE,
      amountUnits: '25000',
      payer: PAYER,
      nonce: NONCE,
      txHash: TX_HASH,
    },
    {
      latestBlockNumber: 0x104,
      minConfirmations: 5,
    }
  );
  assert.equal(mainnetResult.verified, true);
  assert.equal(mainnetResult.receiptSummary.confirmations, '5');
  assert.equal(mainnetResult.receiptSummary.amountFormatted, '0.025');
  assert.equal(mainnetResult.receiptSummary.assetSymbol, 'USDC.e');
  assert.equal(mainnetResult.receiptSummary.authorizationNonce, NONCE);

  // Testnet non-indexed nonce fallback and requireAuthorizationUsedLog: false opt-out
  const testnetNonIndexed = buildValidReceipt({
    chain: KITE_TESTNET,
    amountUnits: 10000000000000000n,
    nonIndexedNonce: true,
  });
  const nonIndexedResult = inspectTransactionReceipt(testnetNonIndexed, {
    network: KITE_TESTNET.network,
    payTo: PAYEE,
    amountUnits: 10000000000000000n,
    nonce: NONCE,
  });
  assert.equal(nonIndexedResult.verified, true);
  assert.equal(nonIndexedResult.receiptSummary.assetSymbol, 'pieUSD');

  const noAuthReceipt = buildValidReceipt({
    chain: KITE_TESTNET,
    includeAuthLog: false,
  });
  const optOutResult = inspectTransactionReceipt(
    noAuthReceipt,
    {
      network: KITE_TESTNET.network,
      payTo: PAYEE,
      amountUnits: 1000000000000000n,
    },
    { requireAuthorizationUsedLog: false }
  );
  assert.equal(optOutResult.verified, true);
  assert.equal(optOutResult.receiptSummary.authorizationNonce, null);
});

test('inspectTransactionReceipt rejects missing, pending, reorged, reverted, mismatched, and under-confirmed receipts', () => {
  const expected = {
    network: KITE_TESTNET.network,
    payTo: PAYEE,
    amountUnits: 1000000000000000n,
    txHash: TX_HASH,
  };

  assert.equal(hasViolation(inspectTransactionReceipt(null, expected), 'RECEIPT_NOT_FOUND'), true);
  assert.equal(hasViolation(inspectTransactionReceipt('bad', expected), 'MALFORMED_RECEIPT'), true);

  const reorged = { ...buildValidReceipt(), removed: true };
  assert.equal(hasViolation(inspectTransactionReceipt(reorged, expected), 'RECEIPT_REORGED'), true);

  const pending = { ...buildValidReceipt(), blockNumber: null, blockHash: null };
  assert.equal(hasViolation(inspectTransactionReceipt(pending, expected), 'RECEIPT_PENDING'), true);

  const badBlockQty = buildValidReceipt({ blockNumber: '0x01' });
  assert.equal(hasViolation(inspectTransactionReceipt(badBlockQty, expected), 'MALFORMED_RECEIPT'), true);

  const wrongTx = buildValidReceipt({ txHash: OTHER_TX_HASH });
  assert.equal(hasViolation(inspectTransactionReceipt(wrongTx, expected), 'RECEIPT_TX_HASH_MISMATCH'), true);

  const reverted = buildValidReceipt({ status: '0x0' });
  assert.equal(hasViolation(inspectTransactionReceipt(reverted, expected), 'TX_EXECUTION_REVERTED'), true);

  const badStatus = buildValidReceipt({ status: '0x2' });
  assert.equal(hasViolation(inspectTransactionReceipt(badStatus, expected), 'INVALID_RECEIPT_STATUS'), true);

  const valid = buildValidReceipt({ blockNumber: '0x64' });
  const lowConf = inspectTransactionReceipt(valid, expected, {
    latestBlockNumber: '0x65',
    minConfirmations: 3,
  });
  assert.equal(lowConf.verified, false);
  assert.equal(hasViolation(lowConf, 'INSUFFICIENT_CONFIRMATIONS'), true);

  const ahead = inspectTransactionReceipt(valid, expected, {
    latestBlockNumber: 99,
  });
  assert.equal(ahead.verified, false);
  assert.equal(hasViolation(ahead, 'RECEIPT_BLOCK_AHEAD_OF_HEAD'), true);
});

test('inspectTransactionReceipt catches rogue token swaps, dirty topic bits, amount/recipient/payer/nonce tampering', () => {
  const expected = {
    network: KITE_TESTNET.network,
    payTo: PAYEE,
    amountUnits: 1000000000000000n,
    payer: PAYER,
    nonce: NONCE,
  };

  // Rogue ERC-20 token contract emitting matching Transfer to PAYEE
  const rogue = buildValidReceipt({ assetAddress: ROGUE_TOKEN });
  assert.equal(hasViolation(inspectTransactionReceipt(rogue, expected), 'ROGUE_ASSET_TRANSFER_LOG'), true);

  // Dirty upper 12 bytes in indexed topic address word
  const dirtyWord = `0x000000000000000000000001${PAYEE.slice(2).toLowerCase()}`;
  const dirtyReceipt = buildValidReceipt({ includeAuthLog: true });
  dirtyReceipt.logs[1].topics[2] = dirtyWord;
  assert.equal(
    hasViolation(inspectTransactionReceipt(dirtyReceipt, expected), 'MISSING_SETTLEMENT_TRANSFER_LOG'),
    true
  );

  // Underpayment & overpayment (default allowOverpayment: false)
  const underpaid = buildValidReceipt({ amountUnits: 999999999999999n });
  assert.equal(hasViolation(inspectTransactionReceipt(underpaid, expected), 'TRANSFER_AMOUNT_MISMATCH'), true);
  const overpaid = buildValidReceipt({ amountUnits: 1000000000000001n });
  assert.equal(hasViolation(inspectTransactionReceipt(overpaid, expected), 'TRANSFER_AMOUNT_MISMATCH'), true);
  assert.equal(
    inspectTransactionReceipt(overpaid, expected, { allowOverpayment: true }).verified,
    true
  );

  // Wrong recipient & wrong payer
  const wrongPayee = buildValidReceipt({ to: OTHER });
  assert.equal(hasViolation(inspectTransactionReceipt(wrongPayee, expected), 'TRANSFER_RECIPIENT_MISMATCH'), true);
  const wrongPayer = buildValidReceipt({ from: OTHER });
  assert.equal(hasViolation(inspectTransactionReceipt(wrongPayer, expected), 'TRANSFER_PAYER_MISMATCH'), true);

  // Missing AuthorizationUsed log & wrong nonce
  const missingAuth = buildValidReceipt({ includeAuthLog: false });
  assert.equal(
    hasViolation(inspectTransactionReceipt(missingAuth, expected), 'MISSING_AUTHORIZATION_USED_LOG'),
    true
  );
  const wrongNonce = buildValidReceipt({ nonce: OTHER_NONCE });
  assert.equal(
    hasViolation(inspectTransactionReceipt(wrongNonce, expected), 'AUTHORIZATION_NONCE_MISMATCH'),
    true
  );
});

test('inspectTransactionReceipt enforces replay protection without recording failed or dry-run checks', () => {
  const replaySet = new Set();
  const expected = {
    network: KITE_TESTNET.network,
    payTo: PAYEE,
    amountUnits: 1000000000000000n,
    payer: PAYER,
    nonce: NONCE,
  };

  // Failed receipt does not pollute replaySet
  const failed = inspectTransactionReceipt(buildValidReceipt({ status: '0x0' }), expected, {
    replaySet,
  });
  assert.equal(failed.verified, false);
  assert.equal(replaySet.size, 0);

  // Dry run does not consume txHash or nonce
  const dryRun = inspectTransactionReceipt(buildValidReceipt(), expected, {
    replaySet,
    dryRun: true,
  });
  assert.equal(dryRun.verified, true);
  assert.equal(replaySet.size, 0);

  // First live verification consumes txHash and AuthorizationUsed nonce
  const first = inspectTransactionReceipt(buildValidReceipt(), expected, { replaySet });
  assert.equal(first.verified, true);
  assert.equal(replaySet.size, 2);

  // Replaying same txHash is blocked
  const replayTx = inspectTransactionReceipt(buildValidReceipt(), expected, { replaySet });
  assert.equal(replayTx.verified, false);
  assert.equal(hasViolation(replayTx, 'REPLAYED_SETTLEMENT_TX'), true);
  assert.equal(hasViolation(replayTx, 'REPLAYED_AUTHORIZATION_NONCE'), true);

  // Reusing same nonce on a different txHash is still blocked
  const replayNonce = inspectTransactionReceipt(
    buildValidReceipt({ txHash: OTHER_TX_HASH }),
    expected,
    { replaySet }
  );
  assert.equal(replayNonce.verified, false);
  assert.equal(hasViolation(replayNonce, 'REPLAYED_AUTHORIZATION_NONCE'), true);
});

test('verifyPaymentReceiptOnChain performs read-only RPC verification and guards URL/chain errors', async () => {
  const header = encodeHeader({
    success: true,
    transaction: TX_HASH,
    network: KITE_TESTNET.network,
    payer: PAYER,
  });
  const expected = {
    network: KITE_TESTNET.network,
    payTo: PAYEE,
    amountUnits: 1000000000000000n,
    nonce: NONCE,
  };

  let rpcCalls = 0;
  const okFetch = createMockFetch({
    eth_chainId: () => {
      rpcCalls++;
      return { result: KITE_TESTNET.chainIdHex };
    },
    eth_blockNumber: () => {
      rpcCalls++;
      return { result: '0x68' };
    },
    eth_getTransactionReceipt: (params) => {
      rpcCalls++;
      assert.deepEqual(params, [TX_HASH]);
      return { result: buildValidReceipt({ blockNumber: '0x64' }) };
    },
  });

  const ok = await verifyPaymentReceiptOnChain(header, expected, {
    fetchImpl: okFetch,
    minConfirmations: 5,
  });
  assert.equal(ok.verified, true);
  assert.equal(rpcCalls, 3);
  assert.equal(ok.receiptSummary.confirmations, '5');
  assert.equal(ok.settlement.payer, PAYER.toLowerCase());

  // Malformed PAYMENT-RESPONSE fails before making any network calls
  let calledOnBadHeader = false;
  const badHeader = await verifyPaymentReceiptOnChain('bad-header!', expected, {
    fetchImpl: async () => {
      calledOnBadHeader = true;
      throw new Error('should not be called');
    },
  });
  assert.equal(badHeader.verified, false);
  assert.equal(calledOnBadHeader, false);
  assert.equal(hasViolation(badHeader, 'MALFORMED_PAYMENT_RESPONSE'), true);

  // SSRF / HTTP RPC URL is rejected before calling fetch
  const unsafeRpc = await verifyPaymentReceiptOnChain(TX_HASH, expected, {
    rpcUrl: 'http://127.0.0.1:8545',
    fetchImpl: async () => {
      throw new Error('should not be called');
    },
  });
  assert.equal(unsafeRpc.verified, false);
  assert.equal(hasViolation(unsafeRpc, 'UNSAFE_RPC_URL'), true);

  // RPC chainId mismatch
  const wrongChain = await verifyPaymentReceiptOnChain(TX_HASH, expected, {
    fetchImpl: createMockFetch({
      eth_chainId: () => ({ result: KITE_MAINNET.chainIdHex }),
      eth_blockNumber: () => ({ result: '0x68' }),
      eth_getTransactionReceipt: () => ({ result: buildValidReceipt() }),
    }),
  });
  assert.equal(wrongChain.verified, false);
  assert.equal(hasViolation(wrongChain, 'RPC_CHAIN_ID_MISMATCH'), true);

  // RPC receipt null -> RECEIPT_NOT_FOUND
  const missingReceipt = await verifyPaymentReceiptOnChain(TX_HASH, expected, {
    fetchImpl: createMockFetch({
      eth_chainId: () => ({ result: KITE_TESTNET.chainIdHex }),
      eth_blockNumber: () => ({ result: '0x68' }),
      eth_getTransactionReceipt: () => ({ result: null }),
    }),
  });
  assert.equal(missingReceipt.verified, false);
  assert.equal(hasViolation(missingReceipt, 'RECEIPT_NOT_FOUND'), true);

  // Network/RPC failure returns RPC_REQUEST_FAILED
  const rpcError = await verifyPaymentReceiptOnChain(TX_HASH, expected, {
    fetchImpl: async () => {
      throw new Error('socket hang up');
    },
  });
  assert.equal(rpcError.verified, false);
  assert.equal(hasViolation(rpcError, 'RPC_REQUEST_FAILED'), true);
});

test('CLI verify-receipt handles valid offline receipts, tampered headers, reverted receipts, and invalid flags', () => {
  const dir = mkdtempSync(join(tmpdir(), 'kite-receipt-cli-'));
  try {
    const validPath = join(dir, 'valid.json');
    const revertedPath = join(dir, 'reverted.json');
    writeFileSync(validPath, JSON.stringify(buildValidReceipt({ blockNumber: '0x64' })));
    writeFileSync(revertedPath, JSON.stringify(buildValidReceipt({ status: '0x0' })));

    const paymentHeader = encodeHeader({
      success: true,
      transaction: TX_HASH,
      network: KITE_TESTNET.network,
      payer: PAYER,
    });

    const okRun = spawnSync(
      process.execPath,
      [
        CLI_PATH,
        'verify-receipt',
        '--payment-response',
        paymentHeader,
        '--receipt-file',
        validPath,
        '--network',
        'testnet',
        '--pay-to',
        PAYEE,
        '--amount-usd',
        '0.001',
        '--nonce',
        NONCE,
        '--latest-block',
        '0x68',
        '--min-confirmations',
        '5',
        '--json',
      ],
      { encoding: 'utf8' }
    );
    assert.equal(okRun.status, 0);
    const okJson = JSON.parse(okRun.stdout);
    assert.equal(okJson.verified, true);
    assert.equal(okJson.receiptSummary.confirmations, '5');

    const revertedRun = spawnSync(
      process.execPath,
      [
        CLI_PATH,
        'verify-receipt',
        '--tx',
        TX_HASH,
        '--receipt-file',
        revertedPath,
        '--network',
        'testnet',
        '--pay-to',
        PAYEE,
        '--amount-units',
        '1000000000000000',
        '--json',
      ],
      { encoding: 'utf8' }
    );
    assert.equal(revertedRun.status, 1);
    assert.equal(hasViolation(JSON.parse(revertedRun.stdout), 'TX_EXECUTION_REVERTED'), true);

    const mismatchHeader = encodeHeader({
      success: true,
      transaction: OTHER_TX_HASH,
      network: KITE_TESTNET.network,
    });
    const mismatchRun = spawnSync(
      process.execPath,
      [
        CLI_PATH,
        'verify-receipt',
        '--payment-response',
        mismatchHeader,
        '--receipt-file',
        validPath,
        '--network',
        'testnet',
        '--pay-to',
        PAYEE,
        '--amount-units',
        '1000000000000000',
        '--json',
      ],
      { encoding: 'utf8' }
    );
    assert.equal(mismatchRun.status, 1);
    assert.equal(hasViolation(JSON.parse(mismatchRun.stdout), 'RECEIPT_TX_HASH_MISMATCH'), true);

    const badFlagsRun = spawnSync(
      process.execPath,
      [CLI_PATH, 'verify-receipt', '--pay-to', PAYEE, '--amount-units', '100'],
      { encoding: 'utf8' }
    );
    assert.equal(badFlagsRun.status, 2);

    const bothAmountsRun = spawnSync(
      process.execPath,
      [
        CLI_PATH,
        'verify-receipt',
        '--tx',
        TX_HASH,
        '--pay-to',
        PAYEE,
        '--amount-units',
        '100',
        '--amount-usd',
        '0.01',
      ],
      { encoding: 'utf8' }
    );
    assert.equal(bothAmountsRun.status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
