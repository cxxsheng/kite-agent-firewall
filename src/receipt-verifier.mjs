/**
 * Facilitator PAYMENT-RESPONSE decoder and on-chain Kite Chain receipt verifier.
 *
 * Cross-checks facilitator settlement claims against canonical KiteAI Mainnet
 * (eip155:2366, USDC.e) and Testnet (eip155:2368, pieUSD) transaction receipts,
 * ERC-20 Transfer logs, and EIP-3009 AuthorizationUsed logs via read-only JSON-RPC.
 *
 * Zero external runtime dependencies.
 */

import { keccak256 } from './eip3009-digest.mjs';
import {
  KITE_CHAINS_BY_NETWORK,
  formatKiteAssetUnits,
  isSafePayToAddress,
  isValidEvmAddress,
  resolveKiteChain,
} from './kite-networks.mjs';
import { inspectOutboundUrl } from './outbound-guard.mjs';

export const MAX_PAYMENT_RESPONSE_HEADER_BYTES = 16 * 1024;
export const ERC20_TRANSFER_TOPIC = keccak256('Transfer(address,address,uint256)');
export const EIP3009_AUTHORIZATION_USED_TOPIC = keccak256('AuthorizationUsed(address,bytes32)');

export const DEFAULT_RECEIPT_POLICY = Object.freeze({
  allowedNetworks: Object.freeze(['eip155:2366', 'eip155:2368']),
  minConfirmations: 1,
  requireAuthorizationUsedLog: true,
  allowOverpayment: false,
  timeoutMs: 8000,
});

const MAX_UINT256 = (1n << 256n) - 1n;
const ZERO_ADDRESS = '0x0000000000000000000000000000000000000000';
const STRICT_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const BYTES32_HEX_RE = /^0x[0-9a-fA-F]{64}$/;
const NON_ZERO_BYTES32_RE = /^(?!0x0{64}$)0x[0-9a-fA-F]{64}$/;
const CANONICAL_HEX_QUANTITY_RE = /^0x(?:0|[1-9a-fA-F][0-9a-fA-F]*)$/;
const TOPIC_ADDRESS_RE = /^0x0{24}([0-9a-fA-F]{40})$/;
const INTEGER_STRING_RE = /^\d+$/;

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function normalizePolicy(policyInput = {}) {
  if (!isPlainObject(policyInput)) {
    throw new TypeError('Receipt verification policy must be a plain object');
  }
  const merged = { ...DEFAULT_RECEIPT_POLICY, ...policyInput };
  if (!Array.isArray(merged.allowedNetworks) || merged.allowedNetworks.length === 0) {
    throw new TypeError('Policy allowedNetworks must be a non-empty array');
  }
  const allowedNetworks = new Set(
    merged.allowedNetworks.map((n) => {
      if (typeof n !== 'string' || !n.trim()) {
        throw new TypeError('Policy allowedNetworks entries must be non-empty strings');
      }
      return n.trim();
    })
  );
  if (!Number.isSafeInteger(merged.minConfirmations) || merged.minConfirmations < 1) {
    throw new RangeError('Policy minConfirmations must be a positive safe integer');
  }
  if (typeof merged.requireAuthorizationUsedLog !== 'boolean') {
    throw new TypeError('Policy requireAuthorizationUsedLog must be a boolean');
  }
  if (typeof merged.allowOverpayment !== 'boolean') {
    throw new TypeError('Policy allowOverpayment must be a boolean');
  }
  if (!Number.isSafeInteger(merged.timeoutMs) || merged.timeoutMs < 1) {
    throw new RangeError('Policy timeoutMs must be a positive safe integer');
  }
  return {
    allowedNetworks,
    minConfirmations: merged.minConfirmations,
    requireAuthorizationUsedLog: merged.requireAuthorizationUsedLog,
    allowOverpayment: merged.allowOverpayment,
    timeoutMs: merged.timeoutMs,
  };
}

function parsePositiveUint256(value, field) {
  let parsed;
  if (typeof value === 'bigint') {
    parsed = value;
  } else if (typeof value === 'string' && INTEGER_STRING_RE.test(value)) {
    parsed = BigInt(value);
  } else {
    throw new TypeError(`${field} must be a positive BigInt or canonical base-10 integer string`);
  }
  if (parsed < 1n || parsed > MAX_UINT256) {
    throw new RangeError(`${field} must be within [1, 2^256 - 1]`);
  }
  return parsed;
}

function parseBlockNumber(value, field) {
  if (typeof value === 'bigint') {
    if (value < 0n) {
      throw new RangeError(`${field} cannot be negative`);
    }
    return value;
  }
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new RangeError(`${field} must be a non-negative safe integer`);
    }
    return BigInt(value);
  }
  if (typeof value === 'string' && CANONICAL_HEX_QUANTITY_RE.test(value)) {
    return BigInt(value);
  }
  throw new TypeError(`${field} must be a non-negative BigInt, safe integer, or canonical RPC hex quantity`);
}

function decodeTopicAddress(topic) {
  if (typeof topic !== 'string') return null;
  const match = TOPIC_ADDRESS_RE.exec(topic);
  return match ? `0x${match[1].toLowerCase()}` : null;
}

/**
 * Decode a raw base64-encoded PAYMENT-RESPONSE header value with strict bounds
 * and canonical base64 validation.
 */
export function decodePaymentResponseHeader(headerValue) {
  if (typeof headerValue !== 'string') {
    throw new TypeError('PAYMENT-RESPONSE header must be a string');
  }
  const compact = headerValue.trim();
  if (!compact) {
    throw new RangeError('PAYMENT-RESPONSE header is empty');
  }
  if (Buffer.byteLength(compact, 'utf8') > MAX_PAYMENT_RESPONSE_HEADER_BYTES) {
    throw new RangeError(
      `PAYMENT-RESPONSE header exceeds ${MAX_PAYMENT_RESPONSE_HEADER_BYTES} bytes limit`
    );
  }
  if (!STRICT_BASE64_RE.test(compact)) {
    throw new SyntaxError('PAYMENT-RESPONSE header is not valid base64');
  }
  const jsonText = Buffer.from(compact, 'base64').toString('utf8');
  let parsed;
  try {
    parsed = JSON.parse(jsonText);
  } catch (err) {
    throw new SyntaxError(`PAYMENT-RESPONSE decoded payload is not valid JSON: ${err.message}`);
  }
  if (!isPlainObject(parsed)) {
    throw new SyntaxError('PAYMENT-RESPONSE decoded payload must be a JSON object');
  }
  return parsed;
}

/**
 * Validate a facilitator PAYMENT-RESPONSE payload (raw base64 header string or
 * decoded JSON object) and optionally cross-check it against expected settlement fields.
 */
export function evaluateSettlementResponse(input, expected = {}, policyInput = {}) {
  const policy = normalizePolicy(policyInput);
  if (!isPlainObject(expected)) {
    throw new TypeError('Expected settlement descriptor must be a plain object');
  }

  let expectedChain = null;
  const expectedNetworkRaw = expected.network ?? expected.normalizedRequirement?.network;
  if (expectedNetworkRaw !== undefined && expectedNetworkRaw !== null) {
    expectedChain = resolveKiteChain(expectedNetworkRaw);
  }

  let expectedTxHash = null;
  if (expected.txHash !== undefined && expected.txHash !== null) {
    if (typeof expected.txHash !== 'string' || !NON_ZERO_BYTES32_RE.test(expected.txHash)) {
      throw new RangeError('Expected txHash must be a non-zero 32-byte hex string');
    }
    expectedTxHash = expected.txHash.toLowerCase();
  }

  let expectedPayer = null;
  const expectedPayerRaw = expected.payer ?? expected.from ?? expected.authorization?.from;
  if (expectedPayerRaw !== undefined && expectedPayerRaw !== null) {
    if (
      typeof expectedPayerRaw !== 'string' ||
      !isValidEvmAddress(expectedPayerRaw) ||
      expectedPayerRaw.toLowerCase() === ZERO_ADDRESS
    ) {
      throw new RangeError('Expected payer must be a valid non-zero EVM address');
    }
    expectedPayer = expectedPayerRaw.toLowerCase();
  }

  let payload = input;
  if (typeof input === 'string') {
    try {
      payload = decodePaymentResponseHeader(input);
    } catch (err) {
      return {
        valid: false,
        violations: [
          {
            code: 'MALFORMED_PAYMENT_RESPONSE',
            field: 'PAYMENT-RESPONSE',
            message: err.message,
          },
        ],
        normalizedSettlement: null,
      };
    }
  }

  if (!isPlainObject(payload)) {
    return {
      valid: false,
      violations: [
        {
          code: 'MALFORMED_PAYMENT_RESPONSE',
          field: 'payload',
          message: 'PAYMENT-RESPONSE must be a JSON object or base64 header string',
        },
      ],
      normalizedSettlement: null,
    };
  }

  const violations = [];
  const add = (code, field, message) => violations.push({ code, field, message });

  if (payload.success !== true) {
    const reason =
      typeof payload.errorReason === 'string' && payload.errorReason.trim()
        ? `: ${payload.errorReason.trim()}`
        : '';
    add(
      'FACILITATOR_SETTLEMENT_FAILED',
      'success',
      `Facilitator settlement did not succeed${reason}`
    );
  }

  const txEntries = ['transaction', 'txHash', 'transactionHash']
    .filter((key) => payload[key] !== undefined && payload[key] !== null)
    .map((key) => [key, payload[key]]);
  let txHash = null;
  if (txEntries.length === 0) {
    add('INVALID_SETTLEMENT_TX_HASH', 'transaction', 'Settlement response is missing transaction hash');
  } else {
    const invalidEntry = txEntries.find(
      ([, value]) => typeof value !== 'string' || !NON_ZERO_BYTES32_RE.test(value)
    );
    if (invalidEntry) {
      add(
        'INVALID_SETTLEMENT_TX_HASH',
        invalidEntry[0],
        `Settlement ${invalidEntry[0]} must be a non-zero 32-byte hex hash`
      );
    }
    const distinctLower = new Set(
      txEntries.filter(([, value]) => typeof value === 'string').map(([, value]) => value.toLowerCase())
    );
    if (distinctLower.size > 1) {
      add(
        'CONFLICTING_TX_HASH_FIELDS',
        'transaction',
        'Settlement response contains conflicting transaction hash fields'
      );
    } else if (!invalidEntry) {
      txHash = txEntries[0][1].toLowerCase();
    }
  }

  const networkEntries = ['network', 'networkId']
    .filter((key) => payload[key] !== undefined && payload[key] !== null)
    .map((key) => [key, payload[key]]);
  let chain = null;
  if (networkEntries.length === 0) {
    add('UNTRUSTED_SETTLEMENT_NETWORK', 'network', 'Settlement response is missing network identifier');
  } else if (networkEntries.some(([, value]) => typeof value !== 'string')) {
    add('UNTRUSTED_SETTLEMENT_NETWORK', 'network', 'Settlement network identifier must be a string');
  } else {
    const distinctNetworks = new Set(networkEntries.map(([, value]) => value.trim()));
    if (distinctNetworks.size > 1) {
      add(
        'CONFLICTING_SETTLEMENT_FIELDS',
        'network',
        'Settlement response contains conflicting network identifiers'
      );
    } else {
      const network = networkEntries[0][1].trim();
      const candidate = Object.hasOwn(KITE_CHAINS_BY_NETWORK, network)
        ? KITE_CHAINS_BY_NETWORK[network]
        : null;
      if (!candidate || !policy.allowedNetworks.has(network)) {
        add(
          'UNTRUSTED_SETTLEMENT_NETWORK',
          'network',
          `Network ${JSON.stringify(network)} is not an allowed Kite network`
        );
      } else {
        chain = candidate;
      }
    }
  }

  const payerEntries = ['payer', 'from']
    .filter((key) => payload[key] !== undefined && payload[key] !== null)
    .map((key) => [key, payload[key]]);
  let payer = null;
  if (payerEntries.length > 0) {
    const invalidPayer = payerEntries.find(
      ([, value]) =>
        typeof value !== 'string' ||
        !isValidEvmAddress(value) ||
        value.toLowerCase() === ZERO_ADDRESS
    );
    if (invalidPayer) {
      add(
        'INVALID_SETTLEMENT_PAYER',
        invalidPayer[0],
        `Settlement ${invalidPayer[0]} must be a valid non-zero EVM address`
      );
    }
    const distinctPayers = new Set(
      payerEntries.filter(([, value]) => typeof value === 'string').map(([, value]) => value.toLowerCase())
    );
    if (distinctPayers.size > 1) {
      add(
        'CONFLICTING_SETTLEMENT_FIELDS',
        'payer',
        'Settlement response contains conflicting payer addresses'
      );
    } else if (!invalidPayer) {
      payer = payerEntries[0][1].toLowerCase();
    }
  }

  if (expectedChain && chain && chain.network !== expectedChain.network) {
    add(
      'SETTLEMENT_NETWORK_MISMATCH',
      'network',
      `Settlement network ${chain.network} does not match expected ${expectedChain.network}`
    );
  }
  if (expectedTxHash && txHash && txHash !== expectedTxHash) {
    add(
      'SETTLEMENT_TX_HASH_MISMATCH',
      'transaction',
      `Settlement txHash ${txHash} does not match expected ${expectedTxHash}`
    );
  }
  if (expectedPayer && payer && payer !== expectedPayer) {
    add(
      'SETTLEMENT_PAYER_MISMATCH',
      'payer',
      `Settlement payer ${payer} does not match expected ${expectedPayer}`
    );
  }

  const valid = violations.length === 0;
  return {
    valid,
    violations,
    normalizedSettlement:
      valid && chain && txHash
        ? {
            success: true,
            txHash,
            network: chain.network,
            chainId: chain.chainId,
            asset: chain.assetAddress,
            assetSymbol: chain.assetSymbol,
            payer,
          }
        : null,
  };
}

/**
 * Inspect an on-chain Ethereum transaction receipt against expected Kite x402
 * settlement invariants, Transfer logs, AuthorizationUsed logs, confirmations,
 * and optional replay tracking.
 */
export function inspectTransactionReceipt(receipt, expected, options = {}) {
  if (!isPlainObject(expected)) {
    throw new TypeError('Expected settlement parameters must be a plain object');
  }
  const policy = normalizePolicy(options);
  if (options.replaySet !== undefined && options.replaySet !== null && !(options.replaySet instanceof Set)) {
    throw new TypeError('Option replaySet must be a Set');
  }

  const chain = resolveKiteChain(expected.network ?? expected.normalizedRequirement?.network);
  if (!policy.allowedNetworks.has(chain.network)) {
    throw new RangeError(`Expected network ${chain.network} is excluded by policy allowedNetworks`);
  }

  const payTo = expected.payTo ?? expected.to ?? expected.normalizedRequirement?.payTo;
  if (!isSafePayToAddress(payTo)) {
    throw new RangeError('Expected payTo must be a valid non-burn EVM address');
  }
  const payToLower = payTo.toLowerCase();

  const amountRaw =
    expected.amountUnits ??
    expected.value ??
    expected.normalizedRequirement?.amountUnits ??
    expected.authorization?.value;
  const expectedAmount = parsePositiveUint256(amountRaw, 'amountUnits');

  let payerLower = null;
  const payerRaw = expected.payer ?? expected.from ?? expected.authorization?.from;
  if (payerRaw !== undefined && payerRaw !== null) {
    if (
      typeof payerRaw !== 'string' ||
      !isValidEvmAddress(payerRaw) ||
      payerRaw.toLowerCase() === ZERO_ADDRESS
    ) {
      throw new RangeError('Expected payer must be a valid non-zero EVM address');
    }
    payerLower = payerRaw.toLowerCase();
  }

  let nonceLower = null;
  const nonceRaw = expected.nonce ?? expected.authorization?.nonce;
  if (nonceRaw !== undefined && nonceRaw !== null) {
    if (typeof nonceRaw !== 'string' || !NON_ZERO_BYTES32_RE.test(nonceRaw)) {
      throw new RangeError('Expected nonce must be a non-zero 32-byte hex string');
    }
    nonceLower = nonceRaw.toLowerCase();
  }

  let expectedTxHash = null;
  if (expected.txHash !== undefined && expected.txHash !== null) {
    if (typeof expected.txHash !== 'string' || !NON_ZERO_BYTES32_RE.test(expected.txHash)) {
      throw new RangeError('Expected txHash must be a non-zero 32-byte hex string');
    }
    expectedTxHash = expected.txHash.toLowerCase();
  }

  const latestBlockRaw = options.latestBlockNumber ?? expected.latestBlockNumber;
  const latestBlock =
    latestBlockRaw !== undefined && latestBlockRaw !== null
      ? parseBlockNumber(latestBlockRaw, 'latestBlockNumber')
      : null;

  const violations = [];
  const add = (code, field, message) => violations.push({ code, field, message });

  if (receipt === null || receipt === undefined) {
    add('RECEIPT_NOT_FOUND', 'receipt', 'Transaction receipt was not found on chain');
    return { verified: false, violations, receiptSummary: null };
  }
  if (!isPlainObject(receipt)) {
    add('MALFORMED_RECEIPT', 'receipt', 'Transaction receipt must be a plain object');
    return { verified: false, violations, receiptSummary: null };
  }
  if (receipt.removed === true) {
    add('RECEIPT_REORGED', 'removed', 'Transaction receipt was removed by a chain reorganization');
    return { verified: false, violations, receiptSummary: null };
  }
  if (
    receipt.blockNumber === null ||
    receipt.blockNumber === undefined ||
    receipt.blockHash === null ||
    receipt.blockHash === undefined
  ) {
    add('RECEIPT_PENDING', 'blockNumber', 'Transaction has not yet been mined into a block');
    return { verified: false, violations, receiptSummary: null };
  }

  if (typeof receipt.transactionHash !== 'string' || !NON_ZERO_BYTES32_RE.test(receipt.transactionHash)) {
    add('MALFORMED_RECEIPT', 'transactionHash', 'Receipt transactionHash must be a non-zero 32-byte hex hash');
  }
  if (typeof receipt.blockHash !== 'string' || !NON_ZERO_BYTES32_RE.test(receipt.blockHash)) {
    add('MALFORMED_RECEIPT', 'blockHash', 'Receipt blockHash must be a non-zero 32-byte hex hash');
  }
  if (typeof receipt.blockNumber !== 'string' || !CANONICAL_HEX_QUANTITY_RE.test(receipt.blockNumber)) {
    add('MALFORMED_RECEIPT', 'blockNumber', 'Receipt blockNumber must be a canonical RPC hex quantity');
  }
  if (!Array.isArray(receipt.logs)) {
    add('MALFORMED_RECEIPT', 'logs', 'Receipt logs must be an array');
  }
  if (violations.length > 0) {
    return { verified: false, violations, receiptSummary: null };
  }

  const txHashLower = receipt.transactionHash.toLowerCase();
  const blockHashLower = receipt.blockHash.toLowerCase();
  const receiptBlock = BigInt(receipt.blockNumber);

  if (expectedTxHash && txHashLower !== expectedTxHash) {
    add(
      'RECEIPT_TX_HASH_MISMATCH',
      'transactionHash',
      `Receipt transactionHash ${txHashLower} does not match expected ${expectedTxHash}`
    );
  }

  if (receipt.status === '0x0') {
    add('TX_EXECUTION_REVERTED', 'status', 'Settlement transaction reverted on chain (status 0x0)');
    return { verified: false, violations, receiptSummary: null };
  }
  if (receipt.status !== '0x1') {
    add(
      'INVALID_RECEIPT_STATUS',
      'status',
      `Receipt status must be "0x1", received ${JSON.stringify(receipt.status)}`
    );
    return { verified: false, violations, receiptSummary: null };
  }

  let confirmations = null;
  if (latestBlock !== null) {
    if (latestBlock < receiptBlock) {
      add(
        'RECEIPT_BLOCK_AHEAD_OF_HEAD',
        'blockNumber',
        `Receipt block ${receiptBlock.toString()} is ahead of observed head ${latestBlock.toString()}`
      );
    } else {
      confirmations = latestBlock - receiptBlock + 1n;
      if (confirmations < BigInt(policy.minConfirmations)) {
        add(
          'INSUFFICIENT_CONFIRMATIONS',
          'blockNumber',
          `Transaction has ${confirmations.toString()} confirmation(s), below required ${policy.minConfirmations}`
        );
      }
    }
  }

  const officialAssetLower = chain.assetAddress.toLowerCase();
  const officialTransfers = [];
  const rogueTransfers = [];
  const officialAuthUsed = [];

  for (let i = 0; i < receipt.logs.length; i++) {
    const log = receipt.logs[i];
    if (!isPlainObject(log) || log.removed === true) continue;
    if (
      typeof log.address !== 'string' ||
      !isValidEvmAddress(log.address) ||
      !Array.isArray(log.topics) ||
      typeof log.data !== 'string'
    ) {
      continue;
    }

    const logIndex =
      typeof log.logIndex === 'string' && CANONICAL_HEX_QUANTITY_RE.test(log.logIndex)
        ? Number(BigInt(log.logIndex))
        : i;
    const isOfficialAsset = log.address.toLowerCase() === officialAssetLower;
    const topic0 = typeof log.topics[0] === 'string' ? log.topics[0].toLowerCase() : '';

    if (topic0 === ERC20_TRANSFER_TOPIC) {
      if (log.topics.length !== 3) continue;
      const from = decodeTopicAddress(log.topics[1]);
      const to = decodeTopicAddress(log.topics[2]);
      if (!from || !to || from === ZERO_ADDRESS || !BYTES32_HEX_RE.test(log.data)) continue;
      const entry = {
        from,
        to,
        value: BigInt(log.data),
        address: log.address.toLowerCase(),
        logIndex,
      };
      if (isOfficialAsset) {
        officialTransfers.push(entry);
      } else {
        rogueTransfers.push(entry);
      }
    } else if (topic0 === EIP3009_AUTHORIZATION_USED_TOPIC && isOfficialAsset) {
      if (log.topics.length === 3) {
        const authorizer = decodeTopicAddress(log.topics[1]);
        const nonce = log.topics[2];
        if (
          authorizer &&
          authorizer !== ZERO_ADDRESS &&
          typeof nonce === 'string' &&
          NON_ZERO_BYTES32_RE.test(nonce) &&
          (log.data === '0x' || log.data === '')
        ) {
          officialAuthUsed.push({ authorizer, nonce: nonce.toLowerCase(), logIndex });
        }
      } else if (log.topics.length === 2) {
        const authorizer = decodeTopicAddress(log.topics[1]);
        if (authorizer && authorizer !== ZERO_ADDRESS && NON_ZERO_BYTES32_RE.test(log.data)) {
          officialAuthUsed.push({ authorizer, nonce: log.data.toLowerCase(), logIndex });
        }
      }
    }
  }

  const matchesAmount = (value) =>
    policy.allowOverpayment ? value >= expectedAmount : value === expectedAmount;

  const matchedTransfer =
    officialTransfers.find(
      (t) => t.to === payToLower && (!payerLower || t.from === payerLower) && matchesAmount(t.value)
    ) ?? null;

  if (!matchedTransfer) {
    if (officialTransfers.some((t) => t.to === payToLower && (!payerLower || t.from === payerLower))) {
      add(
        'TRANSFER_AMOUNT_MISMATCH',
        'logs',
        `Official ${chain.assetSymbol} Transfer to ${payTo} does not match expected amount ${expectedAmount.toString()}`
      );
    } else if (
      officialTransfers.some(
        (t) => (!payerLower || t.from === payerLower) && matchesAmount(t.value) && t.to !== payToLower
      )
    ) {
      add(
        'TRANSFER_RECIPIENT_MISMATCH',
        'logs',
        `Official ${chain.assetSymbol} Transfer amount matches, but recipient does not match ${payTo}`
      );
    } else if (
      payerLower &&
      officialTransfers.some((t) => t.to === payToLower && matchesAmount(t.value) && t.from !== payerLower)
    ) {
      add(
        'TRANSFER_PAYER_MISMATCH',
        'logs',
        `Official ${chain.assetSymbol} Transfer to ${payTo} did not originate from expected payer ${payerLower}`
      );
    } else if (rogueTransfers.some((t) => t.to === payToLower)) {
      add(
        'ROGUE_ASSET_TRANSFER_LOG',
        'logs',
        `Transfer to ${payTo} was emitted by an unofficial contract instead of ${chain.assetSymbol} (${chain.assetAddress})`
      );
    } else {
      add(
        'MISSING_SETTLEMENT_TRANSFER_LOG',
        'logs',
        `Receipt does not contain a matching official ${chain.assetSymbol} Transfer log`
      );
    }
  }

  const requiredAuthorizer = payerLower ?? matchedTransfer?.from ?? null;
  const needAuthLog = policy.requireAuthorizationUsedLog || nonceLower !== null;
  const matchedAuth = requiredAuthorizer
    ? officialAuthUsed.find(
        (a) => a.authorizer === requiredAuthorizer && (!nonceLower || a.nonce === nonceLower)
      ) ?? null
    : null;

  if (needAuthLog && !matchedAuth) {
    if (
      requiredAuthorizer &&
      nonceLower &&
      officialAuthUsed.some((a) => a.authorizer === requiredAuthorizer && a.nonce !== nonceLower)
    ) {
      add(
        'AUTHORIZATION_NONCE_MISMATCH',
        'logs',
        `AuthorizationUsed log for ${requiredAuthorizer} does not match expected nonce ${nonceLower}`
      );
    } else {
      add(
        'MISSING_AUTHORIZATION_USED_LOG',
        'logs',
        `Receipt does not contain a matching official EIP-3009 AuthorizationUsed log on ${chain.assetSymbol}`
      );
    }
  }

  const txKey = `tx:${chain.network}:${txHashLower}`;
  const authKey = matchedAuth
    ? `auth:${chain.network}:${officialAssetLower}:${matchedAuth.authorizer}:${matchedAuth.nonce}`
    : null;
  if (options.replaySet instanceof Set) {
    if (options.replaySet.has(txKey)) {
      add(
        'REPLAYED_SETTLEMENT_TX',
        'transactionHash',
        `Transaction ${txHashLower} has already been consumed on ${chain.network}`
      );
    }
    if (authKey && options.replaySet.has(authKey)) {
      add(
        'REPLAYED_AUTHORIZATION_NONCE',
        'nonce',
        `Authorization nonce ${matchedAuth.nonce} for ${matchedAuth.authorizer} has already been consumed`
      );
    }
  }

  const verified = violations.length === 0;
  if (verified && options.replaySet instanceof Set && !options.dryRun) {
    options.replaySet.add(txKey);
    if (authKey) {
      options.replaySet.add(authKey);
    }
  }

  return {
    verified,
    violations,
    receiptSummary:
      verified && matchedTransfer
        ? {
            network: chain.network,
            chainId: chain.chainId,
            asset: chain.assetAddress,
            assetSymbol: chain.assetSymbol,
            txHash: txHashLower,
            blockNumber: receiptBlock.toString(),
            blockHash: blockHashLower,
            confirmations: confirmations !== null ? confirmations.toString() : null,
            from: matchedTransfer.from,
            to: matchedTransfer.to,
            amountUnits: matchedTransfer.value.toString(),
            amountFormatted: formatKiteAssetUnits(matchedTransfer.value, chain),
            authorizationNonce: matchedAuth ? matchedAuth.nonce : null,
            transferLogIndex: matchedTransfer.logIndex,
            authorizationLogIndex: matchedAuth ? matchedAuth.logIndex : null,
          }
        : null,
  };
}

async function callJsonRpcRaw(rpcUrl, method, params, fetchImpl, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetchImpl(rpcUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
      signal: controller.signal,
    });
    if (!response.ok) {
      throw new Error(`RPC HTTP ${response.status} from ${rpcUrl}`);
    }
    const payload = await response.json();
    if (!payload || typeof payload !== 'object' || Array.isArray(payload) || payload.error) {
      const msg = payload?.error?.message ?? 'malformed JSON-RPC envelope';
      throw new Error(`RPC error on ${method}: ${msg}`);
    }
    return payload.result;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Verify a PAYMENT-RESPONSE header/object or raw transaction hash directly
 * against a Kite Chain RPC endpoint using read-only JSON-RPC methods
 * (eth_chainId, eth_blockNumber, eth_getTransactionReceipt).
 */
export async function verifyPaymentReceiptOnChain(paymentResponseOrTxHash, expected, options = {}) {
  if (!isPlainObject(expected)) {
    throw new TypeError('Expected settlement parameters must be a plain object');
  }
  const policy = normalizePolicy(options);

  let settlement = null;
  let txHash = null;
  if (
    typeof paymentResponseOrTxHash === 'string' &&
    NON_ZERO_BYTES32_RE.test(paymentResponseOrTxHash)
  ) {
    txHash = paymentResponseOrTxHash.toLowerCase();
  } else {
    const evalResult = evaluateSettlementResponse(paymentResponseOrTxHash, expected, options);
    if (!evalResult.valid) {
      return {
        verified: false,
        violations: evalResult.violations,
        settlement: null,
        receiptSummary: null,
      };
    }
    settlement = evalResult.normalizedSettlement;
    txHash = settlement.txHash;
  }

  const chain = resolveKiteChain(
    settlement?.network ?? expected.network ?? expected.normalizedRequirement?.network
  );
  if (!policy.allowedNetworks.has(chain.network)) {
    throw new RangeError(`Expected network ${chain.network} is excluded by policy allowedNetworks`);
  }

  const rpcUrl = options.rpcUrl ?? chain.rpcUrls[0];
  const urlVerdict = inspectOutboundUrl(rpcUrl, options.outboundPolicy);
  if (!urlVerdict.allowed) {
    return {
      verified: false,
      violations: [
        {
          code: 'UNSAFE_RPC_URL',
          field: 'rpcUrl',
          message: urlVerdict.violations.map((v) => v.message).join('; '),
        },
      ],
      settlement,
      receiptSummary: null,
    };
  }

  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  if (typeof fetchImpl !== 'function') {
    throw new Error('No fetch implementation available');
  }

  let chainIdHex;
  let blockNumberHex;
  let receipt;
  try {
    [chainIdHex, blockNumberHex, receipt] = await Promise.all([
      callJsonRpcRaw(rpcUrl, 'eth_chainId', [], fetchImpl, policy.timeoutMs),
      callJsonRpcRaw(rpcUrl, 'eth_blockNumber', [], fetchImpl, policy.timeoutMs),
      callJsonRpcRaw(rpcUrl, 'eth_getTransactionReceipt', [txHash], fetchImpl, policy.timeoutMs),
    ]);
  } catch (err) {
    return {
      verified: false,
      violations: [
        {
          code: 'RPC_REQUEST_FAILED',
          field: 'rpc',
          message: err.message,
        },
      ],
      settlement,
      receiptSummary: null,
    };
  }

  if (typeof chainIdHex !== 'string' || !CANONICAL_HEX_QUANTITY_RE.test(chainIdHex)) {
    return {
      verified: false,
      violations: [
        {
          code: 'RPC_INVALID_RESPONSE',
          field: 'eth_chainId',
          message: 'RPC returned non-canonical hex quantity for eth_chainId',
        },
      ],
      settlement,
      receiptSummary: null,
    };
  }
  if (BigInt(chainIdHex) !== BigInt(chain.chainId)) {
    return {
      verified: false,
      violations: [
        {
          code: 'RPC_CHAIN_ID_MISMATCH',
          field: 'eth_chainId',
          message: `RPC chainId ${BigInt(chainIdHex).toString()} does not match expected ${chain.chainId}`,
        },
      ],
      settlement,
      receiptSummary: null,
    };
  }

  if (typeof blockNumberHex !== 'string' || !CANONICAL_HEX_QUANTITY_RE.test(blockNumberHex)) {
    return {
      verified: false,
      violations: [
        {
          code: 'RPC_INVALID_RESPONSE',
          field: 'eth_blockNumber',
          message: 'RPC returned non-canonical hex quantity for eth_blockNumber',
        },
      ],
      settlement,
      receiptSummary: null,
    };
  }

  const effectiveExpected = {
    ...expected,
    network: chain.network,
    txHash,
    payer:
      expected.payer ??
      expected.from ??
      expected.authorization?.from ??
      settlement?.payer ??
      undefined,
  };

  const inspection = inspectTransactionReceipt(receipt, effectiveExpected, {
    ...options,
    latestBlockNumber: BigInt(blockNumberHex),
  });

  return {
    ...inspection,
    settlement,
  };
}
