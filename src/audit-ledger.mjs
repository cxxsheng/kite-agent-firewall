/**
 * Tamper-evident, hash-chained x402 audit ledger and offline verifier.
 *
 * Records every mediated challenge, authorization, outbound request,
 * settlement receipt, and upstream response decision as an append-only
 * canonical JSONL chain linked by SHA-256 (with optional HMAC-SHA-256 sealing).
 * Zero external runtime dependencies.
 */

import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { dirname } from 'node:path';
import { isValidEvmAddress } from './kite-networks.mjs';

export const AUDIT_LEDGER_VERSION = 1;
export const GENESIS_PREV_HASH =
  '0x0000000000000000000000000000000000000000000000000000000000000000';
export const MAX_LEDGER_FILE_BYTES = 16 * 1024 * 1024;
export const MAX_LEDGER_LINE_BYTES = 64 * 1024;
export const AUDIT_EVENT_TYPES = Object.freeze([
  'challenge',
  'authorization',
  'outbound',
  'settlement',
  'response',
  'exchange',
]);
export const AUDIT_DECISIONS = Object.freeze([
  'allow',
  'block',
  'redacted',
  'challenge-approved',
]);

const AUDIT_EVENT_TYPES_SET = new Set(AUDIT_EVENT_TYPES);
const AUDIT_DECISIONS_SET = new Set(AUDIT_DECISIONS);
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const BIDI_CHAR_RE = /[\u202A-\u202E\u2066-\u2069]/;
const CONTROL_CHAR_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/;
const BYTES32_HEX_RE = /^0x[0-9a-fA-F]{64}$/;
const LOWER_BYTES32_HEX_RE = /^0x[0-9a-f]{64}$/;
const METHOD_RE = /^[A-Z]{2,16}$/;
const NETWORK_RE = /^[A-Za-z0-9:._-]{1,64}$/;
const INTEGER_STRING_RE = /^\d+$/;
const VIOLATION_CODE_RE = /^[A-Z0-9_]{1,64}$/;

const CORE_ENTRY_KEYS = Object.freeze([
  'schemaVersion',
  'seq',
  'timestampMs',
  'timestampIso',
  'prevHash',
  'eventType',
  'decision',
  'stage',
  'method',
  'targetUrl',
  'statusCode',
  'network',
  'payer',
  'payTo',
  'amountUnits',
  'txHash',
  'nonce',
  'authorizationDigest',
  'challengeHash',
  'violationCodes',
  'metadata',
]);
const ALLOWED_ENTRY_KEYS = new Set([...CORE_ENTRY_KEYS, 'entryHash', 'hmac']);

function isPlainObject(value) {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function hasForbiddenOwnKey(obj) {
  for (const key of Object.getOwnPropertyNames(obj)) {
    if (FORBIDDEN_KEYS.has(key)) {
      return key;
    }
  }
  return null;
}

function hasUnsafeStringChars(value) {
  return BIDI_CHAR_RE.test(value) || CONTROL_CHAR_RE.test(value);
}

function makeViolation(code, field, message) {
  return { code, field, message };
}

function createEmptyDecisionCounts() {
  return {
    allow: 0,
    block: 0,
    redacted: 0,
    'challenge-approved': 0,
  };
}

function normalizeHmacKey(hmacKey) {
  if (hmacKey === null || hmacKey === undefined) {
    return null;
  }
  if (typeof hmacKey === 'string') {
    if (hmacKey.length === 0) {
      throw new RangeError('hmacKey must not be empty');
    }
    return hmacKey;
  }
  if (hmacKey instanceof Uint8Array) {
    if (hmacKey.byteLength === 0) {
      throw new RangeError('hmacKey must not be empty');
    }
    return Buffer.from(hmacKey.buffer, hmacKey.byteOffset, hmacKey.byteLength);
  }
  throw new TypeError('hmacKey must be a non-empty string, Buffer, or Uint8Array');
}

function safeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) {
    return false;
  }
  return timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
}

function deepFreeze(value) {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      deepFreeze(item);
    }
    return Object.freeze(value);
  }
  for (const key of Object.keys(value)) {
    deepFreeze(value[key]);
  }
  return Object.freeze(value);
}

function cloneJsonValue(value) {
  if (value === null || typeof value !== 'object') {
    return typeof value === 'bigint' ? value.toString() : value;
  }
  if (Array.isArray(value)) {
    return value.map(cloneJsonValue);
  }
  const out = {};
  const keys = Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  for (const key of keys) {
    if (value[key] !== undefined) {
      out[key] = cloneJsonValue(value[key]);
    }
  }
  return out;
}

/**
 * Serialize a value into deterministic canonical JSON with lexicographically
 * sorted plain-object keys. Converts BigInt to base-10 string and rejects
 * unsafe Unicode bidi/control characters, prototype-polluting keys,
 * non-finite numbers, circular references, and non-JSON types.
 */
export function canonicalizeAuditJson(value) {
  const seen = new WeakSet();

  const encode = (node, allowUndefined) => {
    if (node === null) {
      return 'null';
    }
    const kind = typeof node;
    if (kind === 'boolean') {
      return node ? 'true' : 'false';
    }
    if (kind === 'number') {
      if (!Number.isFinite(node)) {
        throw new RangeError('Canonical audit JSON does not allow non-finite numbers');
      }
      return Object.is(node, -0) ? '0' : JSON.stringify(node);
    }
    if (kind === 'bigint') {
      return JSON.stringify(node.toString());
    }
    if (kind === 'string') {
      if (hasUnsafeStringChars(node)) {
        throw new RangeError('Canonical audit JSON rejects bidi and control characters in strings');
      }
      return JSON.stringify(node);
    }
    if (kind === 'undefined') {
      if (allowUndefined) {
        return undefined;
      }
      throw new TypeError('Canonical audit JSON does not allow undefined values');
    }
    if (kind === 'function' || kind === 'symbol') {
      throw new TypeError(`Canonical audit JSON does not allow ${kind} values`);
    }

    if (Array.isArray(node)) {
      if (seen.has(node)) {
        throw new TypeError('Canonical audit JSON detected a circular reference');
      }
      seen.add(node);
      const parts = [];
      for (let i = 0; i < node.length; i++) {
        parts.push(encode(node[i], false));
      }
      seen.delete(node);
      return `[${parts.join(',')}]`;
    }

    if (!isPlainObject(node)) {
      throw new TypeError('Canonical audit JSON only supports plain objects and JSON primitives');
    }
    const forbidden = hasForbiddenOwnKey(node);
    if (forbidden) {
      throw new RangeError(`Canonical audit JSON rejects forbidden key "${forbidden}"`);
    }
    if (seen.has(node)) {
      throw new TypeError('Canonical audit JSON detected a circular reference');
    }
    seen.add(node);
    const keys = Object.keys(node).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const parts = [];
    for (const key of keys) {
      if (hasUnsafeStringChars(key)) {
        throw new RangeError('Canonical audit JSON rejects bidi and control characters in object keys');
      }
      const encodedValue = encode(node[key], true);
      if (encodedValue !== undefined) {
        parts.push(`${JSON.stringify(key)}:${encodedValue}`);
      }
    }
    seen.delete(node);
    return `{${parts.join(',')}}`;
  };

  return encode(value, false);
}

/**
 * Hash a raw x402 header value (e.g. PAYMENT-REQUIRED) using domain-separated
 * SHA-256 so audit logs bind challenges without storing oversized payloads.
 */
export function hashChallengePayload(rawHeader) {
  if (rawHeader === null || rawHeader === undefined) {
    return null;
  }
  if (typeof rawHeader !== 'string') {
    throw new TypeError('Challenge header must be a string or null');
  }
  const trimmed = rawHeader.trim();
  if (!trimmed) {
    return null;
  }
  const digest = createHash('sha256')
    .update(`kite-x402-header:v1:${trimmed}`, 'utf8')
    .digest('hex');
  return `0x${digest}`;
}

function extractCoreEntry(entryPayload) {
  return {
    schemaVersion: entryPayload.schemaVersion,
    seq: entryPayload.seq,
    timestampMs: entryPayload.timestampMs,
    timestampIso: entryPayload.timestampIso,
    prevHash: entryPayload.prevHash,
    eventType: entryPayload.eventType,
    decision: entryPayload.decision,
    stage: entryPayload.stage,
    method: entryPayload.method ?? null,
    targetUrl: entryPayload.targetUrl ?? null,
    statusCode: entryPayload.statusCode ?? null,
    network: entryPayload.network ?? null,
    payer: entryPayload.payer ?? null,
    payTo: entryPayload.payTo ?? null,
    amountUnits: entryPayload.amountUnits ?? null,
    txHash: entryPayload.txHash ?? null,
    nonce: entryPayload.nonce ?? null,
    authorizationDigest: entryPayload.authorizationDigest ?? null,
    challengeHash: entryPayload.challengeHash ?? null,
    violationCodes: entryPayload.violationCodes ?? [],
    metadata: entryPayload.metadata ?? null,
  };
}

/**
 * Compute the domain-separated SHA-256 chain hash for an audit ledger entry.
 */
export function computeAuditEntryHash(entryPayload) {
  if (!isPlainObject(entryPayload)) {
    throw new TypeError('Audit entry payload must be a plain object');
  }
  const core = extractCoreEntry(entryPayload);
  const canonical = canonicalizeAuditJson(core);
  const digest = createHash('sha256')
    .update(`kite-audit-ledger:v1:${canonical}`, 'utf8')
    .digest('hex');
  return `0x${digest}`;
}

/**
 * Compute a domain-separated HMAC-SHA-256 seal over an entry hash.
 */
export function computeAuditEntryHmac(entryHash, hmacKey) {
  if (typeof entryHash !== 'string' || !BYTES32_HEX_RE.test(entryHash)) {
    throw new RangeError('entryHash must be a 0x-prefixed 32-byte hex string');
  }
  const key = normalizeHmacKey(hmacKey);
  if (key === null) {
    throw new TypeError('hmacKey is required to compute an audit entry HMAC');
  }
  const digest = createHmac('sha256', key)
    .update(`kite-audit-hmac:v1:${entryHash.toLowerCase()}`, 'utf8')
    .digest('hex');
  return `0x${digest}`;
}

/**
 * Parse a JSONL audit ledger file with strict size limits, blank-line
 * rejection, and prototype-pollution guards.
 */
export function parseAuditLedgerJsonl(rawText, options = {}) {
  if (!isPlainObject(options)) {
    throw new TypeError('parseAuditLedgerJsonl options must be a plain object');
  }
  const maxFileBytes = options.maxFileBytes ?? MAX_LEDGER_FILE_BYTES;
  const maxLineBytes = options.maxLineBytes ?? MAX_LEDGER_LINE_BYTES;
  if (!Number.isSafeInteger(maxFileBytes) || maxFileBytes < 1) {
    throw new RangeError('maxFileBytes must be a positive safe integer');
  }
  if (!Number.isSafeInteger(maxLineBytes) || maxLineBytes < 1) {
    throw new RangeError('maxLineBytes must be a positive safe integer');
  }

  if (typeof rawText !== 'string') {
    return {
      ok: false,
      entries: [],
      violations: [makeViolation('INVALID_LEDGER_INPUT', 'ledger', 'Audit ledger JSONL must be a string')],
    };
  }
  const totalBytes = Buffer.byteLength(rawText, 'utf8');
  if (totalBytes > maxFileBytes) {
    return {
      ok: false,
      entries: [],
      violations: [
        makeViolation(
          'LEDGER_FILE_TOO_LARGE',
          'ledger',
          `Audit ledger (${totalBytes} bytes) exceeds maxFileBytes (${maxFileBytes})`
        ),
      ],
    };
  }
  if (rawText.length === 0) {
    return { ok: true, entries: [], violations: [] };
  }

  const lines = rawText.split(/\r?\n/);
  if (lines[lines.length - 1] === '') {
    lines.pop();
  }

  const entries = [];
  const violations = [];
  const safeReviver = (key, val) => {
    if (FORBIDDEN_KEYS.has(key)) {
      throw new RangeError(`Forbidden key "${key}"`);
    }
    return val;
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineField = `line:${i + 1}`;
    if (!line || !line.trim()) {
      violations.push(
        makeViolation('MALFORMED_JSONL_LINE', lineField, 'Blank interior line is not permitted in audit ledger')
      );
      continue;
    }
    const lineBytes = Buffer.byteLength(line, 'utf8');
    if (lineBytes > maxLineBytes) {
      violations.push(
        makeViolation(
          'LEDGER_LINE_TOO_LARGE',
          lineField,
          `Audit ledger line (${lineBytes} bytes) exceeds maxLineBytes (${maxLineBytes})`
        )
      );
      continue;
    }
    let parsed;
    try {
      parsed = JSON.parse(line, safeReviver);
    } catch (err) {
      violations.push(
        makeViolation('MALFORMED_JSONL_LINE', lineField, `Invalid JSONL entry: ${err.message}`)
      );
      continue;
    }
    if (!isPlainObject(parsed)) {
      violations.push(
        makeViolation('MALFORMED_JSONL_LINE', lineField, 'Each audit ledger line must be a JSON object')
      );
      continue;
    }
    entries.push(parsed);
  }

  return {
    ok: violations.length === 0,
    entries,
    violations,
  };
}

function validateOptionalFieldFormats(entry, fieldPrefix, addViolation) {
  if (entry.method !== null && entry.method !== undefined) {
    if (typeof entry.method !== 'string' || !METHOD_RE.test(entry.method)) {
      addViolation('INVALID_FIELD_FORMAT', `${fieldPrefix}.method`, 'method must match /^[A-Z]{2,16}$/');
    }
  }
  if (entry.targetUrl !== null && entry.targetUrl !== undefined) {
    if (
      typeof entry.targetUrl !== 'string' ||
      entry.targetUrl.length === 0 ||
      entry.targetUrl.length > 2048 ||
      hasUnsafeStringChars(entry.targetUrl)
    ) {
      addViolation(
        'INVALID_FIELD_FORMAT',
        `${fieldPrefix}.targetUrl`,
        'targetUrl must be a safe non-empty string up to 2048 chars'
      );
    }
  }
  if (entry.statusCode !== null && entry.statusCode !== undefined) {
    if (
      typeof entry.statusCode !== 'number' ||
      !Number.isInteger(entry.statusCode) ||
      entry.statusCode < 100 ||
      entry.statusCode > 599
    ) {
      addViolation(
        'INVALID_FIELD_FORMAT',
        `${fieldPrefix}.statusCode`,
        'statusCode must be an integer between 100 and 599'
      );
    }
  }
  if (entry.network !== null && entry.network !== undefined) {
    if (typeof entry.network !== 'string' || !NETWORK_RE.test(entry.network)) {
      addViolation(
        'INVALID_FIELD_FORMAT',
        `${fieldPrefix}.network`,
        'network must match /^[A-Za-z0-9:._-]{1,64}$/'
      );
    }
  }
  for (const addrField of ['payer', 'payTo']) {
    const val = entry[addrField];
    if (val !== null && val !== undefined && !isValidEvmAddress(val)) {
      addViolation(
        'INVALID_FIELD_FORMAT',
        `${fieldPrefix}.${addrField}`,
        `${addrField} must be a valid 20-byte EVM address`
      );
    }
  }
  if (entry.amountUnits !== null && entry.amountUnits !== undefined) {
    if (typeof entry.amountUnits !== 'string' || !INTEGER_STRING_RE.test(entry.amountUnits)) {
      addViolation(
        'INVALID_FIELD_FORMAT',
        `${fieldPrefix}.amountUnits`,
        'amountUnits must be a canonical base-10 integer string'
      );
    }
  }
  for (const hashField of ['txHash', 'nonce', 'authorizationDigest', 'challengeHash']) {
    const val = entry[hashField];
    if (val !== null && val !== undefined) {
      if (typeof val !== 'string' || !LOWER_BYTES32_HEX_RE.test(val)) {
        addViolation(
          'INVALID_FIELD_FORMAT',
          `${fieldPrefix}.${hashField}`,
          `${hashField} must be a lowercase 0x-prefixed 32-byte hex string`
        );
      }
    }
  }
  if (!Array.isArray(entry.violationCodes)) {
    addViolation(
      'INVALID_FIELD_FORMAT',
      `${fieldPrefix}.violationCodes`,
      'violationCodes must be an array of uppercase code strings'
    );
  } else {
    for (const code of entry.violationCodes) {
      if (typeof code !== 'string' || !VIOLATION_CODE_RE.test(code)) {
        addViolation(
          'INVALID_FIELD_FORMAT',
          `${fieldPrefix}.violationCodes`,
          `Invalid violation code: ${String(code)}`
        );
        break;
      }
    }
  }
  if (entry.metadata !== null && entry.metadata !== undefined) {
    if (!isPlainObject(entry.metadata)) {
      addViolation(
        'INVALID_FIELD_FORMAT',
        `${fieldPrefix}.metadata`,
        'metadata must be a plain object or null'
      );
    } else {
      try {
        canonicalizeAuditJson(entry.metadata);
      } catch (err) {
        addViolation(
          'INVALID_FIELD_FORMAT',
          `${fieldPrefix}.metadata`,
          `metadata is not valid canonical JSON: ${err.message}`
        );
      }
    }
  }
}

/**
 * Verify integrity, sequential numbering, timestamp monotonicity, hash chaining,
 * optional HMAC seals, and optional pinned chain head for an audit ledger.
 */
export function verifyAuditLedger(entriesOrJsonl, options = {}) {
  if (!isPlainObject(options)) {
    throw new TypeError('verifyAuditLedger options must be a plain object');
  }
  const hmacKey = normalizeHmacKey(options.hmacKey ?? null);
  const requireHmac = options.requireHmac ?? (hmacKey !== null);
  const allowEmpty = options.allowEmpty ?? true;
  const expectedChainHead = options.expectedChainHead ?? null;
  const requireMonotonicTimestamps = options.requireMonotonicTimestamps ?? true;

  const violations = [];
  const addViolation = (code, field, message) => violations.push(makeViolation(code, field, message));
  const decisionCounts = createEmptyDecisionCounts();
  const settledTxSet = new Set();

  let entries;
  if (typeof entriesOrJsonl === 'string') {
    const parsed = parseAuditLedgerJsonl(entriesOrJsonl, {
      ...(options.maxFileBytes !== undefined ? { maxFileBytes: options.maxFileBytes } : {}),
      ...(options.maxLineBytes !== undefined ? { maxLineBytes: options.maxLineBytes } : {}),
    });
    if (!parsed.ok) {
      return {
        valid: false,
        entryCount: parsed.entries.length,
        headHash: GENESIS_PREV_HASH,
        firstTimestampIso: null,
        lastTimestampIso: null,
        decisionCounts,
        settledTxHashes: [],
        violations: parsed.violations,
      };
    }
    entries = parsed.entries;
  } else if (Array.isArray(entriesOrJsonl)) {
    entries = entriesOrJsonl;
  } else {
    addViolation('INVALID_LEDGER_INPUT', 'ledger', 'Audit ledger must be an array of entries or JSONL string');
    return {
      valid: false,
      entryCount: 0,
      headHash: GENESIS_PREV_HASH,
      firstTimestampIso: null,
      lastTimestampIso: null,
      decisionCounts,
      settledTxHashes: [],
      violations,
    };
  }

  if (!allowEmpty && entries.length === 0) {
    addViolation('EMPTY_AUDIT_LEDGER', 'ledger', 'Audit ledger contains no entries');
  }

  let prevEntryHash = GENESIS_PREV_HASH;
  let prevTimestampMs = null;
  let firstTimestampIso = null;
  let lastTimestampIso = null;

  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    const fieldPrefix = `entry[${i}]`;
    const expectedSeq = i + 1;

    if (!isPlainObject(entry)) {
      addViolation('MALFORMED_AUDIT_ENTRY', fieldPrefix, 'Audit entry must be a plain object');
      continue;
    }
    const forbidden = hasForbiddenOwnKey(entry);
    if (forbidden) {
      addViolation('MALFORMED_AUDIT_ENTRY', fieldPrefix, `Audit entry contains forbidden key "${forbidden}"`);
      continue;
    }
    for (const key of Object.getOwnPropertyNames(entry)) {
      if (!ALLOWED_ENTRY_KEYS.has(key)) {
        addViolation('MALFORMED_AUDIT_ENTRY', `${fieldPrefix}.${key}`, `Unexpected audit entry field "${key}"`);
      }
    }

    if (entry.schemaVersion !== AUDIT_LEDGER_VERSION) {
      addViolation(
        'INVALID_SCHEMA_VERSION',
        `${fieldPrefix}.schemaVersion`,
        `Expected schemaVersion ${AUDIT_LEDGER_VERSION}, received ${JSON.stringify(entry.schemaVersion)}`
      );
    }

    if (entry.seq !== expectedSeq) {
      addViolation(
        'SEQUENCE_GAP',
        `${fieldPrefix}.seq`,
        `Expected sequence number ${expectedSeq}, received ${JSON.stringify(entry.seq)}`
      );
    }

    const validTs =
      typeof entry.timestampMs === 'number' &&
      Number.isSafeInteger(entry.timestampMs) &&
      entry.timestampMs >= 0;
    if (!validTs) {
      addViolation(
        'INVALID_TIMESTAMP',
        `${fieldPrefix}.timestampMs`,
        `Invalid timestampMs: ${String(entry.timestampMs)}`
      );
    } else {
      const expectedIso = new Date(entry.timestampMs).toISOString();
      if (entry.timestampIso !== expectedIso) {
        addViolation(
          'TIMESTAMP_ISO_MISMATCH',
          `${fieldPrefix}.timestampIso`,
          `timestampIso "${String(entry.timestampIso)}" does not match timestampMs (${expectedIso})`
        );
      }
      if (requireMonotonicTimestamps && prevTimestampMs !== null && entry.timestampMs < prevTimestampMs) {
        addViolation(
          'TIMESTAMP_REGRESSION',
          `${fieldPrefix}.timestampMs`,
          `Timestamp ${entry.timestampMs} regressed behind previous entry ${prevTimestampMs}`
        );
      }
      if (firstTimestampIso === null) {
        firstTimestampIso = expectedIso;
      }
      lastTimestampIso = expectedIso;
      prevTimestampMs = entry.timestampMs;
    }

    if (typeof entry.eventType !== 'string' || !AUDIT_EVENT_TYPES_SET.has(entry.eventType)) {
      addViolation(
        'INVALID_EVENT_TYPE',
        `${fieldPrefix}.eventType`,
        `Unsupported eventType: ${String(entry.eventType)}`
      );
    }

    if (typeof entry.decision !== 'string' || !AUDIT_DECISIONS_SET.has(entry.decision)) {
      addViolation(
        'INVALID_DECISION',
        `${fieldPrefix}.decision`,
        `Unsupported decision: ${String(entry.decision)}`
      );
    } else {
      decisionCounts[entry.decision] += 1;
    }

    if (
      typeof entry.stage !== 'string' ||
      entry.stage.length === 0 ||
      entry.stage.length > 64 ||
      entry.stage.trim() !== entry.stage ||
      hasUnsafeStringChars(entry.stage)
    ) {
      addViolation(
        'INVALID_STAGE',
        `${fieldPrefix}.stage`,
        'stage must be a trimmed non-empty string up to 64 chars without control/bidi chars'
      );
    }

    validateOptionalFieldFormats(entry, fieldPrefix, addViolation);

    if (entry.prevHash !== prevEntryHash) {
      addViolation(
        'PREV_HASH_MISMATCH',
        `${fieldPrefix}.prevHash`,
        `Expected prevHash ${prevEntryHash}, received ${String(entry.prevHash)}`
      );
    }

    let expectedHash = null;
    try {
      expectedHash = computeAuditEntryHash(entry);
    } catch (err) {
      addViolation(
        'ENTRY_HASH_TAMPERED',
        `${fieldPrefix}.entryHash`,
        `Unable to recompute entry hash: ${err.message}`
      );
    }

    if (
      expectedHash !== null &&
      (typeof entry.entryHash !== 'string' ||
        !LOWER_BYTES32_HEX_RE.test(entry.entryHash) ||
        !safeEqualHex(entry.entryHash, expectedHash))
    ) {
      addViolation(
        'ENTRY_HASH_TAMPERED',
        `${fieldPrefix}.entryHash`,
        `Entry hash mismatch (expected ${expectedHash}, received ${String(entry.entryHash)})`
      );
    }

    const hasHmac = entry.hmac !== null && entry.hmac !== undefined;
    if (hasHmac && (typeof entry.hmac !== 'string' || !LOWER_BYTES32_HEX_RE.test(entry.hmac))) {
      addViolation(
        'INVALID_ENTRY_HMAC',
        `${fieldPrefix}.hmac`,
        'Entry hmac must be a lowercase 0x-prefixed 32-byte hex string'
      );
    } else if (requireHmac && !hasHmac) {
      addViolation(
        'MISSING_ENTRY_HMAC',
        `${fieldPrefix}.hmac`,
        'Audit entry is missing required HMAC seal'
      );
    } else if (hmacKey !== null && hasHmac && expectedHash !== null) {
      const expectedHmac = computeAuditEntryHmac(expectedHash, hmacKey);
      if (!safeEqualHex(entry.hmac, expectedHmac)) {
        addViolation(
          'INVALID_ENTRY_HMAC',
          `${fieldPrefix}.hmac`,
          'Entry HMAC seal verification failed'
        );
      }
    }

    if (
      typeof entry.txHash === 'string' &&
      LOWER_BYTES32_HEX_RE.test(entry.txHash) &&
      entry.decision !== 'block'
    ) {
      settledTxSet.add(entry.txHash);
    }

    if (typeof entry.entryHash === 'string' && LOWER_BYTES32_HEX_RE.test(entry.entryHash)) {
      prevEntryHash = entry.entryHash;
    } else if (expectedHash !== null) {
      prevEntryHash = expectedHash;
    }
  }

  const headHash =
    entries.length > 0 &&
    isPlainObject(entries[entries.length - 1]) &&
    typeof entries[entries.length - 1].entryHash === 'string'
      ? entries[entries.length - 1].entryHash
      : GENESIS_PREV_HASH;

  if (expectedChainHead !== null && expectedChainHead !== undefined) {
    if (
      typeof expectedChainHead !== 'string' ||
      !BYTES32_HEX_RE.test(expectedChainHead) ||
      !safeEqualHex(headHash.toLowerCase(), expectedChainHead.toLowerCase())
    ) {
      addViolation(
        'CHAIN_HEAD_MISMATCH',
        'headHash',
        `Chain head ${headHash} does not match expectedChainHead ${String(expectedChainHead)}`
      );
    }
  }

  return {
    valid: violations.length === 0,
    entryCount: entries.length,
    headHash,
    firstTimestampIso,
    lastTimestampIso,
    decisionCounts,
    settledTxHashes: Array.from(settledTxSet),
    violations,
  };
}

function normalizeOptionalString(value, field, maxLen, regex = null) {
  if (value === null || value === undefined) {
    return null;
  }
  if (typeof value !== 'string') {
    throw new TypeError(`${field} must be a string or null`);
  }
  const trimmed = value.trim();
  if (!trimmed) {
    return null;
  }
  if (trimmed.length > maxLen || hasUnsafeStringChars(trimmed)) {
    throw new RangeError(`${field} contains unsafe characters or exceeds ${maxLen} chars`);
  }
  if (regex && !regex.test(trimmed)) {
    throw new RangeError(`${field} has invalid format: "${trimmed}"`);
  }
  return trimmed;
}

function normalizeOptionalBytes32(value, field) {
  if (value === null || value === undefined) {
    return null;
  }
  if (typeof value !== 'string' || !BYTES32_HEX_RE.test(value.trim())) {
    throw new RangeError(`${field} must be a 0x-prefixed 32-byte hex string or null`);
  }
  return value.trim().toLowerCase();
}

function normalizeViolationCodes(recordInput) {
  const raw = [];
  if (Array.isArray(recordInput.violationCodes)) {
    for (const code of recordInput.violationCodes) {
      raw.push(code);
    }
  } else if (recordInput.violationCodes !== undefined && recordInput.violationCodes !== null) {
    throw new TypeError('violationCodes must be an array of strings');
  }
  if (Array.isArray(recordInput.violations)) {
    for (const item of recordInput.violations) {
      if (isPlainObject(item) && typeof item.code === 'string') {
        raw.push(item.code);
      }
    }
  }
  const deduped = [];
  const seen = new Set();
  for (const code of raw) {
    if (typeof code !== 'string') {
      throw new TypeError('violationCodes entries must be strings');
    }
    const normalized = code.trim().toUpperCase();
    if (!VIOLATION_CODE_RE.test(normalized)) {
      throw new RangeError(`Invalid violation code: "${code}"`);
    }
    if (!seen.has(normalized)) {
      seen.add(normalized);
      deduped.push(normalized);
    }
  }
  return deduped;
}

/**
 * Append-only hash-chained audit ledger with optional JSONL persistence and
 * HMAC-SHA-256 entry sealing.
 */
export class AuditLedger {
  constructor(options = {}) {
    if (!isPlainObject(options)) {
      throw new TypeError('AuditLedger options must be a plain object');
    }
    const filePath = options.filePath ?? null;
    if (filePath !== null && (typeof filePath !== 'string' || !filePath.trim())) {
      throw new TypeError('filePath must be a non-empty string or null');
    }
    this.filePath = filePath !== null ? filePath.trim() : null;
    this.hmacKey = normalizeHmacKey(options.hmacKey ?? null);
    this.maxEntriesInMemory = options.maxEntriesInMemory ?? 10_000;
    if (!Number.isSafeInteger(this.maxEntriesInMemory) || this.maxEntriesInMemory < 1) {
      throw new RangeError('maxEntriesInMemory must be a positive safe integer');
    }
    this.nowProvider = options.nowProvider ?? (() => Date.now());
    if (typeof this.nowProvider !== 'function') {
      throw new TypeError('nowProvider must be a function');
    }
    const resumeExisting = options.resumeExisting ?? true;
    if (typeof resumeExisting !== 'boolean') {
      throw new TypeError('resumeExisting must be a boolean');
    }

    this.entries = [];
    this.totalAppended = 0;
    this.lastSeq = 0;
    this.headHash = GENESIS_PREV_HASH;
    this.lastTimestampMs = null;
    this.firstTimestampIso = null;
    this.lastTimestampIso = null;
    this.decisionCounts = createEmptyDecisionCounts();
    this.settledTxHashes = new Set();

    if (this.filePath !== null && existsSync(this.filePath)) {
      if (resumeExisting) {
        const size = statSync(this.filePath).size;
        if (size > MAX_LEDGER_FILE_BYTES) {
          throw new RangeError(
            `Existing audit ledger (${size} bytes) exceeds MAX_LEDGER_FILE_BYTES (${MAX_LEDGER_FILE_BYTES})`
          );
        }
        const raw = readFileSync(this.filePath, 'utf8');
        if (raw.length > 0) {
          const verified = verifyAuditLedger(raw, {
            hmacKey: this.hmacKey,
            requireHmac: this.hmacKey !== null,
          });
          if (!verified.valid) {
            const codes = verified.violations.map((v) => v.code).join(', ');
            throw new Error(`Existing audit ledger failed verification: ${codes}`);
          }
          const parsed = parseAuditLedgerJsonl(raw);
          this.totalAppended = verified.entryCount;
          this.lastSeq = verified.entryCount;
          this.headHash = verified.headHash;
          this.firstTimestampIso = verified.firstTimestampIso;
          this.lastTimestampIso = verified.lastTimestampIso;
          this.decisionCounts = { ...verified.decisionCounts };
          for (const txHash of verified.settledTxHashes) {
            this.settledTxHashes.add(txHash);
          }
          if (parsed.entries.length > 0) {
            this.lastTimestampMs = parsed.entries[parsed.entries.length - 1].timestampMs;
          }
          const startIdx = Math.max(0, parsed.entries.length - this.maxEntriesInMemory);
          for (let i = startIdx; i < parsed.entries.length; i++) {
            this.entries.push(deepFreeze(cloneJsonValue(parsed.entries[i])));
          }
        }
      } else {
        mkdirSync(dirname(this.filePath), { recursive: true, mode: 0o700 });
        writeFileSync(this.filePath, '', { encoding: 'utf8', mode: 0o600 });
      }
    }
  }

  /**
   * Validate, hash-chain, optionally HMAC-seal and persist, and append a new
   * audit entry. Returns a deeply frozen copy of the committed entry.
   */
  append(recordInput) {
    if (!isPlainObject(recordInput)) {
      throw new TypeError('Audit record must be a plain object');
    }

    const eventType = recordInput.eventType;
    if (typeof eventType !== 'string' || !AUDIT_EVENT_TYPES_SET.has(eventType)) {
      throw new RangeError(`Invalid audit eventType: ${String(eventType)}`);
    }
    const decision = recordInput.decision;
    if (typeof decision !== 'string' || !AUDIT_DECISIONS_SET.has(decision)) {
      throw new RangeError(`Invalid audit decision: ${String(decision)}`);
    }
    if (typeof recordInput.stage !== 'string') {
      throw new TypeError('Audit stage must be a non-empty string');
    }
    const stage = recordInput.stage.trim();
    if (!stage || stage.length > 64 || hasUnsafeStringChars(stage)) {
      throw new RangeError('Audit stage must be 1..64 safe characters');
    }

    let timestampMs;
    if (recordInput.timestampMs !== undefined) {
      if (
        typeof recordInput.timestampMs !== 'number' ||
        !Number.isSafeInteger(recordInput.timestampMs) ||
        recordInput.timestampMs < 0
      ) {
        throw new RangeError('timestampMs must be a non-negative safe integer');
      }
      if (this.lastTimestampMs !== null && recordInput.timestampMs < this.lastTimestampMs) {
        throw new RangeError(
          `Audit timestampMs ${recordInput.timestampMs} cannot precede previous entry ${this.lastTimestampMs}`
        );
      }
      timestampMs = recordInput.timestampMs;
    } else {
      const observed = this.nowProvider();
      if (typeof observed !== 'number' || !Number.isSafeInteger(observed) || observed < 0) {
        throw new RangeError('nowProvider must return a non-negative safe integer');
      }
      timestampMs = this.lastTimestampMs !== null ? Math.max(observed, this.lastTimestampMs) : observed;
    }
    const timestampIso = new Date(timestampMs).toISOString();

    const methodRaw = normalizeOptionalString(recordInput.method, 'method', 16);
    const method = methodRaw !== null ? methodRaw.toUpperCase() : null;
    if (method !== null && !METHOD_RE.test(method)) {
      throw new RangeError(`Invalid HTTP method in audit entry: "${method}"`);
    }

    const targetUrl = normalizeOptionalString(recordInput.targetUrl, 'targetUrl', 2048);

    let statusCode = null;
    if (recordInput.statusCode !== null && recordInput.statusCode !== undefined) {
      if (
        typeof recordInput.statusCode !== 'number' ||
        !Number.isInteger(recordInput.statusCode) ||
        recordInput.statusCode < 100 ||
        recordInput.statusCode > 599
      ) {
        throw new RangeError('statusCode must be an integer between 100 and 599');
      }
      statusCode = recordInput.statusCode;
    }

    const network = normalizeOptionalString(recordInput.network, 'network', 64, NETWORK_RE);

    let payer = null;
    if (recordInput.payer !== null && recordInput.payer !== undefined) {
      if (!isValidEvmAddress(recordInput.payer)) {
        throw new RangeError(`Invalid payer address: ${String(recordInput.payer)}`);
      }
      payer = recordInput.payer;
    }

    let payTo = null;
    if (recordInput.payTo !== null && recordInput.payTo !== undefined) {
      if (!isValidEvmAddress(recordInput.payTo)) {
        throw new RangeError(`Invalid payTo address: ${String(recordInput.payTo)}`);
      }
      payTo = recordInput.payTo;
    }

    let amountUnits = null;
    if (recordInput.amountUnits !== null && recordInput.amountUnits !== undefined) {
      if (typeof recordInput.amountUnits === 'bigint') {
        if (recordInput.amountUnits < 0n) {
          throw new RangeError('amountUnits must be non-negative');
        }
        amountUnits = recordInput.amountUnits.toString();
      } else if (typeof recordInput.amountUnits === 'string' && INTEGER_STRING_RE.test(recordInput.amountUnits)) {
        amountUnits = recordInput.amountUnits;
      } else {
        throw new RangeError('amountUnits must be a non-negative BigInt or base-10 integer string');
      }
    }

    const txHash = normalizeOptionalBytes32(recordInput.txHash, 'txHash');
    const nonce = normalizeOptionalBytes32(recordInput.nonce, 'nonce');
    const authorizationDigest = normalizeOptionalBytes32(
      recordInput.authorizationDigest,
      'authorizationDigest'
    );
    const challengeHash =
      recordInput.challengeHash !== undefined && recordInput.challengeHash !== null
        ? normalizeOptionalBytes32(recordInput.challengeHash, 'challengeHash')
        : hashChallengePayload(recordInput.challengeHeader ?? null);

    const violationCodes = normalizeViolationCodes(recordInput);

    let metadata = null;
    if (recordInput.metadata !== null && recordInput.metadata !== undefined) {
      if (!isPlainObject(recordInput.metadata)) {
        throw new TypeError('metadata must be a plain object or null');
      }
      canonicalizeAuditJson(recordInput.metadata);
      metadata = cloneJsonValue(recordInput.metadata);
    }

    const seq = this.lastSeq + 1;
    const prevHash = this.headHash;
    const core = {
      schemaVersion: AUDIT_LEDGER_VERSION,
      seq,
      timestampMs,
      timestampIso,
      prevHash,
      eventType,
      decision,
      stage,
      method,
      targetUrl,
      statusCode,
      network,
      payer,
      payTo,
      amountUnits,
      txHash,
      nonce,
      authorizationDigest,
      challengeHash,
      violationCodes,
      metadata,
    };

    const entryHash = computeAuditEntryHash(core);
    const hmac = this.hmacKey !== null ? computeAuditEntryHmac(entryHash, this.hmacKey) : null;
    const entry = { ...core, entryHash, hmac };
    const line = `${JSON.stringify(entry)}\n`;
    if (Buffer.byteLength(line, 'utf8') > MAX_LEDGER_LINE_BYTES) {
      throw new RangeError(
        `Serialized audit entry exceeds MAX_LEDGER_LINE_BYTES (${MAX_LEDGER_LINE_BYTES})`
      );
    }

    // Persist before mutating in-memory chain state so I/O failures leave state intact.
    if (this.filePath !== null) {
      mkdirSync(dirname(this.filePath), { recursive: true, mode: 0o700 });
      appendFileSync(this.filePath, line, { encoding: 'utf8', mode: 0o600 });
    }

    const frozen = deepFreeze(cloneJsonValue(entry));
    this.lastSeq = seq;
    this.headHash = entryHash;
    this.lastTimestampMs = timestampMs;
    if (this.firstTimestampIso === null) {
      this.firstTimestampIso = timestampIso;
    }
    this.lastTimestampIso = timestampIso;
    this.totalAppended += 1;
    this.decisionCounts[decision] += 1;
    if (txHash !== null && decision !== 'block') {
      this.settledTxHashes.add(txHash);
    }
    this.entries.push(frozen);
    while (this.entries.length > this.maxEntriesInMemory) {
      this.entries.shift();
    }

    return frozen;
  }

  /**
   * Verify the persisted JSONL file (when configured) or the full in-memory chain.
   */
  verify(options = {}) {
    if (!isPlainObject(options)) {
      throw new TypeError('verify options must be a plain object');
    }
    const mergedOptions = {
      hmacKey: this.hmacKey,
      requireHmac: this.hmacKey !== null,
      ...options,
    };
    if (this.filePath !== null) {
      if (!existsSync(this.filePath)) {
        return verifyAuditLedger('', mergedOptions);
      }
      const size = statSync(this.filePath).size;
      if (size > MAX_LEDGER_FILE_BYTES) {
        return {
          valid: false,
          entryCount: 0,
          headHash: GENESIS_PREV_HASH,
          firstTimestampIso: null,
          lastTimestampIso: null,
          decisionCounts: createEmptyDecisionCounts(),
          settledTxHashes: [],
          violations: [
            makeViolation(
              'LEDGER_FILE_TOO_LARGE',
              'ledger',
              `Audit ledger (${size} bytes) exceeds MAX_LEDGER_FILE_BYTES (${MAX_LEDGER_FILE_BYTES})`
            ),
          ],
        };
      }
      return verifyAuditLedger(readFileSync(this.filePath, 'utf8'), mergedOptions);
    }
    if (this.totalAppended > this.entries.length) {
      return {
        valid: false,
        entryCount: this.entries.length,
        headHash: this.headHash,
        firstTimestampIso: this.firstTimestampIso,
        lastTimestampIso: this.lastTimestampIso,
        decisionCounts: { ...this.decisionCounts },
        settledTxHashes: Array.from(this.settledTxHashes),
        violations: [
          makeViolation(
            'IN_MEMORY_WINDOW_TRUNCATED',
            'ledger',
            `In-memory ledger evicted earlier entries (${this.totalAppended} total, ${this.entries.length} retained); configure filePath for full verification`
          ),
        ],
      };
    }
    return verifyAuditLedger(this.entries, mergedOptions);
  }

  exportJsonl() {
    if (this.entries.length === 0) {
      return '';
    }
    return `${this.entries.map((entry) => JSON.stringify(entry)).join('\n')}\n`;
  }

  getEntries() {
    return [...this.entries];
  }

  getSummary() {
    return {
      schemaVersion: AUDIT_LEDGER_VERSION,
      entryCount: this.totalAppended,
      inMemoryCount: this.entries.length,
      headHash: this.headHash,
      firstTimestampIso: this.firstTimestampIso,
      lastTimestampIso: this.lastTimestampIso,
      decisionCounts: { ...this.decisionCounts },
      settledTxCount: this.settledTxHashes.size,
      hmacEnabled: this.hmacKey !== null,
      filePath: this.filePath,
    };
  }
}

export function createAuditLedger(options = {}) {
  return new AuditLedger(options);
}
