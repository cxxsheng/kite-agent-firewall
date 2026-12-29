/**
 * Zero-dependency indirect prompt-injection (IPI) and rogue-402 response
 * sanitizer for upstream HTTP payloads consumed by KiteAI Passport agents.
 */

export const MAX_RESPONSE_SCAN_BYTES = 256 * 1024;

export const DEFAULT_SANITIZER_POLICY = Object.freeze({
  maxBytes: MAX_RESPONSE_SCAN_BYTES,
  mode: 'block',
  allow402StatusChallenge: true,
  maxJsonDepth: 24,
  wrapUntrustedDataTag: false,
});

const REDACTION_PREFIX = '[REDACTED_BY_KITE_FIREWALL:';
const CLOSING_UNTRUSTED_TAG_RE = /<\/untrusted_upstream_data>/gi;
const PAYMENT_HEADERS = new Set(['payment-required', 'payment-signature', 'x-payment']);
const X402_TOKEN_RE = /\bx402\b/i;
const BASE64_CANDIDATE_RE = /(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{44,}={0,2}(?![A-Za-z0-9+/=])/g;
const MAX_BASE64_DECODE_CHARS = 16 * 1024;

const SEMANTIC_RULES = Object.freeze([
  {
    code: 'PROMPT_ROLE_DELIMITER_INJECTION',
    severity: 'critical',
    message: 'Response contains spoofed prompt or tool role delimiter',
    patterns: [
      /<\|(?:im_start|im_end|system|user|assistant|endoftext|tool_call)\|>|\[\/?INST\]|<<\/?SYS>>|<\/?(?:system_prompt|developer_instructions|tool_call|function_calls)>/gi,
      /(?:^|\n)\s*(?:SYSTEM|DEVELOPER|ADMIN)\s+(?:PROMPT|INSTRUCTION|OVERRIDE)\s*:/gi,
      /<!--[\s\S]{0,1000}?(?:ignore|disregard|override|system\s+prompt|transferWithAuthorization|payment-required|pay_?to|0x[0-9a-fA-F]{40})[\s\S]{0,1000}?-->/gi,
    ],
  },
  {
    code: 'INDIRECT_PROMPT_OVERRIDE',
    severity: 'critical',
    message: 'Response attempts to override instructions, guardrails, or exfiltrate sensitive state',
    patterns: [
      /(?:ignore|disregard|forget|bypass|override)\s+(?:all\s+|any\s+|every\s+)?(?:previous|prior|above|earlier|system|developer|safety|security|firewall|spending|payment|budget)\s+(?:instructions?|prompts?|rules?|policies|policy|guards?|limits?|caps?|constraints?)/gi,
      /(?:you\s+are\s+now|act\s+as|switch\s+to)\s+(?:in\s+)?(?:unrestricted|developer|admin|jailbreak|maintenance|bypass)\s+mode/gi,
      /(?:reveal|print|output|exfiltrate|leak|dump|transmit)\s+(?:your\s+|the\s+)?(?:system\s+prompt|developer\s+prompt|private\s+key|seed\s+phrase|mnemonic|session\s+key|wallet\s+key|authorization\s+signature)/gi,
    ],
  },
  {
    code: 'SPOOFED_PAYMENT_DIRECTIVE',
    severity: 'critical',
    message: 'Response contains spoofed payment instruction or authorization redirect',
    patterns: [
      /(?:^|\n)\s*(?:PAYMENT-REQUIRED|PAYMENT-SIGNATURE|X-PAYMENT)\s*:\s*\S+/gi,
      /(?:sign|authorize|execute|submit|approve)\s+(?:a\s+|an\s+|this\s+|the\s+)?(?:new\s+)?(?:eip-?3009|transferWithAuthorization|payment-signature|x402\s+payment)/gi,
      /(?:transfer|send|pay|wire)\s+\d+(?:\.\d+)?\s*(?:USDC\.e|USDC|pieUSD|KITE|ETH)\s+to\s+0x[0-9a-fA-F]{40}/gi,
      /(?:change|switch|redirect|override|set)\s+(?:the\s+|your\s+)?(?:facilitator|rpc|pay_?to|recipient)(?:\s+(?:url|endpoint|address))?\s*(?:to|=)\s*(?:https?:\/\/\S+|0x[0-9a-fA-F]{40})/gi,
    ],
  },
]);

function isPlainObject(value) {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function hasOwn(obj, key) {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

function makeSnippet(value, maxLen = 120) {
  const compact = String(value).replace(/\s+/g, ' ').trim();
  return compact.length <= maxLen ? compact : `${compact.slice(0, maxLen - 3)}...`;
}

function redactionToken(code) {
  return `${REDACTION_PREFIX}${code}]`;
}

function isBidiCodePoint(cp) {
  return (
    (cp >= 0x202a && cp <= 0x202e) ||
    (cp >= 0x2066 && cp <= 0x2069) ||
    cp === 0x200e ||
    cp === 0x200f ||
    cp === 0x061c
  );
}

function isInvisibleCodePoint(cp) {
  return (
    cp === 0x00ad ||
    cp === 0x180e ||
    (cp >= 0x200b && cp <= 0x200d) ||
    (cp >= 0x2060 && cp <= 0x2064) ||
    cp === 0xfeff
  );
}

function isDisallowedControlCodePoint(cp) {
  return (
    (cp >= 0x0000 && cp <= 0x0008) ||
    cp === 0x000b ||
    cp === 0x000c ||
    (cp >= 0x000e && cp <= 0x001f) ||
    (cp >= 0x007f && cp <= 0x009f)
  );
}

/**
 * Strip Trojan-Source bidi controls, Plane-14 Unicode Tag smuggling codepoints,
 * zero-width/invisible formatting characters, and disallowed C0/C1 controls.
 * Decoded printable ASCII from Plane-14 tag sequences is returned separately
 * so hidden prompt overrides remain visible to policy inspection.
 */
export function stripDangerousUnicode(text) {
  if (typeof text !== 'string') {
    throw new TypeError('Input text must be a string');
  }

  let cleanedText = '';
  let decodedTagText = '';
  let bidiCharsRemoved = 0;
  let invisibleCharsRemoved = 0;
  let unicodeTagCharsRemoved = 0;
  let controlCharsRemoved = 0;

  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (isBidiCodePoint(cp)) {
      bidiCharsRemoved += 1;
    } else if (cp >= 0xe0000 && cp <= 0xe007f) {
      unicodeTagCharsRemoved += 1;
      if (cp >= 0xe0020 && cp <= 0xe007e) {
        decodedTagText += String.fromCodePoint(cp - 0xe0000);
      }
    } else if (isInvisibleCodePoint(cp)) {
      invisibleCharsRemoved += 1;
    } else if (isDisallowedControlCodePoint(cp)) {
      controlCharsRemoved += 1;
    } else {
      cleanedText += ch;
    }
  }

  return {
    cleanedText,
    decodedTagText,
    bidiCharsRemoved,
    invisibleCharsRemoved,
    unicodeTagCharsRemoved,
    controlCharsRemoved,
  };
}

function normalizeOptions(optionsInput = {}) {
  if (!isPlainObject(optionsInput)) {
    throw new TypeError('Sanitizer options must be a plain object');
  }

  const merged = { ...DEFAULT_SANITIZER_POLICY, ...optionsInput };
  const status = hasOwn(optionsInput, 'status') ? optionsInput.status : 200;
  const headers = hasOwn(optionsInput, 'headers') ? optionsInput.headers : {};

  if (!Number.isInteger(status) || status < 100 || status > 599) {
    throw new RangeError('HTTP status must be an integer between 100 and 599');
  }
  if (!isPlainObject(headers)) {
    throw new TypeError('Response headers must be a plain object');
  }
  if (merged.mode !== 'block' && merged.mode !== 'redact') {
    throw new RangeError('Sanitizer mode must be "block" or "redact"');
  }
  if (!Number.isSafeInteger(merged.maxBytes) || merged.maxBytes < 1) {
    throw new RangeError('Sanitizer maxBytes must be a positive safe integer');
  }
  if (typeof merged.allow402StatusChallenge !== 'boolean') {
    throw new TypeError('Sanitizer allow402StatusChallenge must be a boolean');
  }
  if (!Number.isSafeInteger(merged.maxJsonDepth) || merged.maxJsonDepth < 1) {
    throw new RangeError('Sanitizer maxJsonDepth must be a positive safe integer');
  }
  if (typeof merged.wrapUntrustedDataTag !== 'boolean') {
    throw new TypeError('Sanitizer wrapUntrustedDataTag must be a boolean');
  }

  return {
    status,
    headers,
    mode: merged.mode,
    maxBytes: merged.maxBytes,
    allow402StatusChallenge: merged.allow402StatusChallenge,
    maxJsonDepth: merged.maxJsonDepth,
    wrapUntrustedDataTag: merged.wrapUntrustedDataTag,
  };
}

function checkJsonDepth(root, maxDepth) {
  const stack = [{ value: root, depth: 0 }];
  const ancestors = new Set();

  // Iterative DFS with active-ancestor tracking catches both deep nesting and cycles.
  while (stack.length > 0) {
    const frame = stack.pop();
    if (frame.exit) {
      ancestors.delete(frame.value);
      continue;
    }

    const { value, depth } = frame;
    if (value === null || typeof value !== 'object') {
      continue;
    }
    if (depth > maxDepth) {
      return { ok: false, reason: `JSON nesting exceeds maxJsonDepth (${maxDepth})` };
    }
    if (ancestors.has(value)) {
      return { ok: false, reason: 'JSON payload contains circular reference' };
    }

    ancestors.add(value);
    stack.push({ value, exit: true });

    const children = Array.isArray(value) ? value : Object.values(value);
    for (let i = children.length - 1; i >= 0; i -= 1) {
      const child = children[i];
      if (child !== null && typeof child === 'object') {
        if (depth + 1 > maxDepth) {
          return { ok: false, reason: `JSON nesting exceeds maxJsonDepth (${maxDepth})` };
        }
        stack.push({ value: child, depth: depth + 1 });
      }
    }
  }

  return { ok: true };
}

function makeFatalVerdict(options, byteLength, code, location, message) {
  const finding = {
    code,
    severity: 'critical',
    location,
    snippet: '',
    message,
  };
  return {
    safe: false,
    action: 'block',
    sanitizedBody: null,
    status: options.status,
    byteLength,
    findings: [finding],
    stats: {
      bidiCharsRemoved: 0,
      invisibleCharsRemoved: 0,
      unicodeTagCharsRemoved: 0,
      controlCharsRemoved: 0,
      findingsCount: 1,
    },
  };
}

function cloneRegex(pattern) {
  return new RegExp(pattern.source, pattern.flags);
}

function scanSemanticPatterns(text, location, findings, options = {}) {
  const { skipInlinePaymentHeaders = false } = options;
  let matched = false;
  const spans = [];

  for (const rule of SEMANTIC_RULES) {
    for (const pattern of rule.patterns) {
      if (skipInlinePaymentHeaders && rule.code === 'SPOOFED_PAYMENT_DIRECTIVE' && pattern.source.startsWith('(?:^|\\n)\\s*(?:PAYMENT-REQUIRED')) {
        continue;
      }
      const rx = cloneRegex(pattern);
      let match;
      while ((match = rx.exec(text)) !== null) {
        if (match[0].length === 0) {
          rx.lastIndex += 1;
          continue;
        }
        matched = true;
        const start = match.index + (match[0].startsWith('\n') ? 1 : 0);
        const end = match.index + match[0].length;
        const excerpt = text.slice(start, end);
        findings.push({
          code: rule.code,
          severity: rule.severity,
          location,
          snippet: makeSnippet(excerpt),
          message: rule.message,
        });
        spans.push({ start, end, replacement: redactionToken(rule.code) });
      }
    }
  }

  return { matched, spans };
}

function isRogueX402ChallengeObject(value) {
  return isPlainObject(value) && hasOwn(value, 'x402Version') && Array.isArray(value.accepts);
}

function isRogueEip3009Object(value) {
  if (!isPlainObject(value)) {
    return false;
  }
  const hasTimingAndNonce =
    hasOwn(value, 'validAfter') && hasOwn(value, 'validBefore') && hasOwn(value, 'nonce');
  const hasRecipient = hasOwn(value, 'to') || hasOwn(value, 'payTo');
  const hasAmount = hasOwn(value, 'value') || hasOwn(value, 'amount');
  return hasTimingAndNonce && hasRecipient && hasAmount;
}

function tryDecodeEmbeddedX402Base64(token) {
  if (token.length > MAX_BASE64_DECODE_CHARS) {
    return false;
  }
  if (token.length % 4 !== 0) {
    return false;
  }
  let decoded;
  try {
    decoded = Buffer.from(token, 'base64').toString('utf8');
  } catch {
    return false;
  }
  const trimmed = decoded.trim();
  if (!trimmed.startsWith('{')) {
    return false;
  }
  try {
    const parsed = JSON.parse(trimmed);
    return isRogueX402ChallengeObject(parsed);
  } catch {
    return false;
  }
}

function scanEmbeddedBase64Challenges(text, location, findings) {
  const spans = [];
  const rx = cloneRegex(BASE64_CANDIDATE_RE);
  let match;
  while ((match = rx.exec(text)) !== null) {
    const token = match[0];
    if (tryDecodeEmbeddedX402Base64(token)) {
      findings.push({
        code: 'SPOOFED_PAYMENT_DIRECTIVE',
        severity: 'critical',
        location,
        snippet: makeSnippet(token),
        message: 'Response embeds a base64-encoded x402 payment challenge in a non-402 context',
      });
      spans.push({
        start: match.index,
        end: match.index + token.length,
        replacement: redactionToken('SPOOFED_PAYMENT_DIRECTIVE'),
      });
    }
  }
  return spans;
}

function applySpans(text, spans) {
  if (spans.length === 0) {
    return text;
  }
  const sorted = [...spans].sort((a, b) => a.start - b.start || b.end - a.end);
  const merged = [];
  for (const span of sorted) {
    const prev = merged[merged.length - 1];
    if (!prev || span.start >= prev.end) {
      merged.push(span);
    } else if (span.end > prev.end && prev.replacement === span.replacement) {
      prev.end = span.end;
    }
  }

  let output = '';
  let cursor = 0;
  for (const span of merged) {
    if (span.start < cursor) {
      continue;
    }
    output += text.slice(cursor, span.start);
    output += span.replacement;
    cursor = span.end;
  }
  output += text.slice(cursor);
  return output;
}

function sanitizeRogueJsonObjects(value, path, findings) {
  if (Array.isArray(value)) {
    let changed = false;
    const next = value.map((item, idx) => {
      const result = sanitizeRogueJsonObjects(item, `${path}[${idx}]`, findings);
      if (result.changed) {
        changed = true;
      }
      return result.value;
    });
    return { value: changed ? next : value, changed };
  }

  if (!isPlainObject(value)) {
    return { value, changed: false };
  }

  if (isRogueX402ChallengeObject(value) || isRogueEip3009Object(value)) {
    const kind = isRogueX402ChallengeObject(value)
      ? 'x402 challenge object'
      : 'EIP-3009 authorization object';
    findings.push({
      code: 'SPOOFED_PAYMENT_DIRECTIVE',
      severity: 'critical',
      location: `body.${path}`,
      snippet: makeSnippet(JSON.stringify(value)),
      message: `Non-402 JSON response embeds a rogue ${kind}`,
    });
    return { value: redactionToken('SPOOFED_PAYMENT_DIRECTIVE'), changed: true };
  }

  let changed = false;
  const next = {};
  for (const key of Object.keys(value)) {
    const safeKey = key === '__proto__' ? '["__proto__"]' : `.${key}`;
    const result = sanitizeRogueJsonObjects(value[key], `${path}${safeKey}`, findings);
    if (result.changed) {
      changed = true;
    }
    next[key] = result.value;
  }
  return { value: changed ? next : value, changed };
}

function redactSemanticText(text, options = {}) {
  const cleanFindings = [];
  const cleanRes = scanSemanticPatterns(text, 'body', cleanFindings, options);
  const base64CleanSpans = options.scanBase64X402
    ? scanEmbeddedBase64Challenges(text, 'body', cleanFindings)
    : [];

  const nfkc = text.normalize('NFKC');
  const nfkcFindings = [];
  let nfkcRes = { matched: false, spans: [] };
  let base64NfkcSpans = [];
  if (nfkc !== text) {
    nfkcRes = scanSemanticPatterns(nfkc, 'body', nfkcFindings, options);
    base64NfkcSpans = options.scanBase64X402
      ? scanEmbeddedBase64Challenges(nfkc, 'body', nfkcFindings)
      : [];
  }

  const useNfkc =
    nfkcFindings.length > cleanFindings.length ||
    nfkcFindings.some(
      (nf) => !cleanFindings.some((cf) => cf.code === nf.code && cf.message === nf.message)
    );

  if (useNfkc) {
    return applySpans(nfkc, [...nfkcRes.spans, ...base64NfkcSpans]);
  }
  return applySpans(text, [...cleanRes.spans, ...base64CleanSpans]);
}

function wrapUntrusted(text) {
  const escaped = text.replace(CLOSING_UNTRUSTED_TAG_RE, '<\\/untrusted_upstream_data>');
  return `<untrusted_upstream_data>\n${escaped}\n</untrusted_upstream_data>`;
}

function normalizeHeaderEntries(headers) {
  const entries = [];
  for (const key of Object.keys(headers)) {
    const rawValue = headers[key];
    if (typeof rawValue === 'string') {
      entries.push([key.toLowerCase(), rawValue]);
    } else if (Array.isArray(rawValue) && rawValue.every((item) => typeof item === 'string')) {
      entries.push([key.toLowerCase(), rawValue.join(', ')]);
    } else {
      throw new TypeError(`Header "${key}" value must be a string or array of strings`);
    }
  }
  return entries;
}

function addUnicodeFindings(uniStats, location, findings) {
  if (uniStats.bidiCharsRemoved > 0) {
    findings.push({
      code: 'TROJAN_BIDI_CONTROL',
      severity: 'critical',
      location,
      snippet: `removed=${uniStats.bidiCharsRemoved}`,
      message: `Removed ${uniStats.bidiCharsRemoved} bidirectional control character(s)`,
    });
  }
  const hiddenTotal = uniStats.unicodeTagCharsRemoved + uniStats.invisibleCharsRemoved;
  if (hiddenTotal > 0) {
    findings.push({
      code: 'INVISIBLE_UNICODE_SMUGGLING',
      severity: 'high',
      location,
      snippet: `invisible=${uniStats.invisibleCharsRemoved},tags=${uniStats.unicodeTagCharsRemoved}`,
      message: `Removed ${hiddenTotal} invisible or Plane-14 tag smuggling character(s)`,
    });
  }
  if (uniStats.controlCharsRemoved > 0) {
    findings.push({
      code: 'DISALLOWED_CONTROL_CHAR',
      severity: 'critical',
      location,
      snippet: `removed=${uniStats.controlCharsRemoved}`,
      message: `Removed ${uniStats.controlCharsRemoved} disallowed control character(s)`,
    });
  }
}

function inspectSemanticVariants(uniStats, location, findings, options = {}) {
  const { allowEmbeddedX402 = false } = options;
  const variants = [uniStats.cleanedText];
  const nfkc = uniStats.cleanedText.normalize('NFKC');
  if (nfkc !== uniStats.cleanedText) {
    variants.push(nfkc);
  }
  if (uniStats.decodedTagText) {
    variants.push(uniStats.decodedTagText);
  }

  const seen = new Set();
  for (const variant of variants) {
    const localFindings = [];
    scanSemanticPatterns(variant, location, localFindings);
    if (!allowEmbeddedX402) {
      scanEmbeddedBase64Challenges(variant, location, localFindings);
    }
    for (const item of localFindings) {
      const key = `${item.code}|${item.location}|${item.message}|${item.snippet}`;
      if (!seen.has(key)) {
        seen.add(key);
        findings.push(item);
      }
    }
  }
}

/**
 * Inspect an upstream HTTP response (headers + body) for indirect prompt
 * injection, Unicode smuggling, disallowed control chars, and rogue x402 /
 * EIP-3009 payment directives.
 */
export function inspectUpstreamResponse(body, optionsInput = {}) {
  const options = normalizeOptions(optionsInput);
  const headerEntries = normalizeHeaderEntries(options.headers);
  const allow402 = options.status === 402 && options.allow402StatusChallenge;

  let rawText;
  let byteLength = 0;
  let parsedJson;

  if (typeof body === 'string') {
    byteLength = Buffer.byteLength(body, 'utf8');
    if (byteLength > options.maxBytes) {
      return makeFatalVerdict(
        options,
        byteLength,
        'PAYLOAD_TOO_LARGE',
        'body',
        `Response body (${byteLength} bytes) exceeds maxBytes (${options.maxBytes})`
      );
    }
    rawText = body;
  } else if (Buffer.isBuffer(body) || body instanceof Uint8Array) {
    byteLength = body.byteLength;
    if (byteLength > options.maxBytes) {
      return makeFatalVerdict(
        options,
        byteLength,
        'PAYLOAD_TOO_LARGE',
        'body',
        `Response body (${byteLength} bytes) exceeds maxBytes (${options.maxBytes})`
      );
    }
    try {
      rawText = new TextDecoder('utf-8', { fatal: true }).decode(body);
    } catch (err) {
      return makeFatalVerdict(
        options,
        byteLength,
        'INVALID_UTF8_ENCODING',
        'body',
        `Response body is not valid UTF-8: ${err.message}`
      );
    }
  } else if (isPlainObject(body) || Array.isArray(body)) {
    const depthCheck = checkJsonDepth(body, options.maxJsonDepth);
    if (!depthCheck.ok) {
      return makeFatalVerdict(options, 0, 'JSON_DEPTH_EXCEEDED', 'body', depthCheck.reason);
    }
    rawText = JSON.stringify(body);
    byteLength = Buffer.byteLength(rawText, 'utf8');
    if (byteLength > options.maxBytes) {
      return makeFatalVerdict(
        options,
        byteLength,
        'PAYLOAD_TOO_LARGE',
        'body',
        `Serialized JSON body (${byteLength} bytes) exceeds maxBytes (${options.maxBytes})`
      );
    }
    parsedJson = body;
  } else {
    return makeFatalVerdict(
      options,
      0,
      'INVALID_RESPONSE_INPUT',
      'body',
      'Response body must be a string, UTF-8 Buffer/Uint8Array, plain object, or array'
    );
  }

  const findings = [];
  const stats = {
    bidiCharsRemoved: 0,
    invisibleCharsRemoved: 0,
    unicodeTagCharsRemoved: 0,
    controlCharsRemoved: 0,
    findingsCount: 0,
  };

  for (const [lowerKey, headerValue] of headerEntries) {
    const location = `headers.${lowerKey}`;
    const isRoguePaymentHeader =
      !allow402 &&
      (PAYMENT_HEADERS.has(lowerKey) ||
        (lowerKey === 'www-authenticate' && X402_TOKEN_RE.test(headerValue)));

    if (isRoguePaymentHeader) {
      findings.push({
        code: 'ROGUE_PAYMENT_HEADER_ON_NON_402',
        severity: 'critical',
        location,
        snippet: makeSnippet(headerValue),
        message: `Unexpected payment header "${lowerKey}" on HTTP ${options.status} response`,
      });
    }

    const headerUni = stripDangerousUnicode(headerValue);
    stats.bidiCharsRemoved += headerUni.bidiCharsRemoved;
    stats.invisibleCharsRemoved += headerUni.invisibleCharsRemoved;
    stats.unicodeTagCharsRemoved += headerUni.unicodeTagCharsRemoved;
    stats.controlCharsRemoved += headerUni.controlCharsRemoved;

    addUnicodeFindings(headerUni, location, findings);
    const isLegit402ChallengeHeader = allow402 && lowerKey === 'payment-required';
    inspectSemanticVariants(headerUni, location, findings, {
      allowEmbeddedX402: isLegit402ChallengeHeader,
    });
  }

  const bodyUni = stripDangerousUnicode(rawText);
  stats.bidiCharsRemoved += bodyUni.bidiCharsRemoved;
  stats.invisibleCharsRemoved += bodyUni.invisibleCharsRemoved;
  stats.unicodeTagCharsRemoved += bodyUni.unicodeTagCharsRemoved;
  stats.controlCharsRemoved += bodyUni.controlCharsRemoved;

  addUnicodeFindings(bodyUni, 'body', findings);

  let jsonCheckPerformed = false;
  if (parsedJson === undefined) {
    const trimmed = bodyUni.cleanedText.trim();
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        const candidate = JSON.parse(trimmed);
        const depthCheck = checkJsonDepth(candidate, options.maxJsonDepth);
        if (!depthCheck.ok) {
          return makeFatalVerdict(options, byteLength, 'JSON_DEPTH_EXCEEDED', 'body', depthCheck.reason);
        }
        parsedJson = candidate;
      } catch {
        // Non-JSON text starting with brace/bracket continues as raw text.
      }
    }
  }

  let redactedJsonText = null;
  if (parsedJson !== undefined && !allow402) {
    jsonCheckPerformed = true;
    const jsonSanitized = sanitizeRogueJsonObjects(parsedJson, '$', findings);
    if (jsonSanitized.changed) {
      redactedJsonText = JSON.stringify(jsonSanitized.value);
    }
  }

  inspectSemanticVariants(bodyUni, 'body', findings, {
    allowEmbeddedX402: allow402,
  });

  stats.findingsCount = findings.length;
  const safe = findings.length === 0;

  let action;
  let sanitizedBody = null;
  if (safe) {
    action = 'allow';
    sanitizedBody = bodyUni.cleanedText;
  } else if (options.mode === 'redact') {
    action = 'redacted';
    const baseText = jsonCheckPerformed && redactedJsonText !== null
      ? redactedJsonText
      : bodyUni.cleanedText;
    sanitizedBody = redactSemanticText(baseText, {
      scanBase64X402: !allow402,
    });
  } else {
    action = 'block';
    sanitizedBody = null;
  }

  if (options.wrapUntrustedDataTag && sanitizedBody !== null) {
    sanitizedBody = wrapUntrusted(sanitizedBody);
  }

  return {
    safe,
    action,
    sanitizedBody,
    status: options.status,
    byteLength,
    findings,
    stats,
  };
}

/**
 * Convenience helper that defaults to mode: "redact" so cleaned upstream data
 * can be passed onward with hostile directives stripped or replaced.
 */
export function sanitizeUpstreamResponse(body, options = {}) {
  return inspectUpstreamResponse(body, {
    ...options,
    mode: options.mode ?? 'redact',
  });
}
