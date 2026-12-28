/**
 * Zero-dependency parser, schema/registry validator, and live HTTP 402
 * bait-and-switch detector for gokite-ai/kite-x402-services service.yaml manifests.
 */

import {
  KITE_CHAINS_BY_NETWORK,
  formatKiteAssetUnits,
  isSafePayToAddress,
  usdToKiteAssetUnits,
} from './kite-networks.mjs';
import {
  decodePaymentRequiredHeader,
  evaluatePaymentChallenge,
} from './x402-challenge-guard.mjs';

export const MAX_MANIFEST_YAML_BYTES = 64 * 1024;

export const SERVICE_CATEGORIES = Object.freeze([
  'ai',
  'data',
  'finance',
  'geo',
  'media',
  'messaging',
  'search',
  'shopping',
  'weather',
  'web',
  'other',
]);

export const SERVICE_HTTP_METHODS = Object.freeze([
  'GET',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
]);

export const SERVICE_SOURCES = Object.freeze([
  'go-gin',
  'typescript-express',
  'custom',
]);

const TOP_LEVEL_KEYS = new Set([
  'schema',
  'name',
  'display_name',
  'description',
  'maintainer',
  'status',
  'base_url',
  'network',
  'pay_to',
  'upstream',
  'endpoints',
  'categories',
  'tags',
  'source',
]);
const MAINTAINER_KEYS = new Set(['github', 'contact']);
const UPSTREAM_KEYS = new Set(['name', 'url', 'requires_api_key', 'terms_url']);
const ENDPOINT_KEYS = new Set([
  'method',
  'path',
  'summary',
  'price_usd',
  'example_request',
  'pitfalls',
]);
const EXAMPLE_REQUEST_KEYS = new Set(['query', 'headers', 'body']);
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const CATEGORY_SET = new Set(SERVICE_CATEGORIES);
const METHOD_SET = new Set(SERVICE_HTTP_METHODS);
const SOURCE_SET = new Set(SERVICE_SOURCES);
const STATUS_SET = new Set(['draft', 'testnet', 'live']);

// ASCII escapes only so source stays free of literal bidi control codepoints.
const UNSAFE_TEXT_RE = /[\u0000\u202a-\u202e\u2066-\u2069]/;
const SERVICE_NAME_RE = /^[a-z0-9][a-z0-9-]{1,63}$/;
const GITHUB_USER_RE = /^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const BASE_URL_RE = /^https:\/\/[^/\s?#]+$/;
const ENDPOINT_PATH_RE = /^\/v1\/[^\s?#]*$/;
const PRICE_USD_RE = /^(0|[1-9][0-9]*)(\.[0-9]{1,6})?$/;
const TAG_RE = /^[a-z0-9-]{2,30}$/;
const INTEGER_STRING_RE = /^\d+$/;
const YAML_INT_RE = /^-?(?:0|[1-9]\d*)$/;
const YAML_FLOAT_RE = /^-?(?:0|[1-9]\d*)\.\d+$/;
const HEX_LITERAL_RE = /^0x[0-9a-fA-F]+$/;

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function assertSafeKey(key, context) {
  if (typeof key !== 'string' || !key) {
    throw new SyntaxError(`Invalid empty mapping key in ${context}`);
  }
  if (FORBIDDEN_KEYS.has(key)) {
    throw new SyntaxError(`Forbidden prototype-pollution key "${key}" in ${context}`);
  }
}

function setUniqueProperty(target, key, value, context) {
  assertSafeKey(key, context);
  if (Object.prototype.hasOwnProperty.call(target, key)) {
    throw new SyntaxError(`Duplicate key "${key}" in ${context}`);
  }
  target[key] = value;
}

function sanitizeJsonObject(value, context = 'manifest') {
  if (Array.isArray(value)) {
    return value.map((item, idx) => sanitizeJsonObject(item, `${context}[${idx}]`));
  }
  if (!isPlainObject(value)) {
    return value;
  }
  const clean = {};
  for (const key of Object.keys(value)) {
    assertSafeKey(key, context);
    clean[key] = sanitizeJsonObject(value[key], `${context}.${key}`);
  }
  return clean;
}

function assertNoRawJsonDangerousKeys(jsonText) {
  const forbiddenRe = /"(?:__proto__|constructor|prototype)"\s*:/;
  if (forbiddenRe.test(jsonText)) {
    throw new SyntaxError('Forbidden prototype-pollution key in manifest JSON');
  }
}

function stripYamlComment(line) {
  let quote = null;
  let escaped = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote === '"') {
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        quote = null;
      }
      continue;
    }
    if (quote === "'") {
      if (ch === "'") {
        if (line[i + 1] === "'") {
          i++;
        } else {
          quote = null;
        }
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === '#' && (i === 0 || line[i - 1] === ' ' || line[i - 1] === '\t')) {
      return line.slice(0, i);
    }
  }
  return line;
}

function assertSafeYamlScalarSyntax(rawToken, context) {
  if (!rawToken) return;
  if (rawToken[0] === '&') {
    throw new SyntaxError(`YAML anchors are not permitted in ${context}`);
  }
  if (rawToken[0] === '*') {
    throw new SyntaxError(`YAML aliases are not permitted in ${context}`);
  }
  if (rawToken[0] === '!') {
    throw new SyntaxError(`YAML tags are not permitted in ${context}`);
  }
  // Reject inline anchor/alias/tag prefixes after flow delimiters too.
  if (/(?:^|[\s,{[])(?:&[A-Za-z0-9_-]+|\*[A-Za-z0-9_-]+|![A-Za-z0-9_!:/.-]+)/.test(rawToken)) {
    const first = rawToken[0];
    if (first !== '"' && first !== "'") {
      throw new SyntaxError(`Unsafe YAML anchor, alias, or tag in ${context}`);
    }
  }
}

function unquoteDouble(text) {
  let out = '';
  for (let i = 1; i < text.length - 1; i++) {
    const ch = text[i];
    if (ch !== '\\') {
      out += ch;
      continue;
    }
    i++;
    if (i >= text.length - 1) {
      throw new SyntaxError('Unterminated escape sequence in double-quoted YAML string');
    }
    const next = text[i];
    if (next === '\\') out += '\\';
    else if (next === '"') out += '"';
    else if (next === 'n') out += '\n';
    else if (next === 'r') out += '\r';
    else if (next === 't') out += '\t';
    else if (next === '/') out += '/';
    else if (next === 'u') {
      const hex = text.slice(i + 1, i + 5);
      if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
        throw new SyntaxError('Invalid unicode escape in double-quoted YAML string');
      }
      out += String.fromCharCode(Number.parseInt(hex, 16));
      i += 4;
    } else {
      throw new SyntaxError(`Unsupported escape sequence "\\${next}" in YAML string`);
    }
  }
  if (UNSAFE_TEXT_RE.test(out)) {
    throw new SyntaxError('Manifest string contains forbidden control or bidi character');
  }
  return out;
}

function unquoteSingle(text) {
  let out = '';
  for (let i = 1; i < text.length - 1; i++) {
    const ch = text[i];
    if (ch === "'" && text[i + 1] === "'") {
      out += "'";
      i++;
    } else {
      out += ch;
    }
  }
  if (UNSAFE_TEXT_RE.test(out)) {
    throw new SyntaxError('Manifest string contains forbidden control or bidi character');
  }
  return out;
}

function findUnquotedColon(text) {
  let quote = null;
  let escaped = false;
  let depth = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote === '"') {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') quote = null;
      continue;
    }
    if (quote === "'") {
      if (ch === "'") {
        if (text[i + 1] === "'") i++;
        else quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === '[' || ch === '{') {
      depth++;
      continue;
    }
    if (ch === ']' || ch === '}') {
      depth = Math.max(0, depth - 1);
      continue;
    }
    if (ch === ':' && depth === 0) {
      const next = text[i + 1];
      if (next === undefined || next === ' ' || next === '\t') {
        return i;
      }
    }
  }
  return -1;
}

function splitFlowItems(inner, context) {
  const items = [];
  let start = 0;
  let quote = null;
  let escaped = false;
  let depth = 0;

  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (quote === '"') {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') quote = null;
      continue;
    }
    if (quote === "'") {
      if (ch === "'") {
        if (inner[i + 1] === "'") i++;
        else quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === '[' || ch === '{') {
      depth++;
      continue;
    }
    if (ch === ']' || ch === '}') {
      depth--;
      if (depth < 0) {
        throw new SyntaxError(`Unbalanced closing bracket in ${context}`);
      }
      continue;
    }
    if (ch === ',' && depth === 0) {
      const segment = inner.slice(start, i).trim();
      if (!segment) {
        throw new SyntaxError(`Empty flow item in ${context}`);
      }
      items.push(segment);
      start = i + 1;
    }
  }
  if (quote !== null || depth !== 0) {
    throw new SyntaxError(`Unterminated flow collection or string in ${context}`);
  }
  const tail = inner.slice(start).trim();
  if (tail) {
    items.push(tail);
  }
  return items;
}

function parseKeyToken(rawKey, context) {
  const trimmed = rawKey.trim();
  if (!trimmed) {
    throw new SyntaxError(`Empty mapping key in ${context}`);
  }
  if (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) {
    const key = unquoteDouble(trimmed);
    assertSafeKey(key, context);
    return key;
  }
  if (trimmed.startsWith("'") && trimmed.endsWith("'") && trimmed.length >= 2) {
    const key = unquoteSingle(trimmed);
    assertSafeKey(key, context);
    return key;
  }
  if (trimmed === '<<') {
    throw new SyntaxError(`YAML merge keys ("<<") are not permitted in ${context}`);
  }
  assertSafeYamlScalarSyntax(trimmed, context);
  assertSafeKey(trimmed, context);
  return trimmed;
}

function isClosedQuote(token, quoteChar) {
  if (token.length < 2 || token[0] !== quoteChar || token[token.length - 1] !== quoteChar) {
    return false;
  }
  let escaped = false;
  for (let i = 1; i < token.length; i++) {
    const ch = token[i];
    if (quoteChar === '"') {
      if (escaped) {
        escaped = false;
        continue;
      }
      if (ch === '\\') {
        escaped = true;
        continue;
      }
      if (ch === '"') {
        return i === token.length - 1;
      }
    } else if (ch === "'") {
      if (token[i + 1] === "'") {
        i++;
      } else {
        return i === token.length - 1;
      }
    }
  }
  return false;
}

function parseFlowArray(token, context) {
  if (!token.endsWith(']')) {
    throw new SyntaxError(`Unterminated flow array in ${context}`);
  }
  const inner = token.slice(1, -1).trim();
  if (!inner) return [];
  const items = splitFlowItems(inner, context);
  return items.map((item, idx) => parseScalarOrFlow(item, `${context}[${idx}]`));
}

function parseFlowObject(token, context) {
  if (!token.endsWith('}')) {
    throw new SyntaxError(`Unterminated flow mapping in ${context}`);
  }
  const inner = token.slice(1, -1).trim();
  if (!inner) return {};
  const entries = splitFlowItems(inner, context);
  const obj = {};
  for (const entry of entries) {
    const colonIdx = findUnquotedColon(entry);
    if (colonIdx === -1) {
      throw new SyntaxError(`Invalid flow mapping entry "${entry}" in ${context}`);
    }
    const key = parseKeyToken(entry.slice(0, colonIdx), context);
    const valRaw = entry.slice(colonIdx + 1).trim();
    if (!valRaw) {
      throw new SyntaxError(`Missing value for key "${key}" in ${context}`);
    }
    setUniqueProperty(obj, key, parseScalarOrFlow(valRaw, `${context}.${key}`), context);
  }
  return obj;
}

function parseScalarOrFlow(rawValue, context) {
  const token = rawValue.trim();
  if (token === '') return null;

  if (token[0] === '"') {
    if (!isClosedQuote(token, '"')) {
      throw new SyntaxError(`Malformed double-quoted string in ${context}`);
    }
    return unquoteDouble(token);
  }
  if (token[0] === "'") {
    if (!isClosedQuote(token, "'")) {
      throw new SyntaxError(`Malformed single-quoted string in ${context}`);
    }
    return unquoteSingle(token);
  }

  assertSafeYamlScalarSyntax(token, context);

  if (token[0] === '[') {
    return parseFlowArray(token, context);
  }
  if (token[0] === '{') {
    return parseFlowObject(token, context);
  }

  if (token === 'true') return true;
  if (token === 'false') return false;
  if (token === 'null' || token === '~') return null;
  if (token === '<<') {
    throw new SyntaxError(`YAML merge keys ("<<") are not permitted in ${context}`);
  }

  // Preserve 0x-prefixed hex values (e.g. pay_to addresses) as strings.
  if (HEX_LITERAL_RE.test(token)) {
    return token;
  }
  if (YAML_INT_RE.test(token)) {
    const parsed = Number(token);
    return Number.isSafeInteger(parsed) ? parsed : token;
  }
  if (YAML_FLOAT_RE.test(token)) {
    const parsed = Number(token);
    return Number.isFinite(parsed) ? parsed : token;
  }
  return token;
}

function parseBlockScalar(lines, startIndex, parentIndent, styleToken) {
  const style = styleToken[0];
  const chomp = styleToken.length > 1 ? styleToken[1] : 'clip';
  const collected = [];
  let blockIndent = null;
  let idx = startIndex;

  while (idx < lines.length) {
    const line = lines[idx];
    if (line.trimmed === '') {
      collected.push('');
      idx++;
      continue;
    }
    if (blockIndent === null) {
      if (line.indent <= parentIndent) {
        break;
      }
      blockIndent = line.indent;
    } else if (line.indent < blockIndent) {
      break;
    }
    collected.push(line.raw.slice(blockIndent));
    idx++;
  }

  while (collected.length > 0 && collected[collected.length - 1] === '') {
    collected.pop();
  }

  let result;
  if (style === '|') {
    result = collected.join('\n');
  } else {
    const paragraphs = [];
    let current = [];
    for (const row of collected) {
      if (row === '') {
        paragraphs.push(current.join(' '));
        current = [];
      } else {
        current.push(row.trim());
      }
    }
    paragraphs.push(current.join(' '));
    result = paragraphs.join('\n');
  }
  if (chomp === 'clip' && result.length > 0) {
    result += '\n';
  }
  return { value: result, nextIndex: idx };
}

function parseBlockNode(lines, startIndex, minIndent, context) {
  if (startIndex >= lines.length) {
    return { value: null, nextIndex: startIndex };
  }
  const line = lines[startIndex];
  if (line.indent < minIndent) {
    return { value: null, nextIndex: startIndex };
  }
  if (line.trimmed === '-' || line.trimmed.startsWith('- ')) {
    return parseBlockSequence(lines, startIndex, line.indent, context);
  }
  return parseBlockMapping(lines, startIndex, line.indent, context);
}

function parseBlockSequence(lines, startIndex, seqIndent, context) {
  const arr = [];
  let idx = startIndex;

  while (idx < lines.length) {
    const line = lines[idx];
    if (line.indent < seqIndent) break;
    if (line.indent > seqIndent) {
      throw new SyntaxError(`Unexpected indentation on line ${line.lineNumber} in ${context}`);
    }
    if (line.trimmed !== '-' && !line.trimmed.startsWith('- ')) {
      break;
    }

    const itemContext = `${context}[${arr.length}]`;
    const rest = line.trimmed === '-' ? '' : line.trimmed.slice(2).trim();
    idx++;

    if (!rest) {
      if (idx < lines.length && lines[idx].indent > seqIndent) {
        const nested = parseBlockNode(lines, idx, lines[idx].indent, itemContext);
        arr.push(nested.value);
        idx = nested.nextIndex;
      } else {
        arr.push(null);
      }
      continue;
    }

    if (rest === '|' || rest === '|-' || rest === '>' || rest === '>-') {
      const scalar = parseBlockScalar(lines, idx, seqIndent, rest);
      arr.push(scalar.value);
      idx = scalar.nextIndex;
      continue;
    }

    const colonIdx = findUnquotedColon(rest);
    if (colonIdx !== -1 && rest[0] !== '{' && rest[0] !== '[') {
      const obj = {};
      const key = parseKeyToken(rest.slice(0, colonIdx), itemContext);
      const valRaw = rest.slice(colonIdx + 1).trim();
      const childIndent = seqIndent + 2;

      if (!valRaw) {
        if (idx < lines.length && lines[idx].indent > childIndent) {
          const nested = parseBlockNode(lines, idx, lines[idx].indent, `${itemContext}.${key}`);
          setUniqueProperty(obj, key, nested.value, itemContext);
          idx = nested.nextIndex;
        } else {
          setUniqueProperty(obj, key, null, itemContext);
        }
      } else if (valRaw === '|' || valRaw === '|-' || valRaw === '>' || valRaw === '>-') {
        const scalar = parseBlockScalar(lines, idx, childIndent, valRaw);
        setUniqueProperty(obj, key, scalar.value, itemContext);
        idx = scalar.nextIndex;
      } else {
        setUniqueProperty(obj, key, parseScalarOrFlow(valRaw, `${itemContext}.${key}`), itemContext);
      }

      if (idx < lines.length && lines[idx].indent > seqIndent) {
        const siblingIndent = lines[idx].indent;
        const tail = parseBlockMapping(lines, idx, siblingIndent, itemContext);
        for (const [tailKey, tailVal] of Object.entries(tail.value)) {
          setUniqueProperty(obj, tailKey, tailVal, itemContext);
        }
        idx = tail.nextIndex;
      }
      arr.push(obj);
      continue;
    }

    arr.push(parseScalarOrFlow(rest, itemContext));
  }

  return { value: arr, nextIndex: idx };
}

function parseBlockMapping(lines, startIndex, mapIndent, context) {
  const obj = {};
  let idx = startIndex;

  while (idx < lines.length) {
    const line = lines[idx];
    if (line.indent < mapIndent) break;
    if (line.indent > mapIndent) {
      throw new SyntaxError(`Unexpected indentation on line ${line.lineNumber} in ${context}`);
    }
    if (line.trimmed === '-' || line.trimmed.startsWith('- ')) {
      break;
    }

    const colonIdx = findUnquotedColon(line.trimmed);
    if (colonIdx === -1) {
      throw new SyntaxError(`Expected key: value mapping on line ${line.lineNumber} in ${context}`);
    }

    const key = parseKeyToken(line.trimmed.slice(0, colonIdx), context);
    const valRaw = line.trimmed.slice(colonIdx + 1).trim();
    const fieldContext = context === 'manifest' ? key : `${context}.${key}`;
    idx++;

    if (!valRaw) {
      if (idx < lines.length && lines[idx].indent > mapIndent) {
        const nested = parseBlockNode(lines, idx, lines[idx].indent, fieldContext);
        setUniqueProperty(obj, key, nested.value, context);
        idx = nested.nextIndex;
      } else if (
        idx < lines.length &&
        lines[idx].indent === mapIndent &&
        (lines[idx].trimmed === '-' || lines[idx].trimmed.startsWith('- '))
      ) {
        // YAML allows sequence items aligned with the parent mapping key.
        const nested = parseBlockSequence(lines, idx, mapIndent, fieldContext);
        setUniqueProperty(obj, key, nested.value, context);
        idx = nested.nextIndex;
      } else {
        setUniqueProperty(obj, key, null, context);
      }
      continue;
    }

    if (valRaw === '|' || valRaw === '|-' || valRaw === '>' || valRaw === '>-') {
      const scalar = parseBlockScalar(lines, idx, mapIndent, valRaw);
      setUniqueProperty(obj, key, scalar.value, context);
      idx = scalar.nextIndex;
      continue;
    }

    setUniqueProperty(obj, key, parseScalarOrFlow(valRaw, fieldContext), context);
  }

  return { value: obj, nextIndex: idx };
}

/**
 * Parse a service.yaml manifest (or JSON string) using a strict zero-dependency
 * YAML 1.2 subset that blocks anchors, aliases, merge keys, tags, duplicate keys,
 * tab indentation, bidi control characters, and prototype pollution.
 */
export function parseServiceManifestYaml(yamlText) {
  if (typeof yamlText !== 'string') {
    throw new TypeError('Manifest YAML must be a string');
  }
  if (Buffer.byteLength(yamlText, 'utf8') > MAX_MANIFEST_YAML_BYTES) {
    throw new RangeError(
      `Manifest YAML exceeds ${MAX_MANIFEST_YAML_BYTES} bytes limit`
    );
  }
  if (UNSAFE_TEXT_RE.test(yamlText)) {
    throw new SyntaxError('Manifest YAML contains forbidden NUL or bidi control character');
  }
  const normalized = yamlText.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const trimmedAll = normalized.trim();
  if (!trimmedAll) {
    throw new RangeError('Manifest YAML is empty');
  }

  if (trimmedAll.startsWith('{')) {
    assertNoRawJsonDangerousKeys(trimmedAll);
    let parsed;
    try {
      parsed = JSON.parse(trimmedAll);
    } catch (err) {
      throw new SyntaxError(`Manifest JSON is invalid: ${err.message}`);
    }
    if (!isPlainObject(parsed)) {
      throw new SyntaxError('Manifest root must be a mapping object');
    }
    return sanitizeJsonObject(parsed);
  }

  const rawLines = normalized.split('\n');
  const parsedLines = [];
  let sawDocStart = false;

  for (let i = 0; i < rawLines.length; i++) {
    const rawLine = rawLines[i];
    const withoutComment = stripYamlComment(rawLine).replace(/\s+$/, '');
    const trimmed = withoutComment.trim();
    if (!trimmed) continue;

    if (!sawDocStart && parsedLines.length === 0 && trimmed === '---') {
      sawDocStart = true;
      continue;
    }
    if (trimmed === '...') {
      break;
    }
    if (trimmed === '---') {
      throw new SyntaxError('Multi-document YAML streams are not supported');
    }

    const leading = withoutComment.match(/^[ \t]*/)[0];
    if (leading.includes('\t')) {
      throw new SyntaxError(`Tab indentation is not permitted on line ${i + 1}`);
    }
    parsedLines.push({
      raw: withoutComment,
      indent: leading.length,
      trimmed,
      lineNumber: i + 1,
    });
  }

  if (parsedLines.length === 0) {
    throw new RangeError('Manifest YAML contains no document entries');
  }
  if (parsedLines[0].trimmed === '-' || parsedLines[0].trimmed.startsWith('- ')) {
    throw new SyntaxError('Manifest root must be a mapping object, not a sequence');
  }

  const { value, nextIndex } = parseBlockMapping(parsedLines, 0, parsedLines[0].indent, 'manifest');
  if (nextIndex !== parsedLines.length) {
    throw new SyntaxError(
      `Unexpected trailing YAML content on line ${parsedLines[nextIndex].lineNumber}`
    );
  }
  if (!isPlainObject(value)) {
    throw new SyntaxError('Manifest root must be a mapping object');
  }
  return value;
}

function isValidHttpsUrl(rawUrl, requireOriginOnly = false) {
  if (typeof rawUrl !== 'string' || !rawUrl.startsWith('https://')) {
    return false;
  }
  if (requireOriginOnly && !BASE_URL_RE.test(rawUrl)) {
    return false;
  }
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === 'https:' && parsed.username === '' && parsed.password === '';
  } catch {
    return false;
  }
}

function isStringRecord(value) {
  if (!isPlainObject(value)) return false;
  for (const val of Object.values(value)) {
    if (typeof val !== 'string') return false;
  }
  return true;
}

/**
 * Validate a Kite service manifest (raw YAML/JSON string or parsed object)
 * against the official gokite-ai/kite-x402-services schema and registry rules.
 */
export function validateServiceManifest(manifestInput) {
  let manifest = manifestInput;
  if (typeof manifestInput === 'string') {
    try {
      manifest = parseServiceManifestYaml(manifestInput);
    } catch (err) {
      return {
        valid: false,
        violations: [
          {
            code: 'MALFORMED_MANIFEST',
            field: 'manifest',
            message: err.message,
          },
        ],
        normalizedManifest: null,
      };
    }
  }

  if (!isPlainObject(manifest)) {
    return {
      valid: false,
      violations: [
        {
          code: 'MALFORMED_MANIFEST',
          field: 'manifest',
          message: 'Service manifest must be a YAML/JSON string or plain object',
        },
      ],
      normalizedManifest: null,
    };
  }

  const violations = [];
  const add = (code, field, message) => violations.push({ code, field, message });

  for (const key of Object.keys(manifest)) {
    if (!TOP_LEVEL_KEYS.has(key)) {
      add('UNKNOWN_MANIFEST_FIELD', key, `Unexpected top-level manifest field "${key}"`);
    }
  }

  if (manifest.schema !== 1) {
    add(
      'UNSUPPORTED_MANIFEST_SCHEMA',
      'schema',
      `Expected schema 1, received ${JSON.stringify(manifest.schema)}`
    );
  }

  if (typeof manifest.name !== 'string' || !SERVICE_NAME_RE.test(manifest.name)) {
    add(
      'INVALID_SERVICE_NAME',
      'name',
      `Service name ${JSON.stringify(manifest.name)} must match ^[a-z0-9][a-z0-9-]{1,63}$`
    );
  }

  if (
    typeof manifest.display_name !== 'string' ||
    manifest.display_name.length < 2 ||
    manifest.display_name.length > 80
  ) {
    add(
      'INVALID_DISPLAY_NAME',
      'display_name',
      'display_name must be a string between 2 and 80 characters'
    );
  }

  if (
    typeof manifest.description !== 'string' ||
    manifest.description.length < 20 ||
    manifest.description.length > 500
  ) {
    add(
      'INVALID_DESCRIPTION',
      'description',
      'description must be a string between 20 and 500 characters'
    );
  }

  if (!isPlainObject(manifest.maintainer)) {
    add('INVALID_MAINTAINER', 'maintainer', 'maintainer must be an object with a github username');
  } else {
    for (const key of Object.keys(manifest.maintainer)) {
      if (!MAINTAINER_KEYS.has(key)) {
        add('INVALID_MAINTAINER', `maintainer.${key}`, `Unexpected maintainer field "${key}"`);
      }
    }
    if (
      typeof manifest.maintainer.github !== 'string' ||
      !GITHUB_USER_RE.test(manifest.maintainer.github)
    ) {
      add(
        'INVALID_MAINTAINER',
        'maintainer.github',
        `Invalid GitHub username ${JSON.stringify(manifest.maintainer.github)}`
      );
    }
    if (
      manifest.maintainer.contact !== undefined &&
      (typeof manifest.maintainer.contact !== 'string' || !EMAIL_RE.test(manifest.maintainer.contact))
    ) {
      add(
        'INVALID_MAINTAINER',
        'maintainer.contact',
        `Invalid maintainer contact email ${JSON.stringify(manifest.maintainer.contact)}`
      );
    }
  }

  const status = manifest.status;
  const statusValid = typeof status === 'string' && STATUS_SET.has(status);
  if (!statusValid) {
    add(
      'INVALID_STATUS',
      'status',
      `status must be one of "draft", "testnet", or "live", received ${JSON.stringify(status)}`
    );
  }

  const network = typeof manifest.network === 'string' ? manifest.network.trim() : '';
  const chain = Object.prototype.hasOwnProperty.call(KITE_CHAINS_BY_NETWORK, network)
    ? KITE_CHAINS_BY_NETWORK[network]
    : null;
  if (!chain) {
    add(
      'UNTRUSTED_NETWORK',
      'network',
      `Network ${JSON.stringify(manifest.network)} is not an official Kite network`
    );
  }

  if (status === 'live') {
    if (chain && chain.network !== 'eip155:2366') {
      add(
        'STATUS_NETWORK_MISMATCH',
        'network',
        'live services must use KiteAI Mainnet (eip155:2366)'
      );
    }
    if (manifest.base_url === undefined || manifest.base_url === null || manifest.base_url === '') {
      add('MISSING_BASE_URL', 'base_url', 'live services must declare base_url');
    }
  } else if (status === 'testnet') {
    if (chain && chain.network !== 'eip155:2368') {
      add(
        'STATUS_NETWORK_MISMATCH',
        'network',
        'testnet services must use KiteAI Testnet (eip155:2368)'
      );
    }
    if (manifest.base_url === undefined || manifest.base_url === null || manifest.base_url === '') {
      add('MISSING_BASE_URL', 'base_url', 'testnet services must declare base_url');
    }
  }

  if (manifest.base_url !== undefined) {
    if (!isValidHttpsUrl(manifest.base_url, true)) {
      add(
        'INVALID_BASE_URL',
        'base_url',
        `base_url ${JSON.stringify(manifest.base_url)} must be an HTTPS origin without path, query, fragment, or credentials`
      );
    }
  }

  const payTo = typeof manifest.pay_to === 'string' ? manifest.pay_to.trim() : '';
  if (!isSafePayToAddress(payTo)) {
    add(
      'UNSAFE_PAY_TO',
      'pay_to',
      `pay_to ${JSON.stringify(manifest.pay_to)} is invalid or a burn address`
    );
  }

  if (!isPlainObject(manifest.upstream)) {
    add('INVALID_UPSTREAM', 'upstream', 'upstream must be an object with name and HTTPS url');
  } else {
    for (const key of Object.keys(manifest.upstream)) {
      if (!UPSTREAM_KEYS.has(key)) {
        add('INVALID_UPSTREAM', `upstream.${key}`, `Unexpected upstream field "${key}"`);
      }
    }
    if (typeof manifest.upstream.name !== 'string' || !manifest.upstream.name.trim()) {
      add('INVALID_UPSTREAM', 'upstream.name', 'upstream.name must be a non-empty string');
    }
    if (!isValidHttpsUrl(manifest.upstream.url, false)) {
      add(
        'INVALID_UPSTREAM',
        'upstream.url',
        `upstream.url ${JSON.stringify(manifest.upstream.url)} must be a valid HTTPS URL`
      );
    }
    if (
      manifest.upstream.requires_api_key !== undefined &&
      typeof manifest.upstream.requires_api_key !== 'boolean'
    ) {
      add(
        'INVALID_UPSTREAM',
        'upstream.requires_api_key',
        'upstream.requires_api_key must be a boolean'
      );
    }
    if (
      manifest.upstream.terms_url !== undefined &&
      !isValidHttpsUrl(manifest.upstream.terms_url, false)
    ) {
      add(
        'INVALID_UPSTREAM',
        'upstream.terms_url',
        `upstream.terms_url ${JSON.stringify(manifest.upstream.terms_url)} must be a valid HTTPS URL`
      );
    }
  }

  if (
    !Array.isArray(manifest.categories) ||
    manifest.categories.length < 1 ||
    manifest.categories.length > 3
  ) {
    add(
      'INVALID_CATEGORIES',
      'categories',
      'categories must be an array of 1 to 3 recognized categories'
    );
  } else {
    const seenCategories = new Set();
    for (let i = 0; i < manifest.categories.length; i++) {
      const cat = manifest.categories[i];
      if (typeof cat !== 'string' || !CATEGORY_SET.has(cat)) {
        add(
          'INVALID_CATEGORIES',
          `categories[${i}]`,
          `Unknown service category ${JSON.stringify(cat)}`
        );
      } else if (seenCategories.has(cat)) {
        add(
          'INVALID_CATEGORIES',
          `categories[${i}]`,
          `Duplicate service category "${cat}"`
        );
      }
      seenCategories.add(cat);
    }
  }

  if (manifest.tags !== undefined) {
    if (!Array.isArray(manifest.tags) || manifest.tags.length > 10) {
      add('INVALID_TAGS', 'tags', 'tags must be an array of at most 10 entries');
    } else {
      for (let i = 0; i < manifest.tags.length; i++) {
        const tag = manifest.tags[i];
        if (typeof tag !== 'string' || !TAG_RE.test(tag)) {
          add(
            'INVALID_TAGS',
            `tags[${i}]`,
            `Tag ${JSON.stringify(tag)} must match ^[a-z0-9-]{2,30}$`
          );
        }
      }
    }
  }

  if (
    manifest.source !== undefined &&
    (typeof manifest.source !== 'string' || !SOURCE_SET.has(manifest.source))
  ) {
    add(
      'INVALID_SOURCE',
      'source',
      `source must be one of ${SERVICE_SOURCES.join(', ')}`
    );
  }

  const normalizedEndpoints = [];
  if (!Array.isArray(manifest.endpoints) || manifest.endpoints.length === 0) {
    add('MISSING_ENDPOINTS', 'endpoints', 'Manifest must define at least one endpoint');
  } else if (manifest.endpoints.length > 50) {
    add('INVALID_ENDPOINT', 'endpoints', 'Manifest cannot declare more than 50 endpoints');
  } else {
    const seenEndpoints = new Set();
    for (let i = 0; i < manifest.endpoints.length; i++) {
      const ep = manifest.endpoints[i];
      const fieldPrefix = `endpoints[${i}]`;
      if (!isPlainObject(ep)) {
        add('INVALID_ENDPOINT', fieldPrefix, 'Endpoint entry must be an object');
        continue;
      }
      for (const key of Object.keys(ep)) {
        if (!ENDPOINT_KEYS.has(key)) {
          add('INVALID_ENDPOINT', `${fieldPrefix}.${key}`, `Unexpected endpoint field "${key}"`);
        }
      }

      const method = ep.method;
      if (typeof method !== 'string' || !METHOD_SET.has(method)) {
        add(
          'INVALID_ENDPOINT',
          `${fieldPrefix}.method`,
          `Invalid HTTP method ${JSON.stringify(method)}`
        );
      }
      const path = ep.path;
      if (typeof path !== 'string' || !ENDPOINT_PATH_RE.test(path)) {
        add(
          'INVALID_ENDPOINT',
          `${fieldPrefix}.path`,
          `Endpoint path ${JSON.stringify(path)} must match ^/v1/[^\\s?#]*$`
        );
      }
      if (typeof method === 'string' && typeof path === 'string') {
        const key = `${method} ${path}`;
        if (seenEndpoints.has(key)) {
          add('DUPLICATE_ENDPOINT', fieldPrefix, `Duplicate endpoint declaration: ${key}`);
        }
        seenEndpoints.add(key);
      }

      if (typeof ep.summary !== 'string' || ep.summary.length < 10 || ep.summary.length > 200) {
        add(
          'INVALID_ENDPOINT',
          `${fieldPrefix}.summary`,
          'Endpoint summary must be a string between 10 and 200 characters'
        );
      }

      let amountUnits = null;
      if (typeof ep.price_usd !== 'string' || !PRICE_USD_RE.test(ep.price_usd)) {
        add(
          'INVALID_ENDPOINT_PRICE',
          `${fieldPrefix}.price_usd`,
          `Endpoint price_usd ${JSON.stringify(ep.price_usd)} must be a decimal string with up to 6 fractional digits`
        );
      } else if (chain) {
        try {
          amountUnits = usdToKiteAssetUnits(ep.price_usd, chain);
        } catch (err) {
          add('INVALID_ENDPOINT_PRICE', `${fieldPrefix}.price_usd`, err.message);
        }
      }

      if (statusValid && status !== 'draft' && !isPlainObject(ep.example_request)) {
        add(
          'MISSING_EXAMPLE_REQUEST',
          `${fieldPrefix}.example_request`,
          `${status} endpoint ${method} ${path} must include example_request`
        );
      }
      if (ep.example_request !== undefined) {
        if (!isPlainObject(ep.example_request)) {
          add(
            'INVALID_ENDPOINT',
            `${fieldPrefix}.example_request`,
            'example_request must be an object'
          );
        } else {
          for (const key of Object.keys(ep.example_request)) {
            if (!EXAMPLE_REQUEST_KEYS.has(key)) {
              add(
                'INVALID_ENDPOINT',
                `${fieldPrefix}.example_request.${key}`,
                `Unexpected example_request field "${key}"`
              );
            }
          }
          if (
            ep.example_request.query !== undefined &&
            !isStringRecord(ep.example_request.query)
          ) {
            add(
              'INVALID_ENDPOINT',
              `${fieldPrefix}.example_request.query`,
              'example_request.query must be an object mapping strings to strings'
            );
          }
          if (
            ep.example_request.headers !== undefined &&
            !isStringRecord(ep.example_request.headers)
          ) {
            add(
              'INVALID_ENDPOINT',
              `${fieldPrefix}.example_request.headers`,
              'example_request.headers must be an object mapping strings to strings'
            );
          }
        }
      }

      if (ep.pitfalls !== undefined) {
        if (
          !Array.isArray(ep.pitfalls) ||
          ep.pitfalls.some((item) => typeof item !== 'string' || item.length > 200)
        ) {
          add(
            'INVALID_ENDPOINT',
            `${fieldPrefix}.pitfalls`,
            'pitfalls must be an array of strings up to 200 characters each'
          );
        }
      }

      if (chain && amountUnits !== null && typeof method === 'string' && typeof path === 'string') {
        normalizedEndpoints.push({
          method,
          path,
          summary: ep.summary,
          priceUsd: ep.price_usd,
          amountUnits: amountUnits.toString(),
          amountFormatted: formatKiteAssetUnits(amountUnits, chain),
        });
      }
    }
  }

  const valid = violations.length === 0;
  const normalizedManifest = valid && chain
    ? {
        schema: 1,
        name: manifest.name,
        displayName: manifest.display_name,
        status,
        baseUrl: manifest.base_url ?? null,
        network: chain.network,
        chainId: chain.chainId,
        asset: chain.assetAddress,
        assetSymbol: chain.assetSymbol,
        payTo,
        endpoints: normalizedEndpoints,
      }
    : null;

  return { valid, violations, normalizedManifest };
}

/**
 * Compare a validated service.yaml manifest against a live HTTP 402
 * PAYMENT-REQUIRED challenge to detect price, recipient, network, origin,
 * and endpoint bait-and-switch attacks.
 */
export function detectManifestBaitAndSwitch(
  manifestInput,
  challengeInput,
  requestContext = {},
  policyInput = {}
) {
  const manifestResult = validateServiceManifest(manifestInput);
  if (!manifestResult.valid || !manifestResult.normalizedManifest) {
    return {
      allowed: false,
      violations: manifestResult.violations,
      serviceName: null,
      matchedEndpoint: null,
      normalizedManifest: null,
      normalizedRequirement: null,
      comparison: null,
    };
  }

  const normalizedManifest = manifestResult.normalizedManifest;
  const manifestChain = KITE_CHAINS_BY_NETWORK[normalizedManifest.network];
  const violations = [];
  const add = (code, field, message) => violations.push({ code, field, message });

  const allowDraftManifests = policyInput.allowDraftManifests === true;
  const allowDiscountedAmount = policyInput.allowDiscountedAmount === true;
  const allowInsecureHttp = policyInput.allowInsecureHttp === true;

  if (normalizedManifest.status === 'draft' && !allowDraftManifests) {
    add(
      'DRAFT_SERVICE_NOT_PAYABLE',
      'status',
      `Service "${normalizedManifest.name}" is a draft manifest and cannot be paid by default`
    );
  }

  const ctx = isPlainObject(requestContext) ? requestContext : {};
  const normalizedMethod = typeof ctx.method === 'string' && ctx.method.trim()
    ? ctx.method.trim().toUpperCase()
    : 'GET';

  let parsedUrl = null;
  if (ctx.url !== undefined && ctx.url !== null) {
    if (typeof ctx.url !== 'string' || !ctx.url.trim()) {
      add('INVALID_REQUEST_URL', 'request.url', 'Request URL must be a non-empty string');
    } else {
      try {
        parsedUrl = new URL(ctx.url.trim());
      } catch {
        add('INVALID_REQUEST_URL', 'request.url', `Invalid request URL: ${JSON.stringify(ctx.url)}`);
      }
    }
  }

  if (parsedUrl) {
    if (parsedUrl.protocol !== 'https:' && !allowInsecureHttp) {
      add(
        'INSECURE_REQUEST_SCHEME',
        'request.url',
        `Request URL must use HTTPS, received ${parsedUrl.protocol}`
      );
    }
    if (normalizedManifest.baseUrl) {
      const expectedOrigin = new URL(normalizedManifest.baseUrl).origin.toLowerCase();
      if (parsedUrl.origin.toLowerCase() !== expectedOrigin) {
        add(
          'ORIGIN_MISMATCH',
          'request.url',
          `Request origin ${parsedUrl.origin} does not match manifest base_url origin ${expectedOrigin}`
        );
      }
    }
  }

  const hasPath = typeof ctx.path === 'string' && ctx.path.trim().length > 0;
  if (!hasPath && !parsedUrl) {
    add(
      'MISSING_REQUEST_TARGET',
      'request',
      'Request context must supply either path or url to match a catalog endpoint'
    );
  }
  if (hasPath && parsedUrl && parsedUrl.pathname !== ctx.path.trim()) {
    add(
      'REQUEST_PATH_MISMATCH',
      'request.path',
      `Request path ${ctx.path.trim()} does not match URL pathname ${parsedUrl.pathname}`
    );
  }

  const targetPath = hasPath ? ctx.path.trim() : parsedUrl ? parsedUrl.pathname : null;
  const matchedEndpoint = targetPath
    ? normalizedManifest.endpoints.find(
        (ep) => ep.method === normalizedMethod && ep.path === targetPath
      ) ?? null
    : null;

  if (targetPath && !matchedEndpoint) {
    const suffix = targetPath === '/healthz'
      ? ' (health probe /healthz must not require payment)'
      : '';
    add(
      'UNLISTED_ENDPOINT',
      'request.path',
      `Endpoint ${normalizedMethod} ${targetPath} is not listed in manifest "${normalizedManifest.name}"${suffix}`
    );
  }

  let payload = challengeInput;
  if (typeof challengeInput === 'string') {
    try {
      payload = decodePaymentRequiredHeader(challengeInput);
    } catch (err) {
      add('MALFORMED_CHALLENGE_HEADER', 'PAYMENT-REQUIRED', err.message);
      return {
        allowed: false,
        violations,
        serviceName: normalizedManifest.name,
        matchedEndpoint,
        normalizedManifest,
        normalizedRequirement: null,
        comparison: null,
      };
    }
  }

  if (!isPlainObject(payload)) {
    add(
      'MALFORMED_CHALLENGE_HEADER',
      'payload',
      'Payment challenge must be a JSON object or base64 header string'
    );
    return {
      allowed: false,
      violations,
      serviceName: normalizedManifest.name,
      matchedEndpoint,
      normalizedManifest,
      normalizedRequirement: null,
      comparison: null,
    };
  }

  if (payload.x402Version !== 2) {
    add(
      'X402_VERSION_DOWNGRADE',
      'x402Version',
      `Expected x402Version 2, received ${JSON.stringify(payload.x402Version)}`
    );
  }

  if (!Array.isArray(payload.accepts) || payload.accepts.length === 0) {
    add(
      'MISSING_ACCEPTS',
      'accepts',
      'Payment challenge must provide at least one accept entry'
    );
    return {
      allowed: false,
      violations,
      serviceName: normalizedManifest.name,
      matchedEndpoint,
      normalizedManifest,
      normalizedRequirement: null,
      comparison: null,
    };
  }

  const candidateEntry = payload.accepts.find(
    (entry) =>
      isPlainObject(entry) &&
      typeof entry.network === 'string' &&
      entry.network.trim() === normalizedManifest.network
  ) ?? payload.accepts[0];

  const observedNetwork = isPlainObject(candidateEntry) && typeof candidateEntry.network === 'string'
    ? candidateEntry.network.trim()
    : null;
  const observedPayTo = isPlainObject(candidateEntry) && typeof candidateEntry.payTo === 'string'
    ? candidateEntry.payTo.trim()
    : null;
  const observedAmountRaw = isPlainObject(candidateEntry) && typeof candidateEntry.amount === 'string'
    ? candidateEntry.amount.trim()
    : null;

  if (observedNetwork !== normalizedManifest.network) {
    add(
      'NETWORK_BAIT_AND_SWITCH',
      'accepts[].network',
      `Challenge network ${JSON.stringify(observedNetwork)} differs from catalog network ${normalizedManifest.network}`
    );
  }

  if (observedPayTo !== null && observedPayTo.toLowerCase() !== normalizedManifest.payTo.toLowerCase()) {
    add(
      'PAY_TO_BAIT_AND_SWITCH',
      'accepts[].payTo',
      `Challenge recipient ${observedPayTo} differs from catalog pay_to ${normalizedManifest.payTo}`
    );
  }

  const observedChain = observedNetwork && Object.prototype.hasOwnProperty.call(KITE_CHAINS_BY_NETWORK, observedNetwork)
    ? KITE_CHAINS_BY_NETWORK[observedNetwork]
    : manifestChain;
  let expectedUnitsOnObservedChain = null;
  let observedAmountFormatted = null;
  if (matchedEndpoint) {
    expectedUnitsOnObservedChain = usdToKiteAssetUnits(matchedEndpoint.priceUsd, observedChain);
    if (observedAmountRaw !== null && INTEGER_STRING_RE.test(observedAmountRaw)) {
      const liveUnits = BigInt(observedAmountRaw);
      observedAmountFormatted = formatKiteAssetUnits(liveUnits, observedChain);
      if (liveUnits > expectedUnitsOnObservedChain) {
        add(
          'PRICE_BAIT_AND_SWITCH',
          'accepts[].amount',
          `Challenge asks ${observedAmountFormatted} ${observedChain.assetSymbol}, exceeding catalog price $${matchedEndpoint.priceUsd}`
        );
      } else if (!allowDiscountedAmount && liveUnits !== expectedUnitsOnObservedChain) {
        add(
          'PRICE_BAIT_AND_SWITCH',
          'accepts[].amount',
          `Challenge asks ${observedAmountFormatted} ${observedChain.assetSymbol}, which does not match catalog price $${matchedEndpoint.priceUsd}`
        );
      }
    }
  }

  const challengePolicy = {
    maxPerCallUsd: typeof policyInput.maxPerCallUsd === 'string'
      ? policyInput.maxPerCallUsd
      : '1000000000',
  };
  if (policyInput.allowedNetworks !== undefined) {
    challengePolicy.allowedNetworks = policyInput.allowedNetworks;
  }
  if (policyInput.minTimeoutSeconds !== undefined) {
    challengePolicy.minTimeoutSeconds = policyInput.minTimeoutSeconds;
  }
  if (policyInput.maxTimeoutSeconds !== undefined) {
    challengePolicy.maxTimeoutSeconds = policyInput.maxTimeoutSeconds;
  }

  const challengeCheck = evaluatePaymentChallenge(
    { x402Version: payload.x402Version, accepts: [candidateEntry] },
    challengePolicy
  );

  const seenCodes = new Set(violations.map((v) => v.code));
  for (const v of challengeCheck.violations) {
    if (!seenCodes.has(v.code)) {
      violations.push(v);
      seenCodes.add(v.code);
    }
  }

  const comparison = {
    expectedNetwork: normalizedManifest.network,
    observedNetwork,
    expectedPayTo: normalizedManifest.payTo,
    observedPayTo,
    expectedPriceUsd: matchedEndpoint?.priceUsd ?? null,
    expectedAmountUnits: expectedUnitsOnObservedChain?.toString() ?? null,
    observedAmountUnits: observedAmountRaw,
    observedAmountFormatted,
  };

  const allowed = violations.length === 0;
  return {
    allowed,
    violations,
    serviceName: normalizedManifest.name,
    matchedEndpoint,
    normalizedManifest,
    normalizedRequirement: allowed ? challengeCheck.normalizedRequirement : null,
    comparison,
  };
}
