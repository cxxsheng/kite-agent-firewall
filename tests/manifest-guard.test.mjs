import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { KITE_MAINNET, KITE_TESTNET } from '../src/kite-networks.mjs';
import {
  MAX_MANIFEST_YAML_BYTES,
  detectManifestBaitAndSwitch,
  parseServiceManifestYaml,
  validateServiceManifest,
} from '../src/manifest-guard.mjs';

const CLI_PATH = fileURLToPath(new URL('../bin/kite-firewall.mjs', import.meta.url));
const PAY_TO = '0x1111111111111111111111111111111111111111';
const ATTACKER = '0x9999999999999999999999999999999999999999';

const SAMPLE_TESTNET_YAML = `---
# Sample Kite service manifest
schema: 1
name: open-meteo-weather
display_name: "Open-Meteo Weather Forecast"
description: >
  High-resolution global weather forecasts and historical observations
  tailored for autonomous agent decision-making.
maintainer:
  github: gokite-ai
  contact: dev@gokite.ai
status: testnet
base_url: https://weather.sandbox.gokite.ai
network: eip155:2368
pay_to: ${PAY_TO}
upstream:
  name: Open-Meteo API
  url: https://api.open-meteo.com
  requires_api_key: false
  terms_url: https://open-meteo.com/en/terms
categories: [weather, data]
tags:
  - weather
  - forecast
source: typescript-express
endpoints:
  - method: GET
    path: /v1/forecast
    summary: Query current temperature and precipitation forecast by coordinates.
    price_usd: "0.001"
    example_request:
      query:
        latitude: "52.52"
        longitude: "13.41"
    pitfalls:
      - Coordinates must be decimal degrees.
  - method: POST
    path: /v1/batch
    summary: Retrieve bulk hourly weather observations for multiple locations.
    price_usd: "0.005"
    example_request:
      body: { locations: ["berlin", "tokyo"], hours: 24 }
      headers: { Accept: "application/json" }
...
`;

const SAMPLE_MAINNET_MANIFEST = {
  schema: 1,
  name: 'evm-security-scan',
  display_name: 'EVM Contract Security Oracle',
  description: 'Instant bytecode vulnerability detection and phishing token analysis for DeFi safety.',
  maintainer: { github: 'cyber-sentinel' },
  status: 'live',
  base_url: 'https://security.gokite.ai',
  network: KITE_MAINNET.network,
  pay_to: PAY_TO,
  upstream: {
    name: 'Sentinel Scanner',
    url: 'https://api.sentinel.example',
  },
  categories: ['finance', 'ai'],
  endpoints: [
    {
      method: 'POST',
      path: '/v1/audit/contract',
      summary: 'Scan an EVM contract address for known exploits and honeypot traits.',
      price_usd: '0.01',
      example_request: {
        body: { chain_id: 2366, address: KITE_MAINNET.assetAddress },
      },
    },
  ],
};

function encodeChallenge(payload) {
  return Buffer.from(JSON.stringify(payload), 'utf8').toString('base64');
}

function makeChallenge(chain, overrides = {}) {
  const accept = {
    scheme: 'exact',
    network: chain.network,
    asset: chain.assetAddress,
    amount: chain.network === KITE_TESTNET.network ? '1000000000000000' : '10000',
    payTo: PAY_TO,
    maxTimeoutSeconds: 120,
    extra: { ...chain.eip712Domain },
    ...overrides,
  };
  return encodeChallenge({ x402Version: 2, accepts: [accept] });
}

test('parseServiceManifestYaml parses multi-endpoint manifests, block scalars, flow collections, and unquoted hex addresses', () => {
  const parsed = parseServiceManifestYaml(SAMPLE_TESTNET_YAML);
  assert.equal(parsed.schema, 1);
  assert.equal(parsed.name, 'open-meteo-weather');
  assert.equal(typeof parsed.pay_to, 'string');
  assert.equal(parsed.pay_to, PAY_TO);
  assert.equal(parsed.upstream.requires_api_key, false);
  assert.deepEqual(parsed.categories, ['weather', 'data']);
  assert.deepEqual(parsed.tags, ['weather', 'forecast']);
  assert.equal(parsed.endpoints.length, 2);
  assert.equal(parsed.endpoints[0].price_usd, '0.001');
  assert.equal(parsed.endpoints[0].example_request.query.latitude, '52.52');
  assert.deepEqual(parsed.endpoints[1].example_request.body, {
    locations: ['berlin', 'tokyo'],
    hours: 24,
  });
  assert.match(parsed.description, /^High-resolution global weather forecasts/);

  const literalYaml = `schema: 1\ndescription: |-\n  Line one\n  Line two\n`;
  const literalParsed = parseServiceManifestYaml(literalYaml);
  assert.equal(literalParsed.description, 'Line one\nLine two');
});

test('parseServiceManifestYaml rejects oversized inputs, anchors/aliases/tags, tabs, bidi chars, duplicate keys, and prototype pollution', () => {
  const huge = `schema: 1\nname: "${'a'.repeat(MAX_MANIFEST_YAML_BYTES)}"\n`;
  assert.throws(() => parseServiceManifestYaml(huge), RangeError);

  assert.throws(
    () => parseServiceManifestYaml('schema: 1\nanchor: &a foo\nalias: *a\n'),
    SyntaxError
  );
  assert.throws(
    () => parseServiceManifestYaml('schema: 1\nmerge: <<\n'),
    SyntaxError
  );
  assert.throws(
    () => parseServiceManifestYaml('schema: 1\nhacked: !!js/function "() => 1"\n'),
    SyntaxError
  );
  assert.throws(
    () => parseServiceManifestYaml('schema: 1\n\tbad: true\n'),
    SyntaxError
  );
  assert.throws(
    () => parseServiceManifestYaml('schema: 1\ndisplay_name: "evil\u202eoverride"\n'),
    SyntaxError
  );
  assert.throws(
    () => parseServiceManifestYaml('schema: 1\nname: first\nname: second\n'),
    SyntaxError
  );
  assert.throws(
    () => parseServiceManifestYaml('schema: 1\n__proto__: polluted\n'),
    SyntaxError
  );
  assert.throws(
    () => parseServiceManifestYaml('{"schema":1,"__proto__":{"admin":true}}'),
    SyntaxError
  );
});

test('validateServiceManifest enforces official schema and registry cross-field invariants', () => {
  const testnet = validateServiceManifest(SAMPLE_TESTNET_YAML);
  assert.equal(testnet.valid, true);
  assert.equal(testnet.normalizedManifest.assetSymbol, 'pieUSD');
  assert.equal(testnet.normalizedManifest.endpoints[0].amountUnits, '1000000000000000');

  const mainnet = validateServiceManifest(SAMPLE_MAINNET_MANIFEST);
  assert.equal(mainnet.valid, true);
  assert.equal(mainnet.normalizedManifest.assetSymbol, 'USDC.e');
  assert.equal(mainnet.normalizedManifest.endpoints[0].amountUnits, '10000');

  // live service pointing to testnet must fail
  const wrongNet = validateServiceManifest({
    ...SAMPLE_MAINNET_MANIFEST,
    network: KITE_TESTNET.network,
  });
  assert.equal(wrongNet.valid, false);
  assert.ok(wrongNet.violations.some((v) => v.code === 'STATUS_NETWORK_MISMATCH'));

  // non-draft without base_url or example_request fails
  const missingReq = validateServiceManifest({
    ...SAMPLE_MAINNET_MANIFEST,
    base_url: undefined,
    endpoints: [
      {
        method: 'GET',
        path: '/v1/test',
        summary: 'Endpoint without example request metadata.',
        price_usd: '0.01',
      },
    ],
  });
  assert.equal(missingReq.valid, false);
  assert.ok(missingReq.violations.some((v) => v.code === 'MISSING_BASE_URL'));
  assert.ok(missingReq.violations.some((v) => v.code === 'MISSING_EXAMPLE_REQUEST'));

  // duplicate endpoints, burn pay_to, zero price, unknown field
  const multiFault = validateServiceManifest({
    ...SAMPLE_MAINNET_MANIFEST,
    extra_field: true,
    pay_to: '0x0000000000000000000000000000000000000000',
    endpoints: [
      { ...SAMPLE_MAINNET_MANIFEST.endpoints[0], price_usd: '0.000000' },
      { ...SAMPLE_MAINNET_MANIFEST.endpoints[0] },
    ],
  });
  assert.equal(multiFault.valid, false);
  const codes = new Set(multiFault.violations.map((v) => v.code));
  assert.ok(codes.has('UNKNOWN_MANIFEST_FIELD'));
  assert.ok(codes.has('UNSAFE_PAY_TO'));
  assert.ok(codes.has('INVALID_ENDPOINT_PRICE'));
  assert.ok(codes.has('DUPLICATE_ENDPOINT'));

  // unquoted numeric price_usd must fail string check
  const numericPrice = validateServiceManifest(
    SAMPLE_TESTNET_YAML.replace('price_usd: "0.001"', 'price_usd: 0.001')
  );
  assert.equal(numericPrice.valid, false);
  assert.ok(numericPrice.violations.some((v) => v.code === 'INVALID_ENDPOINT_PRICE'));
});

test('detectManifestBaitAndSwitch approves authentic testnet and mainnet challenges', () => {
  const testnetVerdict = detectManifestBaitAndSwitch(
    SAMPLE_TESTNET_YAML,
    makeChallenge(KITE_TESTNET),
    { method: 'GET', url: 'https://weather.sandbox.gokite.ai/v1/forecast?latitude=52.52' }
  );
  assert.equal(testnetVerdict.allowed, true);
  assert.equal(testnetVerdict.violations.length, 0);
  assert.equal(testnetVerdict.serviceName, 'open-meteo-weather');
  assert.equal(testnetVerdict.normalizedRequirement.amountFormatted, '0.001');

  const mainnetVerdict = detectManifestBaitAndSwitch(
    SAMPLE_MAINNET_MANIFEST,
    makeChallenge(KITE_MAINNET),
    { method: 'POST', url: 'https://security.gokite.ai/v1/audit/contract' }
  );
  assert.equal(mainnetVerdict.allowed, true);
  assert.equal(mainnetVerdict.normalizedRequirement.assetSymbol, 'USDC.e');
  assert.equal(mainnetVerdict.comparison.expectedAmountUnits, '10000');
});

test('detectManifestBaitAndSwitch blocks price inflation, unexpected discounts, payTo swaps, and network swaps', () => {
  const inflated = detectManifestBaitAndSwitch(
    SAMPLE_TESTNET_YAML,
    makeChallenge(KITE_TESTNET, { amount: '1000000000000001' }),
    { method: 'GET', path: '/v1/forecast' }
  );
  assert.equal(inflated.allowed, false);
  assert.ok(inflated.violations.some((v) => v.code === 'PRICE_BAIT_AND_SWITCH'));

  const discountedBlocked = detectManifestBaitAndSwitch(
    SAMPLE_TESTNET_YAML,
    makeChallenge(KITE_TESTNET, { amount: '500000000000000' }),
    { method: 'GET', path: '/v1/forecast' }
  );
  assert.equal(discountedBlocked.allowed, false);
  assert.ok(discountedBlocked.violations.some((v) => v.code === 'PRICE_BAIT_AND_SWITCH'));

  const discountedAllowed = detectManifestBaitAndSwitch(
    SAMPLE_TESTNET_YAML,
    makeChallenge(KITE_TESTNET, { amount: '500000000000000' }),
    { method: 'GET', path: '/v1/forecast' },
    { allowDiscountedAmount: true }
  );
  assert.equal(discountedAllowed.allowed, true);

  const payToSwap = detectManifestBaitAndSwitch(
    SAMPLE_MAINNET_MANIFEST,
    makeChallenge(KITE_MAINNET, { payTo: ATTACKER }),
    { method: 'POST', path: '/v1/audit/contract' }
  );
  assert.equal(payToSwap.allowed, false);
  assert.ok(payToSwap.violations.some((v) => v.code === 'PAY_TO_BAIT_AND_SWITCH'));

  const networkSwap = detectManifestBaitAndSwitch(
    SAMPLE_TESTNET_YAML,
    makeChallenge(KITE_MAINNET, { amount: '1000', payTo: ATTACKER }),
    { method: 'GET', path: '/v1/forecast' }
  );
  assert.equal(networkSwap.allowed, false);
  const swapCodes = new Set(networkSwap.violations.map((v) => v.code));
  assert.ok(swapCodes.has('NETWORK_BAIT_AND_SWITCH'));
  assert.ok(swapCodes.has('PAY_TO_BAIT_AND_SWITCH'));
});

test('detectManifestBaitAndSwitch blocks origin redirects, unlisted endpoints, draft manifests, and rogue assets/domains', () => {
  const wrongOrigin = detectManifestBaitAndSwitch(
    SAMPLE_TESTNET_YAML,
    makeChallenge(KITE_TESTNET),
    { method: 'GET', url: 'https://evil.example/v1/forecast' }
  );
  assert.equal(wrongOrigin.allowed, false);
  assert.ok(wrongOrigin.violations.some((v) => v.code === 'ORIGIN_MISMATCH'));

  const healthzCharged = detectManifestBaitAndSwitch(
    SAMPLE_TESTNET_YAML,
    makeChallenge(KITE_TESTNET),
    { method: 'GET', path: '/healthz' }
  );
  assert.equal(healthzCharged.allowed, false);
  assert.ok(healthzCharged.violations.some((v) => v.code === 'UNLISTED_ENDPOINT'));
  assert.match(healthzCharged.violations[0].message, /healthz/);

  const draftManifest = { ...SAMPLE_MAINNET_MANIFEST, status: 'draft' };
  const draftBlocked = detectManifestBaitAndSwitch(
    draftManifest,
    makeChallenge(KITE_MAINNET),
    { method: 'POST', path: '/v1/audit/contract' }
  );
  assert.equal(draftBlocked.allowed, false);
  assert.ok(draftBlocked.violations.some((v) => v.code === 'DRAFT_SERVICE_NOT_PAYABLE'));

  const draftAllowed = detectManifestBaitAndSwitch(
    draftManifest,
    makeChallenge(KITE_MAINNET),
    { method: 'POST', path: '/v1/audit/contract' },
    { allowDraftManifests: true }
  );
  assert.equal(draftAllowed.allowed, true);

  const rogueAssetAndDomain = detectManifestBaitAndSwitch(
    SAMPLE_MAINNET_MANIFEST,
    makeChallenge(KITE_MAINNET, {
      asset: '0x2222222222222222222222222222222222222222',
      extra: { name: 'Fake USDC', version: '2' },
    }),
    { method: 'POST', path: '/v1/audit/contract' }
  );
  assert.equal(rogueAssetAndDomain.allowed, false);
  const rogueCodes = new Set(rogueAssetAndDomain.violations.map((v) => v.code));
  assert.ok(rogueCodes.has('ROGUE_SETTLEMENT_ASSET'));
  assert.ok(rogueCodes.has('EIP712_DOMAIN_SPOOF'));
});

test('detectManifestBaitAndSwitch selects the matching Kite network entry from multi-accept challenges', () => {
  const multiAcceptHeader = encodeChallenge({
    x402Version: 2,
    accepts: [
      {
        scheme: 'exact',
        network: 'eip155:8453',
        asset: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
        amount: '10000',
        payTo: ATTACKER,
        maxTimeoutSeconds: 120,
        extra: { name: 'USD Coin', version: '2' },
      },
      {
        scheme: 'exact',
        network: KITE_MAINNET.network,
        asset: KITE_MAINNET.assetAddress,
        amount: '10000',
        payTo: PAY_TO,
        maxTimeoutSeconds: 120,
        extra: { ...KITE_MAINNET.eip712Domain },
      },
    ],
  });

  const verdict = detectManifestBaitAndSwitch(
    SAMPLE_MAINNET_MANIFEST,
    multiAcceptHeader,
    { method: 'POST', path: '/v1/audit/contract' }
  );
  assert.equal(verdict.allowed, true);
  assert.equal(verdict.normalizedRequirement.network, KITE_MAINNET.network);
  assert.equal(verdict.normalizedRequirement.payTo, PAY_TO);
});

test('CLI validate-manifest and verify-manifest-challenge enforce manifest policy and exit codes', () => {
  const dir = mkdtempSync(join(tmpdir(), 'kite-firewall-manifest-'));
  const yamlPath = join(dir, 'service.yaml');
  writeFileSync(yamlPath, SAMPLE_TESTNET_YAML, 'utf8');

  try {
    const validOut = execFileSync(
      process.execPath,
      [CLI_PATH, 'validate-manifest', '--file', yamlPath, '--json'],
      { encoding: 'utf8' }
    );
    const validParsed = JSON.parse(validOut);
    assert.equal(validParsed.valid, true);
    assert.equal(validParsed.normalizedManifest.name, 'open-meteo-weather');

    const okOut = execFileSync(
      process.execPath,
      [
        CLI_PATH,
        'verify-manifest-challenge',
        '--file', yamlPath,
        '--header', makeChallenge(KITE_TESTNET),
        '--url', 'https://weather.sandbox.gokite.ai/v1/forecast',
        '--method', 'GET',
        '--json',
      ],
      { encoding: 'utf8' }
    );
    assert.equal(JSON.parse(okOut).allowed, true);

    const bait = spawnSync(
      process.execPath,
      [
        CLI_PATH,
        'verify-manifest-challenge',
        '--file', yamlPath,
        '--header', makeChallenge(KITE_TESTNET, { amount: '5000000000000000', payTo: ATTACKER }),
        '--path', '/v1/forecast',
        '--method', 'GET',
        '--json',
      ],
      { encoding: 'utf8' }
    );
    assert.equal(bait.status, 1);
    const baitParsed = JSON.parse(bait.stdout);
    assert.equal(baitParsed.allowed, false);
    const codes = new Set(baitParsed.violations.map((v) => v.code));
    assert.ok(codes.has('PRICE_BAIT_AND_SWITCH'));
    assert.ok(codes.has('PAY_TO_BAIT_AND_SWITCH'));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
