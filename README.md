# kite-agent-firewall

Deterministic, **zero-dependency** x402 & EIP-3009 payment security firewall and read-only network diagnostics toolkit for [KiteAI](https://gokite.ai) Passport agents (`eip155:2366` Mainnet and `eip155:2368` Testnet).

## Why?

Autonomous AI agents paying per-request over HTTP 402 (`PAYMENT-REQUIRED`) are exposed to payment-layer attacks:
- **x402 version downgrade** (`x402Version !== 2`) or unsupported settlement schemes
- **Rogue settlement token swaps** (replacing official Kite `USDC.e` or `pieUSD` with an attacker contract)
- **EIP-712 domain spoofing** (mismatched `name` / `version` in `extra` metadata)
- **Price inflation / float rounding bugs** (enforced via exact `BigInt` decimal-string parsing)
- **Burn / unapproved recipient addresses** (`0x000...000`, `0x000...dead`, or off-allowlist `payTo`)
- **Extreme authorization timeouts** (`maxTimeoutSeconds` outside policy bounds)

`kite-agent-firewall` validates challenges strictly with zero runtime dependencies before any authorization is signed.

## Official KiteAI Network Constants

| Network | CAIP-2 | Chain ID | Asset | Contract | EIP-712 Domain | Live `DOMAIN_SEPARATOR` | RPC |
|---|---|---|---|---|---|---|---|
| KiteAI Mainnet | `eip155:2366` | `2366` (`0x93e`) | `USDC.e` (6 dec) | `0x7aB6f3ed87C42eF0aDb67Ed95090f8bF5240149e` | `Bridged USDC (Kite AI)` / `v2` | `0x5d955afb663de40bd0780e115f3d5fa9ad612419f55c0c4a177f40b4f0f69a6d` | `https://rpc.gokite.ai` |
| KiteAI Testnet | `eip155:2368` | `2368` (`0x940`) | `pieUSD` (18 dec) | `0x38129cf4CE5E183eFF248F42A7D345Bb1B47621A` | `pieUSD` / `v1` | `0x05232467797ecde6282391272b5d100ae7d753bdd45f3ff4f895b5c32e76b182` | `https://rpc-testnet.gokite.ai` |

Facilitator endpoint: `https://facilitator.pieverse.io/v2`

## Requirements

- Node.js `>= 18.18.0` (no `npm install` needed — zero external dependencies)

## Quick Start

### Run the test suite

```bash
npm test
```

### Verify live Kite Testnet RPC health

```bash
node ./bin/kite-firewall.mjs check-rpc --network testnet --json
```

Verified live output (2026-12-25):

```json
{
  "ok": true,
  "network": "eip155:2368",
  "chainName": "KiteAI Testnet",
  "rpcUrl": "https://rpc-testnet.gokite.ai",
  "expectedChainId": 2368,
  "observedChainId": 2368,
  "chainIdHex": "0x940",
  "chainIdMatched": true,
  "blockNumber": "22052397",
  "assetSymbol": "pieUSD",
  "assetAddress": "0x38129cf4CE5E183eFF248F42A7D345Bb1B47621A",
  "latencyMs": 1237,
  "checkedAt": "2026-12-25T15:09:06.100Z"
}
```

### Inspect a base64 `PAYMENT-REQUIRED` header

```bash
node ./bin/kite-firewall.mjs inspect-challenge \
  --header "<base64-PAYMENT-REQUIRED>" \
  --max-usd 0.05 \
  --networks eip155:2366,eip155:2368 \
  --json
```

### Compute and verify an EIP-3009 `TransferWithAuthorization` digest

Pure-Node Keccak-256 (`Keccak-f[1600]`, `0x01` domain padding) computes EIP-712 domain separators, struct hashes, and `\x19\x01` signing digests offline with zero external dependencies:

```bash
node ./bin/kite-firewall.mjs digest-eip3009 \
  --network testnet \
  --from 0x1111111111111111111111111111111111111111 \
  --to 0xAbCdEf0123456789aBcDeF0123456789AbCdEf01 \
  --value 1000000000000000 \
  --valid-after 1700000000 \
  --valid-before 1700000120 \
  --nonce 0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20 \
  --json
```

### Simulate a Kite Passport spending session

Enforce exact `BigInt` per-call, per-merchant, rolling time-window, and lifetime session caps, monotonic clock checks, `validAfter`/`validBefore` skew bounds, and persistent `(authorizer, nonce)` replay prevention:

```bash
node ./bin/kite-firewall.mjs simulate-session \
  --network testnet \
  --call-max-usd 0.25 \
  --window-max-usd 1.00 \
  --session-max-usd 5.00 \
  --spends '[{"from":"0x1111111111111111111111111111111111111111","to":"0xAbCdEf0123456789aBcDeF0123456789AbCdEf01","value":"100000000000000000","validAfter":1700000000,"validBefore":1700000120,"nonce":"0x0000000000000000000000000000000000000000000000000000000000000001","nowSeconds":1700000010}]' \
  --json
```

### Validate a `service.yaml` manifest and detect live HTTP 402 bait-and-switch

Parse `gokite-ai/kite-x402-services` `service.yaml` manifests safely (blocking YAML anchors/aliases/tags, duplicate keys, tab indentation, bidi control chars, and prototype pollution) and compare catalog `network`, `pay_to`, `base_url`, endpoint, and `price_usd` against live `PAYMENT-REQUIRED` headers:

```bash
node ./bin/kite-firewall.mjs validate-manifest --file ./service.yaml --json

node ./bin/kite-firewall.mjs verify-manifest-challenge \
  --file ./service.yaml \
  --header "<base64-PAYMENT-REQUIRED>" \
  --url "https://weather.sandbox.gokite.ai/v1/forecast" \
  --method GET \
  --json
```

### Sanitize upstream HTTP responses against indirect prompt injection

Inspect or redact untrusted upstream response headers and bodies for Trojan-Source bidi controls, invisible/Plane-14 Unicode Tag smuggling, spoofed LLM role delimiters, instruction overrides, and rogue x402 / EIP-3009 directives on non-402 responses:

```bash
node ./bin/kite-firewall.mjs sanitize-response \
  --file ./upstream-response.json \
  --status 200 \
  --headers '{"Content-Type":"application/json"}' \
  --mode redact \
  --wrap-untrusted \
  --json
```

### Guard outbound URLs against SSRF, DNS rebinding, and unsafe redirects

Validate target URLs statically (blocking HTTP downgrades, credentials, fragments, non-allowlisted ports, local/internal hosts, and private/metadata/NAT64/6to4/Teredo/IPv4-mapped IPv4/IPv6 ranges), evaluate redirect hops, and pin single-shot DNS resolution with `--resolve`:

```bash
node ./bin/kite-firewall.mjs check-url \
  --url "https://rpc-testnet.gokite.ai" \
  --resolve \
  --json

node ./bin/kite-firewall.mjs check-url \
  --url "https://api.example.com/v1/data" \
  --redirect-location "https://cdn.example.net/v1/data" \
  --follow-redirects \
  --allow-cross-origin \
  --json
```

### Verify facilitator `PAYMENT-RESPONSE` headers and on-chain receipts

Decode facilitator `PAYMENT-RESPONSE` headers strictly, verify transaction status, confirmations, official Kite `USDC.e` / `pieUSD` ERC-20 `Transfer` logs, and EIP-3009 `AuthorizationUsed` logs via read-only JSON-RPC (or offline with `--receipt-file`):

```bash
node ./bin/kite-firewall.mjs verify-receipt \
  --payment-response "<base64-PAYMENT-RESPONSE>" \
  --receipt-file ./receipt.json \
  --network testnet \
  --pay-to 0xAbCdEf0123456789aBcDeF0123456789AbCdEf01 \
  --amount-usd 0.01 \
  --min-confirmations 1 \
  --json

node ./bin/kite-firewall.mjs verify-receipt \
  --tx 0x<64-hex-tx-hash> \
  --network testnet \
  --pay-to 0xAbCdEf0123456789aBcDeF0123456789AbCdEf01 \
  --amount-units 1000000000000000 \
  --json
```

### Run the local HTTP guard proxy mediating x402 flows

Run a loopback-only HTTP proxy enforcing all five firewall stages (outbound `PAYMENT-SIGNATURE` challenge binding & session caps, SSRF/DNS-rebinding protection, `402 PAYMENT-REQUIRED` & optional `service.yaml` bait-and-switch checks, `PAYMENT-RESPONSE` verification, and response IPI sanitization):

```bash
node ./bin/kite-firewall.mjs proxy \
  --upstream https://api.example.com \
  --network testnet \
  --max-usd 0.25 \
  --window-max-usd 1.00 \
  --session-max-usd 5.00 \
  --sanitizer-mode redact \
  --require-challenge \
  --audit-log ./audit.jsonl \
  --json
```

### Verify a tamper-evident hash-chained audit ledger

Audit JSONL ledgers written by the proxy (or `createAuditLedger`) offline, verifying sequential numbering, monotonic timestamps, SHA-256 chain links, optional HMAC-SHA-256 seals, and pinned chain heads:

```bash
node ./bin/kite-firewall.mjs verify-ledger \
  --file ./audit.jsonl \
  --hmac-key "<secret>" \
  --require-hmac \
  --expected-head 0x<64-hex-head> \
  --require-entries \
  --json
```

### Programmatic API

```js
import {
  createAuditLedger,
  createGuardProxy,
  createPassportSession,
  detectManifestBaitAndSwitch,
  evaluatePaymentChallenge,
  evaluateSettlementResponse,
  guardedRequest,
  inspectOutboundUrl,
  inspectTransactionReceipt,
  inspectUpstreamResponse,
  sanitizeUpstreamResponse,
  verifyAuditLedger,
  verifyAuthorizationMatchesChallenge,
  verifyPaymentReceiptOnChain,
} from './src/index.mjs';

const session = createPassportSession({
  network: 'eip155:2366',
  perCallMaxUsd: '0.10',
  windowMaxUsd: '1.00',
  sessionMaxUsd: '5.00',
  perMerchantMaxUsd: '0.50',
  payerAddress: '0x1111111111111111111111111111111111111111',
  allowedMerchants: ['0xAbCdEf0123456789aBcDeF0123456789AbCdEf01'],
});

const verdict = evaluatePaymentChallenge(paymentRequiredHeaderBase64, {
  allowedNetworks: ['eip155:2366'],
  maxPerCallUsd: '0.01',
  allowedPayTo: ['0xAbCdEf0123456789aBcDeF0123456789AbCdEf01'],
});

if (!verdict.allowed) {
  console.error('Blocked:', verdict.violations);
} else {
  const authorization = {
    from: '0x1111111111111111111111111111111111111111',
    to: verdict.normalizedRequirement.payTo,
    value: verdict.normalizedRequirement.amountUnits,
    validAfter: 1700000000,
    validBefore: 1700000060,
    nonce: '0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20',
  };
  const authCheck = verifyAuthorizationMatchesChallenge(
    authorization,
    verdict.normalizedRequirement,
    { nowSeconds: 1700000010 }
  );
  const spendCheck = session.authorizeAndRecord(authorization, {
    nowSeconds: 1700000010,
    normalizedRequirement: verdict.normalizedRequirement,
  });
  if (!authCheck.allowed || !spendCheck.allowed) {
    console.error('Authorization rejected:', authCheck.violations, spendCheck.violations);
  }
}
```

## Documentation

- [Architecture Overview](docs/ARCHITECTURE.md)

## Roadmap

- ~~EIP-712 / EIP-3009 `TransferWithAuthorization` typed-data digest calculator~~ (implemented)
- ~~Kite Passport spending session budget & replay-nonce policy engine~~ (implemented)
- ~~`gokite-ai/kite-x402-services` `service.yaml` manifest bait-and-switch detector~~ (implemented)
- ~~Indirect prompt-injection & rogue-402 response sanitizer~~ (implemented)
- ~~Outbound SSRF / DNS-rebinding guard for agent HTTP calls~~ (implemented)
- ~~On-chain `PAYMENT-RESPONSE` receipt verifier~~ (implemented)
- ~~Local HTTP guard proxy mediating agent x402 flows~~ (implemented)
- ~~Tamper-evident hash-chained audit ledger~~ (implemented)
- Adversarial red-team benchmark suite

## License

Apache-2.0
