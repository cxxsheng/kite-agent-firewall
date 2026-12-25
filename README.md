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

| Network | CAIP-2 | Chain ID | Asset | Contract | EIP-712 Domain | RPC |
|---|---|---|---|---|---|---|
| KiteAI Mainnet | `eip155:2366` | `2366` (`0x93e`) | `USDC.e` (6 dec) | `0x7aB6f3ed87C42eF0aDb67Ed95090f8bF5240149e` | `Bridged USDC (Kite AI)` / `v2` | `https://rpc.gokite.ai` |
| KiteAI Testnet | `eip155:2368` | `2368` (`0x940`) | `pieUSD` (18 dec) | `0x38129cf4CE5E183eFF248F42A7D345Bb1B47621A` | `pieUSD` / `v1` | `https://rpc-testnet.gokite.ai` |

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

### Programmatic API

```js
import { evaluatePaymentChallenge, verifyKiteRpcHealth } from './src/index.mjs';

const verdict = evaluatePaymentChallenge(paymentRequiredHeaderBase64, {
  allowedNetworks: ['eip155:2366'],
  maxPerCallUsd: '0.01',
  allowedPayTo: ['0xAbCdEf0123456789aBcDeF0123456789AbCdEf01'],
});

if (!verdict.allowed) {
  console.error('Blocked:', verdict.violations);
}
```

## Documentation

- [Architecture Overview](docs/ARCHITECTURE.md)

## Roadmap

- EIP-712 / EIP-3009 `TransferWithAuthorization` typed-data digest calculator
- Kite Passport spending session budget & replay-nonce policy engine
- `gokite-ai/kite-x402-services` `service.yaml` manifest bait-and-switch detector
- Indirect prompt-injection & rogue-402 response sanitizer
- Outbound SSRF / DNS-rebinding guard for agent HTTP calls
- On-chain `PAYMENT-RESPONSE` receipt verifier & hash-chained audit ledger
- Local HTTP guard proxy and red-team benchmark suite

## License

Apache-2.0
