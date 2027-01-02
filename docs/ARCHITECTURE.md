# Architecture Overview

`kite-agent-firewall` sits between an autonomous KiteAI Passport agent and external x402-enabled HTTP services. It enforces deterministic, zero-dependency policy checks before any EIP-3009 authorization is signed and before untrusted upstream HTTP responses enter an LLM context.

```text
Autonomous Agent (Kite Passport)
           |
           v
  kite-agent-firewall
   ├── 1. Challenge Guard (implemented)
   │      • Strict base64 + size bounds (<= 16 KiB)
   │      • x402Version === 2, scheme === "exact"
   │      • Official Kite chain & token pinning (USDC.e / pieUSD)
   │      • EIP-712 domain verification (name/version)
   │      • Exact BigInt price ceiling & safe payTo allowlist
   ├── 2. Network Verifier (implemented)
   │      • Read-only HTTPS JSON-RPC eth_chainId / eth_blockNumber
   ├── 3. EIP-3009 Digest & Challenge Binding Verifier (implemented)
   │      • Pure-Node Keccak-256 (Keccak-f[1600], 0x01 pad)
   │      • Live-pinned Kite Mainnet USDC.e / Testnet pieUSD DOMAIN_SEPARATOR
   │      • Pre-sign TransferWithAuthorization binding against normalized requirements
   ├── 4. Kite Passport Session Budget & Nonce Engine (implemented)
   │      • Exact BigInt per-call, per-merchant, rolling window, and session caps
   │      • Monotonic clock checks and validAfter/validBefore skew guards
   │      • Persistent (authorizer, nonce) replay prevention & session revocation
   ├── 5. Service Manifest & Bait-and-Switch Guard (implemented)
   │      • Safe zero-dependency YAML subset parser (blocks anchors, aliases, tags, dupes, bidi chars)
   │      • Cross-checks catalog network, pay_to, base_url, endpoint, and exact BigInt price_usd
   ├── 6. Response IPI & Rogue-402 Sanitizer (implemented)
   │      • Strips Trojan-Source bidi controls, invisible chars, Plane-14 tag smuggling, and C0/C1 controls
   │      • Detects spoofed LLM role delimiters, NFKC confusable overrides, and rogue x402/EIP-3009 payloads
   │      • Supports fail-closed block/redact modes and safe <untrusted_upstream_data> wrapping
   ├── 7. Outbound SSRF & DNS-Rebinding Guard (implemented)
   │      • Exact BigInt CIDR filtering across IPv4/IPv6, IMDS, NAT64, SIIT, 6to4, Teredo, and IPv4-mapped ranges
   │      • Blocks HTTP downgrades, URL credentials, authority confusion, fragments, and unsafe redirects
   │      • Single-shot DNS resolution pinned to the socket lookup to defeat TOCTOU DNS rebinding
   ├── 8. PAYMENT-RESPONSE & On-Chain Receipt Verifier (implemented)
   │      • Strict base64 decoding & conflicting field rejection for facilitator PAYMENT-RESPONSE headers
   │      • Read-only JSON-RPC eth_chainId / eth_blockNumber / eth_getTransactionReceipt with SSRF URL guard
   │      • Official Kite USDC.e / pieUSD Transfer & EIP-3009 AuthorizationUsed log decoding and replay tracking
   └── 9. Local HTTP Guard Proxy (implemented)
          • Loopback-bound HTTP proxy mediating all five firewall stages
          • Pre-flight PAYMENT-SIGNATURE binding, session caps, & replay blocking
          • Exposes /__kite_firewall/health telemetry and graceful shutdown
   └── 10. Tamper-Evident Hash-Chained Audit Ledger (implemented)
          • Append-only canonical JSONL chain linked with domain-separated SHA-256
          • Optional HMAC-SHA-256 entry sealing, monotonic timestamp checks, and pinned head verification
          • Integrated into guard proxy and exposed via `kite-firewall verify-ledger`
           |
           v
Paid HTTP API (x402)  <--->  Kite Facilitator (facilitator.pieverse.io/v2)
                                  |
                                  v
                       Kite Chain (2366 / 2368)
```

## Security Design Principles
1. **Zero runtime dependencies**: Eliminates transitive npm supply-chain exposure.
2. **Exact integer arithmetic**: All USD-to-token conversions use `BigInt` over decimal strings; binary floats are rejected.
3. **Fail-closed defaults**: Challenges with unknown networks, mismatched asset contracts, malformed EIP-712 domains, burn addresses, or extreme timeout windows are rejected by default.
4. **No secret material required**: Read-only RPC diagnostics and offline verification never touch wallet private keys.
