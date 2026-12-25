/**
 * Official KiteAI Chain constants, exact BigInt price parsing, EVM address guards,
 * and read-only JSON-RPC health verification.
 *
 * Constants align with https://docs.gokite.ai and gokite-ai/kite-x402-services.
 */

export const KITE_MAINNET = Object.freeze({
  key: 'mainnet',
  name: 'KiteAI Mainnet',
  network: 'eip155:2366',
  chainId: 2366,
  chainIdHex: '0x93e',
  rpcUrls: Object.freeze([
    'https://rpc.gokite.ai',
    'https://rpc-virginia.gokite.ai',
    'https://rpc-tokyo.gokite.ai',
    'https://rpc-ireland.gokite.ai',
  ]),
  explorerUrl: 'https://kitescan.ai',
  assetAddress: '0x7aB6f3ed87C42eF0aDb67Ed95090f8bF5240149e',
  assetSymbol: 'USDC.e',
  assetDecimals: 6,
  eip712Domain: Object.freeze({
    name: 'Bridged USDC (Kite AI)',
    version: '2',
  }),
});

export const KITE_TESTNET = Object.freeze({
  key: 'testnet',
  name: 'KiteAI Testnet',
  network: 'eip155:2368',
  chainId: 2368,
  chainIdHex: '0x940',
  rpcUrls: Object.freeze(['https://rpc-testnet.gokite.ai']),
  explorerUrl: 'https://testnet.kitescan.ai',
  assetAddress: '0x38129cf4CE5E183eFF248F42A7D345Bb1B47621A',
  assetSymbol: 'pieUSD',
  assetDecimals: 18,
  eip712Domain: Object.freeze({
    name: 'pieUSD',
    version: '1',
  }),
});

export const KITE_FACILITATOR_URL = 'https://facilitator.pieverse.io/v2';

export const KITE_CHAINS_BY_NETWORK = Object.freeze({
  [KITE_MAINNET.network]: KITE_MAINNET,
  [KITE_TESTNET.network]: KITE_TESTNET,
});

const EVM_ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const DECIMAL_PRICE_RE = /^\d+(?:\.\d+)?$/;
const ZERO_ADDRESS = '0x0000000000000000000000000000000000000000';
const DEAD_ADDRESS = '0x000000000000000000000000000000000000dead';

/**
 * Resolve a Kite chain configuration by short name ("mainnet" | "testnet")
 * or CAIP-2 network identifier ("eip155:2366" | "eip155:2368").
 */
export function resolveKiteChain(identifier) {
  if (typeof identifier !== 'string') {
    throw new TypeError('Kite chain identifier must be a string');
  }
  const normalized = identifier.trim().toLowerCase();
  if (normalized === 'mainnet' || normalized === KITE_MAINNET.network) {
    return KITE_MAINNET;
  }
  if (normalized === 'testnet' || normalized === KITE_TESTNET.network) {
    return KITE_TESTNET;
  }
  throw new RangeError(`Unsupported Kite network: ${identifier}`);
}

/**
 * Strict syntax check for a 20-byte hex-encoded EVM address.
 */
export function isValidEvmAddress(address) {
  return typeof address === 'string' && EVM_ADDRESS_RE.test(address);
}

/**
 * Verify a payment recipient address is a valid EVM address and not a burn address.
 */
export function isSafePayToAddress(address) {
  if (!isValidEvmAddress(address)) return false;
  const lower = address.toLowerCase();
  return lower !== ZERO_ADDRESS && lower !== DEAD_ADDRESS;
}

/**
 * Convert a positive decimal USD string (optionally prefixed with "$") to
 * exact integer token base units using BigInt string arithmetic.
 * Rejects JS numbers to prevent binary floating-point rounding bugs.
 */
export function usdToKiteAssetUnits(usdInput, chain) {
  if (!chain || !Number.isInteger(chain.assetDecimals) || chain.assetDecimals < 0) {
    throw new TypeError('Valid Kite chain descriptor is required');
  }
  if (typeof usdInput !== 'string') {
    throw new TypeError('USD amount must be provided as an exact decimal string');
  }
  const trimmed = usdInput.trim();
  const text = trimmed.startsWith('$') ? trimmed.slice(1).trim() : trimmed;
  if (!DECIMAL_PRICE_RE.test(text)) {
    throw new RangeError(`Invalid positive decimal USD amount: "${usdInput}"`);
  }
  const [whole, frac = ''] = text.split('.');
  if (frac.length > chain.assetDecimals) {
    throw new RangeError(
      `Amount "${usdInput}" exceeds ${chain.assetDecimals} decimals supported by ${chain.assetSymbol}`
    );
  }
  const paddedFrac = frac.padEnd(chain.assetDecimals, '0');
  const combined = `${whole}${paddedFrac}`.replace(/^0+/, '') || '0';
  const units = BigInt(combined);
  if (units <= 0n) {
    throw new RangeError(`Amount "${usdInput}" must be greater than zero`);
  }
  return units;
}

/**
 * Format integer base units back to a trimmed decimal string for display.
 */
export function formatKiteAssetUnits(units, chain) {
  if (!chain || !Number.isInteger(chain.assetDecimals) || chain.assetDecimals < 0) {
    throw new TypeError('Valid Kite chain descriptor is required');
  }
  let value;
  if (typeof units === 'bigint') {
    value = units;
  } else if (typeof units === 'string' && /^\d+$/.test(units)) {
    value = BigInt(units);
  } else {
    throw new TypeError('Token units must be a non-negative BigInt or integer string');
  }
  if (value < 0n) {
    throw new RangeError('Token units cannot be negative');
  }
  const decimals = chain.assetDecimals;
  if (decimals === 0) return value.toString();
  const divisor = 10n ** BigInt(decimals);
  const whole = value / divisor;
  const frac = (value % divisor).toString().padStart(decimals, '0').replace(/0+$/, '');
  return frac ? `${whole}.${frac}` : `${whole}`;
}

async function callJsonRpc(rpcUrl, method, params, fetchImpl, timeoutMs) {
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
    if (!payload || typeof payload !== 'object' || payload.error) {
      const msg = payload?.error?.message ?? 'malformed JSON-RPC envelope';
      throw new Error(`RPC error on ${method}: ${msg}`);
    }
    if (typeof payload.result !== 'string' || !/^0x[0-9a-fA-F]+$/.test(payload.result)) {
      throw new Error(`RPC returned non-hex result for ${method}`);
    }
    return payload.result;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Perform a read-only Kite Chain JSON-RPC health check using eth_chainId and
 * eth_blockNumber, confirming the endpoint serves the expected Kite network.
 */
export async function verifyKiteRpcHealth(networkName = 'testnet', options = {}) {
  const chain = resolveKiteChain(networkName);
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  if (typeof fetchImpl !== 'function') {
    throw new Error('No fetch implementation available');
  }
  const timeoutMs = options.timeoutMs ?? 8000;
  const rpcUrl = options.rpcUrl ?? chain.rpcUrls[0];
  const parsedUrl = new URL(rpcUrl);
  if (parsedUrl.protocol !== 'https:') {
    throw new Error('Kite RPC URL must use HTTPS');
  }
  const startedAt = Date.now();
  const [chainIdHex, blockNumberHex] = await Promise.all([
    callJsonRpc(rpcUrl, 'eth_chainId', [], fetchImpl, timeoutMs),
    callJsonRpc(rpcUrl, 'eth_blockNumber', [], fetchImpl, timeoutMs),
  ]);
  const observedChainId = Number.parseInt(chainIdHex, 16);
  const blockNumber = BigInt(blockNumberHex).toString();
  const chainIdMatched = observedChainId === chain.chainId;
  return {
    ok: chainIdMatched,
    network: chain.network,
    chainName: chain.name,
    rpcUrl,
    expectedChainId: chain.chainId,
    observedChainId,
    chainIdHex: chainIdHex.toLowerCase(),
    chainIdMatched,
    blockNumber,
    assetSymbol: chain.assetSymbol,
    assetAddress: chain.assetAddress,
    latencyMs: Math.max(0, Date.now() - startedAt),
    checkedAt: new Date().toISOString(),
  };
}
