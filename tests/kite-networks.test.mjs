import assert from 'node:assert/strict';
import test from 'node:test';
import {
  KITE_FACILITATOR_URL,
  KITE_MAINNET,
  KITE_TESTNET,
  formatKiteAssetUnits,
  isSafePayToAddress,
  isValidEvmAddress,
  resolveKiteChain,
  usdToKiteAssetUnits,
  verifyKiteRpcHealth,
} from '../src/kite-networks.mjs';

test('resolves official Kite mainnet and testnet chain metadata', () => {
  assert.equal(resolveKiteChain('mainnet'), KITE_MAINNET);
  assert.equal(resolveKiteChain('eip155:2366'), KITE_MAINNET);
  assert.equal(resolveKiteChain('testnet'), KITE_TESTNET);
  assert.equal(resolveKiteChain('eip155:2368'), KITE_TESTNET);
  assert.equal(KITE_MAINNET.chainId, 2366);
  assert.equal(KITE_TESTNET.chainId, 2368);
  assert.equal(KITE_FACILITATOR_URL, 'https://facilitator.pieverse.io/v2');
  assert.throws(() => resolveKiteChain('eip155:1'), /Unsupported Kite network/);
});

test('converts decimal USD strings to exact BigInt base units without float rounding', () => {
  assert.equal(usdToKiteAssetUnits('0.001', KITE_MAINNET), 1000n);
  assert.equal(usdToKiteAssetUnits('$1.250000', KITE_MAINNET), 1250000n);
  assert.equal(usdToKiteAssetUnits('0.000001', KITE_MAINNET), 1n);
  assert.equal(
    usdToKiteAssetUnits('0.001', KITE_TESTNET),
    1000000000000000n
  );
  assert.equal(usdToKiteAssetUnits('0.1', KITE_TESTNET), 100000000000000000n);
  assert.equal(formatKiteAssetUnits(1250000n, KITE_MAINNET), '1.25');
  assert.equal(formatKiteAssetUnits('1000000000000000', KITE_TESTNET), '0.001');
});

test('rejects unsafe, zero, negative, non-string, and excess-precision USD amounts', () => {
  assert.throws(() => usdToKiteAssetUnits(0.001, KITE_MAINNET), TypeError);
  assert.throws(() => usdToKiteAssetUnits('0', KITE_MAINNET), /greater than zero/);
  assert.throws(() => usdToKiteAssetUnits('0.000000', KITE_MAINNET), /greater than zero/);
  assert.throws(() => usdToKiteAssetUnits('-0.01', KITE_MAINNET), /Invalid positive decimal/);
  assert.throws(() => usdToKiteAssetUnits('1e-3', KITE_MAINNET), /Invalid positive decimal/);
  assert.throws(() => usdToKiteAssetUnits('0.0000001', KITE_MAINNET), /exceeds 6 decimals/);
});

test('validates EVM addresses and blocks zero/burn payTo destinations', () => {
  const valid = '0x1234567890abcdef1234567890abcdef12345678';
  assert.equal(isValidEvmAddress(valid), true);
  assert.equal(isSafePayToAddress(valid), true);
  assert.equal(isValidEvmAddress('0x1234'), false);
  assert.equal(isSafePayToAddress('0x0000000000000000000000000000000000000000'), false);
  assert.equal(isSafePayToAddress('0x000000000000000000000000000000000000dEaD'), false);
});

test('verifyKiteRpcHealth checks eth_chainId and eth_blockNumber over HTTPS', async () => {
  const calls = [];
  const fakeFetch = async (url, init) => {
    const body = JSON.parse(init.body);
    calls.push({ url, method: body.method });
    const result = body.method === 'eth_chainId' ? '0x940' : '0x12ab';
    return {
      ok: true,
      status: 200,
      async json() {
        return { jsonrpc: '2.0', id: 1, result };
      },
    };
  };

  const health = await verifyKiteRpcHealth('testnet', { fetchImpl: fakeFetch });
  assert.equal(health.ok, true);
  assert.equal(health.observedChainId, 2368);
  assert.equal(health.blockNumber, String(0x12ab));
  assert.equal(calls.length, 2);
  assert.equal(calls[0].url, 'https://rpc-testnet.gokite.ai');
});

test('verifyKiteRpcHealth flags chainId mismatch and refuses plaintext HTTP RPC', async () => {
  const wrongChainFetch = async (_url, init) => {
    const body = JSON.parse(init.body);
    return {
      ok: true,
      status: 200,
      async json() {
        return {
          jsonrpc: '2.0',
          id: 1,
          result: body.method === 'eth_chainId' ? '0x1' : '0x10',
        };
      },
    };
  };

  const mismatch = await verifyKiteRpcHealth('mainnet', { fetchImpl: wrongChainFetch });
  assert.equal(mismatch.ok, false);
  assert.equal(mismatch.chainIdMatched, false);
  assert.equal(mismatch.expectedChainId, 2366);
  assert.equal(mismatch.observedChainId, 1);

  await assert.rejects(
    () => verifyKiteRpcHealth('testnet', { rpcUrl: 'http://rpc-testnet.gokite.ai' }),
    /must use HTTPS/
  );
});
