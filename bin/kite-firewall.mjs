#!/usr/bin/env node
import {
  evaluatePaymentChallenge,
  verifyKiteRpcHealth,
} from '../src/index.mjs';

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token.startsWith('--')) {
      const key = token.slice(2);
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith('--')) {
        args[key] = next;
        i++;
      } else {
        args[key] = true;
      }
    } else {
      args._.push(token);
    }
  }
  return args;
}

function usage() {
  console.log(`kite-firewall — KiteAI x402 payment security firewall

Usage:
  kite-firewall check-rpc [--network testnet|mainnet] [--json]
  kite-firewall inspect-challenge --header <base64> [--max-usd 1.00] [--networks eip155:2366,eip155:2368] [--allow-pay-to 0x...,0x...] [--json]
`);
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const command = args._[0];

  if (!command || command === 'help' || args.help) {
    usage();
    process.exit(command ? 0 : 1);
  }

  if (command === 'check-rpc') {
    const network = typeof args.network === 'string' ? args.network : 'testnet';
    const result = await verifyKiteRpcHealth(network);
    if (args.json) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log(
        `[${result.ok ? 'OK' : 'FAIL'}] ${result.chainName} (${result.network}) ` +
        `rpc=${result.rpcUrl} chainId=${result.observedChainId} ` +
        `block=${result.blockNumber} latency=${result.latencyMs}ms`
      );
    }
    process.exit(result.ok ? 0 : 1);
  }

  if (command === 'inspect-challenge') {
    if (typeof args.header !== 'string') {
      console.error('Error: --header <base64> is required');
      process.exit(2);
    }
    const policy = {};
    if (typeof args['max-usd'] === 'string') {
      policy.maxPerCallUsd = args['max-usd'];
    }
    if (typeof args.networks === 'string') {
      policy.allowedNetworks = args.networks.split(',').map((s) => s.trim()).filter(Boolean);
    }
    if (typeof args['allow-pay-to'] === 'string') {
      policy.allowedPayTo = args['allow-pay-to'].split(',').map((s) => s.trim()).filter(Boolean);
    }
    const verdict = evaluatePaymentChallenge(args.header, policy);
    if (args.json) {
      console.log(JSON.stringify(verdict, null, 2));
    } else if (verdict.allowed) {
      const r = verdict.normalizedRequirement;
      console.log(
        `[ALLOWED] ${r.network} ${r.amountFormatted} ${r.assetSymbol} -> ${r.payTo} (timeout ${r.maxTimeoutSeconds}s)`
      );
    } else {
      console.error('[BLOCKED] Payment challenge rejected:');
      for (const v of verdict.violations) {
        console.error(`  - ${v.code} (${v.field}): ${v.message}`);
      }
    }
    process.exit(verdict.allowed ? 0 : 1);
  }

  console.error(`Unknown command: ${command}`);
  usage();
  process.exit(2);
}

main().catch((err) => {
  console.error(`Error: ${err.message}`);
  process.exit(1);
});
