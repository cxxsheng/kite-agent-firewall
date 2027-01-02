#!/usr/bin/env node
import { readFileSync, statSync } from 'node:fs';
import {
  MAX_LEDGER_FILE_BYTES,
  computeTransferWithAuthorizationDigest,
  createGuardProxy,
  createPassportSession,
  detectManifestBaitAndSwitch,
  evaluatePaymentChallenge,
  evaluateSettlementResponse,
  inspectOutboundUrl,
  inspectTransactionReceipt,
  inspectUpstreamResponse,
  resolveAndValidateOutboundTarget,
  resolveKiteChain,
  usdToKiteAssetUnits,
  validateOutboundRedirect,
  validateServiceManifest,
  verifyAuditLedger,
  verifyKiteRpcHealth,
  verifyPaymentReceiptOnChain,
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
  kite-firewall digest-eip3009 --network testnet|mainnet --from 0x... --to 0x... --value <units> --valid-after <sec> --valid-before <sec> --nonce 0x<64hex> [--json]
  kite-firewall simulate-session --spends <json-array> [--network testnet|mainnet] [--call-max-usd 0.25] [--window-max-usd 1.00] [--session-max-usd 5.00] [--merchant-max-usd 0.50] [--window-sec 3600] [--payer 0x...] [--allow-pay-to 0x...,0x...] [--json]
  kite-firewall validate-manifest (--file <service.yaml> | --manifest <yaml-or-json>) [--json]
  kite-firewall verify-manifest-challenge (--file <service.yaml> | --manifest <yaml-or-json>) --header <base64> (--path </v1/...> | --url <https://...>) [--method GET] [--max-usd 1.00] [--allow-discount] [--allow-draft] [--json]
  kite-firewall sanitize-response (--file <response.txt|json> | --body <text>) [--status 200] [--headers <json-object>] [--mode block|redact] [--max-bytes 262144] [--wrap-untrusted] [--json]
  kite-firewall check-url --url <https://...> [--resolve] [--redirect-location <url>] [--redirect-status 302] [--allow-hosts a.com,*.b.com] [--blocked-hosts evil.com] [--allow-origins https://a.com] [--ports 443,8443] [--follow-redirects] [--allow-cross-origin] [--disallow-ip-literals] [--json]
  kite-firewall verify-receipt (--tx <0x64hex> | --payment-response <base64>) [--receipt-file <receipt.json>] [--network testnet|mainnet] --pay-to <0x...> (--amount-units <int> | --amount-usd <decimal>) [--payer <0x...>] [--nonce <0x64hex>] [--min-confirmations 1] [--latest-block <int-or-hex>] [--allow-missing-auth-log] [--rpc-url <https://...>] [--json]
  kite-firewall proxy [--upstream <url>] [--allow-target-header] [--host 127.0.0.1] [--port 8402] [--allow-remote-bind] [--network testnet|mainnet] [--max-usd 0.25] [--window-max-usd 1.00] [--session-max-usd 5.00] [--merchant-max-usd 0.50] [--payer 0x...] [--allow-pay-to 0x...,0x...] [--manifest <service.yaml>] [--ignore-manifest-origin] [--sanitizer-mode block|redact] [--wrap-untrusted] [--allow-http-upstream] [--allow-private-upstream] [--require-challenge] [--require-payment-response] [--verify-receipt-onchain] [--rpc-url <https://...>] [--audit-log <audit.jsonl>] [--audit-hmac-key <secret>] [--max-requests <int> | --once] [--json]
  kite-firewall verify-ledger --file <audit.jsonl> [--hmac-key <secret>] [--require-hmac] [--expected-head <0x64hex>] [--require-entries] [--json]
`);
}

function loadManifestInput(args) {
  const hasFile = typeof args.file === 'string';
  const hasManifest = typeof args.manifest === 'string';
  if (hasFile === hasManifest) {
    return { error: 'Error: specify exactly one of --file <service.yaml> or --manifest <yaml-or-json>' };
  }
  if (hasManifest) {
    return { raw: args.manifest };
  }
  try {
    return { raw: readFileSync(args.file, 'utf8') };
  } catch (err) {
    return { error: `Error: unable to read manifest file "${args.file}": ${err.message}` };
  }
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

  if (command === 'digest-eip3009') {
    const required = ['network', 'from', 'to', 'value', 'valid-after', 'valid-before', 'nonce'];
    const missing = required.filter((flag) => typeof args[flag] !== 'string');
    if (missing.length > 0) {
      console.error(`Error: missing required flags: ${missing.map((f) => `--${f}`).join(', ')}`);
      process.exit(2);
    }
    const result = computeTransferWithAuthorizationDigest(args.network, {
      from: args.from,
      to: args.to,
      value: args.value,
      validAfter: args['valid-after'],
      validBefore: args['valid-before'],
      nonce: args.nonce,
    });
    if (args.json) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log(
        `[DIGEST] network=${args.network} domainSeparator=${result.domainSeparator} ` +
        `structHash=${result.structHash} digest=${result.digest}`
      );
    }
    process.exit(0);
  }

  if (command === 'simulate-session') {
    if (typeof args.spends !== 'string') {
      console.error('Error: --spends <json-array> is required');
      process.exit(2);
    }
    let spends;
    try {
      spends = JSON.parse(args.spends);
    } catch (err) {
      console.error(`Error: invalid JSON for --spends: ${err.message}`);
      process.exit(2);
    }
    if (!Array.isArray(spends)) {
      console.error('Error: --spends must be a JSON array');
      process.exit(2);
    }

    const policy = {};
    if (typeof args.network === 'string') policy.network = args.network;
    if (typeof args['call-max-usd'] === 'string') policy.perCallMaxUsd = args['call-max-usd'];
    if (typeof args['window-max-usd'] === 'string') policy.windowMaxUsd = args['window-max-usd'];
    if (typeof args['session-max-usd'] === 'string') policy.sessionMaxUsd = args['session-max-usd'];
    if (typeof args['merchant-max-usd'] === 'string') policy.perMerchantMaxUsd = args['merchant-max-usd'];
    if (typeof args['window-sec'] === 'string') {
      if (!/^\d+$/.test(args['window-sec'])) {
        console.error('Error: --window-sec must be a positive integer');
        process.exit(2);
      }
      policy.windowSeconds = Number.parseInt(args['window-sec'], 10);
    }
    if (typeof args.payer === 'string') policy.payerAddress = args.payer;
    if (typeof args['allow-pay-to'] === 'string') {
      policy.allowedMerchants = args['allow-pay-to'].split(',').map((s) => s.trim()).filter(Boolean);
    }

    let session;
    try {
      session = createPassportSession(policy);
    } catch (err) {
      console.error(`Error: invalid session policy: ${err.message}`);
      process.exit(2);
    }

    const results = [];
    let allAllowed = true;
    let lastNowSeconds;
    for (let i = 0; i < spends.length; i++) {
      const spend = spends[i];
      if (!spend || typeof spend !== 'object' || Array.isArray(spend)) {
        console.error(`Error: spend entry at index ${i} must be a JSON object`);
        process.exit(2);
      }
      const { nowSeconds, ...authorization } = spend;
      const outcome = session.authorizeAndRecord(
        authorization,
        nowSeconds === undefined ? {} : { nowSeconds }
      );
      if (!outcome.allowed) allAllowed = false;
      if (typeof nowSeconds === 'number' && Number.isSafeInteger(nowSeconds) && nowSeconds >= 0) {
        lastNowSeconds = nowSeconds;
      }
      results.push({ index: i, ...outcome });
    }

    const snapshot = session.getSnapshot(lastNowSeconds);
    if (args.json) {
      console.log(JSON.stringify({ ok: allAllowed, results, snapshot }, null, 2));
    } else {
      for (const item of results) {
        if (item.allowed) {
          console.log(
            `[ALLOWED] #${item.index} digest=${item.digest} spent=${item.snapshot.totalSpentFormatted} ${item.snapshot.assetSymbol}`
          );
        } else {
          const codes = item.violations.map((v) => v.code).join(', ');
          console.error(`[BLOCKED] #${item.index} violations=${codes}`);
        }
      }
    }
    process.exit(allAllowed ? 0 : 1);
  }

  if (command === 'validate-manifest') {
    const loaded = loadManifestInput(args);
    if (loaded.error) {
      console.error(loaded.error);
      process.exit(2);
    }
    const result = validateServiceManifest(loaded.raw);
    if (args.json) {
      console.log(JSON.stringify(result, null, 2));
    } else if (result.valid) {
      const m = result.normalizedManifest;
      console.log(
        `[VALID] ${m.name} (${m.status}, ${m.network}) -> ${m.payTo} (${m.endpoints.length} endpoint(s))`
      );
    } else {
      console.error('[INVALID] Service manifest rejected:');
      for (const v of result.violations) {
        console.error(`  - ${v.code} (${v.field}): ${v.message}`);
      }
    }
    process.exit(result.valid ? 0 : 1);
  }

  if (command === 'verify-manifest-challenge') {
    const loaded = loadManifestInput(args);
    if (loaded.error) {
      console.error(loaded.error);
      process.exit(2);
    }
    if (typeof args.header !== 'string') {
      console.error('Error: --header <base64> is required');
      process.exit(2);
    }
    if (typeof args.path !== 'string' && typeof args.url !== 'string') {
      console.error('Error: specify --path </v1/...> or --url <https://...>');
      process.exit(2);
    }
    const requestContext = {};
    if (typeof args.method === 'string') requestContext.method = args.method;
    if (typeof args.path === 'string') requestContext.path = args.path;
    if (typeof args.url === 'string') requestContext.url = args.url;

    const policy = {};
    if (typeof args['max-usd'] === 'string') policy.maxPerCallUsd = args['max-usd'];
    if (args['allow-discount']) policy.allowDiscountedAmount = true;
    if (args['allow-draft']) policy.allowDraftManifests = true;

    const result = detectManifestBaitAndSwitch(loaded.raw, args.header, requestContext, policy);
    if (args.json) {
      console.log(JSON.stringify(result, null, 2));
    } else if (result.allowed) {
      const r = result.normalizedRequirement;
      console.log(
        `[ALLOWED] ${result.serviceName} ${result.matchedEndpoint.method} ${result.matchedEndpoint.path} -> ${r.amountFormatted} ${r.assetSymbol} to ${r.payTo}`
      );
    } else {
      console.error('[BLOCKED] Manifest challenge verification failed:');
      for (const v of result.violations) {
        console.error(`  - ${v.code} (${v.field}): ${v.message}`);
      }
    }
    process.exit(result.allowed ? 0 : 1);
  }

  if (command === 'sanitize-response') {
    const hasFile = typeof args.file === 'string';
    const hasBody = typeof args.body === 'string';
    if (hasFile === hasBody) {
      console.error('Error: specify exactly one of --file <response.txt|json> or --body <text>');
      process.exit(2);
    }

    let rawBody;
    if (hasBody) {
      rawBody = args.body;
    } else {
      try {
        rawBody = readFileSync(args.file);
      } catch (err) {
        console.error(`Error: unable to read response file "${args.file}": ${err.message}`);
        process.exit(2);
      }
    }

    const options = {};
    if (typeof args.status === 'string') {
      if (!/^\d+$/.test(args.status)) {
        console.error('Error: --status must be an integer between 100 and 599');
        process.exit(2);
      }
      const parsedStatus = Number.parseInt(args.status, 10);
      if (parsedStatus < 100 || parsedStatus > 599) {
        console.error('Error: --status must be an integer between 100 and 599');
        process.exit(2);
      }
      options.status = parsedStatus;
    }
    if (typeof args.headers === 'string') {
      let parsedHeaders;
      try {
        parsedHeaders = JSON.parse(args.headers);
      } catch (err) {
        console.error(`Error: invalid JSON for --headers: ${err.message}`);
        process.exit(2);
      }
      if (!parsedHeaders || typeof parsedHeaders !== 'object' || Array.isArray(parsedHeaders)) {
        console.error('Error: --headers must be a JSON object');
        process.exit(2);
      }
      options.headers = parsedHeaders;
    }
    if (typeof args.mode === 'string') {
      if (args.mode !== 'block' && args.mode !== 'redact') {
        console.error('Error: --mode must be "block" or "redact"');
        process.exit(2);
      }
      options.mode = args.mode;
    }
    if (typeof args['max-bytes'] === 'string') {
      if (!/^\d+$/.test(args['max-bytes'])) {
        console.error('Error: --max-bytes must be a positive integer');
        process.exit(2);
      }
      const parsedMaxBytes = Number.parseInt(args['max-bytes'], 10);
      if (parsedMaxBytes < 1) {
        console.error('Error: --max-bytes must be a positive integer');
        process.exit(2);
      }
      options.maxBytes = parsedMaxBytes;
    }
    if (args['wrap-untrusted']) {
      options.wrapUntrustedDataTag = true;
    }

    let result;
    try {
      result = inspectUpstreamResponse(rawBody, options);
    } catch (err) {
      console.error(`Error: ${err.message}`);
      process.exit(2);
    }

    if (args.json) {
      console.log(JSON.stringify(result, null, 2));
    } else if (result.action === 'allow') {
      console.log(`[SAFE] HTTP ${result.status} response allowed (${result.byteLength} bytes)`);
    } else if (result.action === 'redacted') {
      console.log(
        `[REDACTED] HTTP ${result.status} response sanitized (${result.findings.length} finding(s))`
      );
      if (result.sanitizedBody !== null) {
        console.log(result.sanitizedBody);
      }
    } else {
      console.error('[BLOCKED] Upstream response rejected:');
      for (const f of result.findings) {
        console.error(`  - ${f.code} (${f.location}): ${f.message}`);
      }
    }
    process.exit(result.action === 'block' ? 1 : 0);
  }

  if (command === 'check-url') {
    if (typeof args.url !== 'string') {
      console.error('Error: --url <https://...> is required');
      process.exit(2);
    }
    const policy = {};
    if (typeof args['allow-hosts'] === 'string') {
      policy.allowedHosts = args['allow-hosts'].split(',').map((s) => s.trim()).filter(Boolean);
    }
    if (typeof args['blocked-hosts'] === 'string') {
      policy.blockedHosts = args['blocked-hosts'].split(',').map((s) => s.trim()).filter(Boolean);
    }
    if (typeof args['allow-origins'] === 'string') {
      policy.allowedOrigins = args['allow-origins'].split(',').map((s) => s.trim()).filter(Boolean);
    }
    if (typeof args.ports === 'string') {
      const tokens = args.ports.split(',').map((s) => s.trim()).filter(Boolean);
      if (tokens.length === 0 || tokens.some((t) => !/^\d+$/.test(t))) {
        console.error('Error: --ports must be a comma-separated list of integers from 1 to 65535');
        process.exit(2);
      }
      const parsedPorts = tokens.map((t) => Number.parseInt(t, 10));
      if (parsedPorts.some((p) => p < 1 || p > 65535)) {
        console.error('Error: --ports values must be between 1 and 65535');
        process.exit(2);
      }
      policy.allowedPorts = parsedPorts;
    }
    if (args['follow-redirects']) {
      policy.followRedirects = true;
    }
    if (args['allow-cross-origin']) {
      policy.allowCrossOriginRedirects = true;
    }
    if (args['disallow-ip-literals']) {
      policy.disallowIpLiterals = true;
    }

    const hasRedirect = typeof args['redirect-location'] === 'string';
    if (args['redirect-location'] === true) {
      console.error('Error: --redirect-location requires a URL value');
      process.exit(2);
    }
    let redirectStatus = 302;
    if (typeof args['redirect-status'] === 'string') {
      if (!/^\d+$/.test(args['redirect-status'])) {
        console.error('Error: --redirect-status must be an integer between 100 and 599');
        process.exit(2);
      }
      redirectStatus = Number.parseInt(args['redirect-status'], 10);
      if (redirectStatus < 100 || redirectStatus > 599) {
        console.error('Error: --redirect-status must be an integer between 100 and 599');
        process.exit(2);
      }
    }

    let result;
    try {
      if (hasRedirect) {
        result = validateOutboundRedirect(
          args.url,
          redirectStatus,
          args['redirect-location'],
          policy,
          0
        );
        if (result.allowed && args.resolve) {
          const resolved = await resolveAndValidateOutboundTarget(result.targetUrl, policy);
          result = {
            ...result,
            allowed: resolved.allowed,
            resolvedAddresses: resolved.resolvedAddresses,
            violations: resolved.violations,
          };
        }
      } else if (args.resolve) {
        const resolved = await resolveAndValidateOutboundTarget(args.url, policy);
        const { pinnedLookup: _pinnedLookup, ...serializable } = resolved;
        result = serializable;
      } else {
        result = inspectOutboundUrl(args.url, policy);
      }
    } catch (err) {
      console.error(`Error: ${err.message}`);
      process.exit(2);
    }

    if (args.json) {
      console.log(JSON.stringify(result, null, 2));
    } else if (result.allowed) {
      if (hasRedirect) {
        const stripped = result.stripSensitiveHeaders ? ' (sensitive headers stripped)' : '';
        console.log(`[ALLOWED] redirect ${result.statusCode} -> ${result.targetUrl}${stripped}`);
      } else {
        const addrs = Array.isArray(result.resolvedAddresses) && result.resolvedAddresses.length > 0
          ? ` resolved=${result.resolvedAddresses.map((r) => r.address).join(',')}`
          : '';
        console.log(`[ALLOWED] ${result.normalizedUrl}${addrs}`);
      }
    } else {
      console.error('[BLOCKED] Outbound URL check failed:');
      for (const v of result.violations) {
        console.error(`  - ${v.code} (${v.field}): ${v.message}`);
      }
    }
    process.exit(result.allowed ? 0 : 1);
  }

  if (command === 'verify-receipt') {
    const hasTx = typeof args.tx === 'string';
    const hasPaymentResponse = typeof args['payment-response'] === 'string';
    if (hasTx === hasPaymentResponse) {
      console.error('Error: specify exactly one of --tx <0x64hex> or --payment-response <base64>');
      process.exit(2);
    }

    if (typeof args['pay-to'] !== 'string') {
      console.error('Error: --pay-to <0x...> is required');
      process.exit(2);
    }

    const hasAmountUnits = typeof args['amount-units'] === 'string';
    const hasAmountUsd = typeof args['amount-usd'] === 'string';
    if (hasAmountUnits === hasAmountUsd) {
      console.error('Error: specify exactly one of --amount-units <int> or --amount-usd <decimal>');
      process.exit(2);
    }

    let chain = null;
    if (typeof args.network === 'string') {
      try {
        chain = resolveKiteChain(args.network);
      } catch (err) {
        console.error(`Error: ${err.message}`);
        process.exit(2);
      }
    } else if (hasAmountUsd || hasTx) {
      chain = resolveKiteChain('testnet');
    }

    let amountUnits;
    try {
      amountUnits = hasAmountUnits
        ? args['amount-units']
        : usdToKiteAssetUnits(args['amount-usd'], chain).toString();
    } catch (err) {
      console.error(`Error: invalid amount: ${err.message}`);
      process.exit(2);
    }

    const expected = {
      payTo: args['pay-to'],
      amountUnits,
    };
    if (chain) expected.network = chain.network;
    if (typeof args.payer === 'string') expected.payer = args.payer;
    if (typeof args.nonce === 'string') expected.nonce = args.nonce;
    if (hasTx) expected.txHash = args.tx;

    const options = {};
    if (typeof args['min-confirmations'] === 'string') {
      if (!/^\d+$/.test(args['min-confirmations']) || args['min-confirmations'] === '0') {
        console.error('Error: --min-confirmations must be a positive integer');
        process.exit(2);
      }
      options.minConfirmations = Number.parseInt(args['min-confirmations'], 10);
    }
    if (typeof args['latest-block'] === 'string') {
      if (/^\d+$/.test(args['latest-block'])) {
        options.latestBlockNumber = BigInt(args['latest-block']);
      } else if (/^0x(?:0|[1-9a-fA-F][0-9a-fA-F]*)$/.test(args['latest-block'])) {
        options.latestBlockNumber = args['latest-block'];
      } else {
        console.error('Error: --latest-block must be a non-negative integer or canonical RPC hex quantity');
        process.exit(2);
      }
    }
    if (args['allow-missing-auth-log']) {
      options.requireAuthorizationUsedLog = false;
    }
    if (typeof args['rpc-url'] === 'string') {
      options.rpcUrl = args['rpc-url'];
    }

    let result;
    try {
      if (typeof args['receipt-file'] === 'string') {
        let receipt;
        try {
          receipt = JSON.parse(readFileSync(args['receipt-file'], 'utf8'));
        } catch (err) {
          console.error(`Error: unable to read receipt JSON file "${args['receipt-file']}": ${err.message}`);
          process.exit(2);
        }

        let settlement = null;
        if (hasPaymentResponse) {
          const evalResult = evaluateSettlementResponse(args['payment-response'], expected, options);
          if (!evalResult.valid) {
            result = {
              verified: false,
              violations: evalResult.violations,
              settlement: null,
              receiptSummary: null,
            };
          } else {
            settlement = evalResult.normalizedSettlement;
            expected.network = settlement.network;
            expected.txHash = settlement.txHash;
            if (!expected.payer && settlement.payer) {
              expected.payer = settlement.payer;
            }
          }
        }

        if (!result) {
          const inspection = inspectTransactionReceipt(receipt, expected, options);
          result = { ...inspection, settlement };
        }
      } else {
        const source = hasTx ? args.tx : args['payment-response'];
        result = await verifyPaymentReceiptOnChain(source, expected, options);
      }
    } catch (err) {
      console.error(`Error: ${err.message}`);
      process.exit(2);
    }

    if (args.json) {
      console.log(JSON.stringify(result, null, 2));
    } else if (result.verified) {
      const s = result.receiptSummary;
      const conf = s.confirmations !== null ? ` confirmations=${s.confirmations}` : '';
      console.log(
        `[VERIFIED] ${s.network} tx=${s.txHash} ${s.amountFormatted} ${s.assetSymbol} ` +
        `${s.from} -> ${s.to} block=${s.blockNumber}${conf}`
      );
    } else {
      console.error('[BLOCKED] Payment receipt verification failed:');
      for (const v of result.violations) {
        console.error(`  - ${v.code} (${v.field}): ${v.message}`);
      }
    }
    process.exit(result.verified ? 0 : 1);
  }

  if (command === 'proxy') {
    const hasUpstream = typeof args.upstream === 'string';
    const allowTargetHeader = Boolean(args['allow-target-header']);
    if (!hasUpstream && !allowTargetHeader) {
      console.error('Error: specify --upstream <url> and/or --allow-target-header');
      process.exit(2);
    }

    const host = typeof args.host === 'string' ? args.host : '127.0.0.1';
    let port = 8402;
    if (typeof args.port === 'string') {
      if (!/^\d+$/.test(args.port)) {
        console.error('Error: --port must be an integer between 0 and 65535');
        process.exit(2);
      }
      port = Number.parseInt(args.port, 10);
      if (port < 0 || port > 65535) {
        console.error('Error: --port must be an integer between 0 and 65535');
        process.exit(2);
      }
    }

    let maxRequests = null;
    if (args.once && typeof args['max-requests'] === 'string') {
      console.error('Error: specify either --once or --max-requests <int>, not both');
      process.exit(2);
    }
    if (args.once) {
      maxRequests = 1;
    } else if (typeof args['max-requests'] === 'string') {
      if (!/^\d+$/.test(args['max-requests']) || args['max-requests'] === '0') {
        console.error('Error: --max-requests must be a positive integer');
        process.exit(2);
      }
      maxRequests = Number.parseInt(args['max-requests'], 10);
    }

    const challengePolicy = {};
    const sessionPolicy = {};
    if (typeof args.network === 'string') {
      let chain;
      try {
        chain = resolveKiteChain(args.network);
      } catch (err) {
        console.error(`Error: ${err.message}`);
        process.exit(2);
      }
      challengePolicy.allowedNetworks = [chain.network];
      sessionPolicy.network = chain.network;
    }
    if (typeof args['max-usd'] === 'string') {
      challengePolicy.maxPerCallUsd = args['max-usd'];
      sessionPolicy.perCallMaxUsd = args['max-usd'];
    }
    if (typeof args['window-max-usd'] === 'string') {
      sessionPolicy.windowMaxUsd = args['window-max-usd'];
    }
    if (typeof args['session-max-usd'] === 'string') {
      sessionPolicy.sessionMaxUsd = args['session-max-usd'];
    }
    if (typeof args['merchant-max-usd'] === 'string') {
      sessionPolicy.perMerchantMaxUsd = args['merchant-max-usd'];
    }
    if (typeof args.payer === 'string') {
      sessionPolicy.payerAddress = args.payer;
    }
    if (typeof args['allow-pay-to'] === 'string') {
      const allowPayTo = args['allow-pay-to'].split(',').map((s) => s.trim()).filter(Boolean);
      challengePolicy.allowedPayTo = allowPayTo;
      sessionPolicy.allowedMerchants = allowPayTo;
    }

    let serviceManifest = null;
    if (typeof args.manifest === 'string') {
      try {
        serviceManifest = readFileSync(args.manifest, 'utf8');
      } catch (err) {
        console.error(`Error: unable to read manifest file "${args.manifest}": ${err.message}`);
        process.exit(2);
      }
    }

    const manifestPolicy = {};
    if (args['ignore-manifest-origin']) {
      manifestPolicy.enforceOrigin = false;
    }
    if (args['allow-http-upstream']) {
      manifestPolicy.allowInsecureHttp = true;
    }

    const sanitizerPolicy = {};
    if (typeof args['sanitizer-mode'] === 'string') {
      if (args['sanitizer-mode'] !== 'block' && args['sanitizer-mode'] !== 'redact') {
        console.error('Error: --sanitizer-mode must be "block" or "redact"');
        process.exit(2);
      }
      sanitizerPolicy.mode = args['sanitizer-mode'];
    }
    if (args['wrap-untrusted']) {
      sanitizerPolicy.wrapUntrustedDataTag = true;
    }

    const outboundPolicy = {};
    if (args['allow-http-upstream']) {
      outboundPolicy.allowHttp = true;
    }
    if (args['allow-private-upstream']) {
      outboundPolicy.allowPrivateNetworks = true;
    }

    const receiptPolicy = {};
    if (typeof args['rpc-url'] === 'string') {
      receiptPolicy.rpcUrl = args['rpc-url'];
    }

    const auditLogPath = typeof args['audit-log'] === 'string' ? args['audit-log'] : null;
    const auditHmacKey = typeof args['audit-hmac-key'] === 'string' ? args['audit-hmac-key'] : null;
    if (auditHmacKey !== null && auditLogPath === null) {
      console.error('Error: --audit-hmac-key requires --audit-log <audit.jsonl>');
      process.exit(2);
    }

    let proxy;
    let shuttingDown = false;
    const shutdown = async (reason) => {
      if (shuttingDown) return;
      shuttingDown = true;
      await proxy.stop();
      const stats = proxy.getStats();
      if (args.json) {
        console.log(JSON.stringify({ ok: true, event: 'stopped', reason, stats }));
      } else {
        console.log(`[PROXY] stopped (${reason}) totalRequests=${stats.totalRequests}`);
      }
      process.exit(0);
    };

    try {
      proxy = createGuardProxy({
        host,
        port,
        allowRemoteBind: Boolean(args['allow-remote-bind']),
        upstreamOrigin: hasUpstream ? args.upstream : null,
        allowTargetHeader,
        challengePolicy,
        sessionPolicy,
        serviceManifest,
        manifestPolicy,
        sanitizerPolicy,
        outboundPolicy,
        receiptPolicy,
        auditLogPath,
        auditHmacKey,
        requireMatchingChallenge: Boolean(args['require-challenge']),
        requirePaymentResponseOnPaidCall: Boolean(args['require-payment-response']),
        verifyReceiptsOnChain: Boolean(args['verify-receipt-onchain']),
        maxRequests,
        onMaxRequests: () => {
          shutdown('max-requests').catch((err) => {
            console.error(`Error: ${err.message}`);
            process.exit(1);
          });
        },
      });
    } catch (err) {
      console.error(`Error: ${err.message}`);
      process.exit(2);
    }

    const info = await proxy.start();
    if (args.json) {
      console.log(JSON.stringify({ ok: true, event: 'listening', ...info }));
    } else {
      const targetDesc = info.upstreamOrigin ?? '(x-kite-target-header mode)';
      console.log(`[PROXY] listening on ${info.listenUrl} -> ${targetDesc}`);
    }

    const onSignal = (signal) => {
      shutdown(signal).catch((err) => {
        console.error(`Error: ${err.message}`);
        process.exit(1);
      });
    };
    process.once('SIGINT', () => onSignal('SIGINT'));
    process.once('SIGTERM', () => onSignal('SIGTERM'));
    await new Promise(() => {});
  }

  if (command === 'verify-ledger') {
    if (typeof args.file !== 'string' || !args.file.trim()) {
      console.error('Error: --file <audit.jsonl> is required');
      process.exit(2);
    }

    let size;
    try {
      size = statSync(args.file).size;
    } catch (err) {
      console.error(`Error: unable to stat audit ledger file "${args.file}": ${err.message}`);
      process.exit(2);
    }
    if (size > MAX_LEDGER_FILE_BYTES) {
      const result = {
        valid: false,
        entryCount: 0,
        headHash: null,
        violations: [
          {
            code: 'LEDGER_FILE_TOO_LARGE',
            field: 'ledger',
            message: `Audit ledger (${size} bytes) exceeds MAX_LEDGER_FILE_BYTES (${MAX_LEDGER_FILE_BYTES})`,
          },
        ],
      };
      if (args.json) {
        console.log(JSON.stringify(result, null, 2));
      } else {
        console.error(`[BLOCKED] ${result.violations[0].message}`);
      }
      process.exit(1);
    }

    let raw;
    try {
      raw = readFileSync(args.file, 'utf8');
    } catch (err) {
      console.error(`Error: unable to read audit ledger file "${args.file}": ${err.message}`);
      process.exit(2);
    }

    const options = {
      allowEmpty: !args['require-entries'],
    };
    if (typeof args['hmac-key'] === 'string') {
      options.hmacKey = args['hmac-key'];
    }
    if (args['require-hmac']) {
      options.requireHmac = true;
    }
    if (typeof args['expected-head'] === 'string') {
      options.expectedChainHead = args['expected-head'];
    }

    let result;
    try {
      result = verifyAuditLedger(raw, options);
    } catch (err) {
      console.error(`Error: ${err.message}`);
      process.exit(2);
    }

    if (args.json) {
      console.log(JSON.stringify(result, null, 2));
    } else if (result.valid) {
      console.log(
        `[VERIFIED] entries=${result.entryCount} head=${result.headHash} ` +
        `settledTx=${result.settledTxHashes.length}`
      );
    } else {
      console.error('[BLOCKED] Audit ledger verification failed:');
      for (const v of result.violations) {
        console.error(`  - ${v.code} (${v.field}): ${v.message}`);
      }
    }
    process.exit(result.valid ? 0 : 1);
  }

  console.error(`Unknown command: ${command}`);
  usage();
  process.exit(2);
}

main().catch((err) => {
  console.error(`Error: ${err.message}`);
  process.exit(1);
});
