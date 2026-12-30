import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { EventEmitter } from 'node:events';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  DEFAULT_OUTBOUND_POLICY,
  MAX_OUTBOUND_URL_LENGTH,
  SENSITIVE_REDIRECT_HEADERS,
  classifyIpAddress,
  guardedRequest,
  inspectOutboundUrl,
  isPublicIpAddress,
  resolveAndValidateOutboundTarget,
  validateOutboundRedirect,
} from '../src/outbound-guard.mjs';

const CLI_PATH = fileURLToPath(new URL('../bin/kite-firewall.mjs', import.meta.url));

function hasViolation(result, code) {
  return result.violations.some((v) => v.code === code);
}

function createMockRequestImpl(handler) {
  return (options, callback) => {
    const req = new EventEmitter();
    req.destroyed = false;
    req.bodyChunks = [];
    req.write = (chunk) => {
      req.bodyChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    };
    req.destroy = () => {
      req.destroyed = true;
    };
    req.end = () => {
      queueMicrotask(() => handler(options, req, callback));
    };
    return req;
  };
}

function emitResponse(callback, statusCode, headers, chunks) {
  const res = new EventEmitter();
  res.statusCode = statusCode;
  res.headers = headers;
  res.destroyed = false;
  res.resume = () => {};
  res.destroy = () => {
    res.destroyed = true;
  };
  callback(res);
  queueMicrotask(() => {
    for (const chunk of chunks) {
      if (res.destroyed) return;
      res.emit('data', Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    }
    if (!res.destroyed) {
      res.emit('end');
    }
  });
  return res;
}

test('classifyIpAddress and isPublicIpAddress separate public IPs from private, metadata, and translation ranges', () => {
  assert.equal(MAX_OUTBOUND_URL_LENGTH, 4096);
  assert.equal(DEFAULT_OUTBOUND_POLICY.allowHttp, false);
  assert.ok(SENSITIVE_REDIRECT_HEADERS.includes('payment-signature'));

  const publicIps = [
    ['8.8.8.8', 4],
    ['1.1.1.1', 4],
    ['2606:4700:4700::1111', 6],
    ['2001:4860:4860::8888', 6],
  ];
  for (const [ip, family] of publicIps) {
    const info = classifyIpAddress(ip);
    assert.equal(info.valid, true, ip);
    assert.equal(info.family, family, ip);
    assert.equal(info.isPublic, true, ip);
    assert.equal(info.category, 'PUBLIC_UNICAST', ip);
    assert.equal(isPublicIpAddress(ip), true, ip);
  }

  const blockedIps = [
    ['0.0.0.0', 'THIS_NETWORK_IPV4'],
    ['10.0.0.1', 'PRIVATE_RFC1918'],
    ['172.16.5.4', 'PRIVATE_RFC1918'],
    ['192.168.1.10', 'PRIVATE_RFC1918'],
    ['127.0.0.1', 'LOOPBACK_IPV4'],
    ['169.254.169.254', 'LINK_LOCAL_METADATA'],
    ['100.64.0.1', 'CGNAT_SHARED'],
    ['192.0.0.1', 'IETF_PROTOCOL_IPV4'],
    ['192.0.2.1', 'DOCUMENTATION_IPV4'],
    ['192.88.99.1', 'RELAY_6TO4_ANYCAST'],
    ['198.18.0.1', 'BENCHMARKING_IPV4'],
    ['198.51.100.1', 'DOCUMENTATION_IPV4'],
    ['203.0.113.1', 'DOCUMENTATION_IPV4'],
    ['224.0.0.1', 'MULTICAST_IPV4'],
    ['255.255.255.255', 'RESERVED_IPV4'],
    ['::', 'UNSPECIFIED_IPV6'],
    ['::1', 'LOOPBACK_IPV6'],
    ['::127.0.0.1', 'IPV4_COMPATIBLE_IPV6'],
    ['::ffff:169.254.169.254', 'IPV4_MAPPED_IPV6'],
    ['::ffff:8.8.8.8', 'IPV4_MAPPED_IPV6'],
    ['::ffff:0:10.0.0.1', 'SIIT_TRANSLATED_IPV6'],
    ['64:ff9b::169.254.169.254', 'NAT64_TRANSLATION'],
    ['64:ff9b:1::1', 'NAT64_TRANSLATION'],
    ['100::1', 'DISCARD_ONLY_IPV6'],
    ['fd00::1', 'UNIQUE_LOCAL_IPV6'],
    ['fe80::1', 'LINK_LOCAL_IPV6'],
    ['fec0::1', 'SITE_LOCAL_IPV6'],
    ['ff02::1', 'MULTICAST_IPV6'],
    ['2002:7f00:0001::1', 'IPV6_6TO4_TUNNEL'],
    ['2002:0808:0808::1', 'IPV6_6TO4_TUNNEL'],
    ['2001:0000:4136:e378:8000:63bf:3fff:fdd2', 'TEREDO_TUNNEL'],
    ['2001:20::1', 'IETF_PROTOCOL_IPV6'],
    ['2001:2::1', 'IETF_PROTOCOL_IPV6'],
    ['2001:db8::1', 'DOCUMENTATION_IPV6'],
    ['3fff::1', 'DOCUMENTATION_IPV6'],
  ];
  for (const [ip, expectedCategory] of blockedIps) {
    const info = classifyIpAddress(ip);
    assert.equal(info.valid, true, ip);
    assert.equal(info.isPublic, false, ip);
    assert.equal(info.category, expectedCategory, ip);
    assert.equal(isPublicIpAddress(ip), false, ip);
  }

  assert.equal(classifyIpAddress('::ffff:169.254.169.254').embeddedIpv4, '169.254.169.254');
  assert.equal(classifyIpAddress('::ffff:0:10.0.0.1').embeddedIpv4, '10.0.0.1');
  assert.equal(classifyIpAddress('64:ff9b::169.254.169.254').embeddedIpv4, '169.254.169.254');
  assert.equal(classifyIpAddress('2002:7f00:0001::1').embeddedIpv4, '127.0.0.1');
  assert.equal(classifyIpAddress('2001:0000:4136:e378:8000:63bf:3fff:fdd2').embeddedIpv4, '192.0.2.45');

  for (const invalid of ['', '   ', 'fe80::1%eth0', ' 8.8.8.8', 'not-an-ip', null, 123]) {
    const info = classifyIpAddress(invalid);
    assert.equal(info.valid, false);
    assert.equal(info.isPublic, false);
    assert.equal(info.category, 'INVALID_IP');
  }
});

test('inspectOutboundUrl blocks SSRF encodings, downgrades, credentials, authority confusion, and host rules', () => {
  const allowed = inspectOutboundUrl('https://rpc-testnet.gokite.ai/v1/health');
  assert.equal(allowed.allowed, true);
  assert.equal(allowed.origin, 'https://rpc-testnet.gokite.ai');
  assert.equal(allowed.port, 443);

  const cases = [
    ['https://0x7f000001/', 'NON_PUBLIC_IP_LITERAL'],
    ['https://2130706433/', 'NON_PUBLIC_IP_LITERAL'],
    ['https://0177.0.0.1/', 'NON_PUBLIC_IP_LITERAL'],
    ['https://[::ffff:169.254.169.254]/latest/meta-data', 'NON_PUBLIC_IP_LITERAL'],
    ['https://[64:ff9b::10.0.0.1]/', 'NON_PUBLIC_IP_LITERAL'],
    ['http://rpc-testnet.gokite.ai/', 'INSECURE_HTTP_SCHEME'],
    ['file:///etc/passwd', 'UNSUPPORTED_URL_SCHEME'],
    ['gopher://127.0.0.1:6379/', 'UNSUPPORTED_URL_SCHEME'],
    ['https://user:pass@api.gokite.ai/', 'URL_CREDENTIALS_FORBIDDEN'],
    ['https://@api.gokite.ai/', 'URL_CREDENTIALS_FORBIDDEN'],
    ['https://api.gokite.ai\\@169.254.169.254/', 'AMBIGUOUS_URL_AUTHORITY'],
    ['https://api.gokite.ai/v1/data#frag', 'URL_FRAGMENT_FORBIDDEN'],
    ['https://api.gokite.ai:8443/v1/data', 'DISALLOWED_PORT'],
    ['https://localhost/api', 'LOCAL_OR_INTERNAL_HOSTNAME'],
    ['https://sub.localhost/api', 'LOCAL_OR_INTERNAL_HOSTNAME'],
    ['https://printer.local/api', 'LOCAL_OR_INTERNAL_HOSTNAME'],
    ['https://metadata.google.internal/computeMetadata/v1/', 'LOCAL_OR_INTERNAL_HOSTNAME'],
    ['https://internal-db/query', 'LOCAL_OR_INTERNAL_HOSTNAME'],
    ['https://api.gokite.ai./v1/data', 'INVALID_HOSTNAME'],
    ['https://api.gokite.ai/v1/\u202eprice', 'UNSAFE_URL_CHARACTERS'],
  ];

  for (const [url, expectedCode] of cases) {
    const verdict = inspectOutboundUrl(url);
    assert.equal(verdict.allowed, false, `Expected block for ${url}`);
    assert.equal(hasViolation(verdict, expectedCode), true, `Expected ${expectedCode} for ${url}`);
  }

  const tooLong = inspectOutboundUrl(`https://api.gokite.ai/${'a'.repeat(5000)}`);
  assert.equal(tooLong.allowed, false);
  assert.equal(hasViolation(tooLong, 'URL_TOO_LONG'), true);

  const ipBlocked = inspectOutboundUrl('https://1.1.1.1/', { disallowIpLiterals: true });
  assert.equal(ipBlocked.allowed, false);
  assert.equal(hasViolation(ipBlocked, 'IP_LITERAL_FORBIDDEN'), true);

  const wildcardAllowed = inspectOutboundUrl('https://weather.gokite.ai/v1/forecast', {
    allowedHosts: ['*.gokite.ai'],
    blockedHosts: ['admin.gokite.ai'],
  });
  assert.equal(wildcardAllowed.allowed, true);

  const wildcardRootDenied = inspectOutboundUrl('https://gokite.ai/v1/forecast', {
    allowedHosts: ['*.gokite.ai'],
  });
  assert.equal(wildcardRootDenied.allowed, false);
  assert.equal(hasViolation(wildcardRootDenied, 'HOST_NOT_ALLOWED'), true);

  const explicitlyBlocked = inspectOutboundUrl('https://admin.gokite.ai/panel', {
    allowedHosts: ['*.gokite.ai'],
    blockedHosts: ['admin.gokite.ai'],
  });
  assert.equal(explicitlyBlocked.allowed, false);
  assert.equal(hasViolation(explicitlyBlocked, 'HOST_BLOCKED'), true);

  const originMismatch = inspectOutboundUrl('https://other.example/v1', {
    allowedOrigins: ['https://api.gokite.ai'],
  });
  assert.equal(originMismatch.allowed, false);
  assert.equal(hasViolation(originMismatch, 'ORIGIN_NOT_ALLOWED'), true);

  assert.throws(() => inspectOutboundUrl('https://api.gokite.ai/', { allowedPorts: [] }), TypeError);
  assert.throws(() => inspectOutboundUrl('https://api.gokite.ai/', { allowedPorts: [70000] }), RangeError);
  assert.throws(() => inspectOutboundUrl('https://api.gokite.ai/', { allowedOrigins: ['ftp://bad'] }), RangeError);
});

test('validateOutboundRedirect enforces redirect opt-in, downgrade blocks, SSRF targets, hop caps, and header stripping', () => {
  const disabled = validateOutboundRedirect(
    'https://api.gokite.ai/v1/a',
    302,
    '/v1/b'
  );
  assert.equal(disabled.allowed, false);
  assert.equal(hasViolation(disabled, 'REDIRECTS_DISABLED'), true);

  const sameOriginOk = validateOutboundRedirect(
    'https://api.gokite.ai/v1/a',
    302,
    '/v1/b',
    { followRedirects: true },
    0
  );
  assert.equal(sameOriginOk.allowed, true);
  assert.equal(sameOriginOk.sameOrigin, true);
  assert.equal(sameOriginOk.stripSensitiveHeaders, false);
  assert.equal(sameOriginOk.targetUrl, 'https://api.gokite.ai/v1/b');

  const downgrade = validateOutboundRedirect(
    'https://api.gokite.ai/v1/a',
    301,
    'http://api.gokite.ai/v1/b',
    { followRedirects: true, allowCrossOriginRedirects: true },
    0
  );
  assert.equal(downgrade.allowed, false);
  assert.equal(hasViolation(downgrade, 'REDIRECT_HTTPS_DOWNGRADE'), true);

  const metadataRedirect = validateOutboundRedirect(
    'https://api.gokite.ai/v1/a',
    302,
    'https://169.254.169.254/latest/meta-data',
    { followRedirects: true, allowCrossOriginRedirects: true },
    0
  );
  assert.equal(metadataRedirect.allowed, false);
  assert.equal(hasViolation(metadataRedirect, 'NON_PUBLIC_IP_LITERAL'), true);

  const nat64Redirect = validateOutboundRedirect(
    'https://api.gokite.ai/v1/a',
    307,
    'https://[64:ff9b::10.0.0.1]/secret',
    { followRedirects: true, allowCrossOriginRedirects: true },
    0
  );
  assert.equal(nat64Redirect.allowed, false);
  assert.equal(hasViolation(nat64Redirect, 'NON_PUBLIC_IP_LITERAL'), true);

  const crossDenied = validateOutboundRedirect(
    'https://api.gokite.ai/v1/a',
    302,
    'https://cdn.example.net/v1/b',
    { followRedirects: true },
    0
  );
  assert.equal(crossDenied.allowed, false);
  assert.equal(crossDenied.sameOrigin, false);
  assert.equal(crossDenied.stripSensitiveHeaders, true);
  assert.equal(hasViolation(crossDenied, 'REDIRECT_CROSS_ORIGIN_FORBIDDEN'), true);

  const crossAllowed = validateOutboundRedirect(
    'https://api.gokite.ai/v1/a',
    302,
    'https://cdn.example.net/v1/b',
    { followRedirects: true, allowCrossOriginRedirects: true },
    0
  );
  assert.equal(crossAllowed.allowed, true);
  assert.equal(crossAllowed.sameOrigin, false);
  assert.equal(crossAllowed.stripSensitiveHeaders, true);
  assert.deepEqual(crossAllowed.headersToStrip, [...SENSITIVE_REDIRECT_HEADERS]);

  const tooMany = validateOutboundRedirect(
    'https://api.gokite.ai/v1/a',
    302,
    '/v1/b',
    { followRedirects: true, maxRedirects: 2 },
    2
  );
  assert.equal(tooMany.allowed, false);
  assert.equal(hasViolation(tooMany, 'TOO_MANY_REDIRECTS'), true);

  const badLocation = validateOutboundRedirect(
    'https://api.gokite.ai/v1/a',
    302,
    'https://evil.example/\r\nX-Injected: 1',
    { followRedirects: true, allowCrossOriginRedirects: true },
    0
  );
  assert.equal(badLocation.allowed, false);
  assert.equal(hasViolation(badLocation, 'INVALID_REDIRECT_LOCATION'), true);
});

test('resolveAndValidateOutboundTarget rejects mixed DNS answers and pins lookups against host mismatches', async () => {
  const mixed = await resolveAndValidateOutboundTarget('https://api.example.com/data', {
    lookupImpl: async () => [
      { address: '93.184.216.34', family: 4 },
      { address: '127.0.0.1', family: 4 },
    ],
  });
  assert.equal(mixed.allowed, false);
  assert.equal(mixed.pinnedLookup, null);
  assert.equal(hasViolation(mixed, 'DNS_RESOLVED_NON_PUBLIC_IP'), true);

  const failed = await resolveAndValidateOutboundTarget('https://missing.example.com/data', {
    lookupImpl: async () => {
      throw new Error('ENOTFOUND');
    },
  });
  assert.equal(failed.allowed, false);
  assert.equal(hasViolation(failed, 'DNS_RESOLUTION_FAILED'), true);

  const pinned = await resolveAndValidateOutboundTarget('https://api.example.com/data', {
    lookupImpl: async () => [{ address: '93.184.216.34', family: 4 }],
  });
  assert.equal(pinned.allowed, true);
  assert.deepEqual(pinned.resolvedAddresses, [{ address: '93.184.216.34', family: 4 }]);

  await new Promise((resolve, reject) => {
    pinned.pinnedLookup('api.example.com', { all: false }, (err, addr, family) => {
      if (err) return reject(err);
      assert.equal(addr, '93.184.216.34');
      assert.equal(family, 4);
      resolve();
    });
  });

  await new Promise((resolve) => {
    pinned.pinnedLookup('evil.example.com', { all: true }, (err) => {
      assert.ok(err);
      assert.equal(err.code, 'ENOTFOUND');
      resolve();
    });
  });
});

test('guardedRequest defeats TOCTOU DNS rebinding, strips headers on cross-origin 303 redirect, blocks rebinding hops, and caps body size', async () => {
  // 1. TOCTOU DNS rebinding: second call would return 127.0.0.1, but pinnedLookup only resolves once.
  let lookupCalls = 0;
  const rebindingLookup = async () => {
    lookupCalls += 1;
    if (lookupCalls === 1) return [{ address: '93.184.216.34', family: 4 }];
    return [{ address: '127.0.0.1', family: 4 }];
  };

  let seenSocketAddr = null;
  let seenServername = null;
  const res1 = await guardedRequest('https://api.example.com/v1/paid', {
    lookupImpl: rebindingLookup,
    requestImpl: createMockRequestImpl((opts, _req, cb) => {
      seenServername = opts.servername;
      opts.lookup(opts.hostname, { all: false }, (err, addr) => {
        assert.equal(err, null);
        seenSocketAddr = addr;
        emitResponse(cb, 200, { 'content-type': 'application/json' }, ['{"ok":true}']);
      });
    }),
  });
  assert.equal(lookupCalls, 1);
  assert.equal(seenSocketAddr, '93.184.216.34');
  assert.equal(seenServername, 'api.example.com');
  assert.equal(res1.statusCode, 200);
  assert.equal(res1.body.toString('utf8'), '{"ok":true}');

  // 2. Cross-origin 303 redirect strips sensitive headers and converts POST -> GET without body.
  const seenRequests = [];
  const res2 = await guardedRequest('https://api.example.com/v1/submit', {
    method: 'POST',
    headers: {
      Accept: 'application/json',
      Authorization: 'Bearer secret',
      Cookie: 'sid=123',
      'PAYMENT-SIGNATURE': 'sig-abc',
      'Proxy-Authorization': 'Basic x',
      'X-PAYMENT': 'legacy-x',
      'Content-Type': 'application/json',
    },
    body: '{"q":"hello"}',
    followRedirects: true,
    allowCrossOriginRedirects: true,
    lookupImpl: async () => [{ address: '93.184.216.34', family: 4 }],
    requestImpl: createMockRequestImpl((opts, req, cb) => {
      seenRequests.push({
        host: opts.hostname,
        method: opts.method,
        headers: { ...opts.headers },
        body: Buffer.concat(req.bodyChunks).toString('utf8'),
      });
      if (opts.hostname === 'api.example.com') {
        emitResponse(cb, 303, { location: 'https://cdn.example.net/result' }, []);
      } else {
        emitResponse(cb, 200, { 'content-type': 'text/plain' }, ['done']);
      }
    }),
  });
  assert.equal(res2.statusCode, 200);
  assert.equal(res2.finalUrl, 'https://cdn.example.net/result');
  assert.equal(res2.redirectChain.length, 1);
  assert.equal(res2.redirectChain[0].headersStripped, true);
  assert.equal(seenRequests.length, 2);
  assert.equal(seenRequests[1].method, 'GET');
  assert.equal(seenRequests[1].body, '');
  assert.equal(seenRequests[1].headers.Accept, 'application/json');
  for (const h of ['Authorization', 'Cookie', 'PAYMENT-SIGNATURE', 'Proxy-Authorization', 'X-PAYMENT', 'Content-Type']) {
    assert.equal(Object.hasOwn(seenRequests[1].headers, h), false, `Header ${h} should be stripped`);
  }

  // 3. Redirect hop resolving to a private IP is blocked.
  await assert.rejects(
    () =>
      guardedRequest('https://api.example.com/v1/start', {
        followRedirects: true,
        allowCrossOriginRedirects: true,
        lookupImpl: async (host) =>
          host === 'api.example.com'
            ? [{ address: '93.184.216.34', family: 4 }]
            : [{ address: '10.0.0.5', family: 4 }],
        requestImpl: createMockRequestImpl((_opts, _req, cb) => {
          emitResponse(cb, 302, { location: 'https://rebind.attacker.example/steal' }, []);
        }),
      }),
    (err) => err.code === 'OUTBOUND_GUARD_BLOCKED' && err.violations.some((v) => v.code === 'DNS_RESOLVED_NON_PUBLIC_IP')
  );

  // 4. Oversized upstream response is destroyed and rejected.
  await assert.rejects(
    () =>
      guardedRequest('https://api.example.com/v1/huge', {
        maxResponseBytes: 32,
        lookupImpl: async () => [{ address: '93.184.216.34', family: 4 }],
        requestImpl: createMockRequestImpl((_opts, _req, cb) => {
          emitResponse(cb, 200, { 'content-type': 'text/plain' }, ['x'.repeat(20), 'y'.repeat(20)]);
        }),
      }),
    (err) => err.code === 'OUTBOUND_GUARD_BLOCKED' && err.violations.some((v) => v.code === 'RESPONSE_TOO_LARGE')
  );
});

test('CLI check-url handles allowed URLs, SSRF blocks, redirect checks, --resolve IP literals, and invalid flags', () => {
  const okRun = spawnSync(
    process.execPath,
    [CLI_PATH, 'check-url', '--url', 'https://rpc-testnet.gokite.ai', '--allow-hosts', '*.gokite.ai', '--json'],
    { encoding: 'utf8' }
  );
  assert.equal(okRun.status, 0);
  assert.equal(JSON.parse(okRun.stdout).allowed, true);

  const resolveIpRun = spawnSync(
    process.execPath,
    [CLI_PATH, 'check-url', '--url', 'https://1.1.1.1/', '--resolve', '--json'],
    { encoding: 'utf8' }
  );
  assert.equal(resolveIpRun.status, 0);
  const resolvedJson = JSON.parse(resolveIpRun.stdout);
  assert.equal(resolvedJson.allowed, true);
  assert.deepEqual(resolvedJson.resolvedAddresses, [{ address: '1.1.1.1', family: 4 }]);

  const blockRun = spawnSync(
    process.execPath,
    [CLI_PATH, 'check-url', '--url', 'https://169.254.169.254/latest/meta-data', '--json'],
    { encoding: 'utf8' }
  );
  assert.equal(blockRun.status, 1);
  assert.equal(hasViolation(JSON.parse(blockRun.stdout), 'NON_PUBLIC_IP_LITERAL'), true);

  const redirectRun = spawnSync(
    process.execPath,
    [
      CLI_PATH,
      'check-url',
      '--url',
      'https://api.gokite.ai/v1/a',
      '--redirect-location',
      'https://cdn.example.net/v1/b',
      '--redirect-status',
      '302',
      '--follow-redirects',
      '--allow-cross-origin',
      '--json',
    ],
    { encoding: 'utf8' }
  );
  assert.equal(redirectRun.status, 0);
  const redirectJson = JSON.parse(redirectRun.stdout);
  assert.equal(redirectJson.allowed, true);
  assert.equal(redirectJson.stripSensitiveHeaders, true);

  const missingUrlRun = spawnSync(process.execPath, [CLI_PATH, 'check-url'], { encoding: 'utf8' });
  assert.equal(missingUrlRun.status, 2);

  const badPortRun = spawnSync(
    process.execPath,
    [CLI_PATH, 'check-url', '--url', 'https://api.gokite.ai/', '--ports', 'abc'],
    { encoding: 'utf8' }
  );
  assert.equal(badPortRun.status, 2);

  const badRedirectStatusRun = spawnSync(
    process.execPath,
    [
      CLI_PATH,
      'check-url',
      '--url',
      'https://api.gokite.ai/',
      '--redirect-location',
      '/v2',
      '--redirect-status',
      '999',
    ],
    { encoding: 'utf8' }
  );
  assert.equal(badRedirectStatusRun.status, 2);
});
