import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  buildSanitizedCurlCommand,
  exportFailingCurlMarkdown,
  runSelfTest,
  sanitizeHarUrl,
  scrubCookieHeaderValue,
  scrubHar,
  scrubInlineSecrets,
} from '../src/scrubber.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_BIN = path.resolve(__dirname, '../bin/har-scrub.mjs');

function makeSyntheticJwt(sub = 'test_user_99') {
  const hdr = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify({ sub, iat: 1700000000 })).toString('base64url');
  return `${hdr}.${body}.synthetic_test_hmac_sig_0123456789`;
}

test('redacts Cookie and Set-Cookie headers while preserving cookie attributes and cookies[] arrays', () => {
  const cookieRes = scrubCookieHeaderValue('session_id=live_sid_12345; theme=dark', false);
  assert.equal(
    cookieRes.value,
    'session_id=[REDACTED_COOKIE len=14]; theme=[REDACTED_COOKIE len=4]'
  );
  assert.equal(cookieRes.count, 2);

  const setCookieRes = scrubCookieHeaderValue(
    '__Host-sess=top_secret_cookie_val; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=3600',
    true
  );
  assert.equal(
    setCookieRes.value,
    '__Host-sess=[REDACTED_COOKIE len=21]; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=3600'
  );
  assert.equal(setCookieRes.count, 1);

  const har = {
    log: {
      version: '1.2',
      entries: [
        {
          request: {
            method: 'GET',
            url: 'https://app.example.com/dashboard',
            headers: [{ name: 'Cookie', value: 'sid=raw_req_cookie_1' }],
            cookies: [{ name: 'sid', value: 'raw_req_cookie_1', httpOnly: true }],
          },
          response: {
            status: 200,
            statusText: 'OK',
            headers: [{ name: 'Set-Cookie', value: 'sid=raw_res_cookie_2; Path=/; Secure' }],
            cookies: [{ name: 'sid', value: 'raw_res_cookie_2', secure: true }],
          },
        },
      ],
    },
  };

  const { sanitizedHar, summary } = scrubHar(har);
  const dump = JSON.stringify(sanitizedHar);
  assert.ok(!dump.includes('raw_req_cookie_1'));
  assert.ok(!dump.includes('raw_res_cookie_2'));
  assert.equal(summary.redactedCookies, 4);
});

test('redacts Authorization (Bearer, Basic), X-API-Key, X-Auth-Token, X-CSRF-Token, and Proxy-Authorization headers', () => {
  const basicVal = Buffer.from('devuser:devpass_fixture').toString('base64');
  const har = {
    log: {
      version: '1.2',
      entries: [
        {
          request: {
            method: 'GET',
            url: 'https://api.example.com/v1/projects',
            headers: [
              { name: 'Authorization', value: 'Bearer live_bearer_secret_token_abc' },
              { name: 'Proxy-Authorization', value: `Basic ${basicVal}` },
              { name: 'X-API-Key', value: 'raw_x_api_key_998877' },
              { name: 'X-Auth-Token', value: 'raw_x_auth_tok_665544' },
              { name: 'X-CSRF-Token', value: 'raw_csrf_tok_332211' },
              { name: 'Accept', value: 'application/json' },
            ],
          },
          response: { status: 200, statusText: 'OK', headers: [] },
        },
      ],
    },
  };

  const { sanitizedHar, summary } = scrubHar(har);
  const reqHeaders = sanitizedHar.log.entries[0].request.headers;

  assert.match(reqHeaders[0].value, /^Bearer \[REDACTED_AUTH len=\d+\]$/);
  assert.match(reqHeaders[1].value, /^Basic \[REDACTED_AUTH len=\d+\]$/);
  assert.match(reqHeaders[2].value, /^\[REDACTED_AUTH len=\d+\]$/);
  assert.match(reqHeaders[3].value, /^\[REDACTED_AUTH len=\d+\]$/);
  assert.match(reqHeaders[4].value, /^\[REDACTED_AUTH len=\d+\]$/);
  assert.equal(reqHeaders[5].value, 'application/json');
  assert.equal(summary.redactedAuthHeaders, 5);
});

test('redacts all target URL query and hash parameters while keeping benign params intact', () => {
  const rawQueryUrl =
    'https://api.example.com/oauth/cb?access_token=q_at&id_token=q_idt&refresh_token=q_rt&code=q_code&api_key=q_ak1&apikey=q_ak2&token=q_tok&sig=q_sig&signature=q_sign&secret=q_sec&page=2&country_code=US';
  const cleanedQuery = sanitizeHarUrl(rawQueryUrl);

  for (const leaked of ['q_at', 'q_idt', 'q_rt', 'q_code', 'q_ak1', 'q_ak2', 'q_tok', 'q_sig', 'q_sign', 'q_sec']) {
    assert.ok(!cleanedQuery.url.includes(leaked), `Expected ${leaked} to be redacted in ${cleanedQuery.url}`);
  }
  assert.ok(cleanedQuery.url.includes('page=2'));
  assert.ok(cleanedQuery.url.includes('country_code=US'));
  assert.equal(cleanedQuery.count, 10);

  // OAuth2 implicit fragment + SPA hash route
  const rawHashUrl =
    'https://app.example.com/auth#access_token=h_at&id_token=h_idt&refresh_token=h_rt&token_type=Bearer&expires_in=3600';
  const cleanedHash = sanitizeHarUrl(rawHashUrl);
  assert.ok(!cleanedHash.url.includes('h_at'));
  assert.ok(!cleanedHash.url.includes('h_idt'));
  assert.ok(!cleanedHash.url.includes('h_rt'));
  assert.ok(cleanedHash.url.includes('token_type=Bearer'));
  assert.ok(cleanedHash.url.includes('expires_in=3600'));
  assert.equal(cleanedHash.count, 3);

  const spaHashUrl = 'https://app.example.com/#/sso/callback?code=spa_code_123&secret=spa_sec_456&tab=profile';
  const cleanedSpa = sanitizeHarUrl(spaHashUrl);
  assert.equal(
    cleanedSpa.url,
    'https://app.example.com/#/sso/callback?code=[REDACTED]&secret=[REDACTED]&tab=profile'
  );
  assert.equal(cleanedSpa.count, 2);

  // Benign anchor hash remains untouched
  const anchorRes = sanitizeHarUrl('https://docs.example.com/guide#getting-started');
  assert.equal(anchorRes.url, 'https://docs.example.com/guide#getting-started');
  assert.equal(anchorRes.count, 0);
});

test('redacts sensitive JSON request/response body keys, base64 JSON responses, and inline eyJ... JWT tokens', () => {
  const jwt1 = makeSyntheticJwt('inline_req_jwt');
  const jwt2 = makeSyntheticJwt('inline_b64_jwt');

  const responsePayload = {
    code: 401,
    access_token: 'resp_at_val',
    refresh_token: 'resp_rt_val',
    debugTrace: `Failed validating JWT ${jwt2} on upstream`,
    usage: { prompt_tokens: 42, total_tokens: 90 },
  };

  const har = {
    log: {
      version: '1.2',
      entries: [
        {
          request: {
            method: 'POST',
            url: 'https://api.example.com/v1/credentials',
            headers: [{ name: 'Content-Type', value: 'application/json' }],
            postData: {
              mimeType: 'application/json',
              text: JSON.stringify({
                password: 'my_password_fixture',
                secret: 'my_secret_fixture',
                client_secret: 'my_client_secret_fixture',
                access_token: 'my_req_access_tok',
                refresh_token: 'my_req_refresh_tok',
                apiKey: 'my_camel_api_key',
                privateKey: 'my_camel_private_key',
                note: `Session assertion ${jwt1}`,
              }),
            },
          },
          response: {
            status: 401,
            statusText: 'Unauthorized',
            headers: [{ name: 'Content-Type', value: 'application/json' }],
            content: {
              mimeType: 'application/json',
              encoding: 'base64',
              text: Buffer.from(JSON.stringify(responsePayload), 'utf8').toString('base64'),
            },
          },
        },
      ],
    },
  };

  const { sanitizedHar, summary } = scrubHar(har);
  const entry = sanitizedHar.log.entries[0];
  const scrubbedReq = JSON.parse(entry.request.postData.text);
  const scrubbedRes = JSON.parse(Buffer.from(entry.response.content.text, 'base64').toString('utf8'));

  for (const key of [
    'password',
    'secret',
    'client_secret',
    'access_token',
    'refresh_token',
    'apiKey',
    'privateKey',
  ]) {
    assert.match(scrubbedReq[key], /^\[REDACTED_BODY len=\d+\]$/);
  }
  assert.ok(!scrubbedReq.note.includes(jwt1));
  assert.match(scrubbedReq.note, /\[REDACTED_JWT len=\d+\]/);

  // Numeric error status code and LLM token usage counters must NOT be false-positived
  assert.equal(scrubbedRes.code, 401);
  assert.equal(scrubbedRes.usage.total_tokens, 90);
  assert.match(scrubbedRes.access_token, /^\[REDACTED_BODY len=\d+\]$/);
  assert.match(scrubbedRes.refresh_token, /^\[REDACTED_BODY len=\d+\]$/);
  assert.ok(!scrubbedRes.debugTrace.includes(jwt2));
  assert.equal(summary.redactedBodySecrets, 11);

  // Deterministic & idempotent on second pass
  const secondPass = scrubHar(sanitizedHar);
  assert.deepEqual(secondPass.sanitizedHar, sanitizedHar);
  assert.equal(secondPass.summary.totalRedactions, 0);
});

test('exports failing 4xx/5xx requests as sanitized reproduction cURL Markdown and skips 2xx/3xx', () => {
  const har = {
    log: {
      version: '1.2',
      entries: [
        {
          time: 32,
          request: {
            method: 'GET',
            url: 'https://api.example.com/health',
            headers: [],
          },
          response: { status: 200, statusText: 'OK', headers: [] },
        },
        {
          time: 218,
          request: {
            method: 'POST',
            url: 'https://api.example.com/v1/charge?api_key=leak_me_not',
            headers: [
              { name: 'Authorization', value: 'Bearer secret_bearer_xyz987' },
              { name: 'Content-Type', value: 'application/json' },
            ],
            postData: {
              mimeType: 'application/json',
              text: JSON.stringify({ amount: 2500, apiKey: 'body_apikey_secret' }),
            },
          },
          response: {
            status: 500,
            statusText: 'Internal Server Error',
            headers: [],
            content: {
              mimeType: 'application/json',
              text: JSON.stringify({ error: 'Upstream timeout', secret: 'err_secret_99' }),
            },
          },
        },
      ],
    },
  };

  const { sanitizedHar, summary } = scrubHar(har);
  const md = exportFailingCurlMarkdown(sanitizedHar, summary);

  assert.ok(!md.includes('/health'));
  assert.ok(md.includes('500 Internal Server Error'));
  assert.ok(md.includes('curl -g -X POST'));
  assert.ok(!md.includes('leak_me_not'));
  assert.ok(!md.includes('secret_bearer_xyz987'));
  assert.ok(!md.includes('body_apikey_secret'));
  assert.ok(!md.includes('err_secret_99'));

  const singleCurl = buildSanitizedCurlCommand(sanitizedHar.log.entries[1]);
  assert.ok(singleCurl.includes('--data-raw'));
});

test('CLI flags -o, --summary, --curl, and --selftest work end-to-end', () => {
  const selfRes = runSelfTest();
  assert.equal(selfRes.ok, true);

  const selftestOut = execFileSync(process.execPath, [CLI_BIN, '--selftest'], {
    encoding: 'utf8',
  });
  assert.match(selftestOut, /PASS: har-scrub deterministic self-test succeeded/);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'har-scrub-test-'));
  try {
    const inputPath = path.join(tmpDir, 'dirty.har');
    const cleanPath = path.join(tmpDir, 'clean.har');
    const jwt = makeSyntheticJwt('cli_user');

    fs.writeFileSync(
      inputPath,
      JSON.stringify({
        log: {
          version: '1.2',
          entries: [
            {
              time: 95,
              request: {
                method: 'POST',
                url: 'https://api.example.com/login?token=cli_url_tok_1#secret=cli_hash_sec_2',
                headers: [
                  { name: 'Cookie', value: 'sid=cli_cookie_3' },
                  { name: 'Authorization', value: `Bearer ${jwt}` },
                ],
                postData: {
                  mimeType: 'application/json',
                  text: JSON.stringify({ password: 'cli_pw_4' }),
                },
              },
              response: {
                status: 403,
                statusText: 'Forbidden',
                headers: [],
                content: { mimeType: 'application/json', text: '{"message":"denied"}' },
              },
            },
          ],
        },
      }),
      'utf8'
    );

    const summaryStdout = execFileSync(
      process.execPath,
      [CLI_BIN, inputPath, '-o', cleanPath, '--summary'],
      { encoding: 'utf8' }
    );
    assert.match(summaryStdout, /Total secrets redacted\s*:\s*5/);

    const cleanRaw = fs.readFileSync(cleanPath, 'utf8');
    for (const raw of ['cli_url_tok_1', 'cli_hash_sec_2', 'cli_cookie_3', jwt, 'cli_pw_4']) {
      assert.ok(!cleanRaw.includes(raw));
    }

    const curlStdout = execFileSync(process.execPath, [CLI_BIN, inputPath, '--curl'], {
      encoding: 'utf8',
    });
    assert.match(curlStdout, /# Sanitized Failing Requests/);
    assert.match(curlStdout, /403 Forbidden/);
    assert.ok(!curlStdout.includes('cli_cookie_3'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('scrubInlineSecrets catches inline JWTs and Bearer tokens cleanly', () => {
  const jwt = makeSyntheticJwt('inline_check');
  const res = scrubInlineSecrets(`Header Bearer tok_inline_abcdef123456 and jwt=${jwt}`);
  assert.equal(res.count, 2);
  assert.ok(!res.text.includes('tok_inline_abcdef123456'));
  assert.ok(!res.text.includes(jwt));
});
