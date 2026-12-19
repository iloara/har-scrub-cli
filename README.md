# har-scrub-cli

> **Need visual network waterfall replay, DOM screenshot capture & 1-click issue ZIP in your browser?** Try **[ReproMint](https://repromint.iloara.com)** — 100% local in-memory workbench & Chrome/Edge MV3 extension by **[iloara](https://iloara.com)**.

A zero-dependency Node.js CLI and ESM library that deterministically scrubs live credentials out of Chrome, Edge, and Firefox `.har` (HTTP Archive 1.2) files locally, and extracts failing `4xx`/`5xx` requests into paste-ready `curl` reproduction Markdown.

---

## Why `.har` Files Leak Production Sessions

Clicking **"Save all as HAR with content"** in Chrome, Edge, or Firefox DevTools records every active authentication credential on the page in plain text:

- Live `Cookie` and `Set-Cookie` headers (`__Host-session`, `connect.sid`, `refresh_token`)
- `Authorization: Bearer eyJ...` and `Basic ...` credentials
- `X-API-Key`, `X-Auth-Token`, and `X-CSRF-Token` headers
- OAuth2 callback tokens in URL query strings (`?code=...&access_token=...`) and SPA hash fragments (`#id_token=...`)
- JSON request/response payloads containing `password`, `client_secret`, `apiKey`, `privateKey`, and base64-encoded response tokens

Attaching an unredacted `.har` file to a GitHub issue, Jira ticket, or third-party vendor support form hands anyone with ticket access an active session hijack payload.

`har-scrub` strips those credentials locally on your machine while keeping cookie names, `Set-Cookie` flags (`HttpOnly`, `Secure`, `SameSite`), auth schemes (`Bearer`, `Basic`), payload structure, and HAR 1.2 timings intact so the cleaned file still imports directly back into DevTools.

---

## Quick Start

Requires **Node.js 18+** (zero external npm dependencies).

```bash
# Scrub a HAR file locally and print redaction counts by category
npx har-scrub-cli session.har -o clean.har --summary

# Extract only failing 4xx/5xx requests as sanitized reproduction cURL Markdown
npx har-scrub-cli session.har --curl > failing-requests.md

# Verify all redaction vectors locally with the built-in self-test
npx har-scrub-cli --selftest
```

Or install globally:

```bash
npm install -g har-scrub-cli
har-scrub session.har -o clean.har --summary
```

Example `--summary` output:

```text
har-scrub summary (session.har)
  Entries scanned          : 84 (3 failing 4xx/5xx)
  Cookies & Set-Cookie     : 31
  Auth & API-Key headers   : 18
  URL query & hash params  : 6
  Body keys & inline JWTs  : 9
  Total secrets redacted   : 64
```

---

## What Gets Redacted

| Category | Targets Scrubbed | Preserved for Debugging |
| :--- | :--- | :--- |
| **Cookies** | `Cookie` & `Set-Cookie` headers, `request.cookies[]`, `response.cookies[]` | Cookie names, value byte length (`len=N`), `HttpOnly`, `Secure`, `Path`, `Domain`, `SameSite`, `Max-Age` |
| **Auth Headers** | `Authorization` (`Bearer`, `Basic`, `Digest`, `Token`), `Proxy-Authorization`, `X-API-Key`, `Api-Key`, `X-Auth-Token`, `X-Access-Token`, `X-CSRF-Token`, `X-XSRF-Token`, `X-Session-Token`, `X-Amz-Security-Token` | Header names and auth scheme prefix (`Bearer [REDACTED_AUTH len=...]`) |
| **URL Query & Hash** | Query (`?...`) and hash (`#...` / `#/route?...`) parameters: `access_token`, `id_token`, `refresh_token`, `code`, `api_key`, `apikey`, `token`, `sig`, `signature`, `secret`, plus `Referer` / `Location` headers and `url` basic-auth `user:pass@` | Hostname, path, route anchors, pagination/filter params (`page=2`, `token_type=Bearer`, `country_code=US`) |
| **Bodies & JWTs** | JSON & form-urlencoded keys (`password`, `secret`, `client_secret`, `access_token`, `refresh_token`, `apiKey`, `privateKey`), base64-encoded JSON responses, WebSocket frames, and inline `eyJ...` JWTs / `Bearer` tokens / PEM private keys | JSON schema, HTTP/error status codes (`"code": 500`), LLM token counters (`"total_tokens": 165`), HAR timings |

---

## CLI Reference

```text
har-scrub <input.har | -> [options]

  -o, --output <file>    Write sanitized HAR JSON to <file> (use "-" for stdout; defaults to <input>.clean.har)
      --summary          Print redaction counts by category
      --curl             Export failing 4xx/5xx requests as sanitized reproduction cURL Markdown
      --curl-out <file>  Write sanitized 4xx/5xx cURL Markdown directly to <file>
      --redact <string>  Additional literal secret or internal hostname to redact (repeatable)
      --dry-run          Scan and print summary without writing an output .har file
      --selftest         Run deterministic offline self-test suite and exit
  -h, --help             Show help
  -v, --version          Print version
```

### Common Workflows

**1. Scrub before uploading to vendor support (plus custom internal tenant ID):**

```bash
har-scrub prod-checkout.har -o prod-checkout.clean.har \
  --redact "acme-internal-corp" \
  --summary
```

**2. Paste failing API calls straight into a GitHub Issue or Linear ticket:**

```bash
har-scrub prod-checkout.har --curl | pbcopy
```

Produces ready-to-paste Markdown:

````markdown
# Sanitized Failing Requests (4xx / 5xx)

> Generated locally by `har-scrub` — 1 failing request(s) out of 42 total (19 secrets redacted).

| # | Status | Method | Sanitized URL | Time |
| :--- | :--- | :--- | :--- | :--- |
| #14 | **502 Bad Gateway** | `POST` | `https://api.example.com/v1/charge?api_key=[REDACTED]` | 412 ms |

## Request #14: `POST` 502 Bad Gateway

- **Endpoint**: `https://api.example.com/v1/charge?api_key=[REDACTED]`

```bash
curl -g -X POST 'https://api.example.com/v1/charge?api_key=[REDACTED]' \
  -H 'Authorization: Bearer [REDACTED_AUTH len=48]' \
  -H 'Cookie: sid=[REDACTED_COOKIE len=32]' \
  -H 'Content-Type: application/json' \
  --data-raw '{"amount":2500,"apiKey":"[REDACTED_BODY len=24]"}'
```
````

**3. UNIX pipeline via `stdin` / `stdout`:**

```bash
cat capture.har | har-scrub - -o - | jq '.log.entries | length'
```

---

## Programmatic ESM Library Usage

```js
import fs from 'node:fs';
import { scrubHar, exportFailingCurlMarkdown } from 'har-scrub-cli';

const rawHar = fs.readFileSync('capture.har', 'utf8');
const { sanitizedHar, summary } = scrubHar(rawHar, {
  customSecrets: ['internal-staging.corp.local'],
});

console.log(summary.categories);
// { cookies: 12, authHeaders: 6, urlParams: 3, bodySecrets: 4 }

fs.writeFileSync('capture.clean.har', JSON.stringify(sanitizedHar, null, 2));
fs.writeFileSync('repro.md', exportFailingCurlMarkdown(sanitizedHar, summary));
```

---

## License

[MIT](./LICENSE) © 2026 [iloara](https://iloara.com)

> **Need visual network waterfall replay, DOM screenshot capture & 1-click issue ZIP in your browser?** Try **[ReproMint](https://repromint.iloara.com)** — 100% local in-memory workbench & Chrome/Edge MV3 extension by **[iloara](https://iloara.com)**.
