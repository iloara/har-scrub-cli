/**
 * har-scrub-cli — Zero-dependency local HAR 1.2 sanitizer & failing-request cURL exporter.
 * MIT License · Copyright (c) 2026 iloara (https://repromint.iloara.com)
 */

const AUTH_HEADER_RE =
  /^(authorization|proxy-authorization|x-api-key|api-key|apikey|x-auth-token|x-access-token|x-csrf-token|x-xsrf-token|csrf-token|xsrf-token|x-session-token|x-amz-security-token|x-supabase-auth|stripe-signature|webhook-signature)$/i;

const COOKIE_HEADER_RE = /^(cookie|set-cookie)$/i;

const URL_LOCATION_HEADER_RE = /^(referer|referrer|location|content-location)$/i;

const COOKIE_ATTRS = new Set([
  'path',
  'domain',
  'expires',
  'max-age',
  'samesite',
  'secure',
  'httponly',
  'priority',
  'partitioned',
]);

const JWT_INLINE_RE = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]{4,}){0,3}\b/g;

const BEARER_INLINE_RE = /\b(Bearer\s+)([A-Za-z0-9._~+/=-]{10,})\b/gi;

const PROVIDER_TOKEN_RE =
  /\b(?:sk-(?:live-|test-|proj-|ant-)?[A-Za-z0-9_-]{16,}|rk_(?:live_|test_)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{16,}|AIza[0-9A-Za-z_-]{35})\b/g;

const PEM_BLOCK_RE =
  /-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9]+ )?PRIVATE KEY-----/g;

/**
 * Normalizes camelCase / PascalCase / kebab-case keys to lowercase snake_case.
 * Examples:
 *   "apiKey" -> "api_key"
 *   "privateKey" -> "private_key"
 *   "clientSecret" -> "client_secret"
 */
export function normalizeKeyName(rawKey) {
  return String(rawKey || '')
    .trim()
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2')
    .toLowerCase();
}

const CORE_SENSITIVE_KEY_RE =
  /(?:^|[_.-])(password|passwd|pwd|passphrase|secret|client_secret|api_key|apikey|private_key|privatekey|secret_key|secretkey|access_key|accesskey|signing_key|encryption_key|master_key|auth_key|client_key)(?:$|[_.-])/i;

const TRAILING_TOKEN_OR_SIG_RE = /(?:^|[_.-])(token|sig|signature|jwt|ssn|cvv|cvc|card_number|otp)$/i;

const URL_CODE_KEY_RE =
  /^(?:code|auth[_.-]?code|authorization[_.-]?code|oauth[_.-]?code|otp[_.-]?code|verification[_.-]?code|recovery[_.-]?code|passcode|key)$/i;

const BODY_EXPLICIT_CODE_KEY_RE =
  /^(?:auth[_.-]?code|authorization[_.-]?code|oauth[_.-]?code|otp[_.-]?code|verification[_.-]?code|recovery[_.-]?code|passcode)$/i;

/**
 * Determines whether a URL query/hash or form parameter name is sensitive.
 */
export function isSensitiveUrlParam(name) {
  const norm = normalizeKeyName(name);
  if (!norm) return false;
  return (
    CORE_SENSITIVE_KEY_RE.test(norm) ||
    TRAILING_TOKEN_OR_SIG_RE.test(norm) ||
    URL_CODE_KEY_RE.test(norm)
  );
}

/**
 * Determines whether a JSON object property key (and optional value) is sensitive.
 */
export function isSensitiveBodyKey(name, value) {
  const norm = normalizeKeyName(name);
  if (!norm) return false;
  if (
    CORE_SENSITIVE_KEY_RE.test(norm) ||
    TRAILING_TOKEN_OR_SIG_RE.test(norm) ||
    BODY_EXPLICIT_CODE_KEY_RE.test(norm)
  ) {
    return true;
  }
  // OAuth token exchange payloads often carry `{ "code": "<authorization_code>" }`,
  // whereas API error responses carry `{ "code": 404 }` or `{ "code": "ERR_INVALID" }`.
  if (norm === 'code' && typeof value === 'string') {
    const trimmed = value.trim();
    if (trimmed.length >= 10 && !/\s/.test(trimmed) && !/^[A-Z0-9_:-]+$/.test(trimmed)) {
      return true;
    }
  }
  return false;
}

function escapeRegExp(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Redacts inline JWTs (`eyJ...`), Bearer tokens, provider API tokens, PEM keys,
 * and optional custom secret strings inside arbitrary text.
 */
export function scrubInlineSecrets(raw, options = {}) {
  if (typeof raw !== 'string' || raw.length === 0) {
    return { text: raw, count: 0 };
  }
  if (/^\[REDACTED(?:_[A-Z0-9_]+)?(?:\s+len=\d+)?\]$/.test(raw.trim())) {
    return { text: raw, count: 0 };
  }

  let count = 0;
  let out = raw;

  out = out.replace(PEM_BLOCK_RE, (block) => {
    count++;
    return `[REDACTED_PRIVATE_KEY len=${block.length}]`;
  });

  out = out.replace(BEARER_INLINE_RE, (full, prefix, tok) => {
    if (tok.startsWith('[REDACTED')) return full;
    count++;
    return `${prefix}[REDACTED_TOKEN len=${tok.length}]`;
  });

  out = out.replace(JWT_INLINE_RE, (jwt) => {
    count++;
    return `[REDACTED_JWT len=${jwt.length}]`;
  });

  out = out.replace(PROVIDER_TOKEN_RE, (tok) => {
    count++;
    return `[REDACTED_SECRET len=${tok.length}]`;
  });

  if (Array.isArray(options.customSecrets) && options.customSecrets.length > 0) {
    for (const secret of options.customSecrets) {
      const clean = String(secret || '').trim();
      if (clean.length < 3) continue;
      const re = new RegExp(escapeRegExp(clean), 'g');
      out = out.replace(re, () => {
        count++;
        return '[REDACTED_CUSTOM]';
      });
    }
  }

  return { text: out, count };
}

/**
 * Scrubs `Cookie` and `Set-Cookie` header strings while preserving cookie names
 * and standard `Set-Cookie` attributes (`HttpOnly`, `Secure`, `Path`, `SameSite`, etc.).
 */
export function scrubCookieHeaderValue(rawValue, isSetCookie = false) {
  if (typeof rawValue !== 'string' || rawValue.length === 0) {
    return { value: rawValue, count: 0 };
  }

  const lines = rawValue.split('\n');
  let totalCount = 0;

  const scrubbedLines = lines.map((line) => {
    const parts = line.split(';');
    const scrubbedParts = parts.map((segment, idx) => {
      const trimmed = segment.trim();
      const eqIdx = trimmed.indexOf('=');
      if (eqIdx <= 0) return trimmed;
      const name = trimmed.slice(0, eqIdx).trim();
      const val = trimmed.slice(eqIdx + 1).trim();
      if (isSetCookie && idx > 0 && COOKIE_ATTRS.has(name.toLowerCase())) {
        return `${name}=${val}`;
      }
      if (!val || val.startsWith('[REDACTED')) {
        return `${name}=${val}`;
      }
      totalCount++;
      return `${name}=[REDACTED_COOKIE len=${val.length}]`;
    });
    return scrubbedParts.join('; ');
  });

  return { value: scrubbedLines.join('\n'), count: totalCount };
}

/**
 * Scrubs a `key=value&key2=value2` parameter string (used for URL query strings,
 * OAuth hash fragments, and `application/x-www-form-urlencoded` bodies).
 */
export function scrubParamPairsString(rawQuery, options = {}) {
  if (typeof rawQuery !== 'string' || rawQuery.length === 0) {
    return { text: rawQuery, count: 0 };
  }

  let count = 0;
  const segments = rawQuery.split('&');
  const outSegments = segments.map((seg) => {
    if (!seg) return seg;
    const eqIdx = seg.indexOf('=');
    if (eqIdx < 0) {
      const inline = scrubInlineSecrets(seg, options);
      count += inline.count;
      return inline.text;
    }
    const rawKey = seg.slice(0, eqIdx);
    const rawVal = seg.slice(eqIdx + 1);
    let decodedKey = rawKey;
    try {
      decodedKey = decodeURIComponent(rawKey.replace(/\+/g, ' '));
    } catch {
      // keep rawKey
    }

    if (isSensitiveUrlParam(decodedKey)) {
      if (!rawVal || rawVal === '[REDACTED]' || rawVal === '%5BREDACTED%5D') {
        return `${rawKey}=${rawVal}`;
      }
      count++;
      return `${rawKey}=[REDACTED]`;
    }

    let decodedVal = rawVal;
    try {
      decodedVal = decodeURIComponent(rawVal.replace(/\+/g, ' '));
    } catch {
      // keep rawVal
    }
    const inline = scrubInlineSecrets(decodedVal, options);
    if (inline.count > 0) {
      count += inline.count;
      return `${rawKey}=${inline.text}`;
    }
    return seg;
  });

  return { text: outSegments.join('&'), count };
}

function scrubUrlHashFragment(rawHash, options = {}) {
  if (!rawHash || rawHash === '#') {
    return { hash: rawHash || '', count: 0 };
  }
  const withoutPound = rawHash.startsWith('#') ? rawHash.slice(1) : rawHash;

  // Case 1: SPA route with query string inside hash, e.g. `#/auth/callback?code=abc&state=1`
  const qIdx = withoutPound.indexOf('?');
  if (qIdx >= 0) {
    const routePrefix = withoutPound.slice(0, qIdx);
    const hashQuery = withoutPound.slice(qIdx + 1);
    const prefixClean = scrubInlineSecrets(routePrefix, options);
    const queryClean = scrubParamPairsString(hashQuery, options);
    return {
      hash: `#${prefixClean.text}?${queryClean.text}`,
      count: prefixClean.count + queryClean.count,
    };
  }

  // Case 2: OAuth2 / OIDC implicit fragment, e.g. `#access_token=...&id_token=...&token_type=Bearer`
  if (withoutPound.includes('=')) {
    const leadingSlash = withoutPound.startsWith('/') ? '/' : '';
    const body = leadingSlash ? withoutPound.slice(1) : withoutPound;
    const cleaned = scrubParamPairsString(body, options);
    return {
      hash: `#${leadingSlash}${cleaned.text}`,
      count: cleaned.count,
    };
  }

  // Case 3: Raw inline token / JWT in fragment, e.g. `#eyJhbGci...`
  const inline = scrubInlineSecrets(withoutPound, options);
  return {
    hash: `#${inline.text}`,
    count: inline.count,
  };
}

/**
 * Deterministically scrubs credentials, sensitive query parameters, and sensitive hash
 * parameters from a URL while preserving structure and benign parameters.
 */
export function sanitizeHarUrl(rawUrl, options = {}) {
  const trimmed = String(rawUrl || '').trim();
  if (!trimmed) return { url: '', count: 0 };

  let redactedCount = 0;

  try {
    const parsed = new URL(trimmed);

    let credsRemoved = false;
    if (parsed.username || parsed.password) {
      parsed.username = '';
      parsed.password = '';
      credsRemoved = true;
      redactedCount++;
    }

    const origHash = parsed.hash;
    const origSearch = parsed.search;

    // Extract base origin + pathname cleanly without URLSearchParams percent-encoding `[REDACTED]`
    parsed.search = '';
    parsed.hash = '';
    let baseUrl = parsed.toString();

    // Scrub pathname inline tokens (e.g. `/verify/eyJhbGci...`)
    const protoEnd = baseUrl.indexOf('://');
    const pathStart = protoEnd >= 0 ? baseUrl.indexOf('/', protoEnd + 3) : -1;
    if (pathStart >= 0) {
      const originPart = baseUrl.slice(0, pathStart);
      const pathPart = baseUrl.slice(pathStart);
      const pathClean = scrubInlineSecrets(pathPart, options);
      if (pathClean.count > 0) {
        baseUrl = originPart + pathClean.text;
        redactedCount += pathClean.count;
      }
    }

    let cleanSearch = '';
    if (origSearch && origSearch.length > 1) {
      const qRes = scrubParamPairsString(origSearch.slice(1), options);
      cleanSearch = `?${qRes.text}`;
      redactedCount += qRes.count;
    } else if (origSearch === '?') {
      cleanSearch = '?';
    }

    let cleanHash = '';
    if (origHash) {
      const hRes = scrubUrlHashFragment(origHash, options);
      cleanHash = hRes.hash;
      redactedCount += hRes.count;
    }

    if (redactedCount === 0 && !credsRemoved) {
      return { url: trimmed, count: 0 };
    }
    return { url: `${baseUrl}${cleanSearch}${cleanHash}`, count: redactedCount };
  } catch {
    // Fallback for relative paths like `/api/login?token=abc#secret=xyz`
    let working = trimmed;
    let hashPart = '';
    const hashIdx = working.indexOf('#');
    if (hashIdx >= 0) {
      const hRes = scrubUrlHashFragment(working.slice(hashIdx), options);
      hashPart = hRes.hash;
      redactedCount += hRes.count;
      working = working.slice(0, hashIdx);
    }

    let queryPart = '';
    const qIdx = working.indexOf('?');
    if (qIdx >= 0) {
      const qRes = scrubParamPairsString(working.slice(qIdx + 1), options);
      queryPart = `?${qRes.text}`;
      redactedCount += qRes.count;
      working = working.slice(0, qIdx);
    }

    const pathRes = scrubInlineSecrets(working, options);
    redactedCount += pathRes.count;
    return { url: `${pathRes.text}${queryPart}${hashPart}`, count: redactedCount };
  }
}

function scrubJsonNode(node, options, depth = 0) {
  if (depth > 24 || node === null || node === undefined) {
    return { value: node, count: 0 };
  }

  if (typeof node === 'string') {
    const inline = scrubInlineSecrets(node, options);
    return { value: inline.text, count: inline.count };
  }

  if (Array.isArray(node)) {
    let count = 0;
    const next = node.map((item) => {
      const res = scrubJsonNode(item, options, depth + 1);
      count += res.count;
      return res.value;
    });
    return { value: next, count };
  }

  if (typeof node === 'object') {
    let count = 0;
    const out = {};
    for (const [key, val] of Object.entries(node)) {
      if (isSensitiveBodyKey(key, val) && val !== null && val !== undefined && val !== '') {
        if (typeof val === 'string' && val.startsWith('[REDACTED')) {
          out[key] = val;
        } else {
          count++;
          out[key] =
            typeof val === 'string' ? `[REDACTED_BODY len=${val.length}]` : '[REDACTED_BODY]';
        }
      } else {
        const res = scrubJsonNode(val, options, depth + 1);
        count += res.count;
        out[key] = res.value;
      }
    }
    return { value: out, count };
  }

  return { value: node, count: 0 };
}

function scrubBodyText(rawText, mimeType, options = {}) {
  if (typeof rawText !== 'string' || rawText.length === 0) {
    return { text: rawText, count: 0 };
  }

  const trimmed = rawText.trim();
  const mime = String(mimeType || '').toLowerCase();

  const looksJson =
    mime.includes('json') ||
    (trimmed.startsWith('{') && trimmed.endsWith('}')) ||
    (trimmed.startsWith('[') && trimmed.endsWith(']'));

  if (looksJson) {
    try {
      const parsed = JSON.parse(trimmed);
      const scrubbed = scrubJsonNode(parsed, options);
      if (scrubbed.count === 0) {
        return { text: rawText, count: 0 };
      }
      const multiline = rawText.includes('\n');
      return {
        text: multiline ? JSON.stringify(scrubbed.value, null, 2) : JSON.stringify(scrubbed.value),
        count: scrubbed.count,
      };
    } catch {
      // Fall through to form/inline scrub if invalid JSON
    }
  }

  const looksFormUrlEncoded =
    mime.includes('application/x-www-form-urlencoded') ||
    (!trimmed.includes('\n') &&
      !trimmed.includes(' ') &&
      trimmed.includes('=') &&
      /^[A-Za-z0-9_.\-%+=&]+$/.test(trimmed));

  if (looksFormUrlEncoded) {
    return scrubParamPairsString(rawText, options);
  }

  // Fallback: inline JWTs, Bearer tokens, key=value pairs in plain text / HTML / GraphQL / logs
  let count = 0;
  let out = rawText.replace(
    /\b(password|passwd|secret|client_secret|access_token|refresh_token|id_token|api_key|apikey|private_key|apiKey|privateKey)(\s*[:=]\s*)(["'])([^"']+)\3/g,
    (full, key, sep, quote, val) => {
      if (val.startsWith('[REDACTED')) return full;
      count++;
      return `${key}${sep}${quote}[REDACTED_BODY len=${val.length}]${quote}`;
    }
  );
  const inline = scrubInlineSecrets(out, options);
  return { text: inline.text, count: count + inline.count };
}

function scrubAuthHeaderValue(rawValue) {
  const val = String(rawValue || '').trim();
  if (!val || val.startsWith('[REDACTED') || /\b\[REDACTED_AUTH\b/.test(val)) {
    return { value: rawValue, count: 0 };
  }
  const schemeMatch = /^(Bearer|Basic|Digest|Token|ApiKey|Negotiate|AWS4-HMAC-SHA256)\s+(.+)$/i.exec(val);
  if (schemeMatch) {
    if (schemeMatch[2].trim().startsWith('[REDACTED')) {
      return { value: rawValue, count: 0 };
    }
    return {
      value: `${schemeMatch[1]} [REDACTED_AUTH len=${schemeMatch[2].length}]`,
      count: 1,
    };
  }
  return {
    value: `[REDACTED_AUTH len=${val.length}]`,
    count: 1,
  };
}

/**
 * Deterministically scrubs a HAR 1.2 JSON string or object completely locally.
 * Preserves full HAR 1.2 structure (pages, timings, browser metadata) so the output
 * imports cleanly back into Chrome, Edge, or Firefox DevTools Network panels.
 */
export function scrubHar(input, options = {}) {
  const har =
    typeof input === 'string'
      ? JSON.parse(input)
      : structuredClone(input);

  if (!har || typeof har !== 'object' || !har.log || !Array.isArray(har.log.entries)) {
    throw new Error('Invalid HAR input: expected top-level { "log": { "entries": [...] } }.');
  }

  let redactedCookies = 0;
  let redactedAuthHeaders = 0;
  let redactedUrlParams = 0;
  let redactedBodySecrets = 0;
  let failingEntries = 0;

  // Scrub page titles/URLs in log.pages if any page title contains a URL with tokens
  if (Array.isArray(har.log.pages)) {
    for (const page of har.log.pages) {
      if (typeof page?.title === 'string' && /^https?:\/\//i.test(page.title.trim())) {
        const pClean = sanitizeHarUrl(page.title, options);
        page.title = pClean.url;
        redactedUrlParams += pClean.count;
      }
    }
  }

  for (const entry of har.log.entries) {
    const req = entry?.request;
    const res = entry?.response;
    const status = Number(res?.status ?? 0);
    if (status >= 400) {
      failingEntries++;
    }

    // 1. Request URL (query & hash parameters) & queryString[]
    if (req && typeof req.url === 'string') {
      const urlClean = sanitizeHarUrl(req.url, options);
      req.url = urlClean.url;
      redactedUrlParams += urlClean.count;
    }

    if (req && Array.isArray(req.queryString)) {
      for (const param of req.queryString) {
        if (!param || typeof param.name !== 'string') continue;
        const val = String(param.value ?? '');
        if (isSensitiveUrlParam(param.name)) {
          if (val && !val.startsWith('[REDACTED')) {
            param.value = '[REDACTED]';
            // Only count if not already counted via req.url, or count distinct queryString mutations?
            // Note: HAR stores query params in BOTH req.url AND req.queryString[].
            // To keep category counts accurate and non-inflated when req.url already had the param,
            // only increment when req.url did not already carry a query string.
            if (!req.url || !req.url.includes('?')) {
              redactedUrlParams++;
            }
          }
        } else if (val) {
          const inline = scrubInlineSecrets(val, options);
          if (inline.count > 0) {
            param.value = inline.text;
            if (!req.url || !req.url.includes('?')) {
              redactedUrlParams += inline.count;
            }
          }
        }
      }
    }

    // 2. Request & Response Headers
    const processHeaders = (headers) => {
      if (!Array.isArray(headers)) return;
      for (const h of headers) {
        if (!h || typeof h.name !== 'string') continue;
        const name = h.name.trim();
        const val = String(h.value ?? '');

        if (COOKIE_HEADER_RE.test(name)) {
          const cRes = scrubCookieHeaderValue(val, /^set-cookie$/i.test(name));
          h.value = cRes.value;
          redactedCookies += cRes.count;
        } else if (AUTH_HEADER_RE.test(name)) {
          const aRes = scrubAuthHeaderValue(val);
          h.value = aRes.value;
          redactedAuthHeaders += aRes.count;
        } else if (URL_LOCATION_HEADER_RE.test(name) && val) {
          const uRes = sanitizeHarUrl(val, options);
          h.value = uRes.url;
          redactedUrlParams += uRes.count;
        } else if (val) {
          const inline = scrubInlineSecrets(val, options);
          if (inline.count > 0) {
            h.value = inline.text;
            redactedAuthHeaders += inline.count;
          }
        }
      }
    };

    if (req) processHeaders(req.headers);
    if (res) processHeaders(res.headers);
    if (res && typeof res.redirectURL === 'string' && res.redirectURL) {
      const rClean = sanitizeHarUrl(res.redirectURL, options);
      res.redirectURL = rClean.url;
      redactedUrlParams += rClean.count;
    }

    // 3. Request & Response cookies[] arrays
    const processCookieArray = (cookies) => {
      if (!Array.isArray(cookies)) return;
      for (const c of cookies) {
        if (!c || typeof c.value !== 'string') continue;
        if (c.value.length > 0 && !c.value.startsWith('[REDACTED')) {
          c.value = `[REDACTED_COOKIE len=${c.value.length}]`;
          redactedCookies++;
        }
      }
    };

    if (req) processCookieArray(req.cookies);
    if (res) processCookieArray(res.cookies);

    // 4. Request postData (JSON, form-urlencoded, params[], inline JWTs)
    if (req?.postData && typeof req.postData === 'object') {
      const hasRawText = typeof req.postData.text === 'string' && req.postData.text.length > 0;
      if (hasRawText) {
        const bRes = scrubBodyText(req.postData.text, req.postData.mimeType, options);
        req.postData.text = bRes.text;
        redactedBodySecrets += bRes.count;
      }

      if (Array.isArray(req.postData.params)) {
        for (const p of req.postData.params) {
          if (!p || typeof p.name !== 'string') continue;
          const val = String(p.value ?? '');
          if (isSensitiveUrlParam(p.name) || isSensitiveBodyKey(p.name, val)) {
            if (val && !val.startsWith('[REDACTED')) {
              p.value = `[REDACTED_BODY len=${val.length}]`;
              if (!hasRawText) redactedBodySecrets++;
            }
          } else if (val) {
            const inline = scrubInlineSecrets(val, options);
            if (inline.count > 0) {
              p.value = inline.text;
              if (!hasRawText) redactedBodySecrets += inline.count;
            }
          }
        }
      }
    }

    // 5. Response content body (plain UTF-8 or base64-encoded JSON/text)
    if (res?.content && typeof res.content.text === 'string' && res.content.text.length > 0) {
      const mime = String(res.content.mimeType || '').toLowerCase();
      const isBase64 = String(res.content.encoding || '').toLowerCase() === 'base64';
      const isTextualMime =
        !mime ||
        /json|text|xml|html|javascript|ecmascript|graphql|urlencoded|jwt/.test(mime);

      if (isBase64 && isTextualMime) {
        try {
          const decoded = Buffer.from(res.content.text, 'base64').toString('utf8');
          const cRes = scrubBodyText(decoded, mime, options);
          if (cRes.count > 0) {
            res.content.text = Buffer.from(cRes.text, 'utf8').toString('base64');
            redactedBodySecrets += cRes.count;
          }
        } catch {
          // Leave opaque binary base64 untouched
        }
      } else if (!isBase64) {
        const cRes = scrubBodyText(res.content.text, mime, options);
        res.content.text = cRes.text;
        redactedBodySecrets += cRes.count;
      }
    }

    // 6. Optional Chrome DevTools WebSocket frames (`_webSocketMessages`)
    if (Array.isArray(entry?._webSocketMessages)) {
      for (const frame of entry._webSocketMessages) {
        if (typeof frame?.data === 'string' && frame.data.length > 0) {
          const fRes = scrubBodyText(frame.data, 'application/json', options);
          frame.data = fRes.text;
          redactedBodySecrets += fRes.count;
        }
      }
    }
  }

  const totalRedactions =
    redactedCookies + redactedAuthHeaders + redactedUrlParams + redactedBodySecrets;

  return {
    sanitizedHar: har,
    summary: {
      totalEntries: har.log.entries.length,
      failingEntries,
      redactedCookies,
      redactedAuthHeaders,
      redactedUrlParams,
      redactedBodySecrets,
      totalRedactions,
      categories: {
        cookies: redactedCookies,
        authHeaders: redactedAuthHeaders,
        urlParams: redactedUrlParams,
        bodySecrets: redactedBodySecrets,
      },
    },
  };
}

function shellSingleQuote(value) {
  return `'${String(value ?? '').replace(/'/g, `'\\''`)}'`;
}

/**
 * Generates a copy-pasteable, shell-safe `curl` command from an already-sanitized HAR entry.
 */
export function buildSanitizedCurlCommand(entry) {
  const req = entry?.request || {};
  const rawMethod = String(req.method || 'GET').trim().toUpperCase();
  const method = /^[A-Z]{2,16}$/.test(rawMethod) ? rawMethod : 'GET';
  const safeUrl = sanitizeHarUrl(req.url || '').url;
  const needsGlobOff = /[\[\]]/.test(safeUrl);
  const flagPrefix = needsGlobOff ? 'curl -g' : 'curl';

  const lines = [`${flagPrefix} -X ${method} ${shellSingleQuote(safeUrl)}`];
  const skipHeaders = new Set([
    'content-length',
    'host',
    'connection',
    'accept-encoding',
    ':authority',
    ':method',
    ':path',
    ':scheme',
  ]);

  for (const h of req.headers || []) {
    if (!h?.name) continue;
    const lower = h.name.toLowerCase();
    if (skipHeaders.has(lower) || lower.startsWith('sec-ch-') || lower.startsWith('sec-fetch-')) {
      continue;
    }
    lines.push(`  -H ${shellSingleQuote(`${h.name}: ${h.value ?? ''}`)}`);
  }

  if (typeof req.postData?.text === 'string' && req.postData.text.length > 0) {
    lines.push(`  --data-raw ${shellSingleQuote(req.postData.text)}`);
  }

  return lines.join(' \\\n');
}

/**
 * Exports failing 4xx/5xx requests from a sanitized HAR object as Markdown with reproduction `curl` blocks.
 */
export function exportFailingCurlMarkdown(sanitizedHar, summary = null) {
  const entries = Array.isArray(sanitizedHar?.log?.entries) ? sanitizedHar.log.entries : [];
  const failing = entries
    .map((entry, idx) => ({ entry, idx: idx + 1 }))
    .filter(({ entry }) => {
      const st = Number(entry?.response?.status ?? 0);
      return st >= 400 && st <= 599;
    });

  const md = [
    '# Sanitized Failing Requests (4xx / 5xx)',
    '',
    `> Generated locally by \`har-scrub\` — ${failing.length} failing request(s) out of ${entries.length} total` +
      (summary ? ` (${summary.totalRedactions} secrets redacted).` : '.'),
    '',
  ];

  if (failing.length === 0) {
    md.push('_No failing 4xx/5xx requests found in this HAR capture._', '');
    return md.join('\n');
  }

  md.push(
    '| # | Status | Method | Sanitized URL | Time |',
    '| :--- | :--- | :--- | :--- | :--- |'
  );

  for (const { entry, idx } of failing) {
    const status = entry.response?.status ?? 0;
    const statusText = String(entry.response?.statusText || '').trim();
    const method = String(entry.request?.method || 'GET').toUpperCase();
    const url = sanitizeHarUrl(entry.request?.url || '').url.replace(/\|/g, '%7C');
    const ms = Math.round(Number(entry.time || 0));
    md.push(
      `| #${idx} | **${status}${statusText ? ` ${statusText}` : ''}** | \`${method}\` | \`${url}\` | ${ms} ms |`
    );
  }
  md.push('');

  for (const { entry, idx } of failing) {
    const status = entry.response?.status ?? 0;
    const statusText = String(entry.response?.statusText || '').trim();
    const method = String(entry.request?.method || 'GET').toUpperCase();
    const url = sanitizeHarUrl(entry.request?.url || '').url;

    md.push(
      `## Request #${idx}: \`${method}\` ${status}${statusText ? ` ${statusText}` : ''}`,
      '',
      `- **Endpoint**: \`${url}\``,
      '',
      '```bash',
      buildSanitizedCurlCommand(entry),
      '```',
      ''
    );

    const resText = entry.response?.content?.text;
    if (typeof resText === 'string' && resText.trim().length > 0 && String(entry.response?.content?.encoding || '').toLowerCase() !== 'base64') {
      const snippet = resText.trim().slice(0, 1200);
      md.push(
        '<details>',
        '<summary>Sanitized Error Response Preview</summary>',
        '',
        '```json',
        snippet.replace(/```/g, "'''"),
        '```',
        '</details>',
        ''
      );
    }
  }

  return md.join('\n');
}

/**
 * Formats a human-readable redaction summary table.
 */
export function formatSummaryReport(summary, sourceLabel = 'HAR') {
  return [
    `har-scrub summary (${sourceLabel})`,
    `  Entries scanned          : ${summary.totalEntries} (${summary.failingEntries} failing 4xx/5xx)`,
    `  Cookies & Set-Cookie     : ${summary.redactedCookies}`,
    `  Auth & API-Key headers   : ${summary.redactedAuthHeaders}`,
    `  URL query & hash params  : ${summary.redactedUrlParams}`,
    `  Body keys & inline JWTs  : ${summary.redactedBodySecrets}`,
    `  Total secrets redacted   : ${summary.totalRedactions}`,
  ].join('\n');
}

/**
 * Runs an offline deterministic self-test verifying every redaction vector and 4xx/5xx cURL export.
 */
export function runSelfTest() {
  const jwtHeader = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const jwtPayload = Buffer.from(JSON.stringify({ sub: 'selftest_uid_42', scope: 'admin' })).toString('base64url');
  const syntheticJwt = `${jwtHeader}.${jwtPayload}.selftest_hmac_sig_placeholder_998877`;

  const secrets = {
    cookieSid: 'live_sess_cookie_val_a1b2c3',
    cookieCsrf: 'csrf_cookie_val_d4e5f6',
    setCookieRefresh: 'set_cookie_rt_val_g7h8i9',
    bearerTok: 'live_bearer_tok_j0k1l2m3n4o5',
    basicCreds: Buffer.from('alice:selftest_basic_pw_99').toString('base64'),
    apiKeyHdr: 'x_api_key_val_p6q7r8s9',
    csrfHdr: 'x_csrf_hdr_val_t0u1v2',
    queryAccess: 'url_q_access_tok_w3x4y5',
    querySig: 'url_q_sig_val_z6a7b8',
    hashIdTok: 'url_hash_id_tok_c9d0e1',
    hashCode: 'url_hash_oauth_code_f2g3h4',
    bodyPw: 'json_body_pw_val_i5j6k7',
    bodyClientSecret: 'json_client_secret_l8m9n0',
    bodyApiKey: 'json_camel_apikey_o1p2q3',
    bodyPrivKey: 'json_camel_privkey_r4s5t6',
    jwt: syntheticJwt,
  };

  const dirtyHar = {
    log: {
      version: '1.2',
      creator: { name: 'Chrome WebInspector', version: '131.0' },
      entries: [
        {
          startedDateTime: '2026-01-15T10:00:00.000Z',
          time: 142,
          request: {
            method: 'POST',
            url: `https://api.example.com/v1/oauth/exchange?access_token=${secrets.queryAccess}&sig=${secrets.querySig}&page=1#id_token=${secrets.hashIdTok}&code=${secrets.hashCode}&token_type=Bearer`,
            headers: [
              { name: 'Authorization', value: `Bearer ${secrets.bearerTok}` },
              { name: 'Proxy-Authorization', value: `Basic ${secrets.basicCreds}` },
              { name: 'X-API-Key', value: secrets.apiKeyHdr },
              { name: 'X-CSRF-Token', value: secrets.csrfHdr },
              { name: 'Cookie', value: `sid=${secrets.cookieSid}; csrf=${secrets.cookieCsrf}` },
              { name: 'Content-Type', value: 'application/json' },
            ],
            cookies: [{ name: 'sid', value: secrets.cookieSid }],
            queryString: [
              { name: 'access_token', value: secrets.queryAccess },
              { name: 'sig', value: secrets.querySig },
              { name: 'page', value: '1' },
            ],
            postData: {
              mimeType: 'application/json',
              text: JSON.stringify({
                username: 'engineer',
                password: secrets.bodyPw,
                client_secret: secrets.bodyClientSecret,
                nested: {
                  apiKey: secrets.bodyApiKey,
                  privateKey: secrets.bodyPrivKey,
                },
              }),
            },
          },
          response: {
            status: 502,
            statusText: 'Bad Gateway',
            headers: [
              {
                name: 'Set-Cookie',
                value: `rt=${secrets.setCookieRefresh}; Path=/; HttpOnly; Secure; SameSite=Strict`,
              },
              { name: 'Content-Type', value: 'application/json' },
            ],
            cookies: [{ name: 'rt', value: secrets.setCookieRefresh }],
            content: {
              mimeType: 'application/json',
              text: JSON.stringify({
                code: 502,
                error: `Upstream auth failed for token ${secrets.jwt}`,
                refresh_token: 'resp_rt_val_u7v8w9',
              }),
            },
          },
        },
      ],
    },
  };

  const { sanitizedHar, summary } = scrubHar(dirtyHar);
  const serialized = JSON.stringify(sanitizedHar);
  const curlMd = exportFailingCurlMarkdown(sanitizedHar, summary);

  for (const [label, rawSecret] of Object.entries(secrets)) {
    if (serialized.includes(rawSecret)) {
      throw new Error(`Self-test FAILED: raw secret "${label}" leaked in sanitized HAR.`);
    }
    if (curlMd.includes(rawSecret)) {
      throw new Error(`Self-test FAILED: raw secret "${label}" leaked in cURL Markdown.`);
    }
  }

  if (
    summary.redactedCookies < 4 ||
    summary.redactedAuthHeaders < 4 ||
    summary.redactedUrlParams < 4 ||
    summary.redactedBodySecrets < 6
  ) {
    throw new Error(`Self-test FAILED: unexpected summary counts ${JSON.stringify(summary)}`);
  }

  if (!curlMd.includes('curl -g -X POST') || !curlMd.includes('502 Bad Gateway')) {
    throw new Error('Self-test FAILED: failing 502 cURL Markdown block missing expected command.');
  }

  return { ok: true, summary };
}
