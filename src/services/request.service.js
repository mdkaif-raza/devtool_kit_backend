const { HttpError, validateAndResolveUrl } = require('../utils/validateUrl');

const ALLOWED_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']);
const METHODS_WITH_BODY = new Set(['POST', 'PUT', 'PATCH']);
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

const MAX_REDIRECTS = 5;
const REQUEST_TIMEOUT_MS = Number(process.env.REQUEST_TIMEOUT_MS) || 15000;
const MAX_RESPONSE_BYTES = Number(process.env.MAX_RESPONSE_BYTES) || 2 * 1024 * 1024; // 2 MB

// Valid HTTP header name token (RFC 7230)
const VALID_HEADER_NAME_REGEX = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

// Hop-by-hop and security-sensitive transport headers that must not be overridden
const BLOCKED_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'host',
  'content-length',
  'expect',
  'forwarded',
  'via',
  'x-real-ip',
  'x-forwarded-for',
  'x-forwarded-host',
  'x-forwarded-proto',
]);

const BLOCKED_HEADER_PREFIXES = ['proxy-', 'sec-'];

// Response headers to omit when returning headers to the frontend
const EXCLUDED_RESPONSE_HEADERS = new Set([
  'set-cookie',
  'connection',
  'keep-alive',
  'transfer-encoding',
  'upgrade',
  'content-encoding',
  'content-length',
]);

/**
 * Validates and sanitizes custom request headers.
 * @param {unknown} rawHeaders
 * @returns {Record<string, string>}
 */
function sanitizeHeaders(rawHeaders) {
  if (rawHeaders === undefined || rawHeaders === null) {
    return {};
  }

  if (typeof rawHeaders !== 'object' || Array.isArray(rawHeaders)) {
    throw new HttpError(400, 'Headers must be a JSON object.');
  }

  const cleanHeaders = {};

  for (const [rawName, rawValue] of Object.entries(rawHeaders)) {
    const name = String(rawName).trim();
    if (!name || name.length > 128 || !VALID_HEADER_NAME_REGEX.test(name)) {
      throw new HttpError(400, `Invalid header name: "${rawName}".`);
    }

    const lowerName = name.toLowerCase();
    if (
      BLOCKED_HEADERS.has(lowerName) ||
      BLOCKED_HEADER_PREFIXES.some((prefix) => lowerName.startsWith(prefix))
    ) {
      // Strip hop-by-hop and transport-level headers safely
      continue;
    }

    if (rawValue === undefined || rawValue === null) {
      continue;
    }

    if (typeof rawValue === 'object') {
      throw new HttpError(400, `Header "${name}" value must be a string, number, or boolean.`);
    }

    const value = String(rawValue);
    if (value.length > 4096 || /[\r\n\0]/.test(value)) {
      throw new HttpError(400, `Invalid value for header "${name}".`);
    }

    cleanHeaders[name] = value;
  }

  return cleanHeaders;
}

/**
 * Checks whether a header object already defines Content-Type (case-insensitive).
 * @param {Record<string, string>} headers
 * @returns {boolean}
 */
function hasContentTypeHeader(headers) {
  return Object.keys(headers).some((key) => key.toLowerCase() === 'content-type');
}

/**
 * Deletes any Content-Type header (case-insensitive) from a header object.
 * @param {Record<string, string>} headers
 */
function deleteContentTypeHeader(headers) {
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === 'content-type') {
      delete headers[key];
    }
  }
}

/**
 * Checks whether a non-empty string is valid JSON.
 * @param {string} value
 * @returns {boolean}
 */
function isValidJsonString(value) {
  if (value.trim() === '') {
    return false;
  }
  try {
    JSON.parse(value);
    return true;
  } catch {
    return false;
  }
}

/**
 * Reads a Fetch Response body safely with a strict byte limit.
 * @param {Response} response
 * @param {number} maxBytes
 * @returns {Promise<string>}
 */
async function readResponseTextSafely(response, maxBytes) {
  const contentLengthHeader = response.headers.get('content-length');
  if (contentLengthHeader) {
    const declaredLength = Number(contentLengthHeader);
    if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
      if (response.body) {
        await response.body.cancel();
      }
      throw new HttpError(
        413,
        `External API response exceeds maximum allowed size of ${maxBytes} bytes.`
      );
    }
  }

  if (!response.body) {
    return '';
  }

  const reader = response.body.getReader();
  const chunks = [];
  let totalBytes = 0;

  while (true) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }

    totalBytes += value.byteLength;
    if (totalBytes > maxBytes) {
      await reader.cancel();
      throw new HttpError(
        413,
        `External API response exceeded maximum allowed size of ${maxBytes} bytes.`
      );
    }

    chunks.push(value);
  }

  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }

  return new TextDecoder('utf-8').decode(combined);
}

/**
 * Extracts safe response headers into a plain object.
 * @param {Headers} headers
 * @returns {Record<string, string>}
 */
function extractSafeResponseHeaders(headers) {
  const result = {};
  for (const [key, value] of headers.entries()) {
    if (!EXCLUDED_RESPONSE_HEADERS.has(key.toLowerCase())) {
      result[key] = value;
    }
  }
  return result;
}

/**
 * Parses response text as JSON when Content-Type indicates JSON or when the body
 * parses cleanly as JSON; otherwise returns plain text (or null for empty bodies).
 * @param {string} rawText
 * @param {string | null} contentType
 * @returns {unknown}
 */
function parseResponseData(rawText, contentType) {
  if (rawText === '') {
    return null;
  }

  const lowerType = (contentType || '').toLowerCase();
  const isJsonContentType =
    lowerType.includes('application/json') || lowerType.includes('+json');

  if (isJsonContentType || rawText.trimStart().startsWith('{') || rawText.trimStart().startsWith('[')) {
    try {
      return JSON.parse(rawText);
    } catch {
      return rawText;
    }
  }

  return rawText;
}

/**
 * Executes an external HTTP request with SSRF validation, manual redirect
 * re-validation, timeout protection, and response size limits.
 *
 * @param {{ url: string, method?: string, headers?: Record<string, unknown>, params?: Record<string, unknown>, body?: unknown }} payload
 */
async function executeExternalRequest(payload) {
  const method = String(payload.method || 'GET').trim().toUpperCase();
  if (!ALLOWED_METHODS.has(method)) {
    throw new HttpError(
      400,
      `Unsupported HTTP method "${method}". Allowed methods: GET, POST, PUT, PATCH, DELETE.`
    );
  }

  const sanitizedHeaders = sanitizeHeaders(payload.headers);
  let currentUrl = await validateAndResolveUrl(payload.url, payload.params);

  // Prepare request body only for POST, PUT, and PATCH
  let requestBody;
  if (METHODS_WITH_BODY.has(method) && payload.body !== undefined && payload.body !== null) {
    if (typeof payload.body === 'string') {
      requestBody = payload.body;
      if (!hasContentTypeHeader(sanitizedHeaders)) {
        sanitizedHeaders['Content-Type'] = isValidJsonString(payload.body)
          ? 'application/json'
          : 'text/plain';
      }
    } else {
      requestBody = JSON.stringify(payload.body);
      if (!hasContentTypeHeader(sanitizedHeaders)) {
        sanitizedHeaders['Content-Type'] = 'application/json';
      }
    }
  }

  const signal = AbortSignal.timeout(REQUEST_TIMEOUT_MS);
  const startTime = performance.now();

  try {
    let currentMethod = method;
    let currentBody = requestBody;
    let response;

    for (let redirectCount = 0; redirectCount <= MAX_REDIRECTS; redirectCount += 1) {
      const fetchOptions = {
        method: currentMethod,
        headers: sanitizedHeaders,
        redirect: 'manual',
        signal,
      };

      if (METHODS_WITH_BODY.has(currentMethod) && currentBody !== undefined) {
        fetchOptions.body = currentBody;
      }

      response = await fetch(currentUrl.toString(), fetchOptions);

      // Re-validate every redirect destination before following
      if (REDIRECT_STATUSES.has(response.status)) {
        const location = response.headers.get('location');
        if (!location) {
          break;
        }

        if (response.body) {
          await response.body.cancel();
        }

        if (redirectCount === MAX_REDIRECTS) {
          throw new HttpError(502, `Exceeded maximum redirect limit (${MAX_REDIRECTS}).`);
        }

        let nextUrlString;
        try {
          nextUrlString = new URL(location, currentUrl.toString()).toString();
        } catch {
          throw new HttpError(502, 'External API returned an invalid redirect URL.');
        }

        currentUrl = await validateAndResolveUrl(nextUrlString);

        // Follow standard HTTP redirect semantics for 301/302/303
        if (
          response.status === 303 ||
          ((response.status === 301 || response.status === 302) && currentMethod === 'POST')
        ) {
          currentMethod = 'GET';
          currentBody = undefined;
          deleteContentTypeHeader(sanitizedHeaders);
        }

        continue;
      }

      break;
    }

    const rawText = await readResponseTextSafely(response, MAX_RESPONSE_BYTES);
    const responseTime = Math.round(performance.now() - startTime);
    const responseHeaders = extractSafeResponseHeaders(response.headers);
    const data = parseResponseData(rawText, response.headers.get('content-type'));

    return {
      status: response.status,
      statusText: response.statusText,
      responseTime,
      headers: responseHeaders,
      data,
    };
  } catch (err) {
    if (err instanceof HttpError) {
      throw err;
    }

    if (err.name === 'TimeoutError' || err.name === 'AbortError') {
      throw new HttpError(
        504,
        `External API request timed out after ${REQUEST_TIMEOUT_MS / 1000} seconds.`
      );
    }

    throw new HttpError(502, 'Failed to reach the external API.');
  }
}

module.exports = {
  executeExternalRequest,
};
