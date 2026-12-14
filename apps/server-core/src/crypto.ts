const encoder = new TextEncoder();

function toHex(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', encoder.encode(input));
  return toHex(digest);
}

export async function hmacSha256Hex(secret: string, data: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, encoder.encode(data));
  return toHex(sig);
}

export async function emailHmacHex(familySalt: string, email: string): Promise<string> {
  return hmacSha256Hex(familySalt, email.trim().toLowerCase());
}

export function randomTokenHex(byteLen = 24): string {
  const bytes = new Uint8Array(byteLen);
  crypto.getRandomValues(bytes);
  return toHex(bytes);
}

export function timingSafeEqualStr(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function base64UrlDecode(input: string): ArrayBuffer {
  const padded = input.replace(/-/g, '+').replace(/_/g, '/');
  const binary = atob(padded.padEnd(Math.ceil(padded.length / 4) * 4, '='));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes.buffer;
}

interface AccessCertKey {
  kid: string;
  alg: string;
  n: string;
  e: string;
  kty?: string;
  use?: string;
}

const JWKS_CACHE_TTL_MS = 300_000;
const JWKS_FORCE_REFRESH_COOLDOWN_MS = 60_000;
const JWKS_MAX_BODY_BYTES = 64 * 1024;
const JWKS_MAX_KEYS = 32;

type JwksCache = { fetchedAt: number; forceRefreshedAt: number; keys: AccessCertKey[] };
let jwksCache: JwksCache | null = null;
/** In-flight JWKS fetches keyed by team domain, so concurrent unknown-kid requests share one. */
const jwksInflight = new Map<string, Promise<AccessCertKey[] | null>>();

async function fetchAccessKeys(teamDomain: string): Promise<AccessCertKey[]> {
  const url = `https://${teamDomain}/cdn-cgi/access/certs`;
  const resp = await fetch(url, { signal: AbortSignal.timeout(5000) });
  if (!resp.ok) throw new Error(`CF Access certs HTTP ${resp.status}`);
  // Bound the response body while streaming, before JSON.parse, so a misbehaving JWKS
  // endpoint cannot make us buffer an unbounded body.
  const reader = resp.body?.getReader();
  if (!reader) throw new Error('CF Access certs response had no body');
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > JWKS_MAX_BODY_BYTES) {
      await reader.cancel();
      throw new Error('CF Access certs response too large');
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  const body = JSON.parse(new TextDecoder().decode(bytes)) as { keys?: AccessCertKey[] };
  if (!Array.isArray(body.keys) || body.keys.length > JWKS_MAX_KEYS) {
    throw new Error('CF Access certs contained too many keys');
  }
  const keys = body.keys.filter(
    (k) => k.kty === 'RSA' && k.alg === 'RS256' && k.kid && k.n && k.e,
  );
  if (keys.length === 0) throw new Error('CF Access certs contained no RS256 keys');
  return keys;
}

/**
 * Returns cached keys, de-duplicates concurrent refreshes, and KEEPS the previous keys when a
 * refresh fails (an unknown kid is still rejected, but a transient JWKS outage no longer wipes
 * the cache for every other user). `force` is rate-limited to at most one per 60s.
 */
async function loadAccessKeys(teamDomain: string, force = false): Promise<AccessCertKey[]> {
  const now = Date.now();
  const cached = jwksCache;
  if (cached && now - cached.fetchedAt < JWKS_CACHE_TTL_MS) {
    if (!force || now - cached.forceRefreshedAt < JWKS_FORCE_REFRESH_COOLDOWN_MS) {
      return cached.keys;
    }
  }

  const inflight = jwksInflight.get(teamDomain);
  const promise: Promise<AccessCertKey[] | null> = inflight ?? (async () => {
    try {
      const keys = await fetchAccessKeys(teamDomain);
      jwksCache = {
        fetchedAt: Date.now(),
        forceRefreshedAt: force ? Date.now() : (jwksCache?.forceRefreshedAt ?? 0),
        keys,
      };
      return keys;
    } catch {
      // Keep old keys on failure so valid JWTs continue to verify.
      return jwksCache?.keys ?? null;
    } finally {
      jwksInflight.delete(teamDomain);
    }
  })();
  if (!inflight) jwksInflight.set(teamDomain, promise);

  const keys = await promise;
  if (!keys) throw new Error('CF Access certs unavailable');
  return keys;
}

async function importRsaKey(jwk: AccessCertKey): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    'jwk',
    { kty: 'RSA', alg: 'RS256', n: jwk.n, e: jwk.e, use: 'sig', key_ops: ['verify'] },
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['verify'],
  );
}

/**
 * Cryptographically verifies a Cloudflare Access JWT (RS256) against the team's JWKS and
 * checks issuer, AUD tag, expiry and email. Without this, a caller-supplied
 * `Cf-Access-Authenticated-User-Email` header would be an auth bypass.
 */
export async function verifyCfAccessJwt(
  token: string,
  teamDomain: string,
  audience: string,
): Promise<string | null> {
  // Header missing/empty: skip the whole JWT path (and any outbound JWKS fetch) entirely.
  if (!token || !teamDomain || !audience) return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [headerB64, payloadB64, sigB64] = parts;
  try {
    const header = JSON.parse(new TextDecoder().decode(base64UrlDecode(headerB64))) as {
      alg?: string;
      kid?: string;
    };
    if (header.alg !== 'RS256' || !header.kid) return null;
    const payload = JSON.parse(new TextDecoder().decode(base64UrlDecode(payloadB64))) as {
      iss?: string;
      aud?: string[];
      email?: string;
      exp?: number;
      nbf?: number;
    };
    const now = Math.floor(Date.now() / 1000);
    if (payload.iss !== `https://${teamDomain}`) return null;
    if (!Array.isArray(payload.aud) || !payload.aud.includes(audience)) return null;
    if (typeof payload.exp !== 'number' || payload.exp <= now) return null;
    if (typeof payload.nbf === 'number' && payload.nbf > now + 60) return null;
    if (typeof payload.email !== 'string' || !payload.email.includes('@')) return null;

    let keys = await loadAccessKeys(teamDomain);
    let key = keys.find((k) => k.kid === header.kid);
    if (!key) {
      // Key rotation: one coalesced, 60s-cooldown refresh instead of trusting stale caches
      // on every request with an unknown kid.
      keys = await loadAccessKeys(teamDomain, true);
      key = keys.find((k) => k.kid === header.kid);
    }
    if (!key) return null;
    const cryptoKey = await importRsaKey(key);
    const signature = base64UrlDecode(sigB64);
    const signed = encoder.encode(`${headerB64}.${payloadB64}`);
    const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', cryptoKey, signature, signed);
    return ok ? payload.email : null;
  } catch {
    return null;
  }
}
