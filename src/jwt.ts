import { base64UrlDecode, utf8Decode, utf8Encode } from './encoding.js'
import { SSOJetError } from './errors.js'
import { getJson, type HttpContext, isObject } from './http.js'
import { importRsaJwk, type RsaPublicKey, verifyRs256 } from './rsa.js'

/** Claims of a verified ID token. */
export type IdTokenClaims = Record<string, unknown> & {
  iss: string
  sub: string
  aud: string | string[]
  exp: number
  iat: number
}

const MAX_TOKEN_LENGTH = 16 * 1024
/** Minimum time between two JWKS downloads, so a token naming unknown `kid`s cannot make us hammer SSOJet. */
const JWKS_COOLDOWN_MS = 30_000

function invalid(message: string, cause?: unknown): SSOJetError {
  return new SSOJetError('invalid_id_token', message, cause === undefined ? undefined : { cause })
}

function decodeJsonSegment(segment: string, what: string): Record<string, unknown> {
  let value: unknown
  try {
    value = JSON.parse(utf8Decode(base64UrlDecode(segment)))
  } catch (cause) {
    throw invalid(`ID token ${what} is not valid base64url JSON`, cause)
  }
  if (!isObject(value)) throw invalid(`ID token ${what} is not a JSON object`)
  return value
}

/**
 * Splits a compact JWS and decodes header and payload. Does NOT verify
 * anything: only for reading back a token this app already verified.
 */
export function decodeJwt(token: string): {
  header: Record<string, unknown>
  payload: Record<string, unknown>
  signingInput: string
  signature: Uint8Array
} {
  if (typeof token !== 'string' || token.length > MAX_TOKEN_LENGTH) {
    throw invalid('ID token is missing or too large')
  }
  const parts = token.split('.')
  if (parts.length !== 3) throw invalid('ID token is not a compact JWS (it may be encrypted)')
  const [h, p, s] = parts as [string, string, string]
  if (h === '' || p === '' || s === '') throw invalid('ID token has an empty segment')
  let signature: Uint8Array
  try {
    signature = base64UrlDecode(s)
  } catch (cause) {
    throw invalid('ID token signature is not valid base64url', cause)
  }
  return {
    header: decodeJsonSegment(h, 'header'),
    payload: decodeJsonSegment(p, 'payload'),
    signingInput: `${h}.${p}`,
    signature,
  }
}

/** Fetches SSOJet's signing keys and caches them for the life of the client. */
export class JwksCache {
  private keys = new Map<string, RsaPublicKey>()
  private anonymous: RsaPublicKey[] = []
  private lastFetch = 0
  private inflight: Promise<void> | null = null

  constructor(
    private readonly ctx: HttpContext,
    private readonly uri: () => Promise<string>,
    private readonly now: () => number = Date.now,
  ) {}

  /** The key for `kid`, fetching the key set at most once per cooldown. */
  async getKey(kid: string | undefined): Promise<RsaPublicKey | undefined> {
    const found = this.lookup(kid)
    if (found) return found
    if (this.lastFetch !== 0 && this.now() - this.lastFetch < JWKS_COOLDOWN_MS) return undefined
    await this.refresh()
    return this.lookup(kid)
  }

  private lookup(kid: string | undefined): RsaPublicKey | undefined {
    if (kid !== undefined) return this.keys.get(kid)
    // A token without `kid` is accepted only when exactly one key could have signed it.
    const all = [...this.keys.values(), ...this.anonymous]
    return all.length === 1 ? all[0] : undefined
  }

  private refresh(): Promise<void> {
    this.inflight ??= this.download().finally(() => {
      this.inflight = null
    })
    return this.inflight
  }

  private async download(): Promise<void> {
    this.lastFetch = this.now()
    const { status, body } = await getJson(this.ctx, await this.uri())
    if (status !== 200 || !isObject(body) || !Array.isArray(body.keys)) {
      throw new SSOJetError('invalid_id_token', `SSOJet signing keys answered ${status}`, {
        status,
      })
    }
    const keys = new Map<string, RsaPublicKey>()
    const anonymous: RsaPublicKey[] = []
    for (const jwk of body.keys) {
      if (!isObject(jwk) || jwk.kty !== 'RSA') continue
      if (jwk.use !== undefined && jwk.use !== 'sig') continue
      if (jwk.alg !== undefined && jwk.alg !== 'RS256') continue
      if (Array.isArray(jwk.key_ops) && !jwk.key_ops.includes('verify')) continue
      let key: RsaPublicKey
      try {
        key = importRsaJwk(jwk)
      } catch {
        continue
      }
      if (typeof jwk.kid === 'string') keys.set(jwk.kid, key)
      else anonymous.push(key)
    }
    this.keys = keys
    this.anonymous = anonymous
  }
}

export interface IdTokenCheck {
  issuer: string
  clientId: string
  clockToleranceSec: number
  /** Required on a token from the code exchange; omitted on refresh. */
  nonce?: string
  /** On refresh, the `sub` of the signed-in user (OIDC Core §12.2). */
  expectedSub?: string
  nowSec: number
}

/**
 * Verifies an ID token as OIDC Core §3.1.3.7 requires: RS256 signature by a
 * key from SSOJet's JWKS, then `iss`, `aud`/`azp`, `exp`, `iat`, `nbf`,
 * `nonce` and `sub`. Claims are read only after the signature checks out.
 */
export async function verifyIdToken(
  token: string,
  jwks: JwksCache,
  check: IdTokenCheck,
): Promise<IdTokenClaims> {
  const { header, payload, signingInput, signature } = decodeJwt(token)

  // Only RS256, the one algorithm SSOJet signs with. This also refuses
  // `none` and every HMAC algorithm (which a public key would "verify").
  if (header.alg !== 'RS256')
    throw invalid(`ID token algorithm "${String(header.alg)}" is not accepted`)
  if (header.crit !== undefined) throw invalid('ID token has critical header parameters')
  if (header.kid !== undefined && typeof header.kid !== 'string')
    throw invalid('ID token kid is invalid')

  const key = await jwks.getKey(header.kid as string | undefined)
  if (!key) throw invalid('ID token is signed by an unknown key')
  if (!(await verifyRs256(key, utf8Encode(signingInput), signature))) {
    throw invalid('ID token signature is invalid')
  }

  const tol = check.clockToleranceSec
  const now = check.nowSec
  if (payload.iss !== check.issuer) throw invalid('ID token issuer does not match')

  const aud = payload.aud
  const audiences = typeof aud === 'string' ? [aud] : Array.isArray(aud) ? aud : null
  if (!audiences?.includes(check.clientId)) {
    throw invalid('ID token audience does not include this client')
  }
  if (payload.azp !== undefined && payload.azp !== check.clientId) {
    throw invalid('ID token authorized party is another client')
  }
  if (audiences.length > 1 && payload.azp === undefined) {
    throw invalid('ID token has several audiences and no authorized party')
  }

  if (typeof payload.exp !== 'number') throw invalid('ID token has no expiry')
  if (now > payload.exp + tol) throw invalid('ID token has expired')
  if (typeof payload.iat !== 'number') throw invalid('ID token has no issue time')
  if (payload.iat > now + tol) throw invalid('ID token was issued in the future')
  if (payload.nbf !== undefined && (typeof payload.nbf !== 'number' || payload.nbf > now + tol)) {
    throw invalid('ID token is not valid yet')
  }

  if (check.nonce !== undefined && payload.nonce !== check.nonce) {
    throw invalid('ID token nonce does not match the sign-in request')
  }
  if (typeof payload.sub !== 'string' || payload.sub === '')
    throw invalid('ID token has no subject')
  if (check.expectedSub !== undefined && payload.sub !== check.expectedSub) {
    throw invalid('Refreshed ID token is for a different user')
  }
  return payload as IdTokenClaims
}
