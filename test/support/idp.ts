// A fake SSOJet: discovery, JWKS and token endpoint behind a mock `fetch`,
// with a real RSA key so signatures are genuine. Nothing touches the network.
import { createSign, generateKeyPairSync, type KeyObject } from 'node:crypto'

export const DOMAIN = 'acme.auth.ssojet.example'
export const ISSUER = `https://${DOMAIN}/`
export const CLIENT_ID = 'native-client-123'
export const REDIRECT_URI = 'com.example.app://callback'

export interface TokenRequest {
  url: string
  form: Record<string, string>
}

export type TokenHandler = (form: Record<string, string>) => { status: number; body: unknown }

function b64url(input: Buffer | string): string {
  return Buffer.from(input).toString('base64url')
}

const keyCache = new Map<number, { privateKey: KeyObject; jwk: Record<string, unknown> }>()

export function rsaKey(bits = 2048, kid = 'key-1') {
  let entry = keyCache.get(bits)
  if (!entry) {
    const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: bits })
    entry = { privateKey, jwk: publicKey.export({ format: 'jwk' }) as Record<string, unknown> }
    keyCache.set(bits, entry)
  }
  return { privateKey: entry.privateKey, jwk: { ...entry.jwk, kid, use: 'sig', alg: 'RS256' } }
}

export function signJwt(
  payload: Record<string, unknown>,
  privateKey: KeyObject,
  header: Record<string, unknown> = { alg: 'RS256', typ: 'JWT', kid: 'key-1' },
): string {
  const input = `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(payload))}`
  const signature = createSign('RSA-SHA256').update(input).sign(privateKey)
  return `${input}.${b64url(signature)}`
}

export function nowSec(): number {
  return Math.floor(Date.now() / 1000)
}

export function parseForm(body: string): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of new URLSearchParams(body)) out[k] = v
  return out
}

/** The fake SSOJet. Tweak `discovery`, `jwks`, `onToken` per test. */
export class FakeIdp {
  key = rsaKey()
  discovery: Record<string, unknown> = {
    issuer: ISSUER,
    authorization_endpoint: `https://${DOMAIN}/authorize`,
    token_endpoint: `https://${DOMAIN}/oauth2/token`,
    userinfo_endpoint: `https://${DOMAIN}/userinfo`,
    jwks_uri: `https://${DOMAIN}/.well-known/jwks.json`,
    code_challenge_methods_supported: ['S256'],
  }
  jwks: { keys: Record<string, unknown>[] } = { keys: [this.key.jwk] }
  tokenRequests: TokenRequest[] = []
  requests: string[] = []
  /** The nonce from the last authorization URL the browser was sent to. */
  lastNonce: string | undefined
  idTokenClaims: Record<string, unknown> = {}
  refreshCounter = 0
  /** Refresh tokens that are still valid (rotation: each is single-use). */
  liveRefreshTokens = new Set<string>()
  onToken: TokenHandler = (form) => this.defaultToken(form)

  idToken(extra: Record<string, unknown> = {}, header?: Record<string, unknown>): string {
    const now = nowSec()
    return signJwt(
      {
        iss: ISSUER,
        sub: 'user-1',
        aud: CLIENT_ID,
        iat: now,
        exp: now + 300,
        email: 'jane@example.com',
        name: 'Jane Doe',
        nonce: this.lastNonce,
        ...this.idTokenClaims,
        ...extra,
      },
      this.key.privateKey,
      header,
    )
  }

  issueRefreshToken(): string {
    const rt = `rt-${++this.refreshCounter}`
    this.liveRefreshTokens.add(rt)
    return rt
  }

  defaultToken(form: Record<string, string>): { status: number; body: unknown } {
    if (form.grant_type === 'authorization_code') {
      return {
        status: 200,
        body: {
          access_token: `at-${this.refreshCounter + 1}`,
          token_type: 'Bearer',
          expires_in: 3600,
          refresh_token: this.issueRefreshToken(),
          id_token: this.idToken(),
        },
      }
    }
    if (form.grant_type === 'refresh_token') {
      if (!this.liveRefreshTokens.delete(form.refresh_token as string)) {
        return { status: 400, body: { error: 'invalid_grant' } }
      }
      return {
        status: 200,
        body: {
          access_token: `at-${this.refreshCounter + 1}`,
          token_type: 'Bearer',
          expires_in: 3600,
          refresh_token: this.issueRefreshToken(),
        },
      }
    }
    return { status: 400, body: { error: 'unsupported_grant_type' } }
  }

  fetch = jest.fn(async (url: string, init?: RequestInit): Promise<Response> => {
    this.requests.push(url)
    const json = (status: number, body: unknown) =>
      new Response(JSON.stringify(body), {
        status,
        headers: { 'Content-Type': 'application/json' },
      })
    if (url === `${ISSUER}.well-known/openid-configuration`) return json(200, this.discovery)
    if (url === this.discovery.jwks_uri) return json(200, this.jwks)
    if (url === this.discovery.token_endpoint && init?.method === 'POST') {
      const form = parseForm(String(init.body))
      this.tokenRequests.push({ url, form })
      const { status, body } = this.onToken(form)
      return json(status, body)
    }
    return json(404, { error: 'not_found' })
  })

  /**
   * A browser that "signs in": reads state and nonce from the authorization
   * URL and returns to the redirect URI with a code.
   */
  browserSignsIn(overrides: Record<string, string> = {}) {
    return async (authUrl: string, redirect?: string | null) => {
      const params = new URL(authUrl).searchParams
      this.lastNonce = params.get('nonce') ?? undefined
      const back = new URLSearchParams({
        code: 'auth-code-1',
        state: params.get('state') ?? '',
        ...overrides,
      })
      return { type: 'success' as const, url: `${redirect}?${back}` }
    }
  }
}
