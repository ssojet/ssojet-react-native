import { SSOJetError } from './errors.js'
import { getJson, type HttpContext, isObject } from './http.js'
import { isHttpsUrl } from './url.js'

export interface Discovery {
  issuer: string
  authorization_endpoint: string
  token_endpoint: string
  jwks_uri: string
  userinfo_endpoint?: string
  end_session_endpoint?: string
  revocation_endpoint?: string
  code_challenge_methods_supported?: string[]
}

const REQUIRED = ['issuer', 'authorization_endpoint', 'token_endpoint', 'jwks_uri'] as const
const OPTIONAL = ['userinfo_endpoint', 'end_session_endpoint', 'revocation_endpoint'] as const

/** Reads and checks `/.well-known/openid-configuration`. */
export async function fetchDiscovery(
  ctx: HttpContext,
  url: string,
  expectedIssuer: string,
): Promise<Discovery> {
  const { status, body } = await getJson(ctx, url)
  if (status !== 200 || !isObject(body)) {
    throw new SSOJetError('discovery_failed', `OpenID configuration answered ${status}`, { status })
  }
  for (const field of REQUIRED) {
    if (typeof body[field] !== 'string' || body[field] === '') {
      throw new SSOJetError('discovery_failed', `OpenID configuration lacks ${field}`)
    }
  }
  // OIDC Discovery §4.3: the issuer must be exactly the one we asked about.
  if (body.issuer !== expectedIssuer) {
    throw new SSOJetError(
      'discovery_failed',
      `OpenID configuration is for issuer "${String(body.issuer)}", expected "${expectedIssuer}"`,
    )
  }
  const meta: Discovery = {
    issuer: body.issuer as string,
    authorization_endpoint: body.authorization_endpoint as string,
    token_endpoint: body.token_endpoint as string,
    jwks_uri: body.jwks_uri as string,
  }
  for (const field of ['authorization_endpoint', 'token_endpoint', 'jwks_uri'] as const) {
    if (!isHttpsUrl(meta[field])) {
      throw new SSOJetError('discovery_failed', `${field} must be an https URL`)
    }
  }
  for (const field of OPTIONAL) {
    const v = body[field]
    // An optional endpoint that is not https is ignored, never used.
    if (typeof v === 'string' && isHttpsUrl(v)) meta[field] = v
  }
  const methods = body.code_challenge_methods_supported
  if (Array.isArray(methods)) {
    meta.code_challenge_methods_supported = methods.filter(
      (m): m is string => typeof m === 'string',
    )
    if (!meta.code_challenge_methods_supported.includes('S256')) {
      throw new SSOJetError('discovery_failed', 'The server does not support PKCE with S256')
    }
  }
  return meta
}
