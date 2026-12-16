import { SSOJetError } from './errors.js'
import type { FetchLike } from './http.js'
import { type ParsedUrl, parseUrl } from './url.js'

export interface SSOJetOptions {
  /** Your SSOJet domain, e.g. `acme.auth.ssojet.com`. A leading `https://` is tolerated. */
  domain: string
  /** The client ID of a **Native** application in the SSOJet dashboard. There is no client secret. */
  clientId: string
  /**
   * Where SSOJet sends the user back, exactly as registered as a callback URL
   * in SSOJet, e.g. `com.example.myapp://callback` or `myapp://callback`.
   * Compared exactly with the URL the browser returns to.
   */
  redirectUri: string
  /** Space-separated scopes. Must include `openid`. Default `openid profile email offline_access`. */
  scope?: string
  /**
   * The exact `iss` your tokens carry. Leave unset unless the project uses the
   * `/v1/` endpoints (`https://<domain>/v1/`) or a custom token issuer.
   */
  issuer?: string
  /** Extra parameters for every authorization request (e.g. `{ ui_locales: 'de' }`). */
  authorizationParams?: Record<string, string>
  /** Where SSOJet returns after a federated sign-out, when it supports one. Defaults to `redirectUri`. */
  postLogoutRedirectUri?: string
  /** Allowed clock skew when checking token times, in seconds. Default 60. */
  clockToleranceSec?: number
  /** Refresh the access token this many seconds before it expires. Default 60. */
  refreshLeewaySec?: number
  /** Timeout for each request to SSOJet, in milliseconds. Default 15000. */
  timeoutMs?: number
  /**
   * iOS keychain accessibility, an `expo-secure-store` constant. Default
   * `AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY`: readable for background refresh,
   * never synced to iCloud or restored to another device.
   */
  keychainAccessible?: number
  /** iOS keychain service name. Default: expo-secure-store's. */
  keychainService?: string
  /** The `fetch` to use. Defaults to the global `fetch`. */
  fetch?: FetchLike
}

export interface ResolvedConfig {
  domain: string
  clientId: string
  redirectUri: string
  redirect: ParsedUrl
  postLogoutRedirectUri: string
  scope: string
  /** The `iss` ID tokens must carry. */
  issuer: string
  /** The issuer the discovery document must declare. */
  discoveryIssuer: string
  discoveryUrl: string
  authorizationParams: Record<string, string>
  clockToleranceSec: number
  refreshLeewaySec: number
  timeoutMs: number
  keychainAccessible: number | undefined
  keychainService: string | undefined
  fetch: FetchLike | undefined
}

export const DEFAULT_SCOPE = 'openid profile email offline_access'

/** Parameters the SDK sets itself. Overriding them would defeat PKCE, state or nonce. */
export const RESERVED_PARAMS = new Set([
  'client_id',
  'redirect_uri',
  'response_type',
  'response_mode',
  'scope',
  'state',
  'nonce',
  'code_challenge',
  'code_challenge_method',
  'client_secret',
])

// Schemes that are never a valid native redirect target.
const FORBIDDEN_SCHEMES = new Set([
  'http',
  'javascript',
  'data',
  'file',
  'vbscript',
  'about',
  'blob',
])

function fail(message: string): never {
  throw new SSOJetError('invalid_config', message)
}

function requireString(value: unknown, field: string): string {
  if (typeof value !== 'string' || value.trim() === '') fail(`Missing required option: ${field}`)
  return value.trim()
}

/** Checks a native redirect URI: a private-use scheme or an https app link. */
export function validateRedirectUri(value: string, field: string): ParsedUrl {
  const p = parseUrl(value)
  if (!p) fail(`${field} is not a valid absolute URI`)
  if (FORBIDDEN_SCHEMES.has(p.scheme)) fail(`${field} may not use the ${p.scheme}: scheme`)
  if (p.scheme === 'https' && p.host === '') fail(`${field} must have a host`)
  if (p.query !== null || p.fragment !== null) fail(`${field} may not contain a query or fragment`)
  if (!p.hasAuthority && p.path === '') fail(`${field} has no host or path`)
  return p
}

function nonNegative(value: number | undefined, fallback: number, field: string): number {
  if (value === undefined) return fallback
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) {
    fail(`${field} must be a non-negative number`)
  }
  return value
}

export function resolveConfig(input: SSOJetOptions): ResolvedConfig {
  if (typeof input !== 'object' || input === null) fail('Options are required')
  const domain = requireString(input.domain, 'domain')
    .replace(/^https:\/\//i, '')
    .replace(/\/+$/, '')
    .toLowerCase()
  if (domain === '' || !/^[a-z0-9.-]+(:[0-9]{1,5})?$/.test(domain)) {
    fail('domain must be a host name such as acme.auth.ssojet.com (https only)')
  }
  const clientId = requireString(input.clientId, 'clientId')
  const redirectUri = requireString(input.redirectUri, 'redirectUri')
  const redirect = validateRedirectUri(redirectUri, 'redirectUri')
  const postLogoutRedirectUri =
    input.postLogoutRedirectUri === undefined
      ? redirectUri
      : requireString(input.postLogoutRedirectUri, 'postLogoutRedirectUri')
  validateRedirectUri(postLogoutRedirectUri, 'postLogoutRedirectUri')

  const scope = (input.scope ?? DEFAULT_SCOPE).trim().split(/\s+/).join(' ')
  if (!scope.split(' ').includes('openid')) fail('scope must include "openid"')

  const authorizationParams = { ...(input.authorizationParams ?? {}) }
  for (const [k, v] of Object.entries(authorizationParams)) {
    if (RESERVED_PARAMS.has(k)) fail(`authorizationParams may not set "${k}"`)
    if (typeof v !== 'string') fail(`authorizationParams.${k} must be a string`)
  }

  const { issuer, discoveryIssuer } = resolveIssuer(domain, input.issuer)

  return {
    domain,
    clientId,
    redirectUri,
    redirect,
    postLogoutRedirectUri,
    scope,
    issuer,
    discoveryIssuer,
    discoveryUrl: `${discoveryIssuer}.well-known/openid-configuration`,
    authorizationParams,
    clockToleranceSec: nonNegative(input.clockToleranceSec, 60, 'clockToleranceSec'),
    refreshLeewaySec: nonNegative(input.refreshLeewaySec, 60, 'refreshLeewaySec'),
    timeoutMs: nonNegative(input.timeoutMs, 15_000, 'timeoutMs'),
    keychainAccessible: input.keychainAccessible,
    keychainService: input.keychainService,
    fetch: input.fetch,
  }
}

/**
 * Same rules as `@ssojet/server-js`. Default: issuer and discovery are both
 * `https://<domain>/`. An issuer on the domain with a path (`/v1/`) has its
 * discovery under that path. Any other value is a custom token issuer:
 * discovery stays on the domain and only `iss` is checked against it.
 */
function resolveIssuer(
  domain: string,
  configured: string | undefined,
): { issuer: string; discoveryIssuer: string } {
  const root = `https://${domain}/`
  if (configured === undefined) return { issuer: root, discoveryIssuer: root }
  const value = configured.trim()
  if (value === '') fail('issuer must not be empty when set')
  const p = parseUrl(value)
  if (p?.hasAuthority && `${p.host}${p.port ? `:${p.port}` : ''}` === domain) {
    if (p.scheme !== 'https') fail('issuer on the SSOJet domain must use https')
    if (p.query !== null || p.fragment !== null) fail('issuer must not contain a query or fragment')
    const withSlash = `https://${domain}${p.path.replace(/\/*$/, '/')}`
    return { issuer: withSlash, discoveryIssuer: withSlash }
  }
  return { issuer: value, discoveryIssuer: root }
}
