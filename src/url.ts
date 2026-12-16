// A strict URL parser for the few shapes this package handles.
//
// React Native's global `URL` is a regex shim (Libraries/Blob/URL.js): it
// accepts any string, has no host for custom schemes, and does not normalise.
// Security decisions (is this https, is this our redirect URI) cannot rest on
// it, so this file never uses the global `URL` or `URLSearchParams`.

export interface ParsedUrl {
  /** Lower-cased, without the colon. */
  scheme: string
  /** Lower-cased host (no userinfo, no port). Empty when the URL has no authority. */
  host: string
  /** Port digits, or empty. */
  port: string
  /** Whether the URL has a `//authority` part at all. */
  hasAuthority: boolean
  path: string
  /** Raw query, without `?`. Null when there is no `?`. */
  query: string | null
  /** Raw fragment, without `#`. Null when there is no `#`. */
  fragment: string | null
}

// RFC 3986 Appendix B, with the scheme made mandatory and RFC 3986 §3.1 syntax.
const URI = /^([a-zA-Z][a-zA-Z0-9+.-]*):(\/\/([^/?#]*))?([^?#]*)(\?([^#]*))?(#(.*))?$/
// Host: a registered name or IPv4 address (no IPv6 literals, no userinfo).
const HOST = /^[a-zA-Z0-9.-]*$/
const PORT = /^[0-9]{1,5}$/

/** Parses `url`, or returns null for anything not a clean absolute URI. */
export function parseUrl(url: string): ParsedUrl | null {
  // No whitespace, control characters, backslashes or non-ASCII: every one of
  // them is interpreted differently by different URL parsers.
  if (typeof url !== 'string' || url.length > 8192 || !/^[\x21-\x7e]+$/.test(url)) return null
  if (url.includes('\\')) return null
  const m = URI.exec(url)
  if (!m) return null
  const authority = m[3]
  let host = ''
  let port = ''
  if (authority !== undefined) {
    if (authority.includes('@')) return null
    const colon = authority.lastIndexOf(':')
    if (colon >= 0) {
      host = authority.slice(0, colon)
      port = authority.slice(colon + 1)
      if (!PORT.test(port)) return null
    } else {
      host = authority
    }
    if (!HOST.test(host)) return null
  }
  return {
    scheme: (m[1] as string).toLowerCase(),
    host: host.toLowerCase(),
    port,
    hasAuthority: authority !== undefined,
    path: m[4] ?? '',
    query: m[5] === undefined ? null : (m[6] ?? ''),
    fragment: m[7] === undefined ? null : (m[8] ?? ''),
  }
}

/** True for an `https://host...` URL with a host. */
export function isHttpsUrl(url: string): boolean {
  const p = parseUrl(url)
  return p !== null && p.scheme === 'https' && p.host !== ''
}

/**
 * Parses an `application/x-www-form-urlencoded` query. Throws on a
 * malformed percent-escape or a parameter that appears more than once
 * (RFC 6749 §3.1: request and response parameters MUST NOT be repeated).
 */
export function parseQuery(query: string): Map<string, string> {
  const out = new Map<string, string>()
  if (query === '') return out
  for (const pair of query.split('&')) {
    if (pair === '') continue
    const eq = pair.indexOf('=')
    const rawKey = eq < 0 ? pair : pair.slice(0, eq)
    const rawValue = eq < 0 ? '' : pair.slice(eq + 1)
    const key = decodeURIComponent(rawKey.replace(/\+/g, ' '))
    const value = decodeURIComponent(rawValue.replace(/\+/g, ' '))
    if (out.has(key)) throw new Error(`Parameter "${key}" appears more than once`)
    out.set(key, value)
  }
  return out
}

/** `url` with `params` appended to its query string. */
export function appendQuery(url: string, params: Record<string, string>): string {
  const hash = url.indexOf('#')
  const base = hash < 0 ? url : url.slice(0, hash)
  const query = Object.entries(params)
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join('&')
  if (query === '') return base
  const sep = base.includes('?') ? (base.endsWith('?') || base.endsWith('&') ? '' : '&') : '?'
  return `${base}${sep}${query}`
}

/**
 * True when `received` is the redirect URI: same scheme, host, port and path,
 * compared exactly (RFC 8252 §8.10; OAuth 2.0 Security BCP §4.1). Only the
 * query, which carries the response, may differ.
 */
export function matchesRedirectUri(received: string, redirectUri: ParsedUrl): boolean {
  const p = parseUrl(received)
  if (!p) return false
  return (
    p.scheme === redirectUri.scheme &&
    p.hasAuthority === redirectUri.hasAuthority &&
    p.host === redirectUri.host &&
    p.port === redirectUri.port &&
    p.path === redirectUri.path
  )
}
