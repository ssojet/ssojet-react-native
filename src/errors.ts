/**
 * Why something went wrong:
 * - `invalid_config`: an option is unusable (missing `clientId`, an `http:` domain, a bad `redirectUri`).
 * - `storage_unavailable`: the device keychain/keystore cannot be used. Tokens are never kept anywhere else.
 * - `network_error`: a request to SSOJet did not complete (offline, timeout, DNS).
 * - `discovery_failed`: SSOJet's OpenID configuration was missing, malformed or for another issuer.
 * - `login_in_progress`: `signIn()` was called while another sign-in was still open.
 * - `login_cancelled`: the user closed the browser before finishing.
 * - `login_failed`: SSOJet redirected back with an OAuth error (see `oauthError`).
 * - `state_mismatch`: the redirect's `state` is not the one this app sent. Possible CSRF; nothing was exchanged.
 * - `redirect_mismatch`: the browser returned to a URL other than the configured `redirectUri`.
 * - `token_exchange_failed`: the token endpoint refused the authorization code.
 * - `invalid_id_token`: the ID token failed validation (signature, `iss`, `aud`, `exp`, `nonce`, algorithm).
 * - `refresh_failed`: refreshing the access token failed for a reason other than an ended session.
 * - `session_expired`: the refresh token was refused (expired, revoked or already used). The user is signed out.
 * - `missing_provider`: a hook or component was used outside `<SSOJetProvider>`.
 */
export type SSOJetErrorCode =
  | 'invalid_config'
  | 'storage_unavailable'
  | 'network_error'
  | 'discovery_failed'
  | 'login_in_progress'
  | 'login_cancelled'
  | 'login_failed'
  | 'state_mismatch'
  | 'redirect_mismatch'
  | 'token_exchange_failed'
  | 'invalid_id_token'
  | 'refresh_failed'
  | 'session_expired'
  | 'missing_provider'

export class SSOJetError extends Error {
  readonly code: SSOJetErrorCode
  /** The OAuth `error` value from SSOJet, when it sent one (e.g. `access_denied`, `invalid_grant`). */
  readonly oauthError: string | undefined
  /** HTTP status, when the error came from an HTTP response. */
  readonly status: number | undefined

  constructor(
    code: SSOJetErrorCode,
    message: string,
    options?: { cause?: unknown; oauthError?: string; status?: number },
  ) {
    super(message, options?.cause === undefined ? undefined : { cause: options.cause })
    this.name = 'SSOJetError'
    this.code = code
    this.oauthError = options?.oauthError
    this.status = options?.status
  }
}
