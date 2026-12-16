import type { SSOJetError } from './errors.js'

/** The signed-in user, from the verified ID token. Same shape as in `@ssojet/react`. */
export interface SSOJetUser {
  /** Stable user identifier (the ID token's `sub`). */
  sub: string
  email?: string
  name?: string
  /** Every claim about the user from the ID token. Never a token. */
  claims: Record<string, unknown>
}

/** A snapshot of the client's state. */
export interface SSOJetState {
  /** False until the stored session has been read from the keychain. */
  isLoaded: boolean
  isSignedIn: boolean
  user: SSOJetUser | null
  /** The last error from a background operation (restoring, an interrupted sign-in, refresh), or null. */
  error: SSOJetError | null
}

export type SSOJetListener = (state: SSOJetState) => void

/** Options for `signIn()`. */
export interface SignInOptions {
  /** Send the user straight to one customer's identity provider. Sent as `connection_id`. */
  connectionId?: string
  /** Route by email domain to the right identity provider, or prefill the email. Sent as `login_hint`. */
  loginHint?: string
  /** OIDC `prompt`, e.g. `login` to make SSOJet ask for credentials again. */
  prompt?: string
  /** Extra authorization request parameters. Cannot override `state`, `nonce`, PKCE or the redirect. */
  params?: Record<string, string>
  /**
   * iOS: ask for a private browser session, which shares no cookies with
   * Safari. The user must sign in every time, and iOS shows no "wants to use
   * ... to sign in" prompt. Default `false`.
   */
  ephemeralSession?: boolean
}

/** What `signIn()` resolves to. Failures reject with an `SSOJetError`. */
export type SignInResult = { status: 'signed_in'; user: SSOJetUser } | { status: 'cancelled' }

/** Options for `signOut()`. */
export interface SignOutOptions {
  /**
   * Also end the user's SSOJet browser session when SSOJet advertises an
   * `end_session_endpoint` (opens the system browser briefly). Default `true`.
   * Local tokens are always deleted first, whatever happens next.
   */
  federated?: boolean
}

/** Options for `getAccessToken()`. */
export interface GetAccessTokenOptions {
  /** Refresh even if the current access token has not expired. */
  forceRefresh?: boolean
}
