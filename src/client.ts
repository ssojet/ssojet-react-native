import * as WebBrowser from 'expo-web-browser'
import { Linking } from 'react-native'
import {
  RESERVED_PARAMS,
  type ResolvedConfig,
  resolveConfig,
  type SSOJetOptions,
} from './config.js'
import { createPkce, randomToken } from './crypto.js'
import { type Discovery, fetchDiscovery } from './discovery.js'
import { SSOJetError } from './errors.js'
import { type HttpContext, isObject, postForm } from './http.js'
import { decodeJwt, type IdTokenClaims, JwksCache, verifyIdToken } from './jwt.js'
import { type PendingSignIn, SecureTokenStore, type StoredSession } from './storage.js'
import type {
  GetAccessTokenOptions,
  SignInOptions,
  SignInResult,
  SignOutOptions,
  SSOJetListener,
  SSOJetState,
  SSOJetUser,
} from './types.js'
import { appendQuery, matchesRedirectUri, parseQuery, parseUrl } from './url.js'

/** Used when the token response has no `expires_in`. */
const DEFAULT_EXPIRES_IN_SEC = 300
/** Claims kept out of `user.claims`: they describe the token, not the user. */
const NON_USER_CLAIMS = new Set(['nonce', 'at_hash', 'c_hash', 's_hash', 'sid', 'auth_time', 'jti'])

const SIGNED_OUT: SSOJetState = { isLoaded: true, isSignedIn: false, user: null, error: null }

function userFromClaims(claims: Record<string, unknown>): SSOJetUser {
  const rest: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(claims)) if (!NON_USER_CLAIMS.has(k)) rest[k] = v
  return {
    sub: claims.sub as string,
    ...(typeof claims.email === 'string' ? { email: claims.email } : {}),
    ...(typeof claims.name === 'string' ? { name: claims.name } : {}),
    claims: rest,
  }
}

function asSSOJetError(err: unknown, fallback: SSOJetError['code'], message: string): SSOJetError {
  return err instanceof SSOJetError ? err : new SSOJetError(fallback, message, { cause: err })
}

/**
 * SSOJet sign-in for a React Native app: authorization code flow with PKCE
 * in the system browser (RFC 8252), ID token verified on the device, tokens in
 * the Keychain/Keystore. One instance per app; `<SSOJetProvider>` makes one
 * for you.
 */
export class SSOJetClient {
  readonly config: ResolvedConfig
  private readonly http: HttpContext
  private readonly store: SecureTokenStore
  private readonly jwks: JwksCache

  private state: SSOJetState = { isLoaded: false, isSignedIn: false, user: null, error: null }
  private readonly listeners = new Set<SSOJetListener>()
  private session: StoredSession | null = null
  private discovery: Promise<Discovery> | null = null
  private initializing: Promise<void> | null = null
  private storageAvailable = false
  private signingIn = false
  private refreshing: Promise<string | null> | null = null
  /** Bumped whenever the session is replaced or removed, so late results are dropped. */
  private generation = 0

  constructor(options: SSOJetOptions) {
    this.config = resolveConfig(options)
    const fetchImpl = this.config.fetch ?? ((input, init) => globalThis.fetch(input, init))
    this.http = { fetch: fetchImpl, timeoutMs: this.config.timeoutMs }
    this.store = new SecureTokenStore(this.config.clientId, {
      ...(this.config.keychainAccessible === undefined
        ? {}
        : { keychainAccessible: this.config.keychainAccessible }),
      ...(this.config.keychainService === undefined
        ? {}
        : { keychainService: this.config.keychainService }),
    })
    this.jwks = new JwksCache(this.http, async () => (await this.getDiscovery()).jwks_uri)
  }

  // ---------------------------------------------------------------- state

  getState = (): SSOJetState => this.state

  subscribe = (listener: SSOJetListener): (() => void) => {
    this.listeners.add(listener)
    return () => {
      this.listeners.delete(listener)
    }
  }

  private setState(next: SSOJetState): void {
    this.state = next
    for (const l of this.listeners) l(next)
  }

  private setError(error: SSOJetError): void {
    this.setState({ ...this.state, isLoaded: true, error })
  }

  // ---------------------------------------------------------------- startup

  /**
   * Restores the stored session and finishes a sign-in that was interrupted
   * (Android may kill the app while the browser is open). Safe to call more
   * than once; every other method calls it first.
   */
  initialize(): Promise<void> {
    this.initializing ??= this.restore()
    return this.initializing
  }

  private async restore(): Promise<void> {
    this.storageAvailable = await this.store.isAvailable()
    if (!this.storageAvailable) {
      this.setState({
        ...SIGNED_OUT,
        error: new SSOJetError(
          'storage_unavailable',
          'Secure storage (Keychain/Keystore) is not available on this device',
        ),
      })
      return
    }

    let session: StoredSession | null = null
    try {
      session = await this.store.load()
    } catch (cause) {
      // E.g. Android invalidated the Keystore key after a lock-screen change.
      // The tokens are unreadable; start clean rather than half signed in.
      await this.store.clear().catch(() => undefined)
      this.setState({
        ...SIGNED_OUT,
        error: new SSOJetError('storage_unavailable', 'The stored session could not be read', {
          cause,
        }),
      })
      return
    }

    const claims = session ? this.readStoredClaims(session.idToken) : null
    if (session && claims) {
      this.session = session
      this.setState({ isLoaded: true, isSignedIn: true, user: userFromClaims(claims), error: null })
    } else {
      if (session) await this.store.clear().catch(() => undefined)
      this.setState(SIGNED_OUT)
    }

    await this.resumeInterruptedSignIn()
  }

  /**
   * Claims of an ID token this app verified before storing it. The signature
   * is not checked again (that would need the network on every cold start),
   * but a token for another issuer or client is never accepted, which matters
   * if the app's configuration changed between releases.
   */
  private readStoredClaims(idToken: string): Record<string, unknown> | null {
    try {
      const { payload } = decodeJwt(idToken)
      const aud = payload.aud
      const audOk =
        aud === this.config.clientId || (Array.isArray(aud) && aud.includes(this.config.clientId))
      if (payload.iss !== this.config.issuer || !audOk) return null
      if (typeof payload.sub !== 'string' || payload.sub === '') return null
      return payload
    } catch {
      return null
    }
  }

  private async resumeInterruptedSignIn(): Promise<void> {
    let pending: PendingSignIn | null
    try {
      pending = await this.store.loadPending(Date.now())
    } catch {
      return
    }
    if (!pending) return
    let url: string | null = null
    try {
      url = (await Linking.getInitialURL()) ?? null
    } catch {
      url = null
    }
    if (url && matchesRedirectUri(url, this.config.redirect)) {
      await this.completeFromUrl(url, pending).catch((err: unknown) => {
        this.setError(asSSOJetError(err, 'login_failed', 'Could not finish the sign-in'))
      })
    }
  }

  /**
   * Listens for the redirect arriving through a deep link while no
   * `signIn()` is waiting for it (the app was backgrounded and the browser
   * returned later). Returns a function that stops listening.
   */
  listenForRedirects(): () => void {
    const sub = Linking.addEventListener('url', ({ url }: { url: string }) => {
      if (this.signingIn || !matchesRedirectUri(url, this.config.redirect)) return
      void this.handleRedirectUrl(url).catch((err: unknown) => {
        this.setError(asSSOJetError(err, 'login_failed', 'Could not finish the sign-in'))
      })
    })
    return () => sub.remove()
  }

  /**
   * Finishes a sign-in from a redirect URL your app received some other way
   * (for example from your own deep-link router). Returns null when there is
   * no sign-in waiting for it.
   */
  async handleRedirectUrl(url: string): Promise<SSOJetUser | null> {
    await this.initialize()
    // A deep link that is not our redirect URI must not consume (and so
    // cancel) a sign-in that is still in progress.
    if (!matchesRedirectUri(url, this.config.redirect)) return null
    const pending = await this.store.loadPending(Date.now())
    if (!pending) return null
    return this.completeFromUrl(url, pending)
  }

  // ---------------------------------------------------------------- discovery

  private getDiscovery(): Promise<Discovery> {
    if (!this.discovery) {
      const p = fetchDiscovery(this.http, this.config.discoveryUrl, this.config.discoveryIssuer)
      // A failure is not cached: the next call tries again.
      p.catch(() => {
        if (this.discovery === p) this.discovery = null
      })
      this.discovery = p
    }
    return this.discovery
  }

  // ---------------------------------------------------------------- sign in

  /**
   * Opens SSOJet in the system browser (ASWebAuthenticationSession on iOS,
   * Custom Tabs on Android) and signs the user in. Resolves to
   * `{ status: 'cancelled' }` if the user closes the browser; rejects with an
   * `SSOJetError` on any failure.
   */
  async signIn(options: SignInOptions = {}): Promise<SignInResult> {
    await this.initialize()
    if (!this.storageAvailable) {
      throw new SSOJetError(
        'storage_unavailable',
        'Secure storage is not available; not signing in',
      )
    }
    if (this.signingIn) throw new SSOJetError('login_in_progress', 'A sign-in is already open')
    this.signingIn = true
    try {
      const discovery = await this.getDiscovery()
      const pkce = await createPkce()
      const pending: PendingSignIn = {
        state: randomToken(),
        nonce: randomToken(),
        codeVerifier: pkce.codeVerifier,
        redirectUri: this.config.redirectUri,
        createdAt: Date.now(),
      }

      const extra: Record<string, string> = { ...this.config.authorizationParams }
      for (const [k, v] of Object.entries(options.params ?? {})) {
        if (RESERVED_PARAMS.has(k)) {
          throw new SSOJetError('invalid_config', `signIn params may not set "${k}"`)
        }
        extra[k] = v
      }
      if (options.connectionId !== undefined) extra.connection_id = options.connectionId
      if (options.loginHint !== undefined) extra.login_hint = options.loginHint
      if (options.prompt !== undefined) extra.prompt = options.prompt

      const authUrl = appendQuery(discovery.authorization_endpoint, {
        ...extra,
        response_type: 'code',
        client_id: this.config.clientId,
        redirect_uri: this.config.redirectUri,
        scope: this.config.scope,
        state: pending.state,
        nonce: pending.nonce,
        code_challenge: pkce.codeChallenge,
        code_challenge_method: pkce.codeChallengeMethod,
      })

      // Persisted so the sign-in can finish if the OS kills the app while the
      // browser is in front. Kept in secure storage: the verifier is a secret.
      await this.store.savePending(pending)

      let result: WebBrowser.WebBrowserAuthSessionResult
      try {
        result = await WebBrowser.openAuthSessionAsync(authUrl, this.config.redirectUri, {
          preferEphemeralSession: options.ephemeralSession === true,
        })
      } catch (cause) {
        await this.store.clearPending().catch(() => undefined)
        throw new SSOJetError('login_failed', 'Could not open the browser for sign-in', { cause })
      }

      if (result.type !== 'success') {
        await this.store.clearPending().catch(() => undefined)
        return { status: 'cancelled' }
      }
      const user = await this.completeFromUrl(result.url, pending)
      return { status: 'signed_in', user }
    } finally {
      this.signingIn = false
    }
  }

  /** Validates the redirect, exchanges the code, verifies the ID token and stores the session. */
  private async completeFromUrl(url: string, pending: PendingSignIn): Promise<SSOJetUser> {
    // The pending sign-in is single-use whatever happens next.
    await this.store.clearPending().catch(() => undefined)

    if (pending.redirectUri !== this.config.redirectUri) {
      throw new SSOJetError(
        'redirect_mismatch',
        'The sign-in was started with another redirect URI',
      )
    }
    if (!matchesRedirectUri(url, this.config.redirect)) {
      throw new SSOJetError('redirect_mismatch', 'The browser returned to an unexpected URL')
    }
    const parsed = parseUrl(url)
    let params: Map<string, string>
    try {
      params = parseQuery(parsed?.query ?? '')
    } catch (cause) {
      throw new SSOJetError('login_failed', 'The redirect URL is malformed', { cause })
    }

    // State first, before reading anything else the redirect claims.
    if (params.get('state') !== pending.state) {
      throw new SSOJetError(
        'state_mismatch',
        'The sign-in response does not belong to this request',
      )
    }
    const discovery = await this.getDiscovery()
    // RFC 9207: when the server names itself, it must be the expected issuer.
    const iss = params.get('iss')
    if (iss !== undefined && iss !== discovery.issuer) {
      throw new SSOJetError('login_failed', 'The sign-in response came from another issuer')
    }
    const oauthError = params.get('error')
    if (oauthError !== undefined) {
      const description = params.get('error_description')
      throw new SSOJetError('login_failed', description || `SSOJet returned ${oauthError}`, {
        oauthError,
      })
    }
    const code = params.get('code')
    if (!code) throw new SSOJetError('login_failed', 'The sign-in response has no code')

    const { status, body } = await postForm(this.http, discovery.token_endpoint, {
      grant_type: 'authorization_code',
      code,
      redirect_uri: this.config.redirectUri,
      client_id: this.config.clientId,
      code_verifier: pending.codeVerifier,
    }).catch((err: unknown) => {
      throw asSSOJetError(err, 'network_error', 'Token request failed')
    })
    if (status !== 200 || !isObject(body)) {
      throw new SSOJetError('token_exchange_failed', `Token endpoint answered ${status}`, {
        status,
        ...(isObject(body) && typeof body.error === 'string' ? { oauthError: body.error } : {}),
      })
    }
    const tokens = this.readTokenResponse(body, 'token_exchange_failed')
    if (!tokens.idToken) {
      throw new SSOJetError('invalid_id_token', 'The token response has no ID token')
    }
    const claims = await verifyIdToken(tokens.idToken, this.jwks, {
      issuer: this.config.issuer,
      clientId: this.config.clientId,
      clockToleranceSec: this.config.clockToleranceSec,
      nonce: pending.nonce,
      nowSec: Math.floor(Date.now() / 1000),
    })

    const session: StoredSession = {
      accessToken: tokens.accessToken,
      expiresAt: tokens.expiresAt,
      refreshToken: tokens.refreshToken,
      idToken: tokens.idToken,
    }
    this.generation++
    await this.store.save(session).catch((cause: unknown) => {
      throw new SSOJetError('storage_unavailable', 'Could not store the session securely', {
        cause,
      })
    })
    this.session = session
    const user = userFromClaims(claims)
    this.setState({ isLoaded: true, isSignedIn: true, user, error: null })
    return user
  }

  private readTokenResponse(
    body: Record<string, unknown>,
    code: 'token_exchange_failed' | 'refresh_failed',
  ): { accessToken: string; expiresAt: number; refreshToken?: string; idToken?: string } {
    if (typeof body.access_token !== 'string' || body.access_token === '') {
      throw new SSOJetError(code, 'The token response has no access token')
    }
    if (typeof body.token_type !== 'string' || body.token_type.toLowerCase() !== 'bearer') {
      throw new SSOJetError(code, 'The token response is not a Bearer token')
    }
    const expiresIn =
      typeof body.expires_in === 'number' && body.expires_in > 0
        ? body.expires_in
        : typeof body.expires_in === 'string' && /^[0-9]+$/.test(body.expires_in)
          ? Number(body.expires_in)
          : DEFAULT_EXPIRES_IN_SEC
    return {
      accessToken: body.access_token,
      expiresAt: Date.now() + expiresIn * 1000,
      ...(typeof body.refresh_token === 'string' && body.refresh_token !== ''
        ? { refreshToken: body.refresh_token }
        : {}),
      ...(typeof body.id_token === 'string' && body.id_token !== ''
        ? { idToken: body.id_token }
        : {}),
    }
  }

  // ---------------------------------------------------------------- tokens

  /**
   * A valid access token for calling your API, refreshed first if it expires
   * within `refreshLeewaySec`. Resolves to null when nobody is signed in or
   * the session has ended (refresh token refused); rejects with
   * `network_error` or `refresh_failed` on a transient failure, leaving the
   * user signed in.
   */
  async getAccessToken(options: GetAccessTokenOptions = {}): Promise<string | null> {
    await this.initialize()
    const session = this.session
    if (!session) return null
    const fresh = session.expiresAt - this.config.refreshLeewaySec * 1000 > Date.now()
    if (fresh && options.forceRefresh !== true && session.accessToken !== '') {
      return session.accessToken
    }
    if (!session.refreshToken) {
      await this.endSession('The access token expired and there is no refresh token')
      return null
    }
    // One refresh at a time: with rotation, a second concurrent refresh would
    // present a refresh token the first one just used up.
    this.refreshing ??= this.refresh(session).finally(() => {
      this.refreshing = null
    })
    return this.refreshing
  }

  private async refresh(session: StoredSession): Promise<string | null> {
    const generation = this.generation
    const discovery = await this.getDiscovery()
    const { status, body } = await postForm(this.http, discovery.token_endpoint, {
      grant_type: 'refresh_token',
      refresh_token: session.refreshToken as string,
      client_id: this.config.clientId,
    })
    if (generation !== this.generation) return this.session?.accessToken ?? null

    if (status !== 200 || !isObject(body)) {
      const oauthError = isObject(body) && typeof body.error === 'string' ? body.error : undefined
      // RFC 6749 §5.2: invalid_grant means the refresh token is no good
      // (expired, revoked, or already used). The session is over.
      if (oauthError === 'invalid_grant') {
        await this.endSession('The session has ended; sign in again', oauthError)
        return null
      }
      throw new SSOJetError('refresh_failed', `Token refresh answered ${status}`, {
        status,
        ...(oauthError === undefined ? {} : { oauthError }),
      })
    }

    const tokens = this.readTokenResponse(body, 'refresh_failed')
    let user = this.state.user
    let idToken = session.idToken
    if (tokens.idToken) {
      const previous = decodeJwt(session.idToken).payload.sub as string
      const claims: IdTokenClaims = await verifyIdToken(tokens.idToken, this.jwks, {
        issuer: this.config.issuer,
        clientId: this.config.clientId,
        clockToleranceSec: this.config.clockToleranceSec,
        expectedSub: previous,
        nowSec: Math.floor(Date.now() / 1000),
      })
      idToken = tokens.idToken
      user = userFromClaims(claims)
    }
    if (generation !== this.generation) return this.session?.accessToken ?? null

    const next: StoredSession = {
      accessToken: tokens.accessToken,
      expiresAt: tokens.expiresAt,
      // Rotation: SSOJet issues a new refresh token on every use and the old
      // one stops working. Keep the old one only if none was sent.
      refreshToken: tokens.refreshToken ?? session.refreshToken,
      idToken,
    }
    this.session = next
    await this.store.save(next).catch((cause: unknown) => {
      throw new SSOJetError('storage_unavailable', 'Could not store the refreshed session', {
        cause,
      })
    })
    if (user !== this.state.user || this.state.error) {
      this.setState({ isLoaded: true, isSignedIn: true, user, error: null })
    }
    return next.accessToken
  }

  private async endSession(message: string, oauthError?: string): Promise<void> {
    this.generation++
    this.session = null
    await this.store.clear().catch(() => undefined)
    this.setState({
      ...SIGNED_OUT,
      error: new SSOJetError('session_expired', message, oauthError ? { oauthError } : undefined),
    })
  }

  // ---------------------------------------------------------------- sign out

  /**
   * Deletes every stored token, then (best effort) revokes the refresh token
   * and ends the SSOJet browser session where SSOJet supports it. The user is
   * signed out locally even if those calls fail.
   */
  async signOut(options: SignOutOptions = {}): Promise<void> {
    await this.initialize()
    const session = this.session
    this.generation++
    this.session = null
    this.refreshing = null
    let clearError: unknown
    await this.store.clear().catch((err: unknown) => {
      clearError = err
    })
    this.setState(SIGNED_OUT)
    if (clearError) throw clearError
    if (!session) return

    let discovery: Discovery
    try {
      discovery = await this.getDiscovery()
    } catch {
      return
    }
    if (discovery.revocation_endpoint && session.refreshToken) {
      await postForm(this.http, discovery.revocation_endpoint, {
        token: session.refreshToken,
        token_type_hint: 'refresh_token',
        client_id: this.config.clientId,
      }).catch(() => undefined)
    }
    if (discovery.end_session_endpoint && options.federated !== false) {
      const url = appendQuery(discovery.end_session_endpoint, {
        client_id: this.config.clientId,
        id_token_hint: session.idToken,
        post_logout_redirect_uri: this.config.postLogoutRedirectUri,
        state: randomToken(),
      })
      await WebBrowser.openAuthSessionAsync(url, this.config.postLogoutRedirectUri).catch(
        () => undefined,
      )
    }
  }
}

/** Creates a client. Usually you let `<SSOJetProvider>` do this. */
export function createSSOJetClient(options: SSOJetOptions): SSOJetClient {
  return new SSOJetClient(options)
}
