import { Linking } from 'react-native'
import { SSOJetError } from '../src/errors'
import * as Crypto from './mocks/expo-crypto'
import * as SecureStore from './mocks/expo-secure-store'
import * as WebBrowser from './mocks/expo-web-browser'
import { makeClient } from './support/client'
import { CLIENT_ID, DOMAIN, FakeIdp, ISSUER, REDIRECT_URI } from './support/idp'

const open = WebBrowser.openAuthSessionAsync

async function rejection(p: Promise<unknown>): Promise<SSOJetError> {
  const err = await p.then(
    () => null,
    (e: unknown) => e,
  )
  expect(err).toBeInstanceOf(SSOJetError)
  return err as SSOJetError
}

function storedValues(): string[] {
  return [...SecureStore.items.values()]
}

async function signedIn(overrides = {}) {
  const ctx = makeClient(overrides)
  open.mockImplementation(ctx.idp.browserSignsIn())
  await ctx.client.signIn()
  return ctx
}

describe('signIn', () => {
  it('sends an S256 PKCE request with fresh state and nonce, then stores the session', async () => {
    const { client, idp } = makeClient()
    open.mockImplementation(idp.browserSignsIn())

    const result = await client.signIn({ connectionId: 'conn_1', loginHint: 'jane@acme.com' })

    expect(result).toEqual({
      status: 'signed_in',
      user: expect.objectContaining({ sub: 'user-1', email: 'jane@example.com', name: 'Jane Doe' }),
    })
    expect(client.getState()).toMatchObject({ isLoaded: true, isSignedIn: true, error: null })

    const [authUrl, redirect, options] = open.mock.calls[0]!
    expect(redirect).toBe(REDIRECT_URI)
    expect(options).toEqual({ preferEphemeralSession: false })
    const url = new URL(authUrl)
    expect(`${url.origin}${url.pathname}`).toBe(`https://${DOMAIN}/authorize`)
    const q = url.searchParams
    expect(q.get('response_type')).toBe('code')
    expect(q.get('client_id')).toBe(CLIENT_ID)
    expect(q.get('redirect_uri')).toBe(REDIRECT_URI)
    expect(q.get('scope')).toBe('openid profile email offline_access')
    expect(q.get('code_challenge_method')).toBe('S256')
    expect(q.get('connection_id')).toBe('conn_1')
    expect(q.get('login_hint')).toBe('jane@acme.com')
    expect(q.has('client_secret')).toBe(false)
    for (const p of ['state', 'nonce', 'code_challenge']) {
      expect(q.get(p)).toMatch(/^[A-Za-z0-9_-]{43}$/)
    }
    expect(q.get('state')).not.toBe(q.get('nonce'))

    // The token request proves possession of the verifier behind the challenge.
    const [exchange] = idp.tokenRequests
    expect(exchange!.form).toEqual({
      grant_type: 'authorization_code',
      code: 'auth-code-1',
      redirect_uri: REDIRECT_URI,
      client_id: CLIENT_ID,
      code_verifier: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/),
    })
    const challenge = require('node:crypto')
      .createHash('sha256')
      .update(exchange!.form.code_verifier)
      .digest('base64url')
    expect(q.get('code_challenge')).toBe(challenge)

    // Randomness comes from the platform CSPRNG.
    expect(Crypto.getRandomBytes).toHaveBeenCalledWith(32)
    // Tokens are in secure storage, the pending sign-in is gone.
    expect(storedValues()).toEqual(expect.arrayContaining(['at-1', 'rt-1']))
    expect([...SecureStore.items.keys()].some((k) => k.endsWith('pending'))).toBe(false)
  })

  it('uses new state, nonce and verifier on every attempt', async () => {
    const { client, idp } = makeClient()
    open.mockImplementation(idp.browserSignsIn())
    await client.signIn()
    await client.signOut()
    await client.signIn()
    const [a, b] = open.mock.calls.map((c) => new URL(c[0]).searchParams)
    for (const p of ['state', 'nonce', 'code_challenge']) expect(a!.get(p)).not.toBe(b!.get(p))
  })

  it('passes ephemeralSession to iOS and prompt to SSOJet', async () => {
    const { client } = makeClient()
    await client.signIn({ ephemeralSession: true, prompt: 'login' })
    expect(open.mock.calls[0]![2]).toEqual({ preferEphemeralSession: true })
    expect(new URL(open.mock.calls[0]![0]).searchParams.get('prompt')).toBe('login')
  })

  it('refuses params that would override state, nonce or PKCE', async () => {
    const { client } = makeClient()
    const err = await rejection(client.signIn({ params: { state: 'attacker' } }))
    expect(err.code).toBe('invalid_config')
    expect(open).not.toHaveBeenCalled()
  })

  it('resolves cancelled when the user closes the browser, and keeps nothing', async () => {
    const { client, idp } = makeClient()
    open.mockResolvedValue({ type: 'cancel' })
    await expect(client.signIn()).resolves.toEqual({ status: 'cancelled' })
    expect(SecureStore.items.size).toBe(0)
    expect(idp.tokenRequests).toHaveLength(0)
    expect(client.getState().isSignedIn).toBe(false)
  })

  it('rejects a state mismatch without exchanging the code', async () => {
    const { client, idp } = makeClient()
    open.mockImplementation(idp.browserSignsIn({ state: 'forged' }))
    expect((await rejection(client.signIn())).code).toBe('state_mismatch')
    expect(idp.tokenRequests).toHaveLength(0)
    expect(SecureStore.items.size).toBe(0)
  })

  it('rejects a missing state', async () => {
    const { client, idp } = makeClient()
    open.mockImplementation(async () => ({ type: 'success', url: `${REDIRECT_URI}?code=abc` }))
    expect((await rejection(client.signIn())).code).toBe('state_mismatch')
    expect(idp.tokenRequests).toHaveLength(0)
  })

  it('rejects a redirect to any other URL', async () => {
    const { client, idp } = makeClient()
    open.mockImplementation(async (authUrl: string) => {
      const state = new URL(authUrl).searchParams.get('state')
      return { type: 'success', url: `com.example.app://callback.evil?code=x&state=${state}` }
    })
    expect((await rejection(client.signIn())).code).toBe('redirect_mismatch')
    expect(idp.tokenRequests).toHaveLength(0)
  })

  it('rejects a repeated code parameter', async () => {
    const { client, idp } = makeClient()
    open.mockImplementation(async (authUrl: string) => {
      const state = new URL(authUrl).searchParams.get('state')
      return { type: 'success', url: `${REDIRECT_URI}?code=a&code=b&state=${state}` }
    })
    expect((await rejection(client.signIn())).code).toBe('login_failed')
    expect(idp.tokenRequests).toHaveLength(0)
  })

  it('reports an OAuth error from SSOJet', async () => {
    const { client, idp } = makeClient()
    open.mockImplementation(
      idp.browserSignsIn({ code: '', error: 'access_denied', error_description: 'No access' }),
    )
    const err = await rejection(client.signIn())
    expect(err).toMatchObject({
      code: 'login_failed',
      oauthError: 'access_denied',
      message: 'No access',
    })
  })

  it('rejects an iss response parameter for another issuer (RFC 9207)', async () => {
    const { client, idp } = makeClient()
    open.mockImplementation(idp.browserSignsIn({ iss: 'https://evil.example/' }))
    expect((await rejection(client.signIn())).code).toBe('login_failed')
    expect(idp.tokenRequests).toHaveLength(0)
  })

  it('reports a refused code exchange', async () => {
    const { client, idp } = makeClient()
    open.mockImplementation(idp.browserSignsIn())
    idp.onToken = () => ({ status: 400, body: { error: 'invalid_grant' } })
    const err = await rejection(client.signIn())
    expect(err).toMatchObject({
      code: 'token_exchange_failed',
      oauthError: 'invalid_grant',
      status: 400,
    })
    expect(SecureStore.items.size).toBe(0)
  })

  it.each([
    ['a nonce mismatch', { nonce: 'replayed' }],
    ['the wrong audience', { aud: 'another-app' }],
    ['the wrong issuer', { iss: 'https://evil.example/' }],
    ['an expired token', { exp: 1000 }],
  ])('stores nothing when the ID token has %s', async (_name, claims) => {
    const { client, idp } = makeClient()
    open.mockImplementation(idp.browserSignsIn())
    idp.idTokenClaims = claims
    expect((await rejection(client.signIn())).code).toBe('invalid_id_token')
    expect(SecureStore.items.size).toBe(0)
    expect(client.getState().isSignedIn).toBe(false)
  })

  it('stores nothing when the token response lacks an ID token or is not Bearer', async () => {
    const { client, idp } = makeClient()
    open.mockImplementation(idp.browserSignsIn())
    idp.onToken = () => ({ status: 200, body: { access_token: 'a', token_type: 'Bearer' } })
    expect((await rejection(client.signIn())).code).toBe('invalid_id_token')
    idp.onToken = () => ({
      status: 200,
      body: { access_token: 'a', token_type: 'mac', id_token: idp.idToken() },
    })
    expect((await rejection(client.signIn())).code).toBe('token_exchange_failed')
    expect(SecureStore.items.size).toBe(0)
  })

  it('refuses a second sign-in while one is open', async () => {
    const { client, idp } = makeClient()
    let finish: (v: { type: 'cancel' }) => void = () => undefined
    open.mockImplementation(() => new Promise((resolve) => (finish = resolve)))
    const first = client.signIn()
    await new Promise((r) => setTimeout(r, 0))
    await new Promise((r) => setTimeout(r, 0))
    expect((await rejection(client.signIn())).code).toBe('login_in_progress')
    finish({ type: 'cancel' })
    await expect(first).resolves.toEqual({ status: 'cancelled' })
    expect(idp.tokenRequests).toHaveLength(0)
  })

  it('rejects discovery for another issuer', async () => {
    const { client, idp } = makeClient()
    idp.discovery = { ...idp.discovery, issuer: 'https://evil.example/' }
    expect((await rejection(client.signIn())).code).toBe('discovery_failed')
    expect(open).not.toHaveBeenCalled()
  })

  it('rejects a discovery document with an http endpoint', async () => {
    const { client, idp } = makeClient()
    idp.discovery = { ...idp.discovery, token_endpoint: `http://${DOMAIN}/oauth2/token` }
    expect((await rejection(client.signIn())).code).toBe('discovery_failed')
  })
})

describe('secure storage', () => {
  it('never signs in, and never stores anything, when secure storage is unavailable', async () => {
    SecureStore.isAvailableAsync.mockResolvedValue(false)
    const { client } = makeClient()
    await client.initialize()
    expect(client.getState()).toMatchObject({
      isLoaded: true,
      isSignedIn: false,
      error: expect.objectContaining({ code: 'storage_unavailable' }),
    })
    expect((await rejection(client.signIn())).code).toBe('storage_unavailable')
    expect(open).not.toHaveBeenCalled()
    expect(SecureStore.setItemAsync).not.toHaveBeenCalled()
  })

  it('fails the sign-in rather than fall back when the keychain write fails', async () => {
    const { client, idp } = makeClient()
    open.mockImplementation(idp.browserSignsIn())
    SecureStore.setItemAsync.mockImplementation(async (key: string, value: string) => {
      if (key.endsWith('.at')) throw new Error('keychain locked')
      SecureStore.items.set(key, value)
    })
    expect((await rejection(client.signIn())).code).toBe('storage_unavailable')
    expect(client.getState().isSignedIn).toBe(false)
  })

  it('uses device-only keychain accessibility by default, and the configured one', async () => {
    await signedIn()
    for (const call of SecureStore.setItemAsync.mock.calls) {
      expect(call[2]).toEqual({
        keychainAccessible: SecureStore.AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY,
      })
    }
    SecureStore.setItemAsync.mockClear()
    await signedIn({
      keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
      keychainService: 'com.acme.auth',
    })
    expect(SecureStore.setItemAsync.mock.calls[0]![2]).toEqual({
      keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
      keychainService: 'com.acme.auth',
    })
  })

  it('restores the session after an app restart without the network', async () => {
    const { idp } = await signedIn()
    const requestsBefore = idp.requests.length
    const { client: restarted } = makeClient({}, idp)
    await restarted.initialize()
    expect(restarted.getState()).toMatchObject({
      isLoaded: true,
      isSignedIn: true,
      user: expect.objectContaining({ sub: 'user-1' }),
    })
    await expect(restarted.getAccessToken()).resolves.toBe('at-1')
    expect(idp.requests.length).toBe(requestsBefore)
  })

  it('discards a stored session for another client or issuer', async () => {
    const { idp } = await signedIn()
    const { client } = makeClient({ issuer: 'urn:other' }, idp)
    await client.initialize()
    expect(client.getState().isSignedIn).toBe(false)
    expect(SecureStore.items.size).toBe(0)
  })

  it('starts signed out and clears the store when the keystore cannot be read', async () => {
    await signedIn()
    SecureStore.getItemAsync.mockRejectedValue(new Error('KeyPermanentlyInvalidatedException'))
    const { client } = makeClient()
    await client.initialize()
    expect(client.getState()).toMatchObject({
      isSignedIn: false,
      error: expect.objectContaining({ code: 'storage_unavailable' }),
    })
    expect(SecureStore.items.size).toBe(0)
  })

  it('refreshes on restart when the app died before the expiry was written', async () => {
    const { idp } = await signedIn()
    for (const k of [...SecureStore.items.keys()])
      if (k.endsWith('.meta')) SecureStore.items.delete(k)
    const { client } = makeClient({}, idp)
    await expect(client.getAccessToken()).resolves.toBe('at-2')
  })
})

describe('interrupted sign-in', () => {
  it('finishes a sign-in after the OS killed the app while the browser was open', async () => {
    const first = makeClient()
    let authUrl = ''
    open.mockImplementation(async (url: string) => {
      authUrl = url
      return new Promise(() => undefined) // the app dies here
    })
    void first.client.signIn()
    await new Promise((r) => setTimeout(r, 10))
    expect([...SecureStore.items.keys()].some((k) => k.endsWith('pending'))).toBe(true)
    // The pending sign-in (verifier included) is only in secure storage.
    const q = new URL(authUrl).searchParams
    first.idp.lastNonce = q.get('nonce')!

    // Cold start from the redirect deep link.
    jest
      .spyOn(Linking, 'getInitialURL')
      .mockResolvedValue(`${REDIRECT_URI}?code=auth-code-1&state=${q.get('state')}`)
    const { client } = makeClient({}, first.idp)
    await client.initialize()
    expect(client.getState()).toMatchObject({ isSignedIn: true, error: null })
    expect(first.idp.tokenRequests[0]!.form.code_verifier).toBeDefined()
  })

  it('does not accept a deep link with a state it never issued', async () => {
    const first = makeClient()
    open.mockImplementation(() => new Promise(() => undefined))
    void first.client.signIn()
    await new Promise((r) => setTimeout(r, 10))
    jest.spyOn(Linking, 'getInitialURL').mockResolvedValue(`${REDIRECT_URI}?code=evil&state=forged`)
    const { client } = makeClient({}, first.idp)
    await client.initialize()
    expect(client.getState()).toMatchObject({
      isSignedIn: false,
      error: expect.objectContaining({ code: 'state_mismatch' }),
    })
    expect(first.idp.tokenRequests).toHaveLength(0)
  })

  it('handleRedirectUrl ignores unrelated deep links without cancelling the sign-in', async () => {
    const { client } = makeClient()
    open.mockImplementation(() => new Promise(() => undefined))
    void client.signIn()
    await new Promise((r) => setTimeout(r, 10))
    await expect(client.handleRedirectUrl('com.example.app://settings')).resolves.toBeNull()
    expect([...SecureStore.items.keys()].some((k) => k.endsWith('pending'))).toBe(true)
  })

  it('discards a pending sign-in older than ten minutes', async () => {
    const first = makeClient()
    open.mockImplementation(() => new Promise(() => undefined))
    void first.client.signIn()
    await new Promise((r) => setTimeout(r, 10))
    const now = Date.now()
    jest.spyOn(Date, 'now').mockReturnValue(now + 11 * 60 * 1000)
    jest.spyOn(Linking, 'getInitialURL').mockResolvedValue(`${REDIRECT_URI}?code=a&state=b`)
    const { client } = makeClient({}, first.idp)
    await client.initialize()
    expect(client.getState().error).toBeNull()
    expect(SecureStore.items.size).toBe(0)
  })
})

describe('getAccessToken', () => {
  it('returns null when signed out', async () => {
    const { client } = makeClient()
    await expect(client.getAccessToken()).resolves.toBeNull()
  })

  it('returns the stored token while it is fresh', async () => {
    const { client, idp } = await signedIn()
    await expect(client.getAccessToken()).resolves.toBe('at-1')
    expect(idp.tokenRequests).toHaveLength(1)
  })

  it('refreshes near expiry and stores the rotated refresh token', async () => {
    const { client, idp } = await signedIn()
    const now = Date.now()
    jest.spyOn(Date, 'now').mockReturnValue(now + 3600_000 - 30_000) // inside the 60 s leeway
    await expect(client.getAccessToken()).resolves.toBe('at-2')
    expect(idp.tokenRequests[1]!.form).toEqual({
      grant_type: 'refresh_token',
      refresh_token: 'rt-1',
      client_id: CLIENT_ID,
    })
    expect(storedValues()).toContain('rt-2')
    expect(storedValues()).not.toContain('rt-1')

    await expect(client.getAccessToken({ forceRefresh: true })).resolves.toBe('at-3')
    expect(idp.tokenRequests[2]!.form.refresh_token).toBe('rt-2')
  })

  it('keeps the old refresh token when the server does not rotate', async () => {
    const { client, idp } = await signedIn()
    idp.onToken = () => ({
      status: 200,
      body: { access_token: 'at-x', token_type: 'bearer', expires_in: 60 },
    })
    await expect(client.getAccessToken({ forceRefresh: true })).resolves.toBe('at-x')
    expect(storedValues()).toContain('rt-1')
  })

  it('makes one refresh request for concurrent callers (rotation-safe)', async () => {
    const { client, idp } = await signedIn()
    const tokens = await Promise.all([
      client.getAccessToken({ forceRefresh: true }),
      client.getAccessToken({ forceRefresh: true }),
      client.getAccessToken({ forceRefresh: true }),
    ])
    expect(tokens).toEqual(['at-2', 'at-2', 'at-2'])
    expect(idp.tokenRequests.filter((r) => r.form.grant_type === 'refresh_token')).toHaveLength(1)
    expect(client.getState().isSignedIn).toBe(true)
  })

  it('signs out and clears storage when the refresh token is refused', async () => {
    const { client, idp } = await signedIn()
    idp.liveRefreshTokens.clear() // revoked, or already used on another install
    await expect(client.getAccessToken({ forceRefresh: true })).resolves.toBeNull()
    expect(client.getState()).toMatchObject({
      isSignedIn: false,
      user: null,
      error: expect.objectContaining({ code: 'session_expired', oauthError: 'invalid_grant' }),
    })
    expect(SecureStore.items.size).toBe(0)
  })

  it('keeps the session on a network failure or a server error', async () => {
    const { client, idp } = await signedIn()
    idp.fetch.mockImplementationOnce(async () => {
      throw new TypeError('Network request failed')
    })
    expect((await rejection(client.getAccessToken({ forceRefresh: true }))).code).toBe(
      'network_error',
    )
    idp.onToken = () => ({ status: 503, body: null })
    expect((await rejection(client.getAccessToken({ forceRefresh: true }))).code).toBe(
      'refresh_failed',
    )
    expect(client.getState().isSignedIn).toBe(true)
    expect(storedValues()).toContain('rt-1')
  })

  it('verifies an ID token returned on refresh and refuses another user', async () => {
    const { client, idp } = await signedIn()
    idp.onToken = (form) => {
      const r = idp.defaultToken(form)
      return { ...r, body: { ...(r.body as object), id_token: idp.idToken({ sub: 'user-2' }) } }
    }
    expect((await rejection(client.getAccessToken({ forceRefresh: true }))).code).toBe(
      'invalid_id_token',
    )
    expect(client.getState().user?.sub).toBe('user-1')
  })

  it('signs out when the access token expired and there is no refresh token', async () => {
    const { client, idp } = makeClient()
    open.mockImplementation(idp.browserSignsIn())
    idp.onToken = () => ({
      status: 200,
      body: { access_token: 'a', token_type: 'Bearer', expires_in: 1, id_token: idp.idToken() },
    })
    await client.signIn()
    await expect(client.getAccessToken()).resolves.toBeNull()
    expect(client.getState().error?.code).toBe('session_expired')
  })
})

describe('signOut', () => {
  it('deletes every stored token and the in-memory session', async () => {
    const { client } = await signedIn()
    expect(SecureStore.items.size).toBeGreaterThan(0)
    await client.signOut()
    expect(SecureStore.items.size).toBe(0)
    expect(client.getState()).toEqual({
      isLoaded: true,
      isSignedIn: false,
      user: null,
      error: null,
    })
    await expect(client.getAccessToken()).resolves.toBeNull()
  })

  it('does not open the browser when SSOJet has no end_session_endpoint', async () => {
    const { client } = await signedIn()
    open.mockClear()
    await client.signOut()
    expect(open).not.toHaveBeenCalled()
  })

  it('revokes and ends the SSOJet session when they are advertised, after clearing locally', async () => {
    const idp = new FakeIdp()
    idp.discovery = {
      ...idp.discovery,
      end_session_endpoint: `https://${DOMAIN}/logout`,
      revocation_endpoint: `https://${DOMAIN}/oauth2/revoke`,
    }
    const { client } = makeClient({}, idp)
    open.mockImplementation(idp.browserSignsIn())
    await client.signIn()
    open.mockReset()
    open.mockImplementation(async () => {
      expect(SecureStore.items.size).toBe(0)
      return { type: 'cancel' as const }
    })
    await client.signOut()
    expect(idp.requests).toContain(`https://${DOMAIN}/oauth2/revoke`)
    const url = new URL(open.mock.calls[0]![0])
    expect(url.searchParams.get('post_logout_redirect_uri')).toBe(REDIRECT_URI)
    expect(url.searchParams.get('client_id')).toBe(CLIENT_ID)
    expect(url.searchParams.get('id_token_hint')).toBeTruthy()

    open.mockReset()
    open.mockImplementation(idp.browserSignsIn())
    await client.signIn()
    open.mockClear()
    await client.signOut({ federated: false })
    expect(open).not.toHaveBeenCalled()
  })

  it('stays signed out if a refresh that started before sign-out finishes after it', async () => {
    const { client, idp } = await signedIn()
    let release: () => void = () => undefined
    const gate = new Promise<void>((r) => (release = r))
    const original = idp.onToken
    idp.fetch.mockImplementation(async (url: string, init?: RequestInit) => {
      if (url.endsWith('/oauth2/token')) await gate
      return defaultFetch(idp, original, url, init)
    })
    const pending = client.getAccessToken({ forceRefresh: true })
    await client.signOut()
    release()
    await pending
    expect(client.getState().isSignedIn).toBe(false)
    expect(SecureStore.items.size).toBe(0)
  })

  it('signs out locally even when discovery is unreachable', async () => {
    const { client, idp } = await signedIn()
    const { client: fresh } = makeClient({}, idp)
    await fresh.initialize()
    idp.fetch.mockImplementation(async () => {
      throw new TypeError('offline')
    })
    await fresh.signOut()
    expect(fresh.getState().isSignedIn).toBe(false)
    expect(SecureStore.items.size).toBe(0)
    expect(client).toBeDefined()
  })
})

async function defaultFetch(
  idp: FakeIdp,
  onToken: FakeIdp['onToken'],
  url: string,
  init?: RequestInit,
): Promise<Response> {
  const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status })
  if (url === `${ISSUER}.well-known/openid-configuration`) return json(200, idp.discovery)
  if (url === idp.discovery.jwks_uri) return json(200, idp.jwks)
  const form = Object.fromEntries(new URLSearchParams(String(init?.body)))
  const r = onToken(form)
  return json(r.status, r.body)
}
