import { act, fireEvent, render, renderHook, screen, waitFor } from '@testing-library/react-native'
import { StrictMode } from 'react'
import { Linking, Pressable, Text } from 'react-native'
import {
  SignedIn,
  SignedOut,
  SSOJetError,
  SSOJetProvider,
  useAuth,
  useSSOJetClient,
  useUser,
} from '../src'
import * as SecureStore from './mocks/expo-secure-store'
import * as WebBrowser from './mocks/expo-web-browser'
import { makeClient } from './support/client'
import { CLIENT_ID, DOMAIN, FakeIdp, REDIRECT_URI } from './support/idp'

const open = WebBrowser.openAuthSessionAsync

function Screen() {
  const { isLoaded, signIn, signOut } = useAuth()
  const user = useUser()
  if (!isLoaded) return <Text>loading</Text>
  return (
    <>
      <SignedOut>
        <Pressable onPress={() => void signIn()}>
          <Text>Sign in</Text>
        </Pressable>
      </SignedOut>
      <SignedIn>
        <Text>Hello {user?.name}</Text>
        <Pressable onPress={() => void signOut()}>
          <Text>Sign out</Text>
        </Pressable>
      </SignedIn>
    </>
  )
}

describe('<SSOJetProvider> and hooks', () => {
  it('shows nothing from SignedIn/SignedOut until the stored session is read', async () => {
    let resolveAvailable: (v: boolean) => void = () => undefined
    SecureStore.isAvailableAsync.mockImplementation(
      () => new Promise<boolean>((r) => (resolveAvailable = r)),
    )
    const idp = new FakeIdp()
    await render(
      <SSOJetProvider
        domain={DOMAIN}
        clientId={CLIENT_ID}
        redirectUri={REDIRECT_URI}
        fetch={idp.fetch}
      >
        <Screen />
      </SSOJetProvider>,
    )
    expect(screen.getByText('loading')).toBeTruthy()
    await act(async () => resolveAvailable(true))
    expect(await screen.findByText('Sign in')).toBeTruthy()
    expect(screen.queryByText(/Hello/)).toBeNull()
  })

  it('signs in and out through the hooks', async () => {
    const idp = new FakeIdp()
    open.mockImplementation(idp.browserSignsIn())
    await render(
      <SSOJetProvider
        domain={DOMAIN}
        clientId={CLIENT_ID}
        redirectUri={REDIRECT_URI}
        fetch={idp.fetch}
      >
        <Screen />
      </SSOJetProvider>,
    )
    await fireEvent.press(await screen.findByText('Sign in'))
    expect(await screen.findByText('Hello Jane Doe')).toBeTruthy()
    expect(screen.queryByText('Sign in')).toBeNull()

    await fireEvent.press(screen.getByText('Sign out'))
    expect(await screen.findByText('Sign in')).toBeTruthy()
    expect(SecureStore.items.size).toBe(0)
  })

  it('restores a stored session on mount', async () => {
    const { client, idp } = makeClient()
    open.mockImplementation(idp.browserSignsIn())
    await client.signIn()

    const { result } = await renderHook(() => useAuth(), {
      wrapper: ({ children }) => (
        <SSOJetProvider
          domain={DOMAIN}
          clientId={CLIENT_ID}
          redirectUri={REDIRECT_URI}
          fetch={idp.fetch}
        >
          {children}
        </SSOJetProvider>
      ),
    })
    await waitFor(() => expect(result.current.isLoaded).toBe(true))
    expect(result.current).toMatchObject({
      isSignedIn: true,
      isAuthenticated: true,
      isLoading: false,
      user: expect.objectContaining({ sub: 'user-1' }),
    })
    await expect(result.current.getAccessToken()).resolves.toBe('at-1')
  })

  it('accepts a client, and exposes it through useSSOJetClient', async () => {
    const { client } = makeClient()
    const { result } = await renderHook(() => useSSOJetClient(), {
      wrapper: ({ children }) => <SSOJetProvider client={client}>{children}</SSOJetProvider>,
    })
    expect(result.current).toBe(client)
  })

  it('offers the @ssojet/react names as aliases', async () => {
    const { client } = makeClient()
    const { result } = await renderHook(() => useAuth(), {
      wrapper: ({ children }) => <SSOJetProvider client={client}>{children}</SSOJetProvider>,
    })
    expect(result.current.login).toBe(result.current.signIn)
    expect(result.current.logout).toBe(result.current.signOut)
  })

  it('reports an ended session through state', async () => {
    const { client, idp } = makeClient()
    open.mockImplementation(idp.browserSignsIn())
    const { result } = await renderHook(() => useAuth(), {
      wrapper: ({ children }) => <SSOJetProvider client={client}>{children}</SSOJetProvider>,
    })
    await act(async () => {
      await result.current.signIn()
    })
    expect(result.current.isSignedIn).toBe(true)
    idp.liveRefreshTokens.clear()
    await act(async () => {
      await result.current.getAccessToken({ forceRefresh: true })
    })
    expect(result.current.isSignedIn).toBe(false)
    expect(result.current.error?.code).toBe('session_expired')
  })

  it('throws missing_provider outside the provider', async () => {
    jest.spyOn(console, 'error').mockImplementation(() => undefined)
    const err = await renderHook(() => useAuth()).then(
      () => null,
      (e: unknown) => e,
    )
    expect(err).toBeInstanceOf(SSOJetError)
    expect((err as SSOJetError).code).toBe('missing_provider')
  })

  it('creates one client and one redirect listener under StrictMode, and removes it on unmount', async () => {
    const remove = jest.fn()
    const add = jest.spyOn(Linking, 'addEventListener').mockReturnValue({ remove } as never)
    const idp = new FakeIdp()
    const view = await render(
      <StrictMode>
        <SSOJetProvider
          domain={DOMAIN}
          clientId={CLIENT_ID}
          redirectUri={REDIRECT_URI}
          fetch={idp.fetch}
        >
          <Screen />
        </SSOJetProvider>
      </StrictMode>,
    )
    await screen.findByText('Sign in')
    // StrictMode mounts, unmounts and mounts again: one listener left.
    expect(add.mock.calls.length - remove.mock.calls.length).toBe(1)
    await view.unmount()
    expect(add.mock.calls.length).toBe(remove.mock.calls.length)
    // Restoring the session read the keychain once, not once per mount.
    expect(SecureStore.isAvailableAsync).toHaveBeenCalledTimes(1)
  })

  function captureListener() {
    const ref: { deliver: (e: { url: string }) => void } = { deliver: () => undefined }
    jest.spyOn(Linking, 'addEventListener').mockImplementation(((
      _: string,
      cb: (e: { url: string }) => void,
    ) => {
      ref.deliver = cb
      return { remove: jest.fn() }
    }) as never)
    return ref
  }

  it('finishes a sign-in delivered by a deep link while no signIn() is waiting', async () => {
    const listener = captureListener()
    // An earlier JS context started a sign-in and was reloaded before the
    // browser returned: the pending sign-in is in secure storage only.
    const earlier = makeClient()
    open.mockImplementation(() => new Promise(() => undefined))
    void earlier.client.signIn()
    await waitFor(() => expect(open).toHaveBeenCalledTimes(1))
    const q = new URL(open.mock.calls[0]![0]).searchParams
    earlier.idp.lastNonce = q.get('nonce')!

    const { client } = makeClient({}, earlier.idp)
    await render(
      <SSOJetProvider client={client}>
        <Screen />
      </SSOJetProvider>,
    )
    await screen.findByText('Sign in')
    await act(async () =>
      listener.deliver({ url: `${REDIRECT_URI}?code=c&state=${q.get('state')}` }),
    )
    expect(await screen.findByText('Hello Jane Doe')).toBeTruthy()
    expect(earlier.idp.tokenRequests).toHaveLength(1)
  })

  it('leaves the redirect to signIn() while it is waiting (no double exchange)', async () => {
    const listener = captureListener()
    const { client, idp } = makeClient()
    let finish: (v: { type: 'success'; url: string }) => void = () => undefined
    open.mockImplementation(() => new Promise((r) => (finish = r)))
    await render(
      <SSOJetProvider client={client}>
        <Screen />
      </SSOJetProvider>,
    )
    await fireEvent.press(await screen.findByText('Sign in'))
    await waitFor(() => expect(open).toHaveBeenCalledTimes(1))
    const q = new URL(open.mock.calls[0]![0]).searchParams
    idp.lastNonce = q.get('nonce')!
    const url = `${REDIRECT_URI}?code=c&state=${q.get('state')}`
    // Android delivers the deep link to Linking and to the auth session.
    await act(async () => listener.deliver({ url }))
    await act(async () => finish({ type: 'success', url }))
    expect(await screen.findByText('Hello Jane Doe')).toBeTruthy()
    expect(idp.tokenRequests).toHaveLength(1)
  })
})
