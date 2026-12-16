import {
  createContext,
  type ReactNode,
  useContext,
  useEffect,
  useMemo,
  useState,
  useSyncExternalStore,
} from 'react'
import { SSOJetClient } from './client.js'
import type { SSOJetOptions } from './config.js'
import { SSOJetError } from './errors.js'
import type {
  GetAccessTokenOptions,
  SignInOptions,
  SignInResult,
  SignOutOptions,
  SSOJetUser,
} from './types.js'

export type SSOJetProviderProps = { children?: ReactNode } & (
  | (SSOJetOptions & { client?: undefined })
  | {
      /** A client you created with `createSSOJetClient()`, e.g. to use it outside React too. */
      client: SSOJetClient
    }
)

/** What `useAuth()` returns. */
export interface AuthContextValue {
  /** False until the stored session has been read. Render a splash screen until then. */
  isLoaded: boolean
  isSignedIn: boolean
  user: SSOJetUser | null
  /** The last background error (restoring the session, an interrupted sign-in, an ended session), or null. */
  error: SSOJetError | null
  /** Opens SSOJet in the system browser. Rejects with `SSOJetError`; resolves `{ status: 'cancelled' }` if the user closes it. */
  signIn: (options?: SignInOptions) => Promise<SignInResult>
  /** Deletes the stored tokens and signs out. */
  signOut: (options?: SignOutOptions) => Promise<void>
  /** A valid access token (refreshed when needed), or null when signed out. */
  getAccessToken: (options?: GetAccessTokenOptions) => Promise<string | null>
  /** Same as `!isLoaded`, the name `@ssojet/react` uses. */
  isLoading: boolean
  /** Same as `isSignedIn`, the name `@ssojet/react` uses. */
  isAuthenticated: boolean
  /** Same as `signIn`, the name `@ssojet/react` uses. */
  login: (options?: SignInOptions) => Promise<SignInResult>
  /** Same as `signOut`, the name `@ssojet/react` uses. */
  logout: (options?: SignOutOptions) => Promise<void>
}

const ClientContext = createContext<SSOJetClient | null>(null)

/**
 * Makes SSOJet available to the app. Pass the options (`domain`, `clientId`,
 * `redirectUri`, ...) or a `client`. Options are read once, on mount.
 */
export function SSOJetProvider(props: SSOJetProviderProps) {
  const { children } = props
  // Created once: a new client per render would lose the session in memory
  // and re-read the keychain.
  const [client] = useState<SSOJetClient>(() => {
    if (props.client) return props.client
    const { children: _children, client: _client, ...options } = props
    return new SSOJetClient(options as SSOJetOptions)
  })

  useEffect(() => {
    const stop = client.listenForRedirects()
    void client.initialize()
    return stop
  }, [client])

  return <ClientContext.Provider value={client}>{children}</ClientContext.Provider>
}

/** The `SSOJetClient` behind the nearest `<SSOJetProvider>`. */
export function useSSOJetClient(): SSOJetClient {
  const client = useContext(ClientContext)
  if (!client) {
    throw new SSOJetError('missing_provider', 'SSOJet hooks must be used inside <SSOJetProvider>')
  }
  return client
}

/** Session state plus `signIn`, `signOut` and `getAccessToken`. */
export function useAuth(): AuthContextValue {
  const client = useSSOJetClient()
  const state = useSyncExternalStore(client.subscribe, client.getState, client.getState)
  return useMemo<AuthContextValue>(() => {
    const signIn = (options?: SignInOptions) => client.signIn(options)
    const signOut = (options?: SignOutOptions) => client.signOut(options)
    return {
      isLoaded: state.isLoaded,
      isSignedIn: state.isSignedIn,
      user: state.user,
      error: state.error,
      signIn,
      signOut,
      getAccessToken: (options?: GetAccessTokenOptions) => client.getAccessToken(options),
      isLoading: !state.isLoaded,
      isAuthenticated: state.isSignedIn,
      login: signIn,
      logout: signOut,
    }
  }, [client, state])
}

/** The signed-in user, or null. */
export function useUser(): SSOJetUser | null {
  return useAuth().user
}
