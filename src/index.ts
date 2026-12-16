export { createSSOJetClient, SSOJetClient } from './client.js'
export { SignedIn, SignedOut } from './components.js'
export { DEFAULT_SCOPE, type SSOJetOptions } from './config.js'
export { SSOJetError, type SSOJetErrorCode } from './errors.js'
export {
  type AuthContextValue,
  SSOJetProvider,
  type SSOJetProviderProps,
  useAuth,
  useSSOJetClient,
  useUser,
} from './provider.js'
export type {
  GetAccessTokenOptions,
  SignInOptions,
  SignInResult,
  SignOutOptions,
  SSOJetListener,
  SSOJetState,
  SSOJetUser,
} from './types.js'
