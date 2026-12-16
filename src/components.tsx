import type { ReactNode } from 'react'
import { useAuth } from './provider.js'

/** Renders its children only once the user is known to be signed in. */
export function SignedIn({ children }: { children?: ReactNode }) {
  const { isLoaded, isSignedIn } = useAuth()
  return isLoaded && isSignedIn ? children : null
}

/** Renders its children only once the user is known to be signed out. */
export function SignedOut({ children }: { children?: ReactNode }) {
  const { isLoaded, isSignedIn } = useAuth()
  return isLoaded && !isSignedIn ? children : null
}
