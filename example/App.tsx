// A minimal app using every part of @ssojet/react-native. Replace the three
// values below with your SSOJet Native application's, then run
// `npx expo run:ios` or `npx expo run:android` (Expo Go cannot use the scheme).
import {
  SignedIn,
  SignedOut,
  SSOJetError,
  SSOJetProvider,
  useAuth,
  useUser,
} from '@ssojet/react-native'
import { useState } from 'react'
import { ActivityIndicator, Button, SafeAreaView, StyleSheet, Text } from 'react-native'

const SSOJET_DOMAIN = 'your-project.auth.ssojet.com'
const SSOJET_CLIENT_ID = 'your-native-client-id'
const REDIRECT_URI = 'com.example.ssojetdemo://callback'

// Your own API, called with the access token.
const API_URL = 'https://api.example.com/me'

export default function App() {
  return (
    <SSOJetProvider domain={SSOJET_DOMAIN} clientId={SSOJET_CLIENT_ID} redirectUri={REDIRECT_URI}>
      <SafeAreaView style={styles.container}>
        <Home />
      </SafeAreaView>
    </SSOJetProvider>
  )
}

function Home() {
  const { isLoaded, error, signIn, signOut, getAccessToken } = useAuth()
  const user = useUser()
  const [message, setMessage] = useState('')

  if (!isLoaded) return <ActivityIndicator />

  async function onSignIn(options?: Parameters<typeof signIn>[0]) {
    try {
      const result = await signIn(options)
      setMessage(result.status === 'cancelled' ? 'Sign-in cancelled' : '')
    } catch (err) {
      setMessage(err instanceof SSOJetError ? `${err.code}: ${err.message}` : String(err))
    }
  }

  async function callApi() {
    try {
      const token = await getAccessToken()
      if (!token) return setMessage('Signed out')
      const res = await fetch(API_URL, { headers: { Authorization: `Bearer ${token}` } })
      setMessage(`API answered ${res.status}`)
    } catch (err) {
      setMessage(err instanceof SSOJetError ? err.code : String(err))
    }
  }

  return (
    <>
      <SignedOut>
        <Button title="Sign in" onPress={() => onSignIn()} />
        <Button
          title="Sign in with a password prompt"
          onPress={() => onSignIn({ prompt: 'login' })}
        />
      </SignedOut>
      <SignedIn>
        <Text style={styles.title}>Hello {user?.name ?? user?.email ?? user?.sub}</Text>
        <Button title="Call API" onPress={callApi} />
        <Button title="Sign out" onPress={() => signOut()} />
      </SignedIn>
      {error ? <Text style={styles.error}>{error.code}</Text> : null}
      {message ? <Text>{message}</Text> : null}
    </>
  )
}

const styles = StyleSheet.create({
  container: { flex: 1, alignItems: 'center', justifyContent: 'center', gap: 12 },
  title: { fontSize: 18, fontWeight: '600' },
  error: { color: '#b00020' },
})
