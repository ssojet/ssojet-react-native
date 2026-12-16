<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://ssojet.com/images/logo-white.png">
    <source media="(prefers-color-scheme: light)" srcset="https://ssojet.com/images/logo-black.png">
    <img alt="SSOJet" src="https://ssojet.com/images/logo-black.png" width="220">
  </picture>

# @ssojet/react-native

**Add enterprise SSO login to a React Native or Expo app in minutes.**
OAuth 2.0 with PKCE in the system browser, ID tokens verified on the device,
tokens in the iOS Keychain and Android Keystore.

[![npm](https://img.shields.io/npm/v/@ssojet/react-native)](https://www.npmjs.com/package/@ssojet/react-native)
[![CI](https://github.com/ssojet/ssojet-react-native/actions/workflows/ci.yml/badge.svg)](https://github.com/ssojet/ssojet-react-native/actions/workflows/ci.yml)
[![MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)

</div>

---

## How it works

The app is a public OAuth client, as [RFC 8252](https://www.rfc-editor.org/rfc/rfc8252)
("OAuth 2.0 for Native Apps") describes. There is no backend in between and no
client secret in the app.

```
App ── signIn() ──▶ system browser ──▶ SSOJet (SAML, OIDC, Okta, Entra ID, ...)
    ◀── com.example.app://callback?code=...&state=... ──
App ── code + PKCE verifier ──▶ SSOJet /oauth2/token ──▶ access, refresh and ID tokens
    verifies the ID token (RS256, iss, aud, exp, nonce), stores tokens in the Keychain/Keystore
```

- **System browser only**: `ASWebAuthenticationSession` on iOS, Custom Tabs on
  Android, through [`expo-web-browser`](https://docs.expo.dev/versions/latest/sdk/webbrowser/).
  Never an embedded WebView.
- **PKCE (S256), `state` and `nonce`** are fresh 256-bit random values for
  every sign-in, from the platform CSPRNG.
- **The ID token is verified on the device** against SSOJet's published keys.
- **Tokens live in secure storage only**, through
  [`expo-secure-store`](https://docs.expo.dev/versions/latest/sdk/securestore/).
  There is no AsyncStorage fallback.
- **Access tokens refresh automatically**, one refresh at a time, with
  refresh-token rotation.

Using React on the web? [`@ssojet/react`](https://github.com/ssojet/ssojet-react)
has the same hooks and components, so screens can look alike.

## Requirements

- React Native 0.74 or later (Hermes or JavaScriptCore), React 18.2 or 19.
- Expo SDK 52 or later, or a bare React Native app with Expo modules installed
  (see [Bare React Native](#bare-react-native)).
- iOS 13+ and Android 7+ (what the Expo modules need).
- Developed and tested against Expo SDK 58 and React Native 0.89.

## Configure SSOJet

In the SSOJet dashboard:

1. Create an application and choose **Native** as the type.
2. Set its token endpoint authentication method to **none** (a public client).
   Without it, SSOJet treats the app as confidential and refuses to refresh
   tokens without a client secret, which a mobile app must never contain.
3. Add your redirect URI as an allowed callback URL, exactly as the app will
   send it, for example `com.example.myapp://callback`.
4. Copy the domain (e.g. `acme.auth.ssojet.com`) and the client ID.

Use a reverse-domain scheme you own (`com.example.myapp`), not a short word
like `myapp`, so another app is unlikely to register the same one
([RFC 8252 §7.1](https://www.rfc-editor.org/rfc/rfc8252#section-7.1)). PKCE
protects the code even if one does.

## Install

### Expo

```bash
npx expo install @ssojet/react-native expo-web-browser expo-secure-store expo-crypto
```

Set the scheme in `app.json` (no config plugin is needed):

```json
{
  "expo": {
    "scheme": "com.example.myapp"
  }
}
```

Expo Go cannot use a custom scheme; build a
[development build](https://docs.expo.dev/develop/development-builds/introduction/)
(`npx expo run:ios`, `npx expo run:android`) to test sign-in.

### Bare React Native

The package uses three Expo modules rather than its own native code. Add Expo
modules support to the app once, then install:

```bash
npx install-expo-modules@latest
npm install @ssojet/react-native expo-web-browser expo-secure-store expo-crypto
cd ios && pod install
```

Register the redirect scheme yourself.

iOS, `ios/<App>/Info.plist`:

```xml
<key>CFBundleURLTypes</key>
<array>
  <dict>
    <key>CFBundleURLSchemes</key>
    <array>
      <string>com.example.myapp</string>
    </array>
  </dict>
</array>
```

Android, `android/app/src/main/AndroidManifest.xml`, inside the main
`<activity>` (which should have `android:launchMode="singleTask"`):

```xml
<intent-filter>
  <action android:name="android.intent.action.VIEW" />
  <category android:name="android.intent.category.DEFAULT" />
  <category android:name="android.intent.category.BROWSABLE" />
  <data android:scheme="com.example.myapp" />
</intent-filter>
```

## Quick start

```tsx
import { SSOJetProvider, SignedIn, SignedOut, useAuth, useUser } from '@ssojet/react-native'
import { ActivityIndicator, Button, Text, View } from 'react-native'

export default function App() {
  return (
    <SSOJetProvider
      domain="acme.auth.ssojet.com"
      clientId="YOUR_CLIENT_ID"
      redirectUri="com.example.myapp://callback"
    >
      <Home />
    </SSOJetProvider>
  )
}

function Home() {
  const { isLoaded, signIn, signOut } = useAuth()
  const user = useUser()

  if (!isLoaded) return <ActivityIndicator />

  return (
    <View>
      <SignedOut>
        <Button title="Sign in" onPress={() => signIn()} />
      </SignedOut>
      <SignedIn>
        <Text>Hello {user?.name ?? user?.email}</Text>
        <Button title="Sign out" onPress={() => signOut()} />
      </SignedIn>
    </View>
  )
}
```

Call your API with a fresh access token:

```ts
const { getAccessToken } = useAuth()

const token = await getAccessToken() // refreshed first if it is about to expire
if (token) {
  await fetch('https://api.example.com/me', { headers: { Authorization: `Bearer ${token}` } })
}
```

Handle the result of a sign-in:

```ts
import { SSOJetError } from '@ssojet/react-native'

try {
  const result = await signIn()
  if (result.status === 'cancelled') return // the user closed the browser
} catch (err) {
  if (err instanceof SSOJetError) showMessage(err.code) // see Errors below
}
```

## Sign a user in through one customer's identity provider

```ts
signIn({ connectionId: 'conn_123' })      // straight to one connection
signIn({ loginHint: 'jane@acme.com' })    // route by email domain
signIn({ prompt: 'login' })               // ask for credentials even if SSOJet has a session
```

## API

### `<SSOJetProvider>`

| Prop | Default | |
|---|---|---|
| `domain` | required | Your SSOJet domain, e.g. `acme.auth.ssojet.com`. https only. |
| `clientId` | required | The Native application's client ID. |
| `redirectUri` | required | Registered callback URL, e.g. `com.example.myapp://callback`. Compared exactly with where the browser returns. No query or fragment. |
| `scope` | `openid profile email offline_access` | Must include `openid`. `offline_access` is what gets a refresh token. |
| `issuer` | `https://<domain>/` | Only for the `/v1/` endpoints (`https://<domain>/v1/`) or a custom token issuer. |
| `authorizationParams` | `{}` | Extra parameters for every sign-in (e.g. `ui_locales`). Cannot override `state`, `nonce`, PKCE or the redirect. |
| `postLogoutRedirectUri` | `redirectUri` | Used once SSOJet supports federated sign-out (see [Signing out](#signing-out)). |
| `clockToleranceSec` | `60` | Allowed clock skew when checking token times. |
| `refreshLeewaySec` | `60` | Refresh this long before the access token expires. |
| `timeoutMs` | `15000` | Timeout for each request to SSOJet. |
| `keychainAccessible` | `AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY` | iOS keychain class, an `expo-secure-store` constant. `WHEN_UNLOCKED_THIS_DEVICE_ONLY` is stricter but stops background refresh while the phone is locked. |
| `keychainService` | expo-secure-store's | iOS keychain service name. |
| `fetch` | global `fetch` | Override for tests or a custom network stack. |
| `client` | | Instead of the props above: a client from `createSSOJetClient()`. |

Options are read once, when the provider mounts.

### `useAuth()`

| Field | |
|---|---|
| `isLoaded` | False until the stored session has been read from the keychain (a few milliseconds after launch). Show a splash screen until then. |
| `isSignedIn` | True when there is a session. |
| `user` | `{ sub, email?, name?, claims }` from the verified ID token, or null. Same shape as in `@ssojet/react`. |
| `error` | The last error from a background operation (restoring the session, an interrupted sign-in, an ended session), or null. |
| `signIn(options?)` | Opens the system browser. Resolves `{ status: 'signed_in', user }` or `{ status: 'cancelled' }`; rejects with `SSOJetError`. Options: `connectionId`, `loginHint`, `prompt`, `params`, `ephemeralSession`. |
| `signOut(options?)` | Deletes every stored token. See [Signing out](#signing-out). |
| `getAccessToken(options?)` | A valid access token, refreshing first when needed; `null` when signed out or the session has ended. `{ forceRefresh: true }` refreshes regardless. Rejects with `network_error` or `refresh_failed` on a transient failure (the user stays signed in). |
| `isLoading`, `isAuthenticated`, `login`, `logout` | Aliases with the names `@ssojet/react` uses, so shared code reads the same. |

### `useUser()`

The signed-in user, or null.

### `<SignedIn>` and `<SignedOut>`

Render their children only once the session is known to be signed in, or
signed out. Neither renders anything while `isLoaded` is false.

### `createSSOJetClient(options)` and `useSSOJetClient()`

The client behind the provider, for code outside React (an API layer, a
background task):

```ts
import { createSSOJetClient, SSOJetProvider } from '@ssojet/react-native'

export const ssojet = createSSOJetClient({ domain, clientId, redirectUri })

// <SSOJetProvider client={ssojet}>...</SSOJetProvider>
const token = await ssojet.getAccessToken()
```

It also has `getState()`, `subscribe(listener)`, `initialize()`, and
`handleRedirectUrl(url)` for an app whose own deep-link router receives the
redirect.

## Signing out

`signOut()` deletes the access, refresh and ID tokens from the device first,
always, then:

- revokes the refresh token, if SSOJet advertises a `revocation_endpoint`;
- ends the SSOJet browser session in the system browser, if SSOJet advertises
  an `end_session_endpoint` (skip with `signOut({ federated: false })`).

SSOJet advertises neither today, so sign-out is local: the refresh token stays
valid on the server until it expires, and SSOJet's own session cookie in the
system browser remains. The next `signIn()` may then complete without asking
for a password. If the user must re-enter credentials, use
`signIn({ prompt: 'login' })`, or on iOS `signIn({ ephemeralSession: true })`
(a private browser session that shares no cookies with Safari). Both endpoints
are read from discovery at run time, so they start working without an app
update once SSOJet publishes them.

## App restarts and interrupted sign-ins

- The session is restored from the keychain on launch with no network
  request. The ID token's signature was checked when it was stored; on launch
  only its issuer and audience are checked against the current configuration.
- Android may stop the app while the browser is open. The pending sign-in
  (`state`, `nonce`, PKCE verifier) is kept in secure storage for ten minutes,
  and the provider finishes it when the app is relaunched from the redirect.
- If secure storage cannot be read (for example after an Android lock-screen
  change invalidates the Keystore key), the stored session is deleted and the
  user is signed out, with `error.code === 'storage_unavailable'`.

## Errors

Everything rejects with `SSOJetError`, which has a `code`, and `oauthError`
when SSOJet sent an OAuth error.

| `code` | Meaning |
|---|---|
| `invalid_config` | An option is unusable (missing `clientId`, an `http` domain, a redirect URI with a query, a reserved parameter). |
| `storage_unavailable` | The Keychain/Keystore cannot be used. The package never falls back to anything else. |
| `network_error` | A request to SSOJet did not complete. |
| `discovery_failed` | SSOJet's OpenID configuration was missing, for another issuer, or not https. |
| `login_in_progress` | `signIn()` was called while a sign-in was open. |
| `login_failed` | SSOJet returned an error (`oauthError`, e.g. `access_denied`), or the redirect was malformed. |
| `state_mismatch` | The response does not belong to the request the app made. Nothing was exchanged. |
| `redirect_mismatch` | The browser returned somewhere other than `redirectUri`. |
| `token_exchange_failed` | SSOJet refused the authorization code. |
| `invalid_id_token` | The ID token failed verification. Nothing was stored. |
| `refresh_failed` | A refresh failed for a reason other than an ended session. The user stays signed in. |
| `session_expired` | The refresh token was refused. The user has been signed out (also reported through `useAuth().error`). |
| `missing_provider` | A hook was used outside `<SSOJetProvider>`. |

## Troubleshooting

| Symptom | Cause |
|---|---|
| The browser does not return to the app | The scheme is not registered (`app.json` `scheme`, or `Info.plist` / `AndroidManifest.xml` in a bare app), or you are in Expo Go. |
| SSOJet shows "invalid redirect_uri" | `redirectUri` differs from the callback URL registered in SSOJet. They must match character for character. |
| `token_exchange_failed` with `invalid_client` | The SSOJet application is not a public (Native) client. |
| `refresh_failed` with `oauthError: 'invalid_client'` | The application's token endpoint authentication method is not **none**, so SSOJet demands a client secret on refresh. |
| `storage_unavailable` on the web or a simulator without a passcode | expo-secure-store is not available there. This package targets iOS and Android. |
| Signed straight back in after signing out | SSOJet's browser session is still alive. See [Signing out](#signing-out). |

## Universal links / App Links

`redirectUri` may be an `https` URL that the app claims through iOS Universal
Links or Android App Links. Custom schemes are the tested path; https redirects
depend on platform support in `ASWebAuthenticationSession` (iOS 17.4+) and in
`expo-web-browser`, so test them on real devices before relying on them.

## Example

[`example/`](./example) is a minimal Expo app using every part of the API.

## Security

How each threat is handled is in [SECURITY.md](./SECURITY.md). Please report
security issues privately, as described there.

## License

[MIT](./LICENSE) © SSOJet
