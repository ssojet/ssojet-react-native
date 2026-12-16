# Security Policy

## Supported versions

Only the latest released version of `@ssojet/react-native` receives security fixes.

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Use GitHub private vulnerability reporting:
<https://github.com/ssojet/ssojet-react-native/security/advisories/new>

Include what you found, how to reproduce it, and the affected version. We aim to
acknowledge a report within 3 business days and will keep you updated until it is fixed.

## Scope

This package signs users in on a phone, so reports about any of these are especially welcome:

- a way to complete a sign-in with a `state`, `nonce` or PKCE verifier the app did not create;
- an ID token accepted with a bad signature, another issuer or audience, an expired time, or an algorithm other than RS256;
- a token written anywhere but the iOS Keychain / Android Keystore, or left behind after `signOut()`;
- a redirect accepted from a URL that is not exactly the configured `redirectUri`;
- a request carrying a token sent to anything but SSOJet over https.

Issues in the SSOJet service itself (the authorization server) belong with SSOJet support, not here.

## How the package is built to be safe

| Threat | Defence |
|---|---|
| Stolen authorization code (another app registers the same URL scheme) | PKCE with S256 on every sign-in (RFC 7636); a fresh 256-bit verifier each time; `plain` is never sent. |
| Login CSRF / injected response | A fresh 256-bit `state`, compared before anything else in the response is read. Repeated parameters are refused. |
| ID token replay | A fresh `nonce` per sign-in, required in the ID token. |
| Forged ID token | RS256 signature checked against SSOJet's JWKS; `alg: none`, HMAC and every other algorithm refused; `iss`, `aud`, `azp`, `exp`, `iat`, `nbf`, `sub` checked (OIDC Core §3.1.3.7). Keys under 2048 bits refused. The RSA check compares the full PKCS#1 v1.5 encoding, so Bleichenbacher-style forgeries do not parse. |
| Mix-up (another issuer answers) | Discovery must declare exactly the configured issuer; an `iss` response parameter (RFC 9207) must match. |
| Embedded browser credential theft | The system browser only (ASWebAuthenticationSession, Custom Tabs). Never a WebView (RFC 8252 §8.12). |
| Token theft from device storage | Keychain / Keystore via expo-secure-store, `AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY` by default (no iCloud sync, no restore to another device). No plaintext fallback: if secure storage is unavailable, sign-in fails. |
| Refresh token reuse | Rotation: the newest refresh token is written first; one refresh at a time; a refused refresh token ends the session and deletes everything. |
| Downgrade to http | Every endpoint must be https, checked at discovery and again before each request. |
| Leaking tokens to logs | The package never logs. |
