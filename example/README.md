# @ssojet/react-native example

A minimal Expo app. It is not run in CI.

1. In SSOJet, create a **Native** application with token endpoint
   authentication **none**, and add `com.example.ssojetdemo://callback` as a
   callback URL.
2. Put the domain and client ID in `App.tsx`.
3. From the repository root: `pnpm build`. Then here: `npm install` and
   `npx expo run:ios` or `npx expo run:android`.
