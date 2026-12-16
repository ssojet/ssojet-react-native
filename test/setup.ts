import * as Crypto from './mocks/expo-crypto'
import * as SecureStore from './mocks/expo-secure-store'
import * as WebBrowser from './mocks/expo-web-browser'

// Every test starts with an empty keychain and the default behaviour of
// each native module, whatever the previous test changed.
beforeEach(() => {
  jest.restoreAllMocks()
  jest.clearAllMocks()
  SecureStore.items.clear()
  SecureStore.isAvailableAsync.mockImplementation(async () => true)
  SecureStore.getItemAsync.mockImplementation(
    async (key: string) => SecureStore.items.get(key) ?? null,
  )
  SecureStore.setItemAsync.mockImplementation(async (key: string, value: string) => {
    SecureStore.items.set(key, value)
  })
  SecureStore.deleteItemAsync.mockImplementation(async (key: string) => {
    SecureStore.items.delete(key)
  })
  WebBrowser.openAuthSessionAsync.mockImplementation(async () => ({ type: 'cancel' as const }))
  Crypto.getRandomBytes.mockImplementation(
    (n: number) => new Uint8Array(require('node:crypto').randomBytes(n)),
  )
})
