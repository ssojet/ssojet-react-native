// An in-memory Keychain/Keystore. `items` is exported so tests can look at
// exactly what was stored, and every call records its options.
export const AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY = 1001
export const WHEN_UNLOCKED_THIS_DEVICE_ONLY = 1002

export const items = new Map<string, string>()

const KEY = /^[\w.-]+$/

export const isAvailableAsync = jest.fn(async () => true)
export const getItemAsync = jest.fn(async (key: string, _options?: unknown) => {
  if (!KEY.test(key)) throw new Error(`invalid key ${key}`)
  return items.get(key) ?? null
})
export const setItemAsync = jest.fn(async (key: string, value: string, _options?: unknown) => {
  if (!KEY.test(key)) throw new Error(`invalid key ${key}`)
  if (typeof value !== 'string') throw new Error('value must be a string')
  items.set(key, value)
})
export const deleteItemAsync = jest.fn(async (key: string, _options?: unknown) => {
  items.delete(key)
})
