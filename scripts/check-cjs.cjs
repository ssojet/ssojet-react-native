// The CommonJS build must load and export the public API. The native
// modules it imports are stubbed: only the shape of the exports is checked.
const Module = require('node:module')
const stubs = new Set(['react-native', 'expo-crypto', 'expo-secure-store', 'expo-web-browser'])
const load = Module._load
Module._load = function (request, ...rest) {
  if (stubs.has(request)) return {}
  return load.call(this, request, ...rest)
}
const m = require('../dist/index.cjs')
const expected = [
  'SSOJetProvider',
  'useAuth',
  'useUser',
  'useSSOJetClient',
  'SignedIn',
  'SignedOut',
  'createSSOJetClient',
  'SSOJetClient',
  'SSOJetError',
]
const missing = expected.filter((name) => typeof m[name] !== 'function')
if (missing.length) {
  console.log(`FAIL dist/index.cjs is missing: ${missing.join(', ')}`)
  process.exit(1)
}
console.log('OK: dist/index.cjs exports the public API')
