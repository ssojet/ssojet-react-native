// The bundle runs on Hermes inside a mobile app. It must not depend on Node
// or browser-only APIs, must not keep tokens anywhere but the secure store,
// and must not carry anything that looks like a client secret.
import { readFileSync } from 'node:fs'

const FORBIDDEN = [
  [/from ['"]node:|require\(['"]node:/, 'imports a Node built-in'],
  [/\bBuffer\b/, 'uses Node Buffer'],
  [/crypto\.subtle|\bjose\b/, 'needs WebCrypto (absent on Hermes)'],
  [/\bnew URL\(|URLSearchParams/, "uses React Native's non-validating URL shim"],
  [/\batob\(|\bbtoa\(|TextDecoder/, 'relies on a global that older Hermes lacks'],
  [/Math\.random/, 'uses a non-cryptographic random source'],
  [
    /AsyncStorage|async-storage|localStorage|sessionStorage|react-native-mmkv/,
    'touches non-secure storage',
  ],
  [/WebView/, 'uses an embedded WebView (RFC 8252 §8.12 forbids it)'],
  [/clientSecret|client_secret['"]?\s*:/, 'sends a client secret'],
  [/code_challenge_method['"]?\s*:\s*['"]plain/, 'uses PKCE plain'],
  [/\beval\s*\(|new Function\s*\(/, 'evaluates strings as code'],
  [
    /console\.(log|warn|error|info|debug)/,
    'logs to the console (tokens could leak to device logs)',
  ],
]

let failed = false
for (const file of ['dist/index.js', 'dist/index.cjs']) {
  const src = readFileSync(file, 'utf8')
  for (const [re, why] of FORBIDDEN) {
    if (re.test(src)) {
      console.log(`FAIL ${file}: ${why}`)
      failed = true
    }
  }
}
const pkg = JSON.parse(readFileSync('package.json', 'utf8'))
const deps = Object.keys(pkg.dependencies ?? {})
if (deps.length) {
  console.log(`FAIL package.json has runtime dependencies: ${deps.join(', ')}`)
  failed = true
}
if (!failed)
  console.log('OK: bundle is Hermes-safe, keeps tokens in secure storage only, has no secrets')
process.exit(failed ? 1 : 0)
