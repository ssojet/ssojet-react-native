import * as ExpoCrypto from 'expo-crypto'
import { base64UrlEncode, utf8Encode } from './encoding.js'

/**
 * Random bytes from the platform CSPRNG (SecRandomCopyBytes on iOS,
 * SecureRandom on Android) via expo-crypto. Never Math.random.
 */
export function randomBytes(length: number): Uint8Array {
  const bytes = ExpoCrypto.getRandomBytes(length)
  if (!(bytes instanceof Uint8Array) || bytes.length !== length) {
    throw new Error('expo-crypto returned no random bytes')
  }
  return bytes
}

/** 32 random bytes as base64url: 43 characters, 256 bits of entropy. */
export function randomToken(): string {
  return base64UrlEncode(randomBytes(32))
}

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const digest = await ExpoCrypto.digest(ExpoCrypto.CryptoDigestAlgorithm.SHA256, data)
  return new Uint8Array(digest)
}

export interface Pkce {
  codeVerifier: string
  codeChallenge: string
  codeChallengeMethod: 'S256'
}

/** RFC 7636: a 43-character verifier and its S256 challenge. `plain` is never used. */
export async function createPkce(): Promise<Pkce> {
  const codeVerifier = randomToken()
  const codeChallenge = base64UrlEncode(await sha256(utf8Encode(codeVerifier)))
  return { codeVerifier, codeChallenge, codeChallengeMethod: 'S256' }
}
