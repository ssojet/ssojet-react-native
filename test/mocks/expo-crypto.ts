// Stands in for the native module with Node's crypto: same contract
// (CSPRNG bytes, SHA-256 digest), no native code.
import { createHash, randomBytes } from 'node:crypto'

export const CryptoDigestAlgorithm = { SHA256: 'SHA-256' } as const

export const getRandomBytes = jest.fn((n: number) => new Uint8Array(randomBytes(n)))

export const digest = jest.fn(async (algorithm: string, data: Uint8Array) => {
  if (algorithm !== 'SHA-256') throw new Error(`unexpected algorithm ${algorithm}`)
  const out = createHash('sha256').update(data).digest()
  return out.buffer.slice(out.byteOffset, out.byteOffset + out.byteLength)
})
