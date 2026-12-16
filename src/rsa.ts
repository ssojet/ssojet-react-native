// RS256 (RSASSA-PKCS1-v1_5 with SHA-256, RFC 8017 §8.2.2) signature
// verification in plain JavaScript with BigInt.
//
// Why not `jose`: jose needs WebCrypto (`crypto.subtle`), which Hermes does not
// provide, and a WebCrypto polyfill is a native module of its own. Verifying
// one RSA signature needs only a modular exponentiation with the public key and
// a byte comparison, and every input is public, so there is nothing for a
// timing side channel to leak.
//
// The comparison is against the full expected encoding (RFC 8017 §8.2.2 step
// 3-4: "encode, then compare"), never a parse of the decrypted block. Parsing
// is what Bleichenbacher-style forgeries against low-exponent keys exploit.

import { sha256 } from './crypto.js'
import { base64UrlDecode, bigIntToBytes, bytesToBigInt } from './encoding.js'

/** DER prefix of DigestInfo for SHA-256 (RFC 8017 §9.2 note 1). */
const SHA256_DIGEST_INFO = Uint8Array.from([
  0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
  0x00, 0x04, 0x20,
])

const MIN_MODULUS_BITS = 2048
const MAX_MODULUS_BITS = 8192

export interface RsaPublicKey {
  n: bigint
  e: bigint
  /** Modulus length in bytes. */
  k: number
}

/** An RSA public JWK (RFC 7518 §6.3.1) as a key. Throws on anything unusable. */
export function importRsaJwk(jwk: Record<string, unknown>): RsaPublicKey {
  if (jwk.kty !== 'RSA') throw new Error('JWK is not an RSA key')
  if (typeof jwk.n !== 'string' || typeof jwk.e !== 'string') throw new Error('JWK lacks n or e')
  const nBytes = base64UrlDecode(jwk.n)
  const eBytes = base64UrlDecode(jwk.e)
  // A public exponent larger than 32 bits is never legitimate and would make
  // the exponentiation arbitrarily slow.
  if (eBytes.length === 0 || eBytes.length > 4) throw new Error('JWK exponent is out of range')
  const n = bytesToBigInt(nBytes)
  const e = bytesToBigInt(eBytes)
  const bits = n.toString(2).length
  if (bits < MIN_MODULUS_BITS || bits > MAX_MODULUS_BITS) {
    throw new Error(`RSA modulus of ${bits} bits is not accepted`)
  }
  if (e < 3n || e % 2n === 0n || n % 2n === 0n) throw new Error('RSA key is malformed')
  return { n, e, k: Math.ceil(bits / 8) }
}

function modPow(base: bigint, exponent: bigint, modulus: bigint): bigint {
  let result = 1n
  let b = base % modulus
  let e = exponent
  while (e > 0n) {
    if (e & 1n) result = (result * b) % modulus
    e >>= 1n
    b = (b * b) % modulus
  }
  return result
}

/** True when `signature` is a valid RS256 signature over `data` by `key`. */
export async function verifyRs256(
  key: RsaPublicKey,
  data: Uint8Array,
  signature: Uint8Array,
): Promise<boolean> {
  // RFC 8017 §8.2.2 step 1: the signature is exactly k bytes.
  if (signature.length !== key.k) return false
  const s = bytesToBigInt(signature)
  // §5.2.2 step 1: the representative must be smaller than n.
  if (s >= key.n) return false
  const em = bigIntToBytes(modPow(s, key.e, key.n), key.k)

  const hash = await sha256(data)
  const tLen = SHA256_DIGEST_INFO.length + hash.length
  // §9.2 step 3: at least 8 bytes of 0xff padding.
  if (key.k < tLen + 11) return false
  const expected = new Uint8Array(key.k)
  expected[0] = 0x00
  expected[1] = 0x01
  expected.fill(0xff, 2, key.k - tLen - 1)
  expected[key.k - tLen - 1] = 0x00
  expected.set(SHA256_DIGEST_INFO, key.k - tLen)
  expected.set(hash, key.k - hash.length)

  let diff = 0
  for (let i = 0; i < key.k; i++) diff |= (em[i] as number) ^ (expected[i] as number)
  return diff === 0
}
