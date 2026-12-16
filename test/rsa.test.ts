import { constants, createHash, createSign, generateKeyPairSync, privateEncrypt } from 'node:crypto'
import { importRsaJwk, verifyRs256 } from '../src/rsa'
import { rsaKey } from './support/idp'

const DIGEST_INFO = Buffer.from('3031300d060960864801650304020105000420', 'hex')

/** A raw RSA signature over an arbitrary encoded message (for forgery tests). */
function rawSign(privateKey: Parameters<typeof privateEncrypt>[0], em: Buffer): Uint8Array {
  return new Uint8Array(
    privateEncrypt({ key: privateKey as never, padding: constants.RSA_NO_PADDING }, em),
  )
}

function emFor(k: number, t: Buffer, padLen = k - t.length - 3): Buffer {
  return Buffer.concat([
    Buffer.from([0, 1]),
    Buffer.alloc(padLen, 0xff),
    Buffer.from([0]),
    t,
    Buffer.alloc(k - 3 - padLen - t.length, 0),
  ])
}

describe('RS256 verification without WebCrypto', () => {
  const { privateKey, jwk } = rsaKey()
  const key = importRsaJwk(jwk)
  const data = new TextEncoder().encode('header.payload')
  const good = new Uint8Array(createSign('RSA-SHA256').update(data).sign(privateKey))

  it('accepts a genuine signature even with crypto.subtle removed', async () => {
    const saved = globalThis.crypto
    Object.defineProperty(globalThis, 'crypto', { value: undefined, configurable: true })
    try {
      await expect(verifyRs256(key, data, good)).resolves.toBe(true)
    } finally {
      Object.defineProperty(globalThis, 'crypto', { value: saved, configurable: true })
    }
  })

  it('rejects other data, a flipped bit, and wrong lengths', async () => {
    await expect(verifyRs256(key, new TextEncoder().encode('header.payloaD'), good)).resolves.toBe(
      false,
    )
    const flipped = good.slice()
    flipped[10] = (flipped[10] as number) ^ 1
    await expect(verifyRs256(key, data, flipped)).resolves.toBe(false)
    await expect(verifyRs256(key, data, good.slice(1))).resolves.toBe(false)
    await expect(verifyRs256(key, data, new Uint8Array([0, ...good]))).resolves.toBe(false)
  })

  it('rejects a signature representative >= n', async () => {
    const big = new Uint8Array(key.k).fill(0xff)
    await expect(verifyRs256(key, data, big)).resolves.toBe(false)
  })

  describe('encodings a lenient parser would accept', () => {
    const k = key.k
    const hash = createHash('sha256').update(data).digest()
    const t = Buffer.concat([DIGEST_INFO, hash])

    it('the correct encoding verifies (sanity)', async () => {
      await expect(verifyRs256(key, data, rawSign(privateKey, emFor(k, t)))).resolves.toBe(true)
    })

    it('rejects garbage after the hash (Bleichenbacher 2006)', async () => {
      const em = emFor(k, Buffer.concat([t, Buffer.from('garbage')]), 8)
      await expect(verifyRs256(key, data, rawSign(privateKey, em))).resolves.toBe(false)
    })

    it('rejects another hash algorithm in DigestInfo (SHA-1)', async () => {
      const sha1Info = Buffer.from('3021300906052b0e03021a05000414', 'hex')
      const em = emFor(k, Buffer.concat([sha1Info, createHash('sha1').update(data).digest()]))
      await expect(verifyRs256(key, data, rawSign(privateKey, em))).resolves.toBe(false)
    })

    it('rejects block type 2 and non-0xff padding', async () => {
      const em = emFor(k, t)
      em[1] = 2
      await expect(verifyRs256(key, data, rawSign(privateKey, em))).resolves.toBe(false)
      const em2 = emFor(k, t)
      em2[5] = 0xfe
      await expect(verifyRs256(key, data, rawSign(privateKey, em2))).resolves.toBe(false)
    })
  })
})

describe('importRsaJwk', () => {
  it('refuses keys under 2048 bits', () => {
    const { publicKey } = generateKeyPairSync('rsa', { modulusLength: 1024 })
    expect(() =>
      importRsaJwk(publicKey.export({ format: 'jwk' }) as Record<string, unknown>),
    ).toThrow(/1024 bits/)
  })

  it('refuses non-RSA keys and absurd exponents', () => {
    const { jwk } = rsaKey()
    expect(() => importRsaJwk({ ...jwk, kty: 'EC' })).toThrow()
    expect(() => importRsaJwk({ ...jwk, e: 'AQAAAAAB' })).toThrow(/exponent/)
    expect(() => importRsaJwk({ ...jwk, e: 'Ag' })).toThrow()
    expect(() => importRsaJwk({ kty: 'RSA' })).toThrow()
  })
})
