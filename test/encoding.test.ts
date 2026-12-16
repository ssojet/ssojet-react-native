import {
  base64UrlDecode,
  base64UrlEncode,
  bigIntToBytes,
  bytesToBigInt,
  utf8Decode,
  utf8Encode,
} from '../src/encoding'

describe('base64url', () => {
  it('round-trips every length against Node', () => {
    for (let len = 0; len < 70; len++) {
      const bytes = new Uint8Array(require('node:crypto').randomBytes(len))
      const enc = base64UrlEncode(bytes)
      expect(enc).toBe(Buffer.from(bytes).toString('base64url'))
      expect(Array.from(base64UrlDecode(enc))).toEqual(Array.from(bytes))
    }
  })

  it.each(['ab=', 'a+b', 'a/b', 'a b', 'abcde', 'ab\n'])('rejects %j', (input) => {
    expect(() => base64UrlDecode(input)).toThrow()
  })

  it('rejects a non-canonical final character', () => {
    // "QQ" is the canonical encoding of "A"; "QR" carries stray low bits.
    expect(() => base64UrlDecode('QR')).toThrow()
    expect(utf8Decode(base64UrlDecode('QQ'))).toBe('A')
  })
})

describe('utf8', () => {
  it('round-trips multilingual text and emoji', () => {
    const text = 'Jöhn Ðoe 山田 😀'
    expect(utf8Decode(utf8Encode(text))).toBe(text)
    expect(Array.from(utf8Encode(text))).toEqual(Array.from(Buffer.from(text, 'utf8')))
  })

  it.each([[[0xc0, 0x80]], [[0xe0, 0x80, 0x80]], [[0xed, 0xa0, 0x80]], [[0xff]], [[0xc3]]])(
    'rejects malformed sequence %j',
    (bytes) => {
      expect(() => utf8Decode(Uint8Array.from(bytes))).toThrow()
    },
  )
})

describe('bigint conversion', () => {
  it('round-trips and refuses overflow', () => {
    const bytes = Uint8Array.from([0, 1, 2, 255])
    expect(Array.from(bigIntToBytes(bytesToBigInt(bytes), 4))).toEqual([0, 1, 2, 255])
    expect(() => bigIntToBytes(256n, 1)).toThrow()
  })
})
