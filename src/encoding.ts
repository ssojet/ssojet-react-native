// Self-contained so the package needs neither Node's Buffer nor a global
// atob/btoa/TextDecoder, none of which every Hermes version provides.

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
const LOOKUP: Record<string, number> = {}
for (let i = 0; i < ALPHABET.length; i++) LOOKUP[ALPHABET.charAt(i)] = i

/** Bytes to unpadded base64url (RFC 4648 §5). */
export function base64UrlEncode(bytes: Uint8Array): string {
  let out = ''
  let i = 0
  for (; i + 2 < bytes.length; i += 3) {
    const n =
      ((bytes[i] as number) << 16) | ((bytes[i + 1] as number) << 8) | (bytes[i + 2] as number)
    out +=
      ALPHABET.charAt((n >> 18) & 63) +
      ALPHABET.charAt((n >> 12) & 63) +
      ALPHABET.charAt((n >> 6) & 63) +
      ALPHABET.charAt(n & 63)
  }
  const rest = bytes.length - i
  if (rest === 1) {
    const n = (bytes[i] as number) << 16
    out += ALPHABET.charAt((n >> 18) & 63) + ALPHABET.charAt((n >> 12) & 63)
  } else if (rest === 2) {
    const n = ((bytes[i] as number) << 16) | ((bytes[i + 1] as number) << 8)
    out +=
      ALPHABET.charAt((n >> 18) & 63) +
      ALPHABET.charAt((n >> 12) & 63) +
      ALPHABET.charAt((n >> 6) & 63)
  }
  return out
}

/**
 * Strict unpadded base64url to bytes. Anything else (padding, `+`, `/`,
 * whitespace, a dangling character, non-zero trailing bits) throws: a JWT
 * segment has exactly one valid encoding, so it has exactly one accepted form.
 */
export function base64UrlDecode(input: string): Uint8Array {
  if (input.length % 4 === 1) throw new Error('Invalid base64url length')
  const out = new Uint8Array(Math.floor((input.length * 3) / 4))
  let buffer = 0
  let bits = 0
  let j = 0
  for (let i = 0; i < input.length; i++) {
    const v = LOOKUP[input.charAt(i)]
    if (v === undefined) throw new Error('Invalid base64url character')
    buffer = (buffer << 6) | v
    bits += 6
    if (bits >= 8) {
      bits -= 8
      out[j++] = (buffer >> bits) & 0xff
    }
  }
  if (bits > 0 && (buffer & ((1 << bits) - 1)) !== 0) throw new Error('Non-canonical base64url')
  return out
}

/** UTF-8 bytes to a string. Rejects malformed sequences. */
export function utf8Decode(bytes: Uint8Array): string {
  let out = ''
  let i = 0
  while (i < bytes.length) {
    const b0 = bytes[i++] as number
    let cp: number
    if (b0 < 0x80) {
      cp = b0
    } else if (b0 >= 0xc2 && b0 < 0xe0) {
      cp = ((b0 & 0x1f) << 6) | cont(bytes, i++)
    } else if (b0 >= 0xe0 && b0 < 0xf0) {
      cp = ((b0 & 0x0f) << 12) | (cont(bytes, i++) << 6) | cont(bytes, i++)
      if (cp < 0x800 || (cp >= 0xd800 && cp < 0xe000)) throw new Error('Invalid UTF-8')
    } else if (b0 >= 0xf0 && b0 < 0xf5) {
      cp =
        ((b0 & 0x07) << 18) | (cont(bytes, i++) << 12) | (cont(bytes, i++) << 6) | cont(bytes, i++)
      if (cp < 0x10000 || cp > 0x10ffff) throw new Error('Invalid UTF-8')
    } else {
      throw new Error('Invalid UTF-8')
    }
    out += String.fromCodePoint(cp)
  }
  return out
}

function cont(bytes: Uint8Array, i: number): number {
  const b = bytes[i]
  if (b === undefined || (b & 0xc0) !== 0x80) throw new Error('Invalid UTF-8')
  return b & 0x3f
}

/** A string to UTF-8 bytes. */
export function utf8Encode(input: string): Uint8Array {
  const out: number[] = []
  for (const ch of input) {
    const cp = ch.codePointAt(0) as number
    if (cp < 0x80) out.push(cp)
    else if (cp < 0x800) out.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f))
    else if (cp < 0x10000)
      out.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f))
    else
      out.push(
        0xf0 | (cp >> 18),
        0x80 | ((cp >> 12) & 0x3f),
        0x80 | ((cp >> 6) & 0x3f),
        0x80 | (cp & 0x3f),
      )
  }
  return Uint8Array.from(out)
}

/** Big-endian unsigned bytes to a BigInt. */
export function bytesToBigInt(bytes: Uint8Array): bigint {
  let n = 0n
  for (const b of bytes) n = (n << 8n) | BigInt(b)
  return n
}

/** A non-negative BigInt to exactly `length` big-endian bytes. Throws if it does not fit. */
export function bigIntToBytes(n: bigint, length: number): Uint8Array {
  const out = new Uint8Array(length)
  let v = n
  for (let i = length - 1; i >= 0; i--) {
    out[i] = Number(v & 0xffn)
    v >>= 8n
  }
  if (v !== 0n) throw new Error('Integer too large')
  return out
}
