import { createHmac, generateKeyPairSync } from 'node:crypto'
import { SSOJetError } from '../src/errors'
import { JwksCache, verifyIdToken } from '../src/jwt'
import { CLIENT_ID, FakeIdp, ISSUER, nowSec, signJwt } from './support/idp'

function b64url(s: string | Buffer) {
  return Buffer.from(s).toString('base64url')
}

function setup() {
  const idp = new FakeIdp()
  const http = { fetch: idp.fetch, timeoutMs: 1000 }
  let clock = Date.now()
  const jwks = new JwksCache(
    http,
    async () => idp.discovery.jwks_uri as string,
    () => clock,
  )
  const check = {
    issuer: ISSUER,
    clientId: CLIENT_ID,
    clockToleranceSec: 60,
    nonce: 'nonce-1',
    nowSec: nowSec(),
  }
  return {
    idp,
    jwks,
    check,
    advance: (ms: number) => {
      clock += ms
    },
  }
}

async function expectInvalid(p: Promise<unknown>, message?: RegExp) {
  const err = await p.then(
    () => null,
    (e: unknown) => e,
  )
  expect(err).toBeInstanceOf(SSOJetError)
  expect((err as SSOJetError).code).toBe('invalid_id_token')
  if (message) expect((err as SSOJetError).message).toMatch(message)
}

describe('verifyIdToken', () => {
  it('accepts a valid token and returns its claims', async () => {
    const { idp, jwks, check } = setup()
    const claims = await verifyIdToken(idp.idToken({ nonce: 'nonce-1' }), jwks, check)
    expect(claims).toMatchObject({ sub: 'user-1', email: 'jane@example.com', iss: ISSUER })
  })

  it('rejects a bad signature (payload changed after signing)', async () => {
    const { idp, jwks, check } = setup()
    const [h, , s] = idp.idToken({ nonce: 'nonce-1' }).split('.')
    const forged = b64url(
      JSON.stringify({
        iss: ISSUER,
        sub: 'admin',
        aud: CLIENT_ID,
        exp: nowSec() + 60,
        iat: nowSec(),
        nonce: 'nonce-1',
      }),
    )
    await expectInvalid(verifyIdToken(`${h}.${forged}.${s}`, jwks, check), /signature/)
  })

  it('rejects a token signed by another key under the same kid', async () => {
    const { jwks, check } = setup()
    const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
    const token = signJwt(
      {
        iss: ISSUER,
        sub: 'u',
        aud: CLIENT_ID,
        exp: nowSec() + 60,
        iat: nowSec(),
        nonce: 'nonce-1',
      },
      privateKey,
    )
    await expectInvalid(verifyIdToken(token, jwks, check), /signature/)
  })

  it('rejects alg "none"', async () => {
    const { jwks, check } = setup()
    const payload = {
      iss: ISSUER,
      sub: 'u',
      aud: CLIENT_ID,
      exp: nowSec() + 60,
      iat: nowSec(),
      nonce: 'nonce-1',
    }
    const token = `${b64url(JSON.stringify({ alg: 'none' }))}.${b64url(JSON.stringify(payload))}.`
    await expectInvalid(verifyIdToken(token, jwks, check))
    const token2 = `${b64url(JSON.stringify({ alg: 'none' }))}.${b64url(JSON.stringify(payload))}.AA`
    await expectInvalid(verifyIdToken(token2, jwks, check), /algorithm "none"/)
  })

  it('rejects HS256 signed with the public key (algorithm confusion)', async () => {
    const { idp, jwks, check } = setup()
    const header = b64url(JSON.stringify({ alg: 'HS256', kid: 'key-1' }))
    const payload = b64url(
      JSON.stringify({
        iss: ISSUER,
        sub: 'u',
        aud: CLIENT_ID,
        exp: nowSec() + 60,
        iat: nowSec(),
        nonce: 'nonce-1',
      }),
    )
    const mac = createHmac('sha256', JSON.stringify(idp.key.jwk))
      .update(`${header}.${payload}`)
      .digest()
    await expectInvalid(verifyIdToken(`${header}.${payload}.${b64url(mac)}`, jwks, check), /HS256/)
  })

  it.each(['RS384', 'PS256', 'ES256', 'RS256 ', 'rs256'])('rejects alg %j', async (alg) => {
    const { idp, jwks, check } = setup()
    await expectInvalid(
      verifyIdToken(idp.idToken({ nonce: 'nonce-1' }, { alg, kid: 'key-1' }), jwks, check),
    )
  })

  it('rejects a critical header', async () => {
    const { idp, jwks, check } = setup()
    const token = idp.idToken({ nonce: 'nonce-1' }, { alg: 'RS256', kid: 'key-1', crit: ['exp'] })
    await expectInvalid(verifyIdToken(token, jwks, check), /critical/)
  })

  it('rejects the wrong issuer', async () => {
    const { idp, jwks, check } = setup()
    await expectInvalid(
      verifyIdToken(idp.idToken({ nonce: 'nonce-1', iss: 'https://evil.example/' }), jwks, check),
      /issuer/,
    )
    // Exact match: no trailing-slash leniency.
    await expectInvalid(
      verifyIdToken(idp.idToken({ nonce: 'nonce-1', iss: ISSUER.slice(0, -1) }), jwks, check),
      /issuer/,
    )
  })

  it('rejects the wrong audience', async () => {
    const { idp, jwks, check } = setup()
    await expectInvalid(
      verifyIdToken(idp.idToken({ nonce: 'nonce-1', aud: 'other-client' }), jwks, check),
      /audience/,
    )
    await expectInvalid(
      verifyIdToken(idp.idToken({ nonce: 'nonce-1', aud: [CLIENT_ID, 'other'] }), jwks, check),
      /authorized party/,
    )
    await expectInvalid(
      verifyIdToken(
        idp.idToken({ nonce: 'nonce-1', aud: [CLIENT_ID, 'other'], azp: 'other' }),
        jwks,
        check,
      ),
      /authorized party/,
    )
    await expect(
      verifyIdToken(
        idp.idToken({ nonce: 'nonce-1', aud: [CLIENT_ID, 'other'], azp: CLIENT_ID }),
        jwks,
        check,
      ),
    ).resolves.toBeTruthy()
  })

  it('rejects an expired token, honouring the clock tolerance', async () => {
    const { idp, jwks, check } = setup()
    await expectInvalid(
      verifyIdToken(idp.idToken({ nonce: 'nonce-1', exp: nowSec() - 61 }), jwks, check),
      /expired/,
    )
    await expect(
      verifyIdToken(idp.idToken({ nonce: 'nonce-1', exp: nowSec() - 30 }), jwks, check),
    ).resolves.toBeTruthy()
    await expectInvalid(
      verifyIdToken(idp.idToken({ nonce: 'nonce-1', exp: undefined }), jwks, check),
      /expiry/,
    )
  })

  it('rejects iat and nbf in the future', async () => {
    const { idp, jwks, check } = setup()
    await expectInvalid(
      verifyIdToken(idp.idToken({ nonce: 'nonce-1', iat: nowSec() + 600 }), jwks, check),
      /future/,
    )
    await expectInvalid(
      verifyIdToken(idp.idToken({ nonce: 'nonce-1', nbf: nowSec() + 600 }), jwks, check),
      /not valid yet/,
    )
  })

  it('rejects a nonce mismatch and a missing nonce', async () => {
    const { idp, jwks, check } = setup()
    await expectInvalid(verifyIdToken(idp.idToken({ nonce: 'other' }), jwks, check), /nonce/)
    await expectInvalid(verifyIdToken(idp.idToken({ nonce: undefined }), jwks, check), /nonce/)
  })

  it('rejects a missing subject and a different subject on refresh', async () => {
    const { idp, jwks, check } = setup()
    await expectInvalid(
      verifyIdToken(idp.idToken({ nonce: 'nonce-1', sub: '' }), jwks, check),
      /subject/,
    )
    const { nonce: _n, ...noNonce } = check
    await expectInvalid(
      verifyIdToken(idp.idToken({ sub: 'user-2' }), jwks, { ...noNonce, expectedSub: 'user-1' }),
      /different user/,
    )
  })

  it.each([
    ['a JWE (5 parts)', 'a.b.c.d.e'],
    ['an empty signature', 'eyJhbGciOiJSUzI1NiJ9.e30.'],
    ['a non-JSON header', `${b64url('nope')}.e30.AA`],
    ['an array payload', `${b64url('{"alg":"RS256"}')}.${b64url('[]')}.AA`],
    ['an oversized token', 'a'.repeat(20000)],
  ])('rejects %s', async (_name, token) => {
    const { jwks, check } = setup()
    await expectInvalid(verifyIdToken(token, jwks, check))
  })

  it('fetches the JWKS again for an unknown kid (key rotation), at most once per cooldown', async () => {
    const { idp, jwks, check, advance } = setup()
    await verifyIdToken(idp.idToken({ nonce: 'nonce-1' }), jwks, check)
    const jwksFetches = () => idp.requests.filter((u) => u.endsWith('jwks.json')).length
    expect(jwksFetches()).toBe(1)

    // SSOJet rotates to a new key.
    const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
    idp.jwks = { keys: [{ ...(publicKey.export({ format: 'jwk' }) as object), kid: 'key-2' }] }
    const rotated = signJwt(
      {
        iss: ISSUER,
        sub: 'u',
        aud: CLIENT_ID,
        exp: nowSec() + 60,
        iat: nowSec(),
        nonce: 'nonce-1',
      },
      privateKey,
      { alg: 'RS256', kid: 'key-2' },
    )
    // Inside the cooldown: no new download, the token is refused.
    await expectInvalid(verifyIdToken(rotated, jwks, check), /unknown key/)
    expect(jwksFetches()).toBe(1)

    advance(31_000)
    await expect(verifyIdToken(rotated, jwks, check)).resolves.toMatchObject({ sub: 'u' })
    expect(jwksFetches()).toBe(2)
  })

  it('ignores encryption keys, other algorithms and weak keys in the JWKS', async () => {
    const { idp, jwks, check } = setup()
    const weak = generateKeyPairSync('rsa', { modulusLength: 1024 })
    idp.jwks = {
      keys: [
        { ...idp.key.jwk, use: 'enc' },
        { ...(weak.publicKey.export({ format: 'jwk' }) as object), kid: 'key-1' },
      ],
    }
    await expectInvalid(
      verifyIdToken(idp.idToken({ nonce: 'nonce-1' }), jwks, check),
      /unknown key/,
    )
  })

  it('accepts a token without kid only when the JWKS has exactly one key', async () => {
    const { idp, jwks, check } = setup()
    const token = idp.idToken({ nonce: 'nonce-1' }, { alg: 'RS256' })
    await expect(verifyIdToken(token, jwks, check)).resolves.toBeTruthy()
  })
})
