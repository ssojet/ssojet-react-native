import { resolveConfig } from '../src/config'
import { SSOJetError } from '../src/errors'

const base = {
  domain: 'acme.auth.ssojet.com',
  clientId: 'cid',
  redirectUri: 'com.acme.app://callback',
}

function configError(fn: () => unknown): SSOJetError {
  try {
    fn()
  } catch (e) {
    expect(e).toBeInstanceOf(SSOJetError)
    expect((e as SSOJetError).code).toBe('invalid_config')
    return e as SSOJetError
  }
  throw new Error('expected an error')
}

describe('resolveConfig', () => {
  it('derives issuer and discovery from the domain', () => {
    const c = resolveConfig({ ...base, domain: 'https://Acme.auth.ssojet.com/' })
    expect(c.issuer).toBe('https://acme.auth.ssojet.com/')
    expect(c.discoveryUrl).toBe('https://acme.auth.ssojet.com/.well-known/openid-configuration')
    expect(c.scope).toBe('openid profile email offline_access')
  })

  it('handles the /v1/ issuer and a custom token issuer like @ssojet/server-js', () => {
    const v1 = resolveConfig({ ...base, issuer: 'https://acme.auth.ssojet.com/v1' })
    expect(v1.issuer).toBe('https://acme.auth.ssojet.com/v1/')
    expect(v1.discoveryUrl).toBe('https://acme.auth.ssojet.com/v1/.well-known/openid-configuration')
    const custom = resolveConfig({ ...base, issuer: 'urn:acme' })
    expect(custom.issuer).toBe('urn:acme')
    expect(custom.discoveryIssuer).toBe('https://acme.auth.ssojet.com/')
  })

  it.each([
    [{ domain: '' }],
    [{ domain: 'http://acme.auth.ssojet.com' }],
    [{ domain: 'acme.auth.ssojet.com/path' }],
    [{ clientId: ' ' }],
    [{ redirectUri: '' }],
    [{ redirectUri: 'http://localhost/callback' }],
    [{ redirectUri: 'javascript:alert(1)' }],
    [{ redirectUri: 'com.acme.app://callback?x=1' }],
    [{ redirectUri: 'com.acme.app://callback#x' }],
    [{ redirectUri: 'not a uri' }],
    [{ scope: 'profile email' }],
    [{ authorizationParams: { state: 'fixed' } }],
    [{ authorizationParams: { code_challenge_method: 'plain' } }],
    [{ clockToleranceSec: -1 }],
    [{ issuer: 'http://acme.auth.ssojet.com/v1/' }],
  ])('refuses %j', (override) => {
    configError(() => resolveConfig({ ...base, ...override } as never))
  })

  it('accepts an https app link redirect', () => {
    expect(
      resolveConfig({ ...base, redirectUri: 'https://app.acme.com/callback' }).redirect.host,
    ).toBe('app.acme.com')
  })
})
