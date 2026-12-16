import { appendQuery, isHttpsUrl, matchesRedirectUri, parseQuery, parseUrl } from '../src/url'

describe('parseUrl', () => {
  it('parses custom-scheme and https URLs', () => {
    expect(parseUrl('com.example.app://callback?code=1')).toMatchObject({
      scheme: 'com.example.app',
      host: 'callback',
      path: '',
      query: 'code=1',
    })
    expect(parseUrl('com.example.app:/oauth2redirect')).toMatchObject({
      hasAuthority: false,
      path: '/oauth2redirect',
    })
    expect(parseUrl('HTTPS://Acme.Example:8443/a/b#x')).toMatchObject({
      scheme: 'https',
      host: 'acme.example',
      port: '8443',
      path: '/a/b',
      fragment: 'x',
    })
  })

  it.each([
    'not a url',
    'https://user@evil.example/',
    'https://evil.example\\@good.example/',
    'https://good.example /x',
    'https://good.example:99999999/',
    '//no-scheme.example/',
    'https://ünïcode.example/',
    'https://[::1]/',
  ])('rejects %j', (url) => {
    expect(parseUrl(url)).toBeNull()
  })

  it('isHttpsUrl', () => {
    expect(isHttpsUrl('https://a.example/x')).toBe(true)
    expect(isHttpsUrl('http://a.example/x')).toBe(false)
    expect(isHttpsUrl('https:///x')).toBe(false)
  })
})

describe('matchesRedirectUri', () => {
  const redirect = parseUrl('com.example.app://callback')!

  it('accepts the exact redirect with a query', () => {
    expect(matchesRedirectUri('com.example.app://callback?code=a&state=b', redirect)).toBe(true)
    expect(matchesRedirectUri('COM.EXAMPLE.APP://callback?code=a', redirect)).toBe(true)
  })

  it.each([
    'com.example.app://callback/extra?code=a',
    'com.example.app://callbackx?code=a',
    'com.example.app://evil.example?code=a',
    'com.example.evil://callback?code=a',
    'com.example.app:callback?code=a',
    'https://callback?code=a',
    'garbage',
  ])('rejects %j', (url) => {
    expect(matchesRedirectUri(url, redirect)).toBe(false)
  })
})

describe('parseQuery', () => {
  it('decodes values', () => {
    const q = parseQuery('a=1&b=x%20y&c=p+q&d')
    expect(Object.fromEntries(q)).toEqual({ a: '1', b: 'x y', c: 'p q', d: '' })
  })

  it('rejects repeated parameters (RFC 6749 §3.1)', () => {
    expect(() => parseQuery('code=a&code=b')).toThrow(/more than once/)
  })

  it('rejects malformed escapes', () => {
    expect(() => parseQuery('a=%E0%A4%A')).toThrow()
  })
})

describe('appendQuery', () => {
  it('appends to URLs with and without a query and drops fragments', () => {
    expect(appendQuery('https://a.example/authorize', { x: '1 2' })).toBe(
      'https://a.example/authorize?x=1%202',
    )
    expect(appendQuery('https://a.example/authorize?t=1#frag', { x: 'y' })).toBe(
      'https://a.example/authorize?t=1&x=y',
    )
  })
})
