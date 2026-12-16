import { SSOJetClient } from '../../src/client'
import type { SSOJetOptions } from '../../src/config'
import { CLIENT_ID, DOMAIN, FakeIdp, REDIRECT_URI } from './idp'

export function makeClient(overrides: Partial<SSOJetOptions> = {}, idp = new FakeIdp()) {
  const client = new SSOJetClient({
    domain: DOMAIN,
    clientId: CLIENT_ID,
    redirectUri: REDIRECT_URI,
    fetch: idp.fetch,
    ...overrides,
  })
  return { client, idp }
}
