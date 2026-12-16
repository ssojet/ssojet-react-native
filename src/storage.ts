import * as SecureStore from 'expo-secure-store'
import { SSOJetError } from './errors.js'
import { isObject } from './http.js'

/** What is kept on the device between launches. */
export interface StoredSession {
  accessToken: string
  /** Absolute expiry of the access token, ms since epoch. 0 when unknown. */
  expiresAt: number
  refreshToken: string | undefined
  idToken: string
}

/** A sign-in that has opened the browser but not come back yet. */
export interface PendingSignIn {
  state: string
  nonce: string
  codeVerifier: string
  redirectUri: string
  createdAt: number
}

/** A pending sign-in older than this is discarded. */
export const PENDING_TTL_MS = 10 * 60 * 1000

/**
 * Tokens live only in the iOS Keychain / Android Keystore through
 * expo-secure-store. There is deliberately no fallback: if secure storage is
 * unavailable, signing in fails with `storage_unavailable` rather than
 * putting tokens in AsyncStorage, MMKV or memory that survives.
 *
 * Each token has its own entry because Keychain/Keystore entries are meant to
 * be small, and a JWT plus a refresh token can pass the 2 KB that older
 * expo-secure-store versions accept per value.
 */
export class SecureTokenStore {
  private readonly keys: {
    accessToken: string
    refreshToken: string
    idToken: string
    meta: string
    pending: string
  }
  private readonly options: SecureStore.SecureStoreOptions

  constructor(clientId: string, opts: { keychainAccessible?: number; keychainService?: string }) {
    // Keys may contain only [A-Za-z0-9._-].
    const id = clientId.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 100)
    const p = `ssojet.${id}.`
    this.keys = {
      accessToken: `${p}at`,
      refreshToken: `${p}rt`,
      idToken: `${p}idt`,
      meta: `${p}meta`,
      pending: `${p}pending`,
    }
    this.options = {
      keychainAccessible:
        opts.keychainAccessible ?? SecureStore.AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY,
      ...(opts.keychainService === undefined ? {} : { keychainService: opts.keychainService }),
    }
  }

  async isAvailable(): Promise<boolean> {
    try {
      return await SecureStore.isAvailableAsync()
    } catch {
      return false
    }
  }

  private get(key: string) {
    return SecureStore.getItemAsync(key, this.options)
  }

  private set(key: string, value: string) {
    return SecureStore.setItemAsync(key, value, this.options)
  }

  private del(key: string) {
    return SecureStore.deleteItemAsync(key, this.options)
  }

  async load(): Promise<StoredSession | null> {
    const [accessToken, refreshToken, idToken, meta] = await Promise.all([
      this.get(this.keys.accessToken),
      this.get(this.keys.refreshToken),
      this.get(this.keys.idToken),
      this.get(this.keys.meta),
    ])
    if (!idToken || (!accessToken && !refreshToken)) return null
    let expiresAt = 0
    if (meta) {
      try {
        const parsed: unknown = JSON.parse(meta)
        if (isObject(parsed) && typeof parsed.expiresAt === 'number') expiresAt = parsed.expiresAt
      } catch {
        expiresAt = 0
      }
    }
    // Without the metadata the access token's age is unknown: treat it as
    // expired so the next getAccessToken() refreshes.
    return {
      accessToken: accessToken ?? '',
      expiresAt: accessToken ? expiresAt : 0,
      refreshToken: refreshToken ?? undefined,
      idToken,
    }
  }

  /**
   * Writes a session. The order matters for refresh-token rotation: the
   * metadata goes first (deleted) and last (written), and the new refresh
   * token is stored before anything else. If the app dies part-way, the next
   * launch finds the newest refresh token and no expiry, and refreshes.
   */
  async save(session: StoredSession): Promise<void> {
    await this.del(this.keys.meta)
    if (session.refreshToken) await this.set(this.keys.refreshToken, session.refreshToken)
    else await this.del(this.keys.refreshToken)
    await this.set(this.keys.idToken, session.idToken)
    await this.set(this.keys.accessToken, session.accessToken)
    await this.set(this.keys.meta, JSON.stringify({ expiresAt: session.expiresAt }))
  }

  /** Removes every token. Each delete is attempted even if another fails. */
  async clear(): Promise<void> {
    const results = await Promise.allSettled([
      this.del(this.keys.meta),
      this.del(this.keys.accessToken),
      this.del(this.keys.refreshToken),
      this.del(this.keys.idToken),
      this.del(this.keys.pending),
    ])
    const failed = results.find((r) => r.status === 'rejected')
    if (failed) {
      throw new SSOJetError('storage_unavailable', 'Could not clear the stored session', {
        cause: (failed as PromiseRejectedResult).reason,
      })
    }
  }

  async savePending(pending: PendingSignIn): Promise<void> {
    await this.set(this.keys.pending, JSON.stringify(pending))
  }

  async loadPending(now: number): Promise<PendingSignIn | null> {
    const raw = await this.get(this.keys.pending)
    if (!raw) return null
    try {
      const p: unknown = JSON.parse(raw)
      if (
        isObject(p) &&
        typeof p.state === 'string' &&
        typeof p.nonce === 'string' &&
        typeof p.codeVerifier === 'string' &&
        typeof p.redirectUri === 'string' &&
        typeof p.createdAt === 'number' &&
        now - p.createdAt < PENDING_TTL_MS &&
        now >= p.createdAt
      ) {
        return p as unknown as PendingSignIn
      }
    } catch {
      // fall through: discard it
    }
    await this.clearPending()
    return null
  }

  async clearPending(): Promise<void> {
    await this.del(this.keys.pending)
  }
}
