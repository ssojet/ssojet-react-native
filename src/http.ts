import { SSOJetError } from './errors.js'
import { parseUrl } from './url.js'

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>

export interface HttpContext {
  fetch: FetchLike
  timeoutMs: number
}

async function request(
  ctx: HttpContext,
  url: string,
  init: RequestInit,
): Promise<{ status: number; body: unknown }> {
  // Defence in depth: discovery already refuses non-https endpoints.
  const target = parseUrl(url)
  if (target?.scheme !== 'https' || target.host === '') {
    throw new SSOJetError('invalid_config', 'Refusing to send a request to a non-https URL')
  }
  const controller = typeof AbortController === 'function' ? new AbortController() : undefined
  const timer = controller ? setTimeout(() => controller.abort(), ctx.timeoutMs) : undefined
  let res: Response
  try {
    res = await ctx.fetch(url, {
      ...init,
      ...(controller ? { signal: controller.signal } : {}),
      // No cookies: this is a public client with nothing but its own parameters.
      credentials: 'omit',
    })
  } catch (cause) {
    throw new SSOJetError('network_error', `Request to ${target.host} failed`, { cause })
  } finally {
    if (timer) clearTimeout(timer)
  }
  let body: unknown = null
  const text = await res.text().catch(() => '')
  if (text !== '') {
    try {
      body = JSON.parse(text)
    } catch {
      body = null
    }
  }
  return { status: res.status, body }
}

export async function getJson(
  ctx: HttpContext,
  url: string,
): Promise<{ status: number; body: unknown }> {
  return request(ctx, url, {
    method: 'GET',
    headers: { Accept: 'application/json', 'Cache-Control': 'no-cache' },
  })
}

export async function postForm(
  ctx: HttpContext,
  url: string,
  form: Record<string, string>,
): Promise<{ status: number; body: unknown }> {
  const body = Object.entries(form)
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join('&')
  return request(ctx, url, {
    method: 'POST',
    headers: {
      Accept: 'application/json',
      // Token responses must never be stored by an HTTP cache.
      'Cache-Control': 'no-store',
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body,
  })
}

export function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}
