export const openAuthSessionAsync = jest.fn(
  async (_url: string, _redirect?: string | null, _options?: unknown) =>
    ({ type: 'cancel' }) as { type: 'success'; url: string } | { type: 'cancel' | 'dismiss' },
)
