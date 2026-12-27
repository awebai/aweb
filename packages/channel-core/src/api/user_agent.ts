/**
 * Send every later request of this process as userAgent, so that a service can
 * tell which client and version calls it. A program that runs channel-core
 * calls it once, before it makes a client or a registry resolver.
 */
export function nameRequests(userAgent: string): void {
  const send = globalThis.fetch;
  globalThis.fetch = (input, init) => {
    const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined));
    headers.set("User-Agent", userAgent);
    return send(input, { ...init, headers });
  };
}
