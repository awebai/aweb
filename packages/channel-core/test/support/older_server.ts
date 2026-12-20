/**
 * A server older than the member lookup routes answers them with FastAPI's
 * bare 404. A fetch stub for the roster path calls this first, so its test
 * exercises the client's roster fallback (aweb-aegq.4.9).
 */
export function olderServerWithoutMemberLookup(input: string | URL | Request): Response | undefined {
  const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
  if (!new URL(url).pathname.startsWith("/v1/agents/by-")) return undefined;
  return new Response(JSON.stringify({ detail: "Not Found" }), {
    status: 404,
    headers: { "Content-Type": "application/json" },
  });
}
