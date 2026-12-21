import { describe, expect, test, vi } from "vitest";
import { DEFAULT_AWID_REGISTRY_URL, RegistryResolver } from "../src/identity/registry.js";

// The clean client (aweb, cli/go/aweb) builds its resolver with
// defaultRegistryURL: null. Then there is no default (aweb-cli.md §3): a
// missing _awid record or an omitted registry= names no registry; only the
// home's selected registry stands in, never the former default; otherwise
// nothing is read. The released plugin keeps the default (registry.test.ts).

const controller = "did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd";
const records: Record<string, string> = {
  "_awid.unnamed.example": `awid=v1; controller=${controller};`,
  "_awid.frozen.example": `awid=v1; controller=${controller}; registry=${DEFAULT_AWID_REGISTRY_URL};`,
  "_awid.modern.example": `awid=v1; controller=${controller}; registry=https://registry.modern.example;`,
};

function txtNotFound(): Error {
  return Object.assign(new Error("not found"), { code: "ENOTFOUND" });
}

const resolveTxt = vi.fn(async (hostname: string) => {
  const record = records[hostname];
  if (!record) throw txtNotFound();
  return [[record]];
});

function cleanResolver(fallbackRegistryURL?: string) {
  const requests: string[] = [];
  const fetchImpl = (async (input: string | URL | Request) => {
    requests.push(String(input));
    throw new Error("no request may complete");
  }) as typeof fetch;
  const options = { identityAddress: "home.example/alice", fallbackRegistryURL, defaultRegistryURL: null };
  return { resolver: new RegistryResolver(fetchImpl, resolveTxt, () => Date.now(), options as never), requests };
}

describe("the clean client's resolver has no default registry", () => {
  for (const domain of ["absent.example", "unnamed.example"]) {
    test(`${domain}: refused without a selected registry, with no request`, async () => {
      const { resolver, requests } = cleanResolver();
      await expect(resolver.discoverRegistry(domain)).rejects.toThrow(/no registry is selected/);
      expect(await resolver.idStatus.enrollmentFor("did:aw:x", `${domain}/bob`)).toEqual({ state: "unknown", domain: null });
      expect(requests).toEqual([]);
    });
    test(`${domain}: the home's selected registry stands in`, async () => {
      const { resolver } = cleanResolver("https://home.registry.example");
      await expect(resolver.discoverRegistry(domain)).resolves.toBe("https://home.registry.example");
    });
  }

  test("a record naming the former default is refused, with no request", async () => {
    const { resolver, requests } = cleanResolver("https://home.registry.example");
    await expect(resolver.discoverRegistry("frozen.example")).rejects.toThrow(/frozen registry/);
    expect(await resolver.idStatus.enrollmentFor("did:aw:x", "frozen.example/bob")).toEqual({ state: "unknown", domain: null });
    expect(requests).toEqual([]);
  });

  test("the former default never stands in", () => {
    expect(() => cleanResolver(DEFAULT_AWID_REGISTRY_URL)).toThrow(/frozen registry/);
  });

  test("a named modern registry is read", async () => {
    const { resolver, requests } = cleanResolver();
    await expect(resolver.discoverRegistry("modern.example")).resolves.toBe("https://registry.modern.example");
    await resolver.idStatus.enrollmentFor("did:aw:x", "modern.example/bob");
    expect(requests.some(url => url.startsWith("https://registry.modern.example/"))).toBe(true);
  });
});
