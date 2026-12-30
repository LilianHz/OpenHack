import { expect, test } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createSubdomainDiscovery, SubdomainDiscoveryError } from "../src/server/subdomains";
import { apexDomain, buildSubdomainScope, normalizeDomainInput, stripWww } from "../src/shared/subdomains";
import { LocalWorkspace } from "../src/core/workspace";
import { startDashboard } from "../src/server";
import { runCli } from "../src/cli/run";

function dnsError(code: string): Error & { code: string } {
  const err = new Error(code) as Error & { code: string };
  err.code = code;
  return err;
}

test("domain normalization, www stripping, apex extraction, and scope building", () => {
  expect(normalizeDomainInput("https://API.Example.com/v1/login")).toBe("api.example.com");
  expect(normalizeDomainInput("*.Example.COM.")).toBe("example.com");
  expect(stripWww("www.example.com")).toBe("example.com");
  expect(stripWww("api.example.com")).toBe("api.example.com");
  expect(apexDomain("api.staging.example.com")).toBe("example.com");
  expect(apexDomain("app.example.co.uk")).toBe("example.co.uk");
  expect(apexDomain("portal.service.gouv.fr")).toBe("service.gouv.fr");

  expect(() => normalizeDomainInput("localhost")).toThrow();
  expect(() => normalizeDomainInput("127.0.0.1")).toThrow();
  expect(() => normalizeDomainInput("http://user:pass@example.com")).toThrow();
  expect(() => normalizeDomainInput("ftp://example.com")).toThrow();

  expect(buildSubdomainScope(["example.com"], ["API.example.com", "admin.example.com", "example.com"], ["*.example.com"])).toEqual([
    "example.com",
    "*.example.com",
    "api.example.com",
    "admin.example.com",
  ]);
});

test("multi-source passive + active DNS enumeration deduplicates, resolves, and caches", async () => {
  let nowMs = 1_700_000_000_000;
  let fetchCalls = 0;
  const service = createSubdomainDiscovery({
    now: () => nowMs,
    wordlist: ["api", "admin", "ghost"],
    fetch: async (url) => {
      fetchCalls++;
      if (url.includes("crt.sh")) {
        return new Response(JSON.stringify([
          { name_value: "*.example.com\napi.example.com\nstaging.example.com", common_name: "example.com" },
          { name_value: "other-domain.org", common_name: "other-domain.org" },
        ]), { status: 200 });
      }
      if (url.includes("certspotter")) {
        return new Response(JSON.stringify([{ dns_names: ["api.example.com", "dead.example.com"] }]), { status: 200 });
      }
      if (url.includes("hackertarget")) {
        return new Response("auth.example.com,93.184.216.35\n", { status: 200 });
      }
      if (url.includes("otx.alienvault.com")) {
        return new Response(JSON.stringify({ passive_dns: [{ hostname: "docs.example.com" }] }), { status: 200 });
      }
      if (url.includes("anubis")) {
        return new Response(JSON.stringify(["portal.example.com"]), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
    resolve4: async (host) => {
      const table: Record<string, string[]> = {
        "example.com": ["93.184.216.34"],
        "api.example.com": ["93.184.216.35"],
        "admin.example.com": ["93.184.216.36"],
        "auth.example.com": ["93.184.216.37"],
        "docs.example.com": ["93.184.216.38"],
        "portal.example.com": ["93.184.216.39"],
        "staging.example.com": ["93.184.216.40"],
      };
      if (table[host]) return table[host]!;
      throw dnsError("ENOTFOUND");
    },
    resolve6: async () => { throw dnsError("ENODATA"); },
  });

  const first = await service.discover({ domain: "https://www.example.com/login" });
  expect(first.domain).toBe("example.com");
  expect(first.queriedDomain).toBe("www.example.com");
  expect(first.cached).toBe(false);
  expect(first.wildcardDns).toBe(false);
  expect(first.counts).toEqual({ total: 8, resolved: 7, unresolved: 1, error: 0 });
  expect(first.scopeEntries).toEqual([
    "example.com",
    "admin.example.com",
    "api.example.com",
    "auth.example.com",
    "docs.example.com",
    "portal.example.com",
    "staging.example.com",
  ]);
  expect(first.subdomains.find((s) => s.hostname === "api.example.com")?.sources).toEqual(["certspotter", "crt.sh", "dns"]);
  expect(first.subdomains.find((s) => s.hostname === "dead.example.com")?.resolution).toBe("unresolved");
  expect(first.subdomains.some((s) => s.hostname === "other-domain.org")).toBe(false);

  // Cache hit does not refetch
  const callsAfterFirst = fetchCalls;
  const cached = await service.discover({ domain: "example.com" });
  expect(cached.cached).toBe(true);
  expect(fetchCalls).toBe(callsAfterFirst);

  // Refresh bypasses cache
  const refreshed = await service.discover({ domain: "example.com", refresh: true });
  expect(refreshed.cached).toBe(false);
  expect(fetchCalls).toBeGreaterThan(callsAfterFirst);
});

test("wildcard DNS detection filters wildcard-only brute-force hits while preserving distinct IPs", async () => {
  const service = createSubdomainDiscovery({
    wordlist: ["fake1", "fake2", "real-api"],
    fetch: async () => new Response("", { status: 503 }),
    resolve4: async (host) => {
      if (host === "real-api.wildcard.test") return ["203.0.113.99"];
      if (host === "wildcard.test") return ["203.0.113.10"];
      // Wildcard catch-all IP
      return ["203.0.113.50"];
    },
    resolve6: async () => { throw dnsError("ENODATA"); },
  });

  const result = await service.discover({ domain: "wildcard.test" });
  expect(result.wildcardDns).toBe(true);
  expect(result.scopeEntries).toEqual(["wildcard.test", "real-api.wildcard.test"]);
  expect(result.subdomains.some((s) => s.hostname === "fake1.wildcard.test")).toBe(false);
  expect(result.warnings.some((w) => /wildcard dns/i.test(w))).toBe(true);
});

test("apex option expands a deeper subdomain to its registrable apex domain", async () => {
  const service = createSubdomainDiscovery({
    wordlist: ["api"],
    fetch: async () => new Response("[]", { status: 200 }),
    resolve4: async (host) => ["staging.example.com", "api.staging.example.com", "example.com", "api.example.com"].includes(host)
      ? ["198.51.100.1"]
      : Promise.reject(dnsError("ENOTFOUND")),
    resolve6: async () => { throw dnsError("ENODATA"); },
  });

  const scoped = await service.discover({ domain: "staging.example.com" });
  expect(scoped.domain).toBe("staging.example.com");
  expect(scoped.apexDomain).toBe("example.com");
  expect(scoped.scopeEntries).toContain("api.staging.example.com");

  const apexed = await service.discover({ domain: "staging.example.com", apex: true });
  expect(apexed.domain).toBe("example.com");
  expect(apexed.apexDomain).toBeUndefined();
  expect(apexed.scopeEntries).toContain("api.example.com");
});

test("rejects invalid domain input with 400 SubdomainDiscoveryError", async () => {
  const service = createSubdomainDiscovery({ wordlist: [] });
  await expect(service.discover({ domain: "127.0.0.1" })).rejects.toBeInstanceOf(SubdomainDiscoveryError);
  await expect(service.discover({ domain: "localhost" })).rejects.toBeInstanceOf(SubdomainDiscoveryError);
});

test("POST /api/pentests/subdomains returns discovery and engagements accept large subdomain scopes", async () => {
  const home = await mkdtemp(join(tmpdir(), "openhack-subdomains-api-"));
  const fakeDiscovery = createSubdomainDiscovery({
    wordlist: ["api", "admin"],
    fetch: async () => new Response("[]", { status: 200 }),
    resolve4: async (host) => ["example.com", "api.example.com", "admin.example.com"].includes(host)
      ? ["93.184.216.34"]
      : Promise.reject(dnsError("ENOTFOUND")),
    resolve6: async () => { throw dnsError("ENODATA"); },
  });
  const workspace = new LocalWorkspace({ home, pentests: { subdomains: fakeDiscovery, skipChecks: true } });
  const server = startDashboard({ workspace, port: 0 });
  const base = `http://127.0.0.1:${server.port}`;
  try {
    const res = await fetch(`${base}/api/pentests/subdomains`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-OpenHack-Client": "dashboard" },
      body: JSON.stringify({ domain: "example.com" }),
    });
    expect(res.status).toBe(200);
    const body = await res.json() as { discovery: { domain: string; scopeEntries: string[] } };
    expect(body.discovery.domain).toBe("example.com");
    expect(body.discovery.scopeEntries).toEqual(["example.com", "admin.example.com", "api.example.com"]);

    const bad = await fetch(`${base}/api/pentests/subdomains`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-OpenHack-Client": "dashboard" },
      body: JSON.stringify({ domain: "localhost" }),
    });
    expect(bad.status).toBe(400);

    // Engagement supports > 50 enumerated subdomains in scope
    const manySubs = Array.from({ length: 80 }, (_, i) => `s${i}.example.com`);
    const created = await workspace.pentests.create({
      name: "Full subdomain scope",
      targetUrl: "https://example.com",
      scope: ["example.com", "*.example.com", ...manySubs],
      authorization: { authorizedBy: "Owner", reference: "", confirmed: true },
    });
    expect(created.scope.length).toBe(82);

    // CLI `openhack subdomains example.com --json` works cleanly
    const logged: string[] = [];
    const origLog = console.log;
    console.log = (...args: unknown[]) => { logged.push(args.map(String).join(" ")); };
    try {
      await runCli(["subdomains", "example.com", "--json"], workspace);
    } finally {
      console.log = origLog;
    }
    const cliOut = JSON.parse(logged.join("\n")) as { domain: string; scopeEntries: string[] };
    expect(cliOut.domain).toBe("example.com");
    expect(cliOut.scopeEntries).toContain("api.example.com");
  } finally {
    server.stop(true);
    await rm(home, { recursive: true, force: true });
  }
});
