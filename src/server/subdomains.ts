import { randomBytes } from "node:crypto";
import { resolve4 as dnsResolve4, resolve6 as dnsResolve6 } from "node:dns/promises";
import {
  apexDomain,
  isValidDomainHostname,
  normalizeDomainInput,
  stripWww,
  subdomainDiscoverySchema,
  type SubdomainDiscoveryInput,
  type SubdomainDiscoveryResult,
  type SubdomainRecord,
  type SubdomainResolutionStatus,
} from "../shared/subdomains";

export class SubdomainDiscoveryError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
    this.name = "SubdomainDiscoveryError";
  }
}

export interface SubdomainDiscoveryOptions {
  /** HTTP client used for passive CT / OSINT sources; injectable for tests. */
  fetch?: (input: string, init?: RequestInit) => Promise<Response>;
  /** IPv4 DNS resolver; injectable for tests. */
  resolve4?: (hostname: string) => Promise<string[]>;
  /** IPv6 DNS resolver; injectable for tests. */
  resolve6?: (hostname: string) => Promise<string[]>;
  /** Custom DNS wordlist for active enumeration; injectable for tests. */
  wordlist?: readonly string[];
  /** Cache entry TTL in milliseconds (default 10 minutes). */
  ttlMs?: number;
  /** Maximum cached domains kept in memory (default 50). */
  maxCacheEntries?: number;
  /** Maximum subdomains returned per domain (default 450). */
  maxSubdomains?: number;
  /** Maximum concurrent DNS lookups (default 24). */
  dnsConcurrency?: number;
  /** Per-host DNS timeout in milliseconds (default 3000). */
  dnsTimeoutMs?: number;
  /** Per-source HTTP timeout in milliseconds (default 10000). */
  sourceTimeoutMs?: number;
  /** Maximum response size in bytes read from any passive source (default 4 MiB). */
  maxSourceBytes?: number;
  /** Clock function; injectable for cache TTL tests. */
  now?: () => number;
}

export interface SubdomainDiscoveryService {
  discover(input: SubdomainDiscoveryInput): Promise<SubdomainDiscoveryResult>;
  clearCache(): void;
}

interface CachedDiscovery {
  result: Omit<SubdomainDiscoveryResult, "cached" | "queriedDomain">;
  cachedAt: number;
}

const DEFAULT_TTL_MS = 10 * 60 * 1000;
const DEFAULT_MAX_CACHE_ENTRIES = 50;
const DEFAULT_MAX_SUBDOMAINS = 450;
const DEFAULT_DNS_CONCURRENCY = 24;
const DEFAULT_DNS_TIMEOUT_MS = 3000;
const DEFAULT_SOURCE_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_SOURCE_BYTES = 4 * 1024 * 1024;
const UNRESOLVED_DNS_CODES = new Set(["ENOTFOUND", "ENODATA", "NOTFOUND", "NODATA"]);

const RESOLUTION_RANK: Record<SubdomainResolutionStatus, number> = {
  resolved: 0,
  unresolved: 1,
  error: 2,
};

/** High-value web, API, auth, staging, and infrastructure subdomain labels checked via DNS. */
export const COMMON_SUBDOMAINS: readonly string[] = [
  "www", "api", "app", "admin", "portal", "auth", "login", "sso", "oauth", "id",
  "accounts", "account", "dashboard", "console", "panel", "manage", "manager", "management",
  "staging", "stage", "dev", "test", "qa", "uat", "beta", "alpha", "sandbox", "demo", "preprod", "preview", "canary",
  "api-staging", "api-dev", "api-test", "app-staging", "app-dev", "admin-staging", "admin-dev", "auth-staging", "sso-staging",
  "v1", "v2", "v3", "graphql", "rest", "rpc", "grpc", "ws", "wss", "socket", "realtime", "stream",
  "gateway", "edge", "proxy", "public", "public-api", "internal", "internal-api", "private", "backend", "core", "hub", "platform",
  "docs", "doc", "developer", "developers", "devportal", "swagger", "status", "health",
  "mail", "webmail", "smtp", "imap", "mx", "autodiscover", "owa",
  "vpn", "remote", "bastion", "ssh", "ftp", "sftp", "citrix",
  "git", "gitlab", "github", "bitbucket", "jenkins", "ci", "cd", "build", "argo", "argocd", "harbor", "registry", "docker", "k8s", "rancher",
  "grafana", "kibana", "prometheus", "sentry", "metrics", "monitor", "monitoring", "logs", "logging", "elastic", "search",
  "vault", "consul", "jira", "confluence", "wiki", "notion", "help", "helpdesk", "support", "tickets",
  "cdn", "static", "assets", "media", "files", "file", "storage", "s3", "uploads", "upload", "download", "downloads", "img", "images", "content",
  "webhook", "webhooks", "events", "notify", "notifications", "alerts", "push",
  "pay", "payment", "payments", "billing", "checkout", "invoice", "invoices", "shop", "store", "storefront", "cart", "orders",
  "blog", "cms", "wp", "wordpress", "news", "press", "community", "forum", "chat", "meet",
  "crm", "erp", "hr", "finance", "partners", "partner", "b2b", "client", "clients", "customer", "customers",
  "intranet", "corp", "corporate", "office", "staff", "ops", "devops", "sec", "security", "trust",
  "m", "mobile", "web", "web2", "www2", "site", "home", "new", "next", "old", "legacy", "archive", "backup",
  "signin", "signup", "register", "my", "me", "profile", "settings", "config", "idp", "keycloak", "okta",
  "analytics", "tracking", "reports", "reporting", "data", "cloud", "drive", "share", "sync", "go", "link", "links", "short",
  "eu", "us", "uk", "fr", "de", "ca", "au", "jp", "sg", "global",
];

async function readBoundedText(response: Response, maxBytes: number): Promise<string> {
  const lengthHeader = response.headers.get("content-length");
  if (lengthHeader) {
    const declared = Number(lengthHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      throw new Error("Response exceeded size limit");
    }
  }
  const reader = response.body?.getReader();
  if (!reader) {
    const text = await response.text();
    if (Buffer.byteLength(text, "utf8") > maxBytes) throw new Error("Response exceeded size limit");
    return text;
  }
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new Error("Response exceeded size limit");
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks).toString("utf8");
}

function collectMatchingHost(raw: string, rootDomain: string, out: Set<string>): void {
  for (const part of raw.split(/[\r\n,;\s]+/)) {
    const cleaned = part.trim().toLowerCase().replace(/^\*\./, "").replace(/\.+$/, "");
    if (!cleaned) continue;
    if (cleaned !== rootDomain && !cleaned.endsWith(`.${rootDomain}`)) continue;
    if (!isValidDomainHostname(cleaned)) continue;
    out.add(cleaned);
  }
}

async function fetchCrtSh(
  domain: string,
  httpFetch: (input: string, init?: RequestInit) => Promise<Response>,
  timeoutMs: number,
  maxBytes: number,
): Promise<Set<string>> {
  const url = `https://crt.sh/?q=${encodeURIComponent(`%.${domain}`)}&output=json`;
  const response = await httpFetch(url, {
    headers: { Accept: "application/json", "User-Agent": "OpenHack-SubdomainDiscovery/1.0" },
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  const text = await readBoundedText(response, maxBytes);
  if (!text.trim()) return new Set();
  const parsed: unknown = JSON.parse(text);
  if (!Array.isArray(parsed)) throw new Error("Unexpected response format");
  const hosts = new Set<string>();
  for (const entry of parsed) {
    if (!entry || typeof entry !== "object") continue;
    const record = entry as { name_value?: unknown; common_name?: unknown };
    if (typeof record.name_value === "string") collectMatchingHost(record.name_value, domain, hosts);
    if (typeof record.common_name === "string") collectMatchingHost(record.common_name, domain, hosts);
  }
  return hosts;
}

async function fetchCertSpotter(
  domain: string,
  httpFetch: (input: string, init?: RequestInit) => Promise<Response>,
  timeoutMs: number,
  maxBytes: number,
): Promise<Set<string>> {
  const url = `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(domain)}&include_subdomains=true&expand=dns_names`;
  const response = await httpFetch(url, {
    headers: { Accept: "application/json", "User-Agent": "OpenHack-SubdomainDiscovery/1.0" },
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  const text = await readBoundedText(response, maxBytes);
  if (!text.trim()) return new Set();
  const parsed: unknown = JSON.parse(text);
  if (!Array.isArray(parsed)) throw new Error("Unexpected response format");
  const hosts = new Set<string>();
  for (const entry of parsed) {
    if (!entry || typeof entry !== "object") continue;
    const names = (entry as { dns_names?: unknown }).dns_names;
    if (!Array.isArray(names)) continue;
    for (const name of names) {
      if (typeof name === "string") collectMatchingHost(name, domain, hosts);
    }
  }
  return hosts;
}

async function fetchHackerTarget(
  domain: string,
  httpFetch: (input: string, init?: RequestInit) => Promise<Response>,
  timeoutMs: number,
  maxBytes: number,
): Promise<Set<string>> {
  const url = `https://api.hackertarget.com/hostsearch/?q=${encodeURIComponent(domain)}`;
  const response = await httpFetch(url, {
    headers: { Accept: "text/plain", "User-Agent": "OpenHack-SubdomainDiscovery/1.0" },
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  const text = await readBoundedText(response, maxBytes);
  const trimmed = text.trim();
  if (!trimmed) return new Set();
  if (/^(?:error|api count exceeded)/i.test(trimmed)) throw new Error(trimmed.slice(0, 80));
  const hosts = new Set<string>();
  for (const line of trimmed.split(/\r?\n/)) {
    const host = line.split(",")[0];
    if (host) collectMatchingHost(host, domain, hosts);
  }
  return hosts;
}

async function fetchAlienVaultOtx(
  domain: string,
  httpFetch: (input: string, init?: RequestInit) => Promise<Response>,
  timeoutMs: number,
  maxBytes: number,
): Promise<Set<string>> {
  const url = `https://otx.alienvault.com/api/v1/indicators/domain/${encodeURIComponent(domain)}/passive_dns`;
  const response = await httpFetch(url, {
    headers: { Accept: "application/json", "User-Agent": "OpenHack-SubdomainDiscovery/1.0" },
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  const text = await readBoundedText(response, maxBytes);
  if (!text.trim()) return new Set();
  const parsed: unknown = JSON.parse(text);
  if (!parsed || typeof parsed !== "object") throw new Error("Unexpected response format");
  const records = (parsed as { passive_dns?: unknown }).passive_dns;
  if (!Array.isArray(records)) return new Set();
  const hosts = new Set<string>();
  for (const entry of records) {
    if (!entry || typeof entry !== "object") continue;
    const hostname = (entry as { hostname?: unknown }).hostname;
    if (typeof hostname === "string") collectMatchingHost(hostname, domain, hosts);
  }
  return hosts;
}

async function fetchAnubis(
  domain: string,
  httpFetch: (input: string, init?: RequestInit) => Promise<Response>,
  timeoutMs: number,
  maxBytes: number,
): Promise<Set<string>> {
  const url = `https://jldc.me/anubis/subdomains/${encodeURIComponent(domain)}`;
  const response = await httpFetch(url, {
    headers: { Accept: "application/json", "User-Agent": "OpenHack-SubdomainDiscovery/1.0" },
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  const text = await readBoundedText(response, maxBytes);
  if (!text.trim()) return new Set();
  const parsed: unknown = JSON.parse(text);
  if (!Array.isArray(parsed)) throw new Error("Unexpected response format");
  const hosts = new Set<string>();
  for (const entry of parsed) {
    if (typeof entry === "string") collectMatchingHost(entry, domain, hosts);
  }
  return hosts;
}

class DnsTimeoutError extends Error {
  readonly code = "ETIMEOUT";
  constructor() { super("DNS lookup timed out"); }
}

async function withTimeout<T>(promise: Promise<T>, ms: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new DnsTimeoutError()), ms);
  });
  try {
    return await Promise.race([promise, timeout]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

function dnsErrorCode(error: unknown): string | undefined {
  if (!error || typeof error !== "object") return undefined;
  const code = (error as { code?: unknown }).code;
  return typeof code === "string" ? code.toUpperCase() : undefined;
}

function readableDnsError(error: unknown): string {
  const code = dnsErrorCode(error);
  if (code === "ETIMEOUT" || code === "TIMEOUT") return "DNS lookup timed out.";
  if (code === "ESERVFAIL" || code === "SERVFAIL") return "DNS server returned SERVFAIL.";
  if (code === "EREFUSED" || code === "REFUSED" || code === "ECONNREFUSED") return "DNS server refused the query.";
  if (code) return `DNS lookup failed (${code}).`;
  return error instanceof Error && error.message ? error.message : "DNS lookup failed.";
}

async function mapPool<T, R>(items: readonly T[], concurrency: number, worker: (item: T) => Promise<R>): Promise<R[]> {
  if (items.length === 0) return [];
  const results = new Array<R>(items.length);
  let cursor = 0;
  const runners = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    while (cursor < items.length) {
      const index = cursor++;
      results[index] = await worker(items[index]!);
    }
  });
  await Promise.all(runners);
  return results;
}

interface DnsResult {
  resolution: SubdomainResolutionStatus;
  addresses: string[];
  resolutionError?: string;
}

/**
 * Multi-source subdomain enumeration service: combines passive Certificate Transparency
 * and OSINT DNS feeds with optional wildcard-safe DNS brute-force of common subdomain
 * labels, resolves DNS with bounded concurrency, and caches results in memory.
 */
export function createSubdomainDiscovery(options: SubdomainDiscoveryOptions = {}): SubdomainDiscoveryService {
  const httpFetch = options.fetch ?? ((input, init) => fetch(input, init));
  const resolve4 = options.resolve4 ?? dnsResolve4;
  const resolve6 = options.resolve6 ?? dnsResolve6;
  const wordlist = options.wordlist ?? COMMON_SUBDOMAINS;
  const ttlMs = options.ttlMs ?? DEFAULT_TTL_MS;
  const maxCacheEntries = options.maxCacheEntries ?? DEFAULT_MAX_CACHE_ENTRIES;
  const maxSubdomains = options.maxSubdomains ?? DEFAULT_MAX_SUBDOMAINS;
  const dnsConcurrency = options.dnsConcurrency ?? DEFAULT_DNS_CONCURRENCY;
  const dnsTimeoutMs = options.dnsTimeoutMs ?? DEFAULT_DNS_TIMEOUT_MS;
  const sourceTimeoutMs = options.sourceTimeoutMs ?? DEFAULT_SOURCE_TIMEOUT_MS;
  const maxSourceBytes = options.maxSourceBytes ?? DEFAULT_MAX_SOURCE_BYTES;
  const now = options.now ?? Date.now;

  const cache = new Map<string, CachedDiscovery>();
  const inflight = new Map<string, Promise<CachedDiscovery>>();

  async function resolveHost(hostname: string): Promise<DnsResult> {
    const [v4, v6] = await Promise.allSettled([
      withTimeout(resolve4(hostname), dnsTimeoutMs),
      withTimeout(resolve6(hostname), dnsTimeoutMs),
    ]);
    const addresses = [
      ...(v4.status === "fulfilled" ? v4.value : []),
      ...(v6.status === "fulfilled" ? v6.value : []),
    ];
    const unique = [...new Set(addresses.filter(Boolean))];
    if (unique.length > 0) {
      return { resolution: "resolved", addresses: unique };
    }
    const failures = [
      ...(v4.status === "rejected" ? [v4.reason] : []),
      ...(v6.status === "rejected" ? [v6.reason] : []),
    ];
    const realFailure = failures.find(reason => {
      const code = dnsErrorCode(reason);
      return !code || !UNRESOLVED_DNS_CODES.has(code);
    });
    if (realFailure) {
      return { resolution: "error", addresses: [], resolutionError: readableDnsError(realFailure) };
    }
    return { resolution: "unresolved", addresses: [] };
  }

  /** Probes two random nonexistent labels to detect wildcard DNS records. */
  async function detectWildcardDns(domain: string): Promise<Set<string>> {
    const probes = [
      `openhack-wc-${randomBytes(6).toString("hex")}.${domain}`,
      `openhack-wc-${randomBytes(6).toString("hex")}.${domain}`,
    ];
    const results = await Promise.all(probes.map(probe => resolveHost(probe)));
    const ips = new Set<string>();
    for (const res of results) {
      if (res.resolution === "resolved") {
        for (const ip of res.addresses) ips.add(ip);
      }
    }
    return ips;
  }

  async function fetchFresh(domain: string, activeDns: boolean): Promise<CachedDiscovery> {
    const warnings: string[] = [];
    const sourcesUsed: string[] = [];
    const sourcesByHost = new Map<string, Set<string>>();
    const dnsCache = new Map<string, DnsResult>();
    const addHost = (host: string, source: string) => {
      let set = sourcesByHost.get(host);
      if (!set) {
        set = new Set();
        sourcesByHost.set(host, set);
      }
      set.add(source);
    };

    // Always include the queried root domain so it appears in the inventory even offline.
    addHost(domain, "input");

    const sourceDefs = [
      { name: "crt.sh", run: () => fetchCrtSh(domain, httpFetch, sourceTimeoutMs, maxSourceBytes) },
      { name: "certspotter", run: () => fetchCertSpotter(domain, httpFetch, sourceTimeoutMs, maxSourceBytes) },
      { name: "hackertarget", run: () => fetchHackerTarget(domain, httpFetch, sourceTimeoutMs, maxSourceBytes) },
      { name: "otx", run: () => fetchAlienVaultOtx(domain, httpFetch, sourceTimeoutMs, maxSourceBytes) },
      { name: "anubis", run: () => fetchAnubis(domain, httpFetch, sourceTimeoutMs, maxSourceBytes) },
    ] as const;

    // Run passive feeds and wildcard detection concurrently.
    const wildcardPromise = activeDns ? detectWildcardDns(domain) : Promise.resolve(new Set<string>());
    const settled = await Promise.allSettled(sourceDefs.map(source => source.run()));
    const failedSources: string[] = [];

    settled.forEach((result, index) => {
      const source = sourceDefs[index]!;
      if (result.status === "fulfilled") {
        sourcesUsed.push(source.name);
        for (const host of result.value) addHost(host, source.name);
      } else {
        const detail = result.reason instanceof Error ? result.reason.message : "unavailable";
        failedSources.push(`${source.name} (${detail})`);
      }
    });

    const wildcardIps = await wildcardPromise;
    const wildcardDns = wildcardIps.size > 0;

    if (activeDns && wordlist.length > 0) {
      sourcesUsed.push("dns");
      if (wildcardDns) {
        warnings.push(`Wildcard DNS detected for *.${domain}; filtering wildcard-only matches from DNS probes.`);
      }
      const candidates = wordlist
        .map(label => `${label.trim().toLowerCase()}.${domain}`)
        .filter(host => isValidDomainHostname(host));
      await mapPool(candidates, dnsConcurrency, async candidate => {
        const dns = await resolveHost(candidate);
        dnsCache.set(candidate, dns);
        if (dns.resolution !== "resolved") return;
        const distinctFromWildcard = !wildcardDns || dns.addresses.some(ip => !wildcardIps.has(ip));
        if (distinctFromWildcard) addHost(candidate, "dns");
      });
    }

    if (sourcesUsed.filter(s => s !== "dns").length === 0 && failedSources.length > 0) {
      warnings.push(
        activeDns
          ? `Passive subdomain sources were unreachable; showing DNS-discovered hosts only.`
          : `Passive subdomain sources were unreachable (${failedSources.slice(0, 2).join(", ")}). Showing the requested domain only.`,
      );
    }

    const allHosts = [...sourcesByHost.keys()].sort((a, b) => {
      if (a === domain) return -1;
      if (b === domain) return 1;
      return a.localeCompare(b);
    });

    const capped = allHosts.length > maxSubdomains ? allHosts.slice(0, maxSubdomains) : allHosts;
    if (allHosts.length > maxSubdomains) {
      warnings.push(`Showing the first ${maxSubdomains} subdomains out of ${allHosts.length} discovered.`);
    }

    const resolvedHosts: SubdomainRecord[] = await mapPool(capped, dnsConcurrency, async hostname => {
      const dns = dnsCache.get(hostname) ?? await resolveHost(hostname);
      return {
        hostname,
        resolution: dns.resolution,
        addresses: dns.addresses,
        ...(dns.resolutionError ? { resolutionError: dns.resolutionError } : {}),
        sources: [...(sourcesByHost.get(hostname) ?? [])].sort(),
      };
    });

    resolvedHosts.sort((a, b) => {
      const rankDiff = RESOLUTION_RANK[a.resolution] - RESOLUTION_RANK[b.resolution];
      if (rankDiff !== 0) return rankDiff;
      if (a.hostname === domain) return -1;
      if (b.hostname === domain) return 1;
      return a.hostname.localeCompare(b.hostname);
    });

    let resolved = 0;
    let unresolved = 0;
    let error = 0;
    const scopeEntries: string[] = [];
    for (const entry of resolvedHosts) {
      if (entry.resolution === "resolved") {
        resolved++;
        scopeEntries.push(entry.hostname);
      } else if (entry.resolution === "unresolved") {
        unresolved++;
      } else {
        error++;
      }
    }

    const parentApex = apexDomain(domain);
    const cacheKey = `${domain}:${activeDns ? "dns" : "passive"}`;
    const cached: CachedDiscovery = {
      cachedAt: now(),
      result: {
        domain,
        ...(parentApex !== domain ? { apexDomain: parentApex } : {}),
        discoveredAt: new Date(now()).toISOString(),
        wildcardDns,
        sourcesUsed,
        warnings,
        counts: { total: resolvedHosts.length, resolved, unresolved, error },
        subdomains: resolvedHosts,
        scopeEntries,
      },
    };

    if (cache.has(cacheKey)) cache.delete(cacheKey);
    cache.set(cacheKey, cached);
    while (cache.size > maxCacheEntries) {
      const oldest = cache.keys().next().value;
      if (oldest === undefined) break;
      cache.delete(oldest);
    }
    return cached;
  }

  return {
    async discover(rawInput: SubdomainDiscoveryInput): Promise<SubdomainDiscoveryResult> {
      const parsed = subdomainDiscoverySchema.safeParse(rawInput);
      if (!parsed.success) {
        const issue = parsed.error.issues[0];
        throw new SubdomainDiscoveryError(400, issue?.message ?? "Enter a valid domain or URL.");
      }
      let queriedDomain: string;
      try {
        queriedDomain = normalizeDomainInput(parsed.data.domain);
      } catch (error) {
        throw new SubdomainDiscoveryError(400, error instanceof Error ? error.message : "Enter a valid domain or URL.");
      }

      const domain = parsed.data.apex ? apexDomain(queriedDomain) : stripWww(queriedDomain);
      const activeDns = parsed.data.activeDns ?? true;
      const refresh = Boolean(parsed.data.refresh);
      const cacheKey = `${domain}:${activeDns ? "dns" : "passive"}`;

      if (!refresh) {
        const hit = cache.get(cacheKey);
        if (hit && now() - hit.cachedAt < ttlMs) {
          cache.delete(cacheKey);
          cache.set(cacheKey, hit);
          return { ...hit.result, queriedDomain, cached: true };
        }
      }

      const flightKey = `${cacheKey}:${refresh ? "refresh" : "normal"}`;
      let pending = inflight.get(flightKey);
      if (!pending) {
        pending = fetchFresh(domain, activeDns).finally(() => {
          if (inflight.get(flightKey) === pending) inflight.delete(flightKey);
        });
        inflight.set(flightKey, pending);
      }
      const fresh = await pending;
      return { ...fresh.result, queriedDomain, cached: false };
    },
    clearCache() {
      cache.clear();
    },
  };
}
