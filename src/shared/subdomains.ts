import { z } from "zod";

/**
 * Subdomain enumeration contracts shared between the local API, CLI, and dashboard.
 * Discovery is passive (CT logs / passive DNS) plus optional wildcard-aware DNS lookups,
 * and never sends attack traffic to any host.
 */

export const subdomainDiscoverySchema = z.object({
  domain: z.string().trim().min(1, "Enter a domain or URL.").max(2048),
  /** Also check common subdomain names via DNS with wildcard detection (default true). */
  activeDns: z.boolean().optional(),
  /** Bypass the in-memory cache and query fresh results. */
  refresh: z.boolean().optional(),
  /**
   * When true, enumerate the registrable apex domain (e.g. app.example.com -> example.com).
   * When false (default), only strips a leading "www." prefix so explicit subdomain targets
   * stay bounded unless the user opts into the apex domain.
   */
  apex: z.boolean().optional(),
}).strict();
export type SubdomainDiscoveryInput = z.input<typeof subdomainDiscoverySchema>;

const DNS_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;

/** Common multi-label public suffixes so apex extraction does not stop at ".co.uk" or ".com.au". */
const MULTI_PART_SUFFIXES = new Set([
  "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "net.uk", "ltd.uk", "plc.uk",
  "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
  "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz",
  "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp", "ed.jp", "gr.jp",
  "com.br", "net.br", "org.br", "gov.br", "edu.br", "mil.br",
  "com.mx", "org.mx", "gob.mx", "edu.mx", "net.mx",
  "com.ar", "org.ar", "gob.ar", "edu.ar", "net.ar",
  "co.za", "org.za", "gov.za", "ac.za", "net.za",
  "co.in", "net.in", "org.in", "gov.in", "ac.in", "edu.in", "res.in",
  "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
  "com.hk", "org.hk", "gov.hk", "edu.hk", "net.hk",
  "com.tw", "org.tw", "gov.tw", "edu.tw", "net.tw",
  "com.sg", "org.sg", "gov.sg", "edu.sg", "net.sg",
  "co.kr", "or.kr", "go.kr", "ac.kr", "ne.kr",
  "co.il", "org.il", "gov.il", "ac.il", "net.il",
  "com.tr", "org.tr", "gov.tr", "edu.tr", "net.tr",
  "gouv.fr", "asso.fr", "nom.fr", "com.fr",
  "com.es", "nom.es", "org.es", "gob.es", "edu.es",
  "com.pl", "net.pl", "org.pl", "gov.pl", "edu.pl",
  "com.pt", "org.pt", "gov.pt", "edu.pt",
  "com.ua", "net.ua", "org.ua", "gov.ua", "edu.ua",
  "co.id", "or.id", "go.id", "ac.id", "web.id",
  "com.my", "net.my", "org.my", "gov.my", "edu.my",
  "com.ph", "org.ph", "gov.ph", "edu.ph", "net.ph",
  "com.vn", "net.vn", "org.vn", "gov.vn", "edu.vn",
  "com.co", "net.co", "org.co", "gov.co", "edu.co",
  "com.pe", "org.pe", "gob.pe", "edu.pe",
  "com.eg", "org.eg", "gov.eg", "edu.eg",
  "com.sa", "org.sa", "gov.sa", "edu.sa",
  "co.th", "or.th", "go.th", "ac.th",
  "com.ng", "org.ng", "gov.ng", "edu.ng",
]);

/** Validates a lowercase DNS hostname (at least two labels, valid LDH labels, <= 253 chars). */
export function isValidDomainHostname(hostname: string): boolean {
  if (!hostname || hostname.length > 253) return false;
  if (IPV4.test(hostname) || hostname.includes(":")) return false;
  const labels = hostname.split(".");
  if (labels.length < 2) return false;
  const tld = labels[labels.length - 1]!;
  if (!/^[a-z]{2,63}$|^xn--[a-z0-9-]{2,59}$/.test(tld)) return false;
  return labels.every(label => DNS_LABEL.test(label));
}

/**
 * Normalizes a user-supplied domain or URL (e.g. "https://app.example.com/login",
 * "*.example.com", "EXAMPLE.COM.") into a lowercase DNS hostname.
 * Throws a plain Error with a user-facing message when invalid.
 */
export function normalizeDomainInput(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) throw new Error("Enter a domain or URL.");
  const withoutWildcard = trimmed.replace(/^\*\./, "");
  let hostname: string;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(withoutWildcard)) {
    let url: URL;
    try {
      url = new URL(withoutWildcard);
    } catch {
      throw new Error("Enter a valid domain or http(s) URL, for example example.com.");
    }
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      throw new Error("Only http and https URLs or bare domain names are supported.");
    }
    if (url.username || url.password) {
      throw new Error("Remove credentials from the URL before discovering subdomains.");
    }
    hostname = url.hostname;
  } else {
    let url: URL;
    try {
      url = new URL(`https://${withoutWildcard}`);
    } catch {
      throw new Error("Enter a valid domain or http(s) URL, for example example.com.");
    }
    if (url.username || url.password) {
      throw new Error("Remove credentials from the domain before discovering subdomains.");
    }
    hostname = url.hostname;
  }
  const clean = hostname.toLowerCase().replace(/\.+$/, "");
  if (clean === "localhost" || clean.endsWith(".localhost") || IPV4.test(clean) || clean.includes(":")) {
    throw new Error("Subdomain discovery requires a domain name, not localhost or an IP address.");
  }
  if (!isValidDomainHostname(clean)) {
    throw new Error("Enter a valid domain name, for example example.com or staging.example.com.");
  }
  return clean;
}

/** Strips a leading "www." when it leaves a valid multi-label domain (e.g. www.example.com -> example.com). */
export function stripWww(hostname: string): string {
  if (!hostname.startsWith("www.")) return hostname;
  const candidate = hostname.slice(4);
  return isValidDomainHostname(candidate) ? candidate : hostname;
}

/**
 * Best-effort registrable apex domain for a normalized hostname.
 * For example: "api.staging.example.com" -> "example.com", "app.example.co.uk" -> "example.co.uk".
 */
export function apexDomain(hostname: string): string {
  const labels = hostname.toLowerCase().replace(/\.+$/, "").split(".");
  if (labels.length <= 2) return labels.join(".");
  const lastTwo = labels.slice(-2).join(".");
  if (MULTI_PART_SUFFIXES.has(lastTwo)) {
    return labels.length >= 3 ? labels.slice(-3).join(".") : hostname;
  }
  return lastTwo;
}

export type SubdomainResolutionStatus = "resolved" | "unresolved" | "error";

export interface SubdomainRecord {
  hostname: string;
  resolution: SubdomainResolutionStatus;
  addresses: string[];
  resolutionError?: string;
  sources: string[];
}

export interface SubdomainDiscoveryResult {
  /** The domain whose subdomains were enumerated (e.g. "example.com"). */
  domain: string;
  /** The normalized hostname originally requested (e.g. "www.example.com"). */
  queriedDomain: string;
  /** Parent registrable apex domain when `domain` is a deeper subdomain (e.g. "example.com" for "staging.example.com"). */
  apexDomain?: string;
  discoveredAt: string;
  cached: boolean;
  /** True when random nonexistent labels resolved to IP(s); wildcard matches are filtered from DNS brute-force results. */
  wildcardDns: boolean;
  sourcesUsed: string[];
  warnings: string[];
  counts: {
    total: number;
    resolved: number;
    unresolved: number;
    error: number;
  };
  subdomains: SubdomainRecord[];
  /** Deduplicated resolved hostnames ready to add to an engagement's scope. */
  scopeEntries: string[];
}

export interface SubdomainDiscoveryResponse {
  discovery: SubdomainDiscoveryResult;
}

/**
 * Builds a deduplicated engagement scope list combining base hosts, selected subdomains,
 * and optional wildcard patterns (`*.domain`), capped to `maxEntries`.
 */
export function buildSubdomainScope(
  baseHosts: readonly string[],
  subdomains: readonly string[],
  wildcards: readonly string[] = [],
  maxEntries = 500,
): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  const push = (raw: string) => {
    const clean = raw.trim().toLowerCase().replace(/\.+$/, "");
    if (!clean || seen.has(clean) || out.length >= maxEntries) return;
    seen.add(clean);
    out.push(clean);
  };
  for (const host of baseHosts) push(host);
  for (const wildcard of wildcards) push(wildcard);
  for (const sub of subdomains) push(sub);
  return out;
}
