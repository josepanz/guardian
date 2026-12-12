// Hostnames permitidos de un sitio. Patrón: funciones puras. Un patrón es un hostname exacto o
// `*.dominio` (comodín de UN nivel o más bajo el dominio, nunca el apex ni `*` suelto). De la misma
// lista sale `frame-ancestors`: jamás `*`; sin hostnames, `'none'` (fallo cerrado).
const LABEL = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
const HOST_PATTERN_RE = new RegExp(`^(?:\\*\\.)?${LABEL}(?:\\.${LABEL})*$`);
const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1"]);

export function normalizeHostPattern(raw: string): string | undefined {
  const host = raw.trim().toLowerCase();
  if (host.length === 0 || host.length > 253 || !HOST_PATTERN_RE.test(host)) return undefined;
  // `*.com` o `*.localhost` abarcarían medio internet: el comodín exige al menos dos etiquetas.
  if (host.startsWith("*.") && !host.slice(2).includes(".")) return undefined;
  return host;
}

export function hostMatches(host: string, pattern: string): boolean {
  const h = host.toLowerCase();
  if (pattern.startsWith("*."))
    return h.endsWith(pattern.slice(1)) && h.length > pattern.length - 1;
  return h === pattern;
}

export function hostAllowed(host: string, patterns: readonly string[]): boolean {
  return patterns.some((p) => hostMatches(host, p));
}

/** Hostname de un origen (`https://a.example.com`), solo https (http solo para hosts locales). */
export function hostOfOrigin(origin: string): string | undefined {
  try {
    const url = new URL(origin);
    if (url.origin !== origin) return undefined;
    const local = LOCAL_HOSTS.has(url.hostname);
    if (url.protocol !== "https:" && !(url.protocol === "http:" && local)) return undefined;
    return url.hostname;
  } catch {
    return undefined;
  }
}

/** Valor de `frame-ancestors` armado con los hostnames del sitio. */
export function frameAncestors(patterns: readonly string[]): string {
  if (patterns.length === 0) return "'none'";
  const sources: string[] = [];
  for (const p of patterns) {
    sources.push(`https://${p}`);
    if (LOCAL_HOSTS.has(p)) sources.push(`http://${p}:*`);
  }
  return sources.join(" ");
}
