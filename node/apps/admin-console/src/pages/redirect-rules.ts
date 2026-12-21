// Validación EN VIVO de las redirect URIs del formulario de clientes OAuth. Es un ESPEJO de las reglas
// del servidor (`auth-server/src/common/oauth/redirect-uri.ts`, RFC 8252) para dar un mensaje claro
// mientras se escribe; el servidor sigue siendo la autoridad (devuelve 422 con las mismas razones) y
// además conoce el entorno (en producción el web no acepta http a loopback). Devuelve razones cerradas,
// nunca el valor.
export type ApplicationKind = "web" | "native";

export type RedirectProblem =
  | "malformed"
  | "fragment"
  | "userinfo"
  | "web.scheme"
  | "scheme.denied"
  | "scheme.noDomain"
  | "scheme.uppercase"
  | "scheme.noPath"
  | "loopback.localhost"
  | "loopback.notIp"
  | "loopback.port";

const DENIED = new Set([
  "javascript",
  "vbscript",
  "data",
  "file",
  "filesystem",
  "about",
  "blob",
  "ws",
  "wss",
  "ftp",
  "mailto",
  "tel",
  "sms",
  "intent",
  "chrome",
  "view-source",
  "jar",
  "content",
]);
const PRIVATE_SCHEME = /^[a-z][a-z0-9+-]*(\.[a-z0-9+-]+)+$/;
const LOOPBACK = /^http:\/\/(127\.0\.0\.1|\[::1\])(?::([1-9][0-9]{0,4}))?([/?][^#\s*\\]*)?$/;
const WEB_LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);

function parse(raw: string): URL | undefined {
  try {
    return new URL(raw);
  } catch {
    return undefined;
  }
}

function nativeProblem(raw: string, scheme: string): RedirectProblem | undefined {
  const lower = scheme.toLowerCase();
  if (lower === "https") {
    if (scheme !== lower) return "scheme.uppercase";
    const url = parse(raw);
    if (url === undefined || url.hostname === "") return "malformed";
    return url.username === "" && url.password === "" ? undefined : "userinfo";
  }
  if (lower === "http") {
    if (scheme !== lower) return "scheme.uppercase";
    const m = LOOPBACK.exec(raw);
    if (m !== null)
      return m[2] === undefined || Number(m[2]) <= 65_535 ? undefined : "loopback.port";
    if (/^http:\/\/[^/?#]*@/.test(raw)) return "userinfo";
    const host = /^http:\/\/(\[[^\]]*\]|[^/?#:]*)/.exec(raw)?.[1]?.toLowerCase();
    if (host === "localhost") return "loopback.localhost";
    return /^http:\/\/(?:127\.0\.0\.1|\[::1\]):/.test(raw) ? "loopback.port" : "loopback.notIp";
  }
  if (DENIED.has(lower) || DENIED.has(lower.split(".")[0] ?? "")) return "scheme.denied";
  if (scheme !== lower) return "scheme.uppercase";
  if (!PRIVATE_SCHEME.test(scheme)) return "scheme.noDomain";
  if (!raw.startsWith(`${scheme}:/`)) return "scheme.noPath";
  const url = parse(raw);
  if (url === undefined) return "malformed";
  return url.username === "" && url.password === "" ? undefined : "userinfo";
}

/** Razón por la que `raw` no sirve como redirect para ese tipo de aplicación; `undefined` si sirve. */
export function redirectProblem(raw: string, kind: ApplicationKind): RedirectProblem | undefined {
  if (raw.length === 0 || raw.length > 2048 || /[\s*\\]/.test(raw)) return "malformed";
  if (raw.includes("#")) return "fragment";
  const scheme = /^([^:/?#]*):/.exec(raw)?.[1];
  if (scheme === undefined || scheme === "") return "malformed";
  if (kind === "native") return nativeProblem(raw, scheme);
  const url = parse(raw);
  if (url === undefined) return "malformed";
  if (url.username !== "" || url.password !== "") return "userinfo";
  const ok =
    url.protocol === "https:" || (url.protocol === "http:" && WEB_LOOPBACK.has(url.hostname));
  return ok ? undefined : "web.scheme";
}

/** Problemas por línea (1-based) de una lista de redirect URIs. */
export function redirectProblems(
  uris: readonly string[],
  kind: ApplicationKind,
): readonly { readonly line: number; readonly problem: RedirectProblem }[] {
  const out: { line: number; problem: RedirectProblem }[] = [];
  uris.forEach((u, i) => {
    const problem = redirectProblem(u, kind);
    if (problem !== undefined) out.push({ line: i + 1, problem });
  });
  return out;
}
