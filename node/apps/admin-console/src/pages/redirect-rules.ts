// Validación EN VIVO de las redirect URIs del formulario de clientes OAuth. Es un ESPEJO de las reglas
// del servidor: `auth-server/src/common/oauth/redirect-uri.ts` (RFC 8252, apps nativas) y
// `auth-server/src/modules/admin/oauth-client-rules.ts` (clientes web). El servidor sigue siendo la
// autoridad (devuelve 422 con las mismas razones) y decide por entorno: en PRODUCCIÓN un cliente web no
// acepta `http` ni a loopback. La consola recibe esa bandera de `GET .../clients/rules` y aplica la misma
// regla; mientras no la conoce asume producción (falla cerrado: nunca promete algo que el servidor
// rechazaría). Devuelve razones cerradas, nunca el valor. Los casos de prueba son los del servidor.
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

const MAX_LENGTH = 2048;
/** Esquemas (o primer rótulo del esquema) que nunca pueden ser un redirect de app nativa. */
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
const SCHEME_OF = /^([^:/?#\s]*):/;
const LOOPBACK_RAW = /^http:\/\/(127\.0\.0\.1|\[::1\])(?::([1-9][0-9]{0,4}))?([/?][^#\s*\\]*)?$/;
const WEB_LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);

function hasControl(raw: string): boolean {
  for (let i = 0; i < raw.length; i += 1) {
    const c = raw.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) return true;
  }
  return false;
}

function parse(raw: string): URL | undefined {
  try {
    return new URL(raw);
  } catch {
    return undefined;
  }
}

function loopbackProblem(raw: string): RedirectProblem | undefined {
  const m = LOOPBACK_RAW.exec(raw);
  if (m !== null) return m[2] === undefined || Number(m[2]) <= 65_535 ? undefined : "loopback.port";
  const host = /^http:\/\/(?:[^/?#@]*@)?(\[[^\]]*\]|[^/?#:@]*)/.exec(raw)?.[1]?.toLowerCase();
  if (host === "localhost") return "loopback.localhost";
  if (/^http:\/\/[^/?#]*@/.test(raw)) return "userinfo";
  if (/^http:\/\/(?:127\.0\.0\.1|\[::1\]):/.test(raw)) return "loopback.port";
  return "loopback.notIp";
}

function nativeProblem(raw: string): RedirectProblem | undefined {
  if (raw.length === 0 || raw.length > MAX_LENGTH || /[\s*\\]/.test(raw) || hasControl(raw)) {
    return "malformed";
  }
  if (raw.includes("#")) return "fragment";
  const scheme = SCHEME_OF.exec(raw)?.[1];
  if (scheme === undefined || scheme === "") return "malformed";
  const lower = scheme.toLowerCase();
  const first = lower.split(".")[0] ?? lower;
  if (DENIED.has(lower)) return "scheme.denied";
  if (lower === "http" || lower === "https") {
    if (scheme !== lower) return "scheme.uppercase";
    if (lower === "http") return loopbackProblem(raw);
    const url = parse(raw);
    if (url === undefined || url.hostname === "") return "malformed";
    return url.username === "" && url.password === "" ? undefined : "userinfo";
  }
  if (DENIED.has(first)) return "scheme.denied";
  if (scheme !== lower) return "scheme.uppercase";
  if (!PRIVATE_SCHEME.test(scheme)) return "scheme.noDomain";
  if (!raw.startsWith(`${scheme}:/`)) return "scheme.noPath";
  const url = parse(raw);
  if (url === undefined) return "malformed";
  return url.username === "" && url.password === "" ? undefined : "userinfo";
}

function webProblem(raw: string, production: boolean): RedirectProblem | undefined {
  if (raw.length === 0 || raw.length > MAX_LENGTH || /[\s*\\]/.test(raw)) return "malformed";
  const url = parse(raw);
  if (url === undefined) return "malformed";
  if (url.hash !== "" || raw.includes("#")) return "fragment";
  if (url.username !== "" || url.password !== "") return "userinfo";
  const ok =
    url.protocol === "https:" ||
    (url.protocol === "http:" && !production && WEB_LOOPBACK.has(url.hostname));
  return ok ? undefined : "web.scheme";
}

/**
 * Razón por la que `raw` no sirve como redirect para ese tipo de aplicación; `undefined` si sirve.
 * `production` es la bandera del servidor (por defecto `true`: lo más estricto).
 */
export function redirectProblem(
  raw: string,
  kind: ApplicationKind,
  production = true,
): RedirectProblem | undefined {
  return kind === "native" ? nativeProblem(raw) : webProblem(raw, production);
}

/** Problemas por línea (1-based) de una lista de redirect URIs. */
export function redirectProblems(
  uris: readonly string[],
  kind: ApplicationKind,
  production = true,
): readonly { readonly line: number; readonly problem: RedirectProblem }[] {
  const out: { line: number; problem: RedirectProblem }[] = [];
  uris.forEach((u, i) => {
    const problem = redirectProblem(u, kind, production);
    if (problem !== undefined) out.push({ line: i + 1, problem });
  });
  return out;
}
