// Reglas de redirect URI de los clientes NATIVOS (RFC 8252) y comparación en /oauth2/authorize.
// Patrón: funciones puras con razones cerradas (nunca devuelven el valor recibido).
//  - Cliente `web`: nada de esto aplica; coincidencia exacta como siempre.
//  - Cliente `native` (RFC 8252 §7):
//      · https (claimed https / App Links / Universal Links): permitido;
//      · esquema propio en notación de dominio inverso (`com.example.app:/callback`, §7.1): el esquema
//        DEBE tener al menos un punto y se valida con una regex cerrada; se rechaza lo peligroso o
//        genérico (`javascript`, `data`, `file`, `http`, `intent`, `chrome`...), las mayúsculas, el
//        fragmento, las credenciales y los comodines;
//      · loopback `http://127.0.0.1[:puerto]/ruta` y `http://[::1][:puerto]/ruta` (§7.3, §8.3): NUNCA
//        `localhost`; el puerto es variable, así que al comparar se ignora SOLO acá;
//      · el esquema propio puede ser reclamado por otra app del dispositivo (§8.6): por eso el
//        consentimiento explícito es la regla y saltearlo exige `trustedFirstParty`.
export type ApplicationType = "web" | "native";

export const MAX_REDIRECT_URI_LENGTH = 2048;

/** Esquemas (o primer rótulo del esquema) que nunca pueden ser un redirect de app nativa. */
export const DENIED_NATIVE_SCHEMES: readonly string[] = [
  "javascript",
  "vbscript",
  "data",
  "file",
  "filesystem",
  "about",
  "blob",
  "http",
  "https",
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
];

/** Dominio inverso: rótulos `[a-z][a-z0-9+-]*` separados por puntos, al menos dos (RFC 3986 §3.1). */
const PRIVATE_SCHEME = /^[a-z][a-z0-9+-]*(\.[a-z0-9+-]+)+$/;
const SCHEME_OF = /^([^:/?#\s]*):/;
/** Loopback literal en forma canónica: `127.0.0.1` o `[::1]`, puerto opcional sin ceros a la izquierda. */
const LOOPBACK_RAW = /^http:\/\/(127\.0\.0\.1|\[::1\])(?::([1-9][0-9]{0,4}))?([/?][^#\s*\\]*)?$/;

export type NativeRedirectRejection =
  | "malformed"
  | "scheme.uppercase"
  | "scheme.denied"
  | "scheme.noDomain"
  | "scheme.noPath"
  | "userinfo"
  | "fragment"
  | "loopback.localhost"
  | "loopback.notIp"
  | "loopback.port";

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

/** `true` si el esquema no es http(s): es un esquema propio de la app. */
export function isPrivateSchemeUri(raw: string): boolean {
  const scheme = SCHEME_OF.exec(raw)?.[1]?.toLowerCase();
  return scheme !== undefined && scheme !== "http" && scheme !== "https";
}

function loopbackRejection(raw: string): NativeRedirectRejection | null {
  if (LOOPBACK_RAW.test(raw)) {
    const port = LOOPBACK_RAW.exec(raw)?.[2];
    return port === undefined || Number(port) <= 65_535 ? null : "loopback.port";
  }
  const host = /^http:\/\/(?:[^/?#@]*@)?(\[[^\]]*\]|[^/?#:@]*)/.exec(raw)?.[1]?.toLowerCase();
  if (host === "localhost") return "loopback.localhost";
  if (/^http:\/\/[^/?#]*@/.test(raw)) return "userinfo";
  if (/^http:\/\/(?:127\.0\.0\.1|\[::1\]):/.test(raw)) return "loopback.port";
  return "loopback.notIp";
}

/** Motivo por el que `raw` no sirve como redirect de un cliente nativo; `null` si sirve. */
export function nativeRedirectRejection(raw: string): NativeRedirectRejection | null {
  if (
    raw.length === 0 ||
    raw.length > MAX_REDIRECT_URI_LENGTH ||
    /[\s*\\]/.test(raw) ||
    hasControl(raw)
  ) {
    return "malformed";
  }
  if (raw.includes("#")) return "fragment";
  const scheme = SCHEME_OF.exec(raw)?.[1];
  if (scheme === undefined || scheme === "") return "malformed";
  const lower = scheme.toLowerCase();
  const first = lower.split(".")[0] ?? lower;
  if (DENIED_NATIVE_SCHEMES.includes(lower) && lower !== "http" && lower !== "https") {
    return "scheme.denied";
  }
  if (lower === "http" || lower === "https") {
    if (scheme !== lower) return "scheme.uppercase";
    if (lower === "http") return loopbackRejection(raw);
    const url = parse(raw);
    if (url === undefined || url.hostname === "") return "malformed";
    return url.username === "" && url.password === "" ? null : "userinfo";
  }
  if (DENIED_NATIVE_SCHEMES.includes(first)) return "scheme.denied";
  if (scheme !== lower) return "scheme.uppercase";
  if (!PRIVATE_SCHEME.test(scheme)) return "scheme.noDomain";
  if (!raw.startsWith(`${scheme}:/`)) return "scheme.noPath";
  const url = parse(raw);
  if (url === undefined) return "malformed";
  if (url.username !== "" || url.password !== "") return "userinfo";
  return null;
}

export const isValidNativeRedirectUri = (raw: string): boolean =>
  nativeRedirectRejection(raw) === null;

interface LoopbackParts {
  readonly host: string;
  readonly rest: string;
}

function loopbackParts(raw: string): LoopbackParts | undefined {
  if (nativeRedirectRejection(raw) !== null) return undefined;
  const m = LOOPBACK_RAW.exec(raw);
  return m === null ? undefined : { host: m[1] ?? "", rest: m[3] ?? "" };
}

/**
 * Coincidencia de `requested` con las redirect URIs registradas. EXACTA para todo, salvo que el cliente
 * sea nativo y ambas sean loopback IP: ahí se ignora el puerto (RFC 8252 §7.3) y se exige el mismo
 * host literal, el mismo path y la misma query.
 */
export function redirectUriMatches(
  applicationType: ApplicationType,
  registered: readonly string[],
  requested: string,
): boolean {
  if (registered.includes(requested)) return true;
  if (applicationType !== "native") return false;
  const want = loopbackParts(requested);
  if (want === undefined) return false;
  return registered.some((r) => {
    const have = loopbackParts(r);
    return have?.host === want.host && have.rest === want.rest;
  });
}
