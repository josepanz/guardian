// Cookies BFF (TOKENS §3) y CORS con allowlist (TOKENS §5). Serialización exacta y sin
// reflejar nunca un origen arbitrario.
import { fail } from "./errors.js";

export type CookieKind = "access" | "refresh";

const COOKIES: Readonly<Record<CookieKind, { name: string; path: string }>> = {
  access: { name: "__Host-gdn_at", path: "/" },
  refresh: { name: "__Secure-gdn_rt", path: "/oauth2/token" },
};

export interface CookieOptions {
  readonly kind: CookieKind;
  readonly value: string;
  /** Segundos; `0` borra la cookie (único caso en que el valor puede ser vacío). */
  readonly maxAge: number;
  /** `Strict` por defecto; `None` se rechaza. */
  readonly sameSite?: string;
  /**
   * Path de la cookie de refresh (default `/oauth2/token`). Un BFF que atiende el refresh en otra
   * ruta lo acota a esa ruta; `access` es `__Host-` y su path es siempre `/`.
   */
  readonly path?: string;
}

export function serializeCookie(o: CookieOptions): string {
  const spec = Object.hasOwn(COOKIES, o.kind) ? COOKIES[o.kind] : undefined;
  const sameSite = o.sameSite ?? "Strict";
  if (
    spec === undefined ||
    (sameSite !== "Strict" && sameSite !== "Lax") ||
    !Number.isSafeInteger(o.maxAge) ||
    o.maxAge < 0
  ) {
    return fail("INVALID_PARAMS");
  }
  if (!/^[A-Za-z0-9._~-]*$/.test(o.value) || (o.value === "" && o.maxAge !== 0)) {
    return fail("INVALID_COOKIE_VALUE");
  }
  const path = o.path ?? spec.path;
  if (
    path !== spec.path &&
    (o.kind === "access" || path === "/" || !/^\/[A-Za-z0-9._~/-]*$/.test(path))
  ) {
    return fail("INVALID_PARAMS");
  }
  return `${spec.name}=${o.value}; Path=${path}; Max-Age=${String(o.maxAge)}; Secure; HttpOnly; SameSite=${sameSite}`;
}

const ORIGIN_RE = /^https?:\/\/[A-Za-z0-9.-]+(:[0-9]{1,5})?$/;

export function assertOriginAllowlist(allowed: readonly string[]): void {
  if (!allowed.every((o) => ORIGIN_RE.test(o))) fail("BAD_ORIGIN_CONFIG");
}

/** Cabeceras CORS: solo para orígenes de la allowlist; si no, únicamente `Vary: Origin`. */
export function corsHeaders(
  origin: string | null | undefined,
  allowed: readonly string[],
): Record<string, string> {
  assertOriginAllowlist(allowed);
  if (origin !== undefined && origin !== null && allowed.includes(origin)) {
    return {
      "Access-Control-Allow-Origin": origin,
      "Access-Control-Allow-Credentials": "true",
      Vary: "Origin",
    };
  }
  return { Vary: "Origin" };
}
