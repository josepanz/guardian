// Router mínimo por `pathname`. Patrón: tabla de rutas cerrada — solo existen las pantallas
// listadas; cualquier otra ruta cae en el error genérico. Sin dependencia de un router externo
// (son pocas rutas y el estado vive en la URL: `interaction_id` por query).
export type RouteName =
  | "login"
  | "consent"
  | "terms"
  | "notice"
  | "error"
  | "logout"
  | "reset"
  | "register"
  | "verify-email"
  | "mfa"
  | "mfa-enroll"
  | "stepup"
  | "device"
  | "account";

const ROUTES: Readonly<Record<string, RouteName>> = {
  "/": "login",
  "/login": "login",
  "/consent": "consent",
  "/terms": "terms",
  "/notice": "notice",
  "/error": "error",
  "/logout": "logout",
  "/reset": "reset",
  "/register": "register",
  "/verify-email": "verify-email",
  "/mfa": "mfa",
  "/mfa/enroll": "mfa-enroll",
  "/stepup": "stepup",
  "/device": "device",
  "/account": "account",
};

export function resolveRoute(pathname: string): RouteName {
  const clean = pathname.length > 1 ? pathname.replace(/\/+$/, "") : pathname;
  return Object.hasOwn(ROUTES, clean) ? (ROUTES[clean] ?? "error") : "error";
}

/** `interaction_id` opaco de la query; la UI no lo interpreta. */
export function interactionIdFrom(search: string): string | undefined {
  const id = new URLSearchParams(search).get("interaction_id");
  return id !== null && /^[A-Za-z0-9_-]{16,128}$/.test(id) ? id : undefined;
}

/** Parámetro de query acotado (slug de tenant o token de un solo uso); `undefined` si es inválido. */
export function queryParam(
  search: string,
  name: "tenant" | "token" | "client_id" | "user_code",
): string | undefined {
  const value = new URLSearchParams(search).get(name);
  const pattern =
    name === "tenant"
      ? /^[a-z0-9][a-z0-9-]{0,63}$/
      : name === "client_id"
        ? /^[A-Za-z0-9._-]{1,128}$/
        : name === "user_code"
          ? /^[A-Za-z0-9 _-]{1,32}$/
          : /^[A-Za-z0-9_-]{16,128}$/;
  return value !== null && pattern.test(value) ? value : undefined;
}
