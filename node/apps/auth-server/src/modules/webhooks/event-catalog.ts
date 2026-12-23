// Catálogo CERRADO y versionado de los eventos de negocio que guardian entrega por webhook
// (oleada 18c). Patrón: fuente única — la API de administración valida `events[]` contra este
// catálogo, el despachador ignora lo que no esté y la consola lo lee por `GET .../webhooks/events`
// (así la pantalla no se desalinea). Cada evento declara su versión del esquema de `data`: agregar
// campos opcionales NO sube la versión; quitar o cambiar uno sí (y se publica como versión nueva).
// El `data` lleva ids públicos y datos mínimos: el correo solo viaja donde figura en `pii`.
export const EVENT_SCHEMA_VERSION = 1;

/** Campos de `data` que son datos personales: documentados por evento (ver el capítulo 4b). */
export type PiiField = "email" | "displayName" | "attributes";

export interface EventDefinition {
  readonly type: string;
  /** Versión del esquema de `data` de este evento. */
  readonly version: number;
  /** Campos de `data` (nombres de primer nivel). */
  readonly fields: readonly string[];
  readonly pii: readonly PiiField[];
}

const ev = (
  type: string,
  fields: readonly string[],
  pii: readonly PiiField[] = [],
): EventDefinition => ({ type, version: 1, fields, pii });

/** Eventos de usuario que guardian produce hoy. `webhook.test` es el de prueba (no se suscribe). */
export const EVENT_CATALOG: readonly EventDefinition[] = [
  // `attributes` (oleada 22) son los atributos extensibles declarados por el tenant: pueden incluir los
  // marcados `pii`; el endpoint receptor decide qué hace con ellos (no hay filtro por endpoint).
  ev(
    "user.created",
    ["id", "email", "displayName", "status", "emailVerified", "origin", "attributes"],
    ["email", "displayName", "attributes"],
  ),
  ev("user.updated", ["id", "changes", "status", "attributes"], ["attributes"]),
  ev("user.deleted", ["id"]),
  ev("user.restored", ["id", "status"]),
  ev("user.locked", ["id", "lockedUntil"]),
  ev("user.unlocked", ["id", "reason"]),
  // Habilitar/deshabilitar (oleada 21a): se emiten ADEMÁS de `user.updated`; `reason` cerrado.
  ev("user.disabled", ["id", "reason", "at"]),
  ev("user.enabled", ["id", "reason", "at"]),
  ev("user.email_verified", ["id", "status"]),
  ev("user.password_changed", ["id", "via"]),
  ev("user.mfa_enrolled", ["id", "factor"]),
  ev("user.mfa_removed", ["id", "factor"]),
  ev("user.roles_changed", ["id", "change", "roleId", "roleName"]),
  // Aceptación de un documento legal (oleada 19d): ids públicos, tipo, versión y fecha; sin datos personales.
  ev("consent.accepted", ["id", "documentType", "documentId", "version", "acceptedAt"]),
  // Sesión revocada (oleada 20a): ids públicos, motivo cerrado y fecha; sin IP, user-agent ni tokens.
  ev("session.revoked", ["sessionId", "userId", "clientId", "reason", "at"]),
  // Cambio de un rol (oleada 21a): id público, nombre, tipo de cambio y permisos resultantes; sin usuarios.
  ev("role.changed", ["id", "name", "change", "permissions", "attributes", "at"]),
  // Alta, baja o cambio de atributos de la membresía de una persona en un tenant (oleada 22): ids públicos,
  // tipo de cambio cerrado (`added` | `removed` | `updated`) y los atributos de la membresía.
  ev("membership.changed", ["userId", "change", "attributes", "at"], ["attributes"]),
];

export const TEST_EVENT_TYPE = "webhook.test";
export const TEST_EVENT: EventDefinition = ev(TEST_EVENT_TYPE, ["message"]);

export const WILDCARDS: readonly string[] = ["user.*", "role.*", "membership.*"];

const BY_TYPE = new Map(EVENT_CATALOG.map((e) => [e.type, e]));

export const EVENT_TYPES: readonly string[] = EVENT_CATALOG.map((e) => e.type);

/** Lo que un endpoint puede suscribir: tipos del catálogo y comodines de familia. */
export const SUBSCRIBABLE: readonly string[] = [...EVENT_TYPES, ...WILDCARDS];

export function definitionOf(type: string): EventDefinition | undefined {
  return type === TEST_EVENT_TYPE ? TEST_EVENT : BY_TYPE.get(type);
}

export function isSubscribable(entry: string): boolean {
  return SUBSCRIBABLE.includes(entry);
}

/**
 * ¿La suscripción de un endpoint cubre este tipo? Los valores guardados que ya no estén en el
 * catálogo (texto libre de antes de la 18c) se ignoran: nunca coinciden con un evento real.
 */
export function subscribes(events: readonly string[], type: string): boolean {
  return events.some(
    (e) =>
      isSubscribable(e) && (e === type || (e.endsWith(".*") && type.startsWith(e.slice(0, -1)))),
  );
}

/** Razones cerradas de un `events[]` inválido (vacío = válido). */
export function eventProblems(events: readonly string[], max = 50): string[] {
  const out: string[] = [];
  if (events.length === 0 || events.length > max) out.push("events");
  if (new Set(events).size !== events.length) out.push("events", "events.duplicate");
  if (!events.every(isSubscribable)) out.push("events", "events.unknown");
  return [...new Set(out)];
}
