// Modo de aplicación `off | shadow | enforce` y lista de clientes permitidos por ruta. Patrón:
// decorador de la evaluación de la política (la evaluación en sí no cambia). Migración progresiva:
//   off      no verifica ni expone principal (la request pasa).
//   shadow   verifica y registra el resultado, pero NUNCA rechaza; expone el principal si la
//            verificación pasó (si falló, la request sigue sin principal).
//   enforce  comportamiento de siempre (default): lo que no pasa se rechaza.
// Los eventos de log no llevan secretos ni tokens: solo check, motivo, clientId/kid (si se conocen),
// tipo de credencial y ruta. Misma semántica y nombres que `EmailRulesMode`.
import { GuardianError } from "../errors.js";
import { AccessError, AuthorizationError } from "./errors.js";
import { evaluatePolicy, type PolicyNode } from "./policy.js";
import type { GuardianPipeline, GuardianRequest, Principal } from "./pipeline.js";

export type GuardianMode = "off" | "shadow" | "enforce";

export const GUARDIAN_MODES: readonly GuardianMode[] = ["off", "shadow", "enforce"];

/** Qué comprobación produjo el evento. */
export type GuardianCheck = "access" | "allowed-clients" | "captcha";

export interface GuardianLogEvent {
  readonly event: "shadow";
  readonly check: GuardianCheck;
  /** `allow`: habría pasado; `deny`: habría sido rechazada (y en `shadow` igual pasó). */
  readonly result: "allow" | "deny";
  /** Código estable del motivo (`NO_CREDENTIAL`, `PERMISSION_DENIED`, `CLIENT_NOT_ALLOWED`, ...). */
  readonly reason?: string;
  /** Estado HTTP que habría devuelto `enforce`. */
  readonly status?: number;
  /** `METHOD /ruta` sin query string. */
  readonly route: string;
  readonly credentialType?: string;
  readonly clientId?: string;
  readonly kid?: string;
}

export type GuardianLog = (event: GuardianLogEvent) => void;

/** Log por defecto: una línea JSON por evento en stderr. */
export const defaultGuardianLog: GuardianLog = (event) => {
  process.stderr.write(`${JSON.stringify({ source: "guardian", ...event })}\n`);
};

/** Valida el modo; `undefined` o `""` = `enforce`. Un valor inválido lanza (fallo cerrado al arrancar). */
export function parseGuardianMode(value: unknown): GuardianMode {
  if (value === undefined || value === "") return "enforce";
  if (typeof value === "string") {
    const v = value.trim().toLowerCase();
    if (v === "off" || v === "shadow" || v === "enforce") return v;
  }
  throw new Error("GUARDIAN_MODE_INVALID");
}

/**
 * Valida una lista de clientes permitidos. Lista vacía EXPLÍCITA = nadie; una entrada que no sea
 * texto no vacío (o una lista que no sea arreglo) lanza: nunca degrada a "cualquiera".
 */
export function parseAllowedClients(value: unknown): readonly string[] {
  if (!Array.isArray(value)) throw new Error("GUARDIAN_ALLOWED_CLIENTS_INVALID");
  const out: string[] = [];
  for (const item of value as unknown[]) {
    if (typeof item !== "string" || item.trim() === "") {
      throw new Error("GUARDIAN_ALLOWED_CLIENTS_INVALID");
    }
    out.push(item.trim());
  }
  return out;
}

/** 403 si la identidad no es un cliente M2M (`kind: "client"`) incluido en la lista. */
export function assertAllowedClient(principal: Principal, allowed: readonly string[]): void {
  if (
    principal.kind !== "client" ||
    principal.clientId === undefined ||
    !allowed.includes(principal.clientId)
  ) {
    throw new AuthorizationError("CLIENT_NOT_ALLOWED");
  }
}

/** `METHOD /ruta` sin query string ni fragmento (nunca se loguea el target completo). */
export function routeLabel(method: string, target: string, template?: string): string {
  const path = template ?? target.split("?")[0]?.split("#")[0] ?? "/";
  return `${method.toUpperCase()} ${path}`;
}

/** Código estable del motivo; nunca el mensaje de la excepción. */
export function reasonOf(e: unknown): string {
  return e instanceof GuardianError ? e.code : "INTERNAL_ERROR";
}

function eventFor(
  check: GuardianCheck,
  route: string,
  e: unknown,
  principal?: Principal,
): GuardianLogEvent {
  return {
    event: "shadow",
    check,
    result: "deny",
    reason: reasonOf(e),
    ...(e instanceof AccessError ? { status: e.status } : {}),
    route,
    ...(principal === undefined ? {} : principalFacts(principal)),
  };
}

function principalFacts(p: Principal): Partial<GuardianLogEvent> {
  return {
    credentialType: p.credentialType,
    ...(p.clientId === undefined ? {} : { clientId: p.clientId }),
    ...(p.kid === undefined ? {} : { kid: p.kid }),
  };
}

export interface AccessCheckInput {
  readonly pipeline: GuardianPipeline;
  readonly request: GuardianRequest;
  readonly policy: PolicyNode;
  readonly mode: GuardianMode;
  /** Clientes M2M permitidos (ya validada con `parseAllowedClients`); `undefined` = sin restricción. */
  readonly allowedClients?: readonly string[] | undefined;
  readonly route: string;
  readonly log?: GuardianLog | undefined;
}

/**
 * Evalúa la ruta según el modo. Devuelve el `Principal` (o `undefined` en `off` o en `shadow` si la
 * verificación falló). Solo en `enforce` lanza `AccessError`; en `shadow` nunca lanza.
 */
export async function checkAccess(i: AccessCheckInput): Promise<Principal | undefined> {
  if (i.mode === "off") return undefined;
  const log = i.log ?? defaultGuardianLog;
  const shadow = i.mode === "shadow";
  let principal: Principal;
  try {
    principal = await evaluatePolicy(i.pipeline, i.request, i.policy);
  } catch (e) {
    if (!shadow) throw e;
    log(eventFor("access", i.route, e));
    return undefined;
  }
  if (i.allowedClients !== undefined) {
    try {
      assertAllowedClient(principal, i.allowedClients);
    } catch (e) {
      if (!shadow) throw e;
      log(eventFor("allowed-clients", i.route, e, principal));
      return principal;
    }
  }
  if (shadow) {
    log({
      event: "shadow",
      check: "access",
      result: "allow",
      route: i.route,
      ...principalFacts(principal),
    });
  }
  return principal;
}

export interface CaptchaCheckInput {
  readonly mode: GuardianMode;
  readonly route: string;
  readonly log?: GuardianLog | undefined;
  readonly verify: () => Promise<unknown>;
}

/** Aplica el modo a una verificación de captcha: `off` no consulta, `shadow` consulta y no rechaza. */
export async function checkCaptcha(i: CaptchaCheckInput): Promise<void> {
  if (i.mode === "off") return;
  try {
    await i.verify();
  } catch (e) {
    if (i.mode !== "shadow") throw e;
    (i.log ?? defaultGuardianLog)(eventFor("captcha", i.route, e));
    return;
  }
  if (i.mode === "shadow") {
    (i.log ?? defaultGuardianLog)({
      event: "shadow",
      check: "captcha",
      result: "allow",
      route: i.route,
    });
  }
}
