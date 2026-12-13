// Política de fallos y bloqueos de login. Patrón: funciones puras (testeables) — parseo defensivo de
// lo guardado en base (lo inválido se ignora y cae al valor de entorno) y validación estricta de lo
// que entra por la API (422 con razones de un conjunto cerrado, sin eco del valor recibido).
import { LOGIN_LIMITS, type LoginLimitKey } from "../../core/config/login-limits";

export const TENANT_POLICY_KEYS = [
  "maxFailedAttempts",
  "lockoutSeconds",
  "lockoutMaxSeconds",
] as const satisfies readonly LoginLimitKey[];

export const IP_POLICY_KEYS = [
  "ipMaxFailedAttempts",
  "ipLockoutSeconds",
  "ipLockoutMaxSeconds",
] as const satisfies readonly LoginLimitKey[];

export type TenantPolicyKey = (typeof TENANT_POLICY_KEYS)[number];
export type IpPolicyKey = (typeof IP_POLICY_KEYS)[number];

export type TenantLoginPolicy = Readonly<Record<TenantPolicyKey, number>>;
export type IpLoginPolicy = Readonly<Record<IpPolicyKey, number>>;
export type PartialPolicy<K extends string> = Readonly<Partial<Record<K, number>>>;

const inRange = (key: LoginLimitKey, v: unknown): v is number =>
  typeof v === "number" &&
  Number.isInteger(v) &&
  v >= LOGIN_LIMITS[key].min &&
  v <= LOGIN_LIMITS[key].max;

/** Lo guardado en base, sin confiar en él: solo las claves conocidas y dentro de rango. */
export function parseStoredPolicy<K extends LoginLimitKey>(
  keys: readonly K[],
  stored: unknown,
): PartialPolicy<K> {
  const out: Partial<Record<K, number>> = {};
  if (typeof stored !== "object" || stored === null || Array.isArray(stored)) return out;
  for (const key of keys) {
    const v = (stored as Record<string, unknown>)[key];
    if (inRange(key, v)) out[key] = v;
  }
  return out;
}

/** Valor efectivo por campo: base si está, si no el de entorno. */
export function mergePolicy<K extends string>(
  keys: readonly K[],
  stored: PartialPolicy<K>,
  env: Readonly<Record<K, number>>,
): Readonly<Record<K, number>> {
  const out = {} as Record<K, number>;
  for (const key of keys) out[key] = stored[key] ?? env[key];
  return out;
}

/**
 * Valida una política de entrada. Devuelve las razones (vacío = válida): clave fuera de rango o
 * `lockoutMax < lockout` en el valor EFECTIVO (lo que falta se completa con el de entorno).
 */
export function validatePolicy<K extends LoginLimitKey>(
  keys: readonly K[],
  input: Readonly<Record<string, unknown>>,
  env: Readonly<Record<K, number>>,
  pair: readonly [K, K],
): string[] {
  const reasons: string[] = [];
  for (const key of Object.keys(input)) {
    if (!(keys as readonly string[]).includes(key))
      reasons.push(`UNKNOWN_FIELD:${key.slice(0, 40)}`);
  }
  const stored: Partial<Record<K, number>> = {};
  for (const key of keys) {
    const v = input[key];
    if (v === undefined) continue;
    if (!inRange(key, v)) reasons.push(`OUT_OF_RANGE:${key}`);
    else stored[key] = v;
  }
  if (reasons.length > 0) return reasons;
  const effective = mergePolicy(keys, stored, env);
  if (effective[pair[1]] < effective[pair[0]]) reasons.push(`MAX_BELOW_BASE:${pair[1]}`);
  return reasons;
}
