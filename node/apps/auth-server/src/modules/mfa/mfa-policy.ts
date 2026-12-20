// Política MFA por tenant y por rol. Patrón: value object parseado de `Tenant.settings.mfa` (JSON
// de la base, no confiable: se valida con type guards y lo inválido se ignora → cae al default de
// la config, nunca a "sin MFA" si el tenant exigía más). Documento:
//   { mode, allowedFactors, recoveryCountsAsMfa, loginAlerts, roles: { <rol>: { mode, allowedFactors } } }
// Resolución para un usuario: el modo MÁS ESTRICTO entre el del tenant, el de sus roles y el del
// cliente OAuth (required > optional > off); factores permitidos = los del tenant ∩ la unión de los
// de sus roles ∩ los del cliente. Lo ausente no aporta: nunca baja lo que exigen los otros niveles.
// El cliente (`Client.mfa`) solo puede ser `optional` o `required` (`off` no tiene sentido: no baja).
import type { MfaMode } from "../../core/config";

export type FactorKind = "totp" | "email" | "sms" | "webauthn";
export const FACTOR_KINDS: readonly FactorKind[] = ["totp", "email", "sms", "webauthn"];

const RANK: Readonly<Record<MfaMode, number>> = { off: 0, optional: 1, required: 2 };

export interface RolePolicy {
  readonly mode?: MfaMode;
  readonly allowedFactors?: readonly FactorKind[];
}

/** Política MFA propia de un cliente OAuth (`Client.mfa`). */
export interface ClientMfaPolicy {
  readonly mode?: "optional" | "required";
  readonly allowedFactors?: readonly FactorKind[];
}

export interface TenantMfaPolicy {
  readonly mode?: MfaMode;
  readonly allowedFactors?: readonly FactorKind[];
  /** Si el código de recuperación cuenta como segundo factor (`amr` incluye `mfa`). */
  readonly recoveryCountsAsMfa: boolean;
  readonly loginAlerts: boolean;
  readonly roles: Readonly<Record<string, RolePolicy>>;
}

export interface EffectivePolicy {
  readonly mode: MfaMode;
  readonly allowedFactors: readonly FactorKind[];
  readonly recoveryCountsAsMfa: boolean;
  readonly loginAlerts: boolean;
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

function parseMode(v: unknown): MfaMode | undefined {
  return v === "required" || v === "optional" || v === "off" ? v : undefined;
}

function parseFactors(v: unknown): readonly FactorKind[] | undefined {
  if (!Array.isArray(v)) return undefined;
  return (v as unknown[]).filter((f): f is FactorKind => FACTOR_KINDS.includes(f as FactorKind));
}

export function parseTenantPolicy(settings: unknown): TenantMfaPolicy {
  const raw = isRecord(settings) && isRecord(settings.mfa) ? settings.mfa : {};
  const roles: Record<string, RolePolicy> = {};
  if (isRecord(raw.roles)) {
    for (const [name, value] of Object.entries(raw.roles)) {
      if (!isRecord(value)) continue;
      const mode = parseMode(value.mode);
      const allowedFactors = parseFactors(value.allowedFactors);
      roles[name] = {
        ...(mode === undefined ? {} : { mode }),
        ...(allowedFactors === undefined ? {} : { allowedFactors }),
      };
    }
  }
  const mode = parseMode(raw.mode);
  const allowedFactors = parseFactors(raw.allowedFactors);
  return {
    ...(mode === undefined ? {} : { mode }),
    ...(allowedFactors === undefined ? {} : { allowedFactors }),
    recoveryCountsAsMfa: raw.recoveryCountsAsMfa === true,
    loginAlerts: raw.loginAlerts === true,
    roles,
  };
}

/** Valida el documento al escribirlo (API de administración); devuelve problemas o `[]`. */
export function validateMfaPolicyDocument(doc: unknown): string[] {
  if (!isRecord(doc)) return ["mfa: se espera un objeto"];
  const problems: string[] = [];
  const checkMode = (v: unknown, where: string): void => {
    if (v !== undefined && parseMode(v) === undefined) problems.push(`${where}.mode inválido`);
  };
  const checkFactors = (v: unknown, where: string): void => {
    if (v === undefined) return;
    if (
      !Array.isArray(v) ||
      (v as unknown[]).some((f) => !FACTOR_KINDS.includes(f as FactorKind))
    ) {
      problems.push(`${where}.allowedFactors inválido`);
    }
  };
  checkMode(doc.mode, "mfa");
  checkFactors(doc.allowedFactors, "mfa");
  if (doc.roles !== undefined) {
    if (!isRecord(doc.roles)) problems.push("mfa.roles inválido");
    else {
      for (const [name, role] of Object.entries(doc.roles)) {
        if (!isRecord(role)) problems.push(`mfa.roles.${name} inválido`);
        else {
          checkMode(role.mode, `mfa.roles.${name}`);
          checkFactors(role.allowedFactors, `mfa.roles.${name}`);
        }
      }
    }
  }
  return problems;
}

/** Lee `Client.mfa` (JSON de la base, no confiable); lo inválido o vacío no aporta nada. */
export function parseClientMfa(raw: unknown): ClientMfaPolicy | undefined {
  if (!isRecord(raw)) return undefined;
  const mode = raw.mode === "required" || raw.mode === "optional" ? raw.mode : undefined;
  const factors = parseFactors(raw.allowedFactors);
  const allowedFactors = factors !== undefined && factors.length > 0 ? factors : undefined;
  if (mode === undefined && allowedFactors === undefined) return undefined;
  return {
    ...(mode === undefined ? {} : { mode }),
    ...(allowedFactors === undefined ? {} : { allowedFactors }),
  };
}

const CLIENT_KEYS: readonly string[] = ["mode", "allowedFactors"];

/**
 * Valida `mfa` de un cliente al escribirlo. Razones cerradas (nombres de campo, nunca valores):
 * `mfa`, `mfa.unknownKey`, `mfa.mode`, `mfa.allowedFactors`.
 */
export function validateClientMfa(doc: unknown): string[] {
  if (!isRecord(doc)) return ["mfa"];
  const problems: string[] = [];
  if (Object.keys(doc).some((k) => !CLIENT_KEYS.includes(k))) problems.push("mfa.unknownKey");
  if (doc.mode !== undefined && doc.mode !== "optional" && doc.mode !== "required") {
    problems.push("mfa.mode");
  }
  const f = doc.allowedFactors;
  if (
    f !== undefined &&
    (!Array.isArray(f) ||
      f.length === 0 ||
      f.length > FACTOR_KINDS.length ||
      new Set(f).size !== f.length ||
      (f as unknown[]).some((x) => !FACTOR_KINDS.includes(x as FactorKind)))
  ) {
    problems.push("mfa.allowedFactors");
  }
  return problems;
}

const TENANT_KEYS: readonly string[] = [
  "mode",
  "allowedFactors",
  "recoveryCountsAsMfa",
  "loginAlerts",
  "roles",
];
const MAX_ROLES = 100;

/**
 * Valida `Tenant.settings.mfa` al escribirlo, con razones CERRADAS (sin nombres de rol ni valores):
 * `mfa`, `mfa.unknownKey`, `mfa.mode`, `mfa.allowedFactors`, `mfa.recoveryCountsAsMfa`,
 * `mfa.loginAlerts`, `mfa.roles`, `mfa.roles.mode`, `mfa.roles.allowedFactors`.
 */
export function tenantMfaReasons(doc: unknown): string[] {
  if (!isRecord(doc)) return ["mfa"];
  const out = new Set<string>();
  if (Object.keys(doc).some((k) => !TENANT_KEYS.includes(k))) out.add("mfa.unknownKey");
  for (const p of validateMfaPolicyDocument(doc)) {
    const m = /^mfa(\.roles)?(?:\.[^.]+)?\.(mode|allowedFactors) inválido$/.exec(p);
    out.add(m === null ? "mfa.roles" : `mfa${m[1] === undefined ? "" : ".roles"}.${m[2] ?? ""}`);
  }
  for (const k of ["recoveryCountsAsMfa", "loginAlerts"] as const) {
    if (doc[k] !== undefined && typeof doc[k] !== "boolean") out.add(`mfa.${k}`);
  }
  if (isRecord(doc.roles) && Object.keys(doc.roles).length > MAX_ROLES) out.add("mfa.roles");
  return [...out];
}

/** ¿Este cliente exige MFA? (`mode: required`). */
export const clientRequiresMfa = (client: ClientMfaPolicy | undefined): boolean =>
  client?.mode === "required";

export function resolvePolicy(
  policy: TenantMfaPolicy,
  defaultMode: MfaMode,
  roleNames: readonly string[],
  client?: ClientMfaPolicy,
): EffectivePolicy {
  let mode = policy.mode ?? defaultMode;
  if (client?.mode !== undefined && RANK[client.mode] > RANK[mode]) mode = client.mode;
  const roleFactors = new Set<FactorKind>();
  let anyRoleFactors = false;
  for (const name of roleNames) {
    const role = Object.hasOwn(policy.roles, name) ? policy.roles[name] : undefined;
    if (role === undefined) continue;
    if (role.mode !== undefined && RANK[role.mode] > RANK[mode]) mode = role.mode;
    if (role.allowedFactors !== undefined) {
      anyRoleFactors = true;
      for (const f of role.allowedFactors) roleFactors.add(f);
    }
  }
  const tenantFactors = policy.allowedFactors ?? FACTOR_KINDS;
  const clientFactors = client?.allowedFactors;
  const allowedFactors = tenantFactors.filter(
    (f) =>
      (!anyRoleFactors || roleFactors.has(f)) &&
      (clientFactors === undefined || clientFactors.includes(f)),
  );
  return {
    mode,
    allowedFactors,
    recoveryCountsAsMfa: policy.recoveryCountsAsMfa,
    loginAlerts: policy.loginAlerts,
  };
}
