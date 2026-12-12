// Política MFA por tenant y por rol. Patrón: value object parseado de `Tenant.settings.mfa` (JSON
// de la base, no confiable: se valida con type guards y lo inválido se ignora → cae al default de
// la config, nunca a "sin MFA" si el tenant exigía más). Documento:
//   { mode, allowedFactors, recoveryCountsAsMfa, loginAlerts, roles: { <rol>: { mode, allowedFactors } } }
// Resolución para un usuario: el modo MÁS ESTRICTO entre el del tenant y el de sus roles
// (required > optional > off); factores permitidos = los del tenant ∩ la unión de los de sus roles.
import type { MfaMode } from "../../core/config";

export type FactorKind = "totp" | "email" | "sms" | "webauthn";
export const FACTOR_KINDS: readonly FactorKind[] = ["totp", "email", "sms", "webauthn"];

const RANK: Readonly<Record<MfaMode, number>> = { off: 0, optional: 1, required: 2 };

export interface RolePolicy {
  readonly mode?: MfaMode;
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

export function resolvePolicy(
  policy: TenantMfaPolicy,
  defaultMode: MfaMode,
  roleNames: readonly string[],
): EffectivePolicy {
  let mode = policy.mode ?? defaultMode;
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
  const allowedFactors = tenantFactors.filter((f) => !anyRoleFactors || roleFactors.has(f));
  return {
    mode,
    allowedFactors,
    recoveryCountsAsMfa: policy.recoveryCountsAsMfa,
    loginAlerts: policy.loginAlerts,
  };
}
