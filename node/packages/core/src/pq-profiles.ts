// Registro de algoritmos por perfil (spec/PQ-PROFILES §2). Patrón: registry inmutable + política
// resoluble por tenant y cliente. Por qué: la agilidad criptográfica exige que ningún algoritmo
// quede hardcodeado fuera de este archivo; el perfil por defecto es `classic`.
import { fail } from "./errors.js";

export const PQ_PROFILES = ["classic", "hybrid", "pq"] as const;
export type PqProfile = (typeof PQ_PROFILES)[number];

export const JWS_ALGS = ["ES256", "ML-DSA-65"] as const;
export type JwsAlg = (typeof JWS_ALGS)[number];

export const KEM_IDS = ["xwing", "mlkem1024"] as const;
export type KemId = (typeof KEM_IDS)[number];

export interface ProfileSpec {
  readonly name: PqProfile;
  /** Conjunto de firmas que un verificador del perfil exige (en orden de verificación). */
  readonly signatureAlgs: readonly JwsAlg[];
  /** KEM permitidos para sobres GHE-1; vacío en `classic`. */
  readonly kemIds: readonly KemId[];
  /** Firma de larga vida (raíz de confianza, releases); `undefined` en `classic`. */
  readonly longLivedSignature: "SLH-DSA-SHA2-128s" | undefined;
}

export const PROFILE_REGISTRY: Readonly<Record<PqProfile, ProfileSpec>> = Object.freeze({
  classic: Object.freeze({
    name: "classic",
    signatureAlgs: Object.freeze(["ES256"] as const),
    kemIds: Object.freeze([] as const),
    longLivedSignature: undefined,
  }),
  hybrid: Object.freeze({
    name: "hybrid",
    signatureAlgs: Object.freeze(["ES256", "ML-DSA-65"] as const),
    kemIds: Object.freeze(["xwing"] as const),
    longLivedSignature: "SLH-DSA-SHA2-128s",
  }),
  pq: Object.freeze({
    name: "pq",
    signatureAlgs: Object.freeze(["ML-DSA-65"] as const),
    kemIds: Object.freeze(["mlkem1024"] as const),
    longLivedSignature: "SLH-DSA-SHA2-128s",
  }),
});

export function isPqProfile(x: unknown): x is PqProfile {
  return typeof x === "string" && (PQ_PROFILES as readonly string[]).includes(x);
}

export function profileSpec(profile: string): ProfileSpec {
  if (!isPqProfile(profile)) return fail("UNKNOWN_PROFILE");
  return PROFILE_REGISTRY[profile];
}

/** Política por tenant y cliente. `clients[tenant][client]` gana sobre `tenants[tenant]`. */
export interface PqPolicy {
  readonly default?: PqProfile;
  readonly tenants?: Readonly<Record<string, PqProfile>>;
  readonly clients?: Readonly<Record<string, Readonly<Record<string, PqProfile>>>>;
}

function checkProfiles(map: unknown): void {
  if (typeof map !== "object" || map === null || Array.isArray(map)) return fail("INVALID_POLICY");
  for (const v of Object.values(map)) {
    if (!isPqProfile(v)) fail("UNKNOWN_PROFILE");
  }
}

/** Valida una política al cargarla (fallo cerrado: un perfil desconocido no llega al primer uso). */
export function validatePolicy(policy: unknown): PqPolicy {
  if (typeof policy !== "object" || policy === null) return fail("INVALID_POLICY");
  const def: unknown = Reflect.get(policy, "default");
  const tenants: unknown = Reflect.get(policy, "tenants");
  const clients: unknown = Reflect.get(policy, "clients");
  if (def !== undefined && !isPqProfile(def)) fail("UNKNOWN_PROFILE");
  if (tenants !== undefined) checkProfiles(tenants);
  if (clients !== undefined) {
    if (typeof clients !== "object" || clients === null) fail("INVALID_POLICY");
    for (const perTenant of Object.values(clients)) checkProfiles(perTenant);
  }
  // Cada campo ya se validó arriba: la forma coincide con PqPolicy.
  return policy;
}

/** `clients[t][c] ?? tenants[t] ?? default ?? classic`. Sin prototipos: solo claves propias. */
export function resolveProfile(
  policy: PqPolicy,
  scope: { readonly tenant?: string; readonly client?: string } = {},
): PqProfile {
  const { tenant, client } = scope;
  let found: unknown;
  if (tenant !== undefined && client !== undefined && policy.clients !== undefined) {
    const byClient = Object.hasOwn(policy.clients, tenant) ? policy.clients[tenant] : undefined;
    if (byClient !== undefined && Object.hasOwn(byClient, client)) found = byClient[client];
  }
  if (found === undefined && tenant !== undefined && policy.tenants !== undefined) {
    if (Object.hasOwn(policy.tenants, tenant)) found = policy.tenants[tenant];
  }
  found ??= policy.default ?? "classic";
  return profileSpec(String(found)).name; // un valor ajeno al registro falla cerrado
}
