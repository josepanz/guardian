// Puntos de extensión del login de usuarios. Patrón: strategy — cada fuente de identidad con
// credenciales de usuario (`internal`, `ldap`, `remote_verifier`) implementa `IdentitySource` y se
// registra en `IDENTITY_SOURCES`; el servicio de autenticación no conoce a ninguna en particular.
// Las fuentes por redirección (`oidc_federation`) y por aserción (`trusted_issuer`) tienen flujos
// propios (federación y token exchange) y comparten el aprovisionamiento JIT. `MfaGate` decide si
// hace falta un segundo factor (política MFA por tenant y rol, oleada 8).
import type { IdentitySource as IdentitySourceRow, User } from "@prisma/client";
import type { ClientMfaPolicy } from "../mfa/mfa-policy";

export interface PasswordCredentials {
  readonly tenantId: string;
  readonly email: string;
  readonly password: string;
}

export type SourceAuthResult =
  | { readonly ok: true; readonly user: User; readonly amr: readonly string[] }
  | { readonly ok: false };

export interface IdentitySource {
  /** Valor de `IdentitySourceKind` que esta estrategia atiende. */
  readonly kind: string;
  /** `source` es la fila configurada del tenant (host, filtros, secreto cifrado...). */
  authenticate(
    credentials: PasswordCredentials,
    source: IdentitySourceRow,
  ): Promise<SourceAuthResult>;
}

export const IDENTITY_SOURCES = Symbol("IDENTITY_SOURCES");

/** Qué se le pide al usuario después del primer factor. */
export type MfaRequirement = "none" | "challenge" | "enroll";

/**
 * Decide si el usuario debe pasar por un segundo factor antes de cerrar el login, según la
 * política del tenant y de sus roles. `minAcrLevel` es el nivel que pidió el cliente (`acr_values`).
 */
export abstract class MfaGate {
  abstract requirement(
    user: User,
    tenantId: string,
    minAcrLevel: number,
    client?: ClientMfaPolicy,
  ): Promise<MfaRequirement>;
}
