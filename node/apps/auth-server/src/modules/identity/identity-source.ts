// Puntos de extensión del login de usuarios. Patrón: strategy — cada fuente de identidad
// (`internal` hoy; `oidc-federation`, `ldap`, `remote-verifier` y `trusted-issuer` en la oleada 6)
// implementa `IdentitySource` y se registra en `IDENTITY_SOURCES`; el servicio de autenticación
// no conoce a ninguna en particular. `MfaGate` es el gancho de la oleada 8 (MFA y step-up).
import type { User } from "@prisma/client";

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
  authenticate(credentials: PasswordCredentials): Promise<SourceAuthResult>;
}

export const IDENTITY_SOURCES = Symbol("IDENTITY_SOURCES");

/** Decide si el usuario debe pasar por un segundo factor antes de cerrar el login. */
export abstract class MfaGate {
  abstract isRequired(user: User, tenantId: string): Promise<boolean>;
}
