// Step-up de autenticación por endpoint (RFC 9470). Patrón: decorator declarativo — solo anota la
// ruta; el guard global (`PermissionsGuard`) lo hace cumplir tras validar el token:
//   @StepUp({ acr: ACR_MFA, maxAge: 900 })   exige `acr` >= ACR_MFA y `auth_time` de hace <= 900 s.
// Si el token no alcanza responde 401 con `WWW-Authenticate: ... error="insufficient_user_authentication"`
// (y `acr_values`/`max_age` que el cliente debe pedir al reautenticar). Un token sin `acr` o sin
// `auth_time` no cumple (fallo cerrado).
import { SetMetadata } from "@nestjs/common";

export const STEP_UP_KEY = "guardian:stepUp";

export interface StepUpRequirement {
  /** `acr` mínimo (ver modules/mfa/acr.ts); sin él solo se exige frescura. */
  readonly acr?: string;
  /** Antigüedad máxima de la autenticación, en segundos. */
  readonly maxAge?: number;
}

export const StepUp = (requirement: StepUpRequirement): MethodDecorator & ClassDecorator =>
  SetMetadata(STEP_UP_KEY, requirement);
