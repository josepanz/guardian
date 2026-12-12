// Step-up (RFC 9470) como funciones puras. Patrón: lógica compartida entre el guard global (rutas
// `@StepUp`) y los servicios de autoservicio (que deciden el nivel según el estado del usuario).
import { satisfiesAcr } from "@josepanz/guardian-core";
import { OAuthError } from "../oauth/oauth-error";

export interface StepUpNeed {
  /** `acr` mínimo; sin él solo se exige frescura. */
  readonly acr?: string;
  /** Antigüedad máxima de la autenticación, en segundos. */
  readonly maxAge?: number;
}

export interface StepUpClaims {
  readonly acr: string | undefined;
  readonly authTime: number | undefined;
}

export interface StepUpVerdict {
  readonly ok: boolean;
  readonly acrOk: boolean;
}

/** Un token sin `acr` o sin `auth_time` no cumple (fallo cerrado). */
export function evaluateStepUp(
  claims: StepUpClaims,
  need: StepUpNeed,
  nowSeconds: number,
): StepUpVerdict {
  const acrOk = need.acr === undefined || satisfiesAcr(claims.acr, need.acr);
  const fresh =
    need.maxAge === undefined ||
    (claims.authTime !== undefined && nowSeconds - claims.authTime <= need.maxAge);
  return { ok: acrOk && fresh, acrOk };
}

/** 401 con el desafío `insufficient_user_authentication` (acr_values y max_age que debe pedir). */
export function stepUpError(need: StepUpNeed, acrOk: boolean): OAuthError {
  const params = [
    'error="insufficient_user_authentication"',
    'error_description="A different authentication level or a more recent authentication is required"',
    ...(need.acr === undefined ? [] : [`acr_values="${need.acr}"`]),
    ...(need.maxAge === undefined ? [] : [`max_age="${String(need.maxAge)}"`]),
  ];
  return new OAuthError("insufficient_user_authentication", {
    reason: acrOk ? "STEP_UP_STALE" : "STEP_UP_ACR",
    wwwAuthenticate: `Bearer ${params.join(", ")}`,
  });
}
