// Los tres adapters concretos. Solo difieren en la URL de verificación y en la regla de aceptación.
import { Injectable } from "@nestjs/common";
import { FormGatewayAdapter } from "./form-gateway.adapter";
import type { GatewayExpectation, GatewayFailure } from "./gateway.types";

@Injectable()
export class TurnstileAdapter extends FormGatewayAdapter {
  readonly provider = "turnstile";
  protected readonly url = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
}

@Injectable()
export class HcaptchaAdapter extends FormGatewayAdapter {
  readonly provider = "hcaptcha";
  protected readonly url = "https://api.hcaptcha.com/siteverify";
}

/** reCAPTCHA v3 devuelve además `score`; por debajo de `gateway.minScore` (0,5 por defecto) se rechaza. v2 no lo trae. */
@Injectable()
export class RecaptchaAdapter extends FormGatewayAdapter {
  readonly provider = "recaptcha";
  protected readonly url = "https://www.google.com/recaptcha/api/siteverify";
  protected override readonly extraCheck = (
    body: Readonly<Record<string, unknown>>,
    expect: GatewayExpectation,
  ): GatewayFailure | undefined =>
    typeof body.score === "number" && body.score < expect.minScore
      ? "gateway-low-score"
      : undefined;
}
