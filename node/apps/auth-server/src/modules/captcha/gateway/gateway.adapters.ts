// Los tres adapters concretos. Solo difieren en la URL de verificación y en la regla de aceptación.
import { Injectable } from "@nestjs/common";
import { OutboundService } from "../../outbound/outbound.service";
import { FormGatewayAdapter } from "./form-gateway.adapter";

@Injectable()
export class TurnstileAdapter extends FormGatewayAdapter {
  readonly provider = "turnstile";
  protected readonly url = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
  constructor(outbound: OutboundService) {
    super(outbound);
  }
}

@Injectable()
export class HcaptchaAdapter extends FormGatewayAdapter {
  readonly provider = "hcaptcha";
  protected readonly url = "https://api.hcaptcha.com/siteverify";
  constructor(outbound: OutboundService) {
    super(outbound);
  }
}

/** reCAPTCHA v3 devuelve además `score`; por debajo de 0,5 se rechaza. v2 no lo trae. */
@Injectable()
export class RecaptchaAdapter extends FormGatewayAdapter {
  readonly provider = "recaptcha";
  protected readonly url = "https://www.google.com/recaptcha/api/siteverify";
  constructor(outbound: OutboundService) {
    super(outbound);
  }
  protected override accepts(body: Readonly<Record<string, unknown>>): boolean {
    if (body.success !== true) return false;
    return typeof body.score !== "number" || body.score >= 0.5;
  }
}
