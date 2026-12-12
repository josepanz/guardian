// Servicio del modo gateway. Patrón: registry de adapters + política de failover por sitio. Si el
// proveedor no responde, el resultado es `unavailable`; QUIÉN decide caer al motor local es el
// llamador según `GatewaySiteConfig.failover` (cada sitio configura si el failover está permitido;
// sin permiso, un proveedor caído rechaza: fallo cerrado).
import { Injectable } from "@nestjs/common";
import type { GatewayProviderId } from "../captcha.types";
import type { GatewayAdapter, GatewayVerdict, GatewayVerifyInput } from "./gateway.types";
import { HcaptchaAdapter, RecaptchaAdapter, TurnstileAdapter } from "./gateway.adapters";

@Injectable()
export class GatewayService {
  private readonly adapters = new Map<GatewayProviderId, GatewayAdapter>();

  constructor(turnstile: TurnstileAdapter, hcaptcha: HcaptchaAdapter, recaptcha: RecaptchaAdapter) {
    for (const a of [turnstile, hcaptcha, recaptcha]) this.register(a);
  }

  register(adapter: GatewayAdapter): void {
    this.adapters.set(adapter.provider, adapter);
  }

  async verify(provider: GatewayProviderId, input: GatewayVerifyInput): Promise<GatewayVerdict> {
    const adapter = this.adapters.get(provider);
    if (adapter === undefined) return { status: "unavailable" };
    return adapter.verify(input);
  }
}
