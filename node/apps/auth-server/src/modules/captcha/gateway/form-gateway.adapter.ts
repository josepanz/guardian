// Adapter base de los tres proveedores: los tres exponen un `siteverify` por POST de formulario
// (`secret`, `response`, `remoteip`) y responden JSON con `success`. Patrón: template method — cada
// proveedor solo aporta su URL y la regla de aceptación. La salida pasa por `OutboundService`
// (timeout, tope de tamaño, sin redirecciones, circuit breaker por destino). Jamás se reenvía ni se
// registra el texto del proveedor; cualquier anomalía es `unavailable` (permite el failover).
import { Injectable } from "@nestjs/common";
import { jsonObjectOf, OutboundError, OutboundService } from "../../outbound/outbound.service";
import type { GatewayProviderId } from "../captcha.types";
import type {
  GatewayAdapter,
  GatewayExpectation,
  GatewayFailure,
  GatewayVerdict,
  GatewayVerifyInput,
} from "./gateway.types";
import { checkProviderBody } from "./provider-checks";

@Injectable()
export abstract class FormGatewayAdapter implements GatewayAdapter {
  abstract readonly provider: GatewayProviderId;
  protected abstract readonly url: string;

  // Con `@Injectable()` en la base, los adapters concretos heredan sus tipos de inyección.
  constructor(private readonly outbound: OutboundService) {}

  /** Regla de aceptación sobre el JSON del proveedor ya parseado. */
  protected accepts(body: Readonly<Record<string, unknown>>): boolean {
    return body.success === true;
  }

  /** Reglas propias de un proveedor, además de hostname/action/cdata (que valen para los tres). */
  protected readonly extraCheck?: (
    body: Readonly<Record<string, unknown>>,
    expect: GatewayExpectation,
  ) => GatewayFailure | undefined;

  async verify(input: GatewayVerifyInput): Promise<GatewayVerdict> {
    const form = new URLSearchParams({ secret: input.secret, response: input.response });
    if (input.remoteIp !== undefined) form.set("remoteip", input.remoteIp);
    try {
      const res = await this.outbound.request(this.url, {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          accept: "application/json",
        },
        body: form.toString(),
        skipAllowlist: true,
        purpose: "captcha-gateway",
      });
      if (res.status === 429 || res.status >= 500) return { status: "unavailable" };
      const body = jsonObjectOf(res);
      if (body === undefined) return { status: "unavailable" };
      if (!this.accepts(body)) return { status: "rejected" };
      const failure =
        checkProviderBody(body, input.expect) ?? this.extraCheck?.(body, input.expect);
      return failure === undefined ? { status: "ok" } : { status: "rejected", code: failure };
    } catch (e) {
      if (e instanceof OutboundError) return { status: "unavailable" };
      throw e;
    }
  }
}
