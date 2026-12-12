// Firma de webhooks salientes con GRS-1 (spec/GRS-1 §4, clave de webhook). Patrón: facade sobre el
// core — la clave HMAC es `SK("webhook", v, ["tenant:<t>", "endpoint:<e>"])` (`webhookSigningKey`) y
// la firma, `signRequest`. El receptor verifica con `verifyRequest` y su propio store de nonces.
//   kid = `v<versión>.<endpointId>`: indica con qué versión de master key se derivó la clave.
// La clave de un endpoint se comparte con el receptor UNA vez al registrarlo (`registrationKey`).
// La entrega usa el `OutboundService` (allowlist de hosts, sin redirecciones, timeout y circuit
// breaker): nunca sale a un host que no esté permitido.
import { Injectable } from "@nestjs/common";
import { b64uEncode, signRequest, webhookSigningKey, wipe } from "@josepanz/guardian-core";
import { ClockService } from "../../core/crypto/clock.service";
import { KeyRingService } from "../../core/crypto/key-ring.service";
import { OutboundService, type OutboundResponse } from "../outbound/outbound.service";

const ENDPOINT_ID = /^[A-Za-z0-9._~-]{1,48}$/;

export interface WebhookTarget {
  /** `Tenant.publicId`. */
  readonly tenant: string;
  readonly endpointId: string;
  readonly url: string;
}

export interface SignedWebhook {
  readonly kid: string;
  readonly nonce: string;
  readonly headers: Readonly<Record<string, string>>;
}

@Injectable()
export class WebhookSignerService {
  constructor(
    private readonly keys: KeyRingService,
    private readonly clock: ClockService,
    private readonly outbound: OutboundService,
  ) {}

  /** Clave compartida (b64u) del endpoint, para entregarla al receptor una sola vez. */
  registrationKey(tenant: string, endpointId: string): { kid: string; key: string } {
    this.assertEndpoint(endpointId);
    const ring = this.keys.ring;
    const version = ring.activeVersion();
    const key = webhookSigningKey(ring, version, tenant, endpointId);
    try {
      return { kid: `v${String(version)}.${endpointId}`, key: b64uEncode(key) };
    } finally {
      wipe(key);
    }
  }

  /** Cabeceras firmadas (`Authorization` y `Content-Type`) para un POST JSON. */
  sign(target: WebhookTarget, body: Buffer): SignedWebhook {
    this.assertEndpoint(target.endpointId);
    const url = new URL(target.url);
    const ring = this.keys.ring;
    const version = ring.activeVersion();
    const key = webhookSigningKey(ring, version, target.tenant, target.endpointId);
    try {
      const kid = `v${String(version)}.${target.endpointId}`;
      const signed = signRequest({
        kid,
        key: { alg: "hmac", key },
        request: {
          method: "POST",
          target: `${url.pathname}${url.search}`,
          headers: [
            ["host", url.host],
            ["content-type", "application/json"],
          ],
          body,
        },
        signedHeaders: ["host", "content-type"],
        ts: this.clock.nowSeconds(),
      });
      return {
        kid,
        nonce: signed.nonce,
        headers: { "Content-Type": "application/json", Authorization: signed.authorization },
      };
    } finally {
      wipe(key);
    }
  }

  /** Firma y entrega el webhook por el gateway saliente (allowlist, timeout, circuit breaker). */
  deliver(target: WebhookTarget, payload: unknown): Promise<OutboundResponse> {
    const body = Buffer.from(JSON.stringify(payload), "utf8");
    const signed = this.sign(target, body);
    return this.outbound.request(target.url, {
      method: "POST",
      headers: signed.headers,
      body: body.toString("utf8"),
    });
  }

  private assertEndpoint(endpointId: string): void {
    if (!ENDPOINT_ID.test(endpointId)) throw new Error("WEBHOOK_ENDPOINT_INVALID");
  }
}
