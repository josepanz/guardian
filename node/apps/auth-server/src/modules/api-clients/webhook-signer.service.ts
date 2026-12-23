// Firma de webhooks salientes con GRS-1 (spec/GRS-1 §4, clave de webhook). Patrón: facade sobre el
// core — la clave HMAC es `SK("webhook", v, ["tenant:<t>", "endpoint:<e>"])` (`webhookSigningKey`) y
// la firma, `signRequest`. El receptor verifica con `verifyRequest` y su propio store de nonces.
//   kid = `v<versión>.<endpointId>`: indica con qué versión de master key se derivó la clave.
// La clave de un endpoint se comparte con el receptor UNA vez al registrarlo (`registrationKey`).
// Reintentos: `deliverWithRetry` reintenta SOLO fallos transitorios (red, timeout, 408/425/429/5xx)
// con backoff exponencial acotado (base * 2^n, tope máximo, jitter) y respeta `Retry-After`; cada
// intento se firma de nuevo (nonce nuevo: el reintento nunca es un replay). Un host fuera de la
// allowlist, una URL insegura o un circuito abierto NO se reintentan.
// La entrega usa el `OutboundService` (allowlist de hosts, sin redirecciones, timeout y circuit
// breaker): nunca sale a un host que no esté permitido.
import { Injectable } from "@nestjs/common";
import type { WebhookEndpoint } from "@prisma/client";
import { b64uEncode, signRequest, webhookSigningKey, wipe } from "@josepanz/guardian-core";
import { ClockService } from "../../core/crypto/clock.service";
import { KeyRingService } from "../../core/crypto/key-ring.service";
import {
  OutboundError,
  OutboundService,
  type OutboundResponse,
} from "../outbound/outbound.service";

const ENDPOINT_ID = /^[A-Za-z0-9._~-]{1,48}$/;

/**
 * Segmento de derivación de la clave de un endpoint: `endpointId` en la generación 1 (compatible con
 * lo anterior) y `endpointId.g<n>` desde la primera rotación del secreto de firma.
 */
export function webhookSigningId(endpointId: string, generation = 1): string {
  return generation <= 1 ? endpointId : `${endpointId}.g${String(generation)}`;
}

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

export interface RetryPolicy {
  /** Reintentos adicionales al primer intento. */
  readonly maxRetries: number;
  readonly backoffBaseMs: number;
  readonly backoffMaxMs: number;
}

export interface RetryHooks {
  /** Espera inyectable (pruebas deterministas). */
  readonly sleep?: (ms: number) => Promise<void>;
  /** Jitter en [0,1). */
  readonly random?: () => number;
}

export interface DeliveryResult {
  readonly ok: boolean;
  /** Intentos realizados. */
  readonly attempts: number;
  /** Último estado HTTP, o 0 si no hubo respuesta. */
  readonly status: number;
  readonly skipped?: "inactive" | "not-subscribed";
}

const RETRYABLE_ERRORS = new Set(["NETWORK", "TIMEOUT"]);
const isRetryableStatus = (s: number): boolean => s === 408 || s === 425 || s === 429 || s >= 500;

/** Backoff exponencial con jitter ("equal jitter"), acotado por `backoffMaxMs`. */
export function backoffDelayMs(attempt: number, p: RetryPolicy, random: () => number): number {
  const exp = Math.min(p.backoffMaxMs, p.backoffBaseMs * 2 ** attempt);
  return Math.round(exp / 2 + (random() * exp) / 2);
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

  /**
   * Cabeceras firmadas (`Authorization` y `Content-Type`) para un POST JSON. `extra` son cabeceras
   * adicionales (nombre en minúscula, valor sin saltos de línea) que ENTRAN en la firma: el receptor
   * no puede aceptar un `Guardian-Event-Id` distinto del que se firmó.
   */
  sign(
    target: WebhookTarget,
    body: Buffer,
    extra: Readonly<Record<string, string>> = {},
  ): SignedWebhook {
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
            ...Object.entries(extra),
          ],
          body,
        },
        signedHeaders: ["host", "content-type", ...Object.keys(extra)],
        ts: this.clock.nowSeconds(),
      });
      return {
        kid,
        nonce: signed.nonce,
        headers: {
          "Content-Type": "application/json",
          ...extra,
          Authorization: signed.authorization,
        },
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
      tenant: target.tenant,
      purpose: "webhook",
    });
  }

  /**
   * UN intento firmado (sin reintentos): lo usa el despachador del outbox, que persiste el backoff
   * entre intentos en vez de dormir. Lanza `OutboundError` si no hubo respuesta.
   */
  deliverOnce(
    target: WebhookTarget,
    body: Buffer,
    extra: Readonly<Record<string, string>>,
  ): Promise<OutboundResponse> {
    const signed = this.sign(target, body, extra);
    return this.outbound.request(target.url, {
      method: "POST",
      headers: signed.headers,
      body: body.toString("utf8"),
      tenant: target.tenant,
      purpose: "webhook",
    });
  }

  /** Entrega con reintentos y backoff (ver cabecera). Lanza los errores no transitorios. */
  async deliverWithRetry(
    target: WebhookTarget,
    payload: unknown,
    policy: RetryPolicy,
    hooks: RetryHooks = {},
  ): Promise<DeliveryResult> {
    const sleep = hooks.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
    const random = hooks.random ?? Math.random;
    let status = 0;
    for (let attempt = 0; ; attempt++) {
      let retryAfterMs: number | undefined;
      try {
        const res = await this.deliver(target, payload);
        status = res.status;
        if (res.status < 400) return { ok: true, attempts: attempt + 1, status };
        if (!isRetryableStatus(res.status)) return { ok: false, attempts: attempt + 1, status };
        const ra = Number(res.headers.get("retry-after"));
        if (Number.isFinite(ra) && ra >= 0) retryAfterMs = ra * 1000;
      } catch (e) {
        if (!(e instanceof OutboundError) || !RETRYABLE_ERRORS.has(e.code)) throw e;
        status = 0;
      }
      if (attempt >= policy.maxRetries) return { ok: false, attempts: attempt + 1, status };
      const wait = backoffDelayMs(attempt, policy, random);
      await sleep(
        retryAfterMs === undefined
          ? wait
          : Math.min(policy.backoffMaxMs, Math.max(wait, retryAfterMs)),
      );
    }
  }

  /** Entrega a un `WebhookEndpoint` registrado: solo si está activo y suscripto al evento. */
  deliverToEndpoint(
    endpoint: Pick<
      WebhookEndpoint,
      "endpointId" | "url" | "events" | "status" | "maxRetries" | "backoffBaseMs" | "backoffMaxMs"
    > & { readonly secretGeneration?: number },
    tenant: string,
    event: string,
    payload: unknown,
    hooks: RetryHooks = {},
  ): Promise<DeliveryResult> {
    if (endpoint.status !== "active") {
      return Promise.resolve({ ok: false, attempts: 0, status: 0, skipped: "inactive" });
    }
    if (!endpoint.events.includes(event)) {
      return Promise.resolve({ ok: false, attempts: 0, status: 0, skipped: "not-subscribed" });
    }
    return this.deliverWithRetry(
      {
        tenant,
        endpointId: webhookSigningId(endpoint.endpointId, endpoint.secretGeneration),
        url: endpoint.url,
      },
      { event, data: payload },
      endpoint,
      hooks,
    );
  }

  private assertEndpoint(endpointId: string): void {
    if (!ENDPOINT_ID.test(endpointId)) throw new Error("WEBHOOK_ENDPOINT_INVALID");
  }
}
