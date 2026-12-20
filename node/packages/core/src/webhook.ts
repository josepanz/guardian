// Receptor de eventos de negocio de guardian (oleada 18c). Patrón: template method sobre GRS-1 —
// `verifyWebhook` fija el orden: (1) firma GRS-1 con anti-replay de nonce (`verifyRequest`), (2) las
// cabeceras `Guardian-Event-*` están FIRMADAS y coinciden con el cuerpo, (3) forma del sobre, y
// (4) deduplicación por `id` de evento. La entrega es "al menos una vez": el mismo evento puede
// llegar más de una vez (reintentos, reentrega manual) con el MISMO `id`; el receptor responde 2xx
// y no lo procesa de nuevo. El orden entre eventos no está garantizado (usá `occurredAt` y `sequence`).
import { GuardianError, fail } from "./errors.js";
import {
  DEFAULT_SKEW_SECONDS,
  parseAuthorization,
  verifyRequest,
  type GrsKeyResolver,
  type GrsRequest,
} from "./grs.js";
import type { NonceStore } from "./nonce-store.js";

/** Sobre de un evento (cuerpo JSON de la entrega). */
export interface WebhookEvent {
  /** UUID del evento: estable entre reintentos y reentregas. */
  readonly id: string;
  readonly type: string;
  /** Versión del esquema de `data` de este tipo. */
  readonly version: number;
  /** ISO 8601 UTC. */
  readonly occurredAt: string;
  /** Posición de emisión (monótona, con huecos). */
  readonly sequence: number;
  /** `publicId` del tenant. */
  readonly tenant: string;
  readonly data: Readonly<Record<string, unknown>>;
}

/**
 * Almacén de deduplicación. `claim` devuelve `true` si el `id` era nuevo (y lo reserva) y `false` si
 * ya estaba; `release` lo libera (para que el reintento del emisor vuelva a entrar si tu
 * procesamiento falló). En producción con varias réplicas usá un store compartido (una tabla con
 * `UNIQUE(event_id)` o Redis `SET NX`); el de memoria es por proceso.
 */
export interface WebhookEventStore {
  claim(eventId: string, ttlSeconds: number): Promise<boolean>;
  release(eventId: string): Promise<void>;
}

/** Store en memoria por proceso (default): desarrollo, pruebas y un solo nodo. */
export class MemoryWebhookEventStore implements WebhookEventStore {
  readonly #seen = new Map<string, number>();

  constructor(private readonly clock: () => number = () => Math.floor(Date.now() / 1000)) {}

  claim(eventId: string, ttlSeconds: number): Promise<boolean> {
    const now = this.clock();
    for (const [k, exp] of this.#seen) if (exp <= now) this.#seen.delete(k);
    if ((this.#seen.get(eventId) ?? 0) > now) return Promise.resolve(false);
    this.#seen.set(eventId, now + ttlSeconds);
    return Promise.resolve(true);
  }

  release(eventId: string): Promise<void> {
    this.#seen.delete(eventId);
    return Promise.resolve();
  }
}

export interface VerifyWebhookOptions {
  /** Método HTTP recibido (default `POST`). */
  readonly method?: string;
  /** Request-target tal como llegó: `/ruta?query`. */
  readonly target: string;
  /** Cabeceras recibidas (Node las entrega en minúscula). */
  readonly headers: Readonly<Record<string, string | readonly string[] | undefined>>;
  /** Cuerpo CRUDO (bytes tal como llegaron: la firma cubre su hash). */
  readonly body: Uint8Array;
  /** Clave por `kid` (`v<n>.<endpointId>`); devolvé las dos al rotar. */
  readonly keys: GrsKeyResolver;
  /** Anti-replay de nonces de GRS-1 (obligatorio; en producción, compartido). */
  readonly nonceStore: NonceStore;
  /** Deduplicación por `id` de evento (default: memoria por proceso). */
  readonly events?: WebhookEventStore;
  /** Cuánto se recuerda un `id` (default 7 días). */
  readonly dedupeTtlSeconds?: number;
  /** Segundos Unix (default: ahora). */
  readonly now?: number;
  readonly skewSeconds?: number;
}

export interface VerifiedWebhook {
  readonly kid: string;
  readonly event: WebhookEvent;
  /** Número de intento de ESTA entrega (1, 2...). */
  readonly attempt: number;
  /** `true` si ese `id` ya se había recibido: respondé 2xx y NO lo proceses otra vez. */
  readonly duplicate: boolean;
  /** Libera el `id` si tu procesamiento falló y querés que el reintento del emisor vuelva a entrar. */
  release(): Promise<void>;
}

const REQUIRED_SIGNED = ["guardian-event-id", "guardian-event-type", "guardian-delivery-attempt"];
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const DEFAULT_DEDUPE_TTL_SECONDS = 7 * 86_400;
const defaultEvents = new MemoryWebhookEventStore();

function lowerHeaders(h: VerifyWebhookOptions["headers"]): Map<string, string> {
  const out = new Map<string, string>();
  for (const [name, value] of Object.entries(h)) {
    if (value === undefined) continue;
    const key = name.toLowerCase();
    if (out.has(key) || typeof value !== "string") {
      // cabecera repetida: ambigua, no se firma ni se acepta
      out.set(key, "\u0000duplicate");
      continue;
    }
    out.set(key, value);
  }
  return out;
}

function parseEvent(body: Uint8Array): WebhookEvent {
  let raw: unknown;
  try {
    raw = JSON.parse(Buffer.from(body).toString("utf8"));
  } catch {
    return fail("WEBHOOK_BAD_BODY");
  }
  if (typeof raw !== "object" || raw === null || Array.isArray(raw))
    return fail("WEBHOOK_BAD_BODY");
  const o = raw as Record<string, unknown>;
  const { id, type, version, occurredAt, sequence, tenant, data } = o;
  if (
    typeof id !== "string" ||
    !UUID.test(id) ||
    typeof type !== "string" ||
    type === "" ||
    !Number.isInteger(version) ||
    typeof occurredAt !== "string" ||
    Number.isNaN(Date.parse(occurredAt)) ||
    !Number.isInteger(sequence) ||
    typeof tenant !== "string" ||
    typeof data !== "object" ||
    data === null ||
    Array.isArray(data)
  ) {
    return fail("WEBHOOK_BAD_BODY");
  }
  return {
    id,
    type,
    version: version as number,
    occurredAt,
    sequence: sequence as number,
    tenant,
    data: data as Record<string, unknown>,
  };
}

/**
 * Verifica una entrega de webhook y devuelve el evento. Lanza `GuardianError` con un código estable
 * (los de GRS-1 y `WEBHOOK_HEADERS_NOT_SIGNED`, `WEBHOOK_BAD_BODY`, `WEBHOOK_EVENT_MISMATCH`,
 * `STORE_UNAVAILABLE`): respondé 401 a los de firma y 400 al resto; ante `STORE_UNAVAILABLE`, 503.
 */
export async function verifyWebhook(opts: VerifyWebhookOptions): Promise<VerifiedWebhook> {
  const headers = lowerHeaders(opts.headers);
  const authorization = headers.get("authorization");
  if (authorization === undefined) return fail("MISSING_AUTHORIZATION");
  const parsed = parseAuthorization(authorization);
  // Un evento cuyas cabeceras propias no entran en la firma podría reetiquetarse en tránsito.
  if (!REQUIRED_SIGNED.every((n) => parsed.headerNames.includes(n))) {
    return fail("WEBHOOK_HEADERS_NOT_SIGNED");
  }
  const request: GrsRequest = {
    method: opts.method ?? "POST",
    target: opts.target,
    headers: parsed.headerNames
      .map((n) => [n, headers.get(n) ?? ""] as const)
      .filter(([n]) => headers.has(n)),
    body: opts.body,
  };
  const verified = await verifyRequest({
    request,
    authorization,
    keys: opts.keys,
    now: opts.now ?? Math.floor(Date.now() / 1000),
    skewSeconds: opts.skewSeconds ?? DEFAULT_SKEW_SECONDS,
    store: opts.nonceStore,
  });
  const event = parseEvent(opts.body);
  const attempt = Number(headers.get("guardian-delivery-attempt"));
  if (
    headers.get("guardian-event-id") !== event.id ||
    headers.get("guardian-event-type") !== event.type ||
    !Number.isInteger(attempt) ||
    attempt < 1
  ) {
    return fail("WEBHOOK_EVENT_MISMATCH");
  }
  const store = opts.events ?? defaultEvents;
  let first: boolean;
  try {
    first = await store.claim(event.id, opts.dedupeTtlSeconds ?? DEFAULT_DEDUPE_TTL_SECONDS);
  } catch (cause) {
    throw new GuardianError("STORE_UNAVAILABLE", { cause });
  }
  return {
    kid: verified.kid,
    event,
    attempt,
    duplicate: !first,
    release: () => store.release(event.id),
  };
}
