// Receptor de webhooks: firma GRS-1 + cabeceras Guardian-Event-* firmadas + dedupe por id de evento.
import { randomUUID } from "node:crypto";
import { describe, expect, it } from "vitest";
import { MemoryNonceStore } from "../src/nonce-store.js";
import { signRequest } from "../src/grs.js";
import { MemoryWebhookEventStore, verifyWebhook } from "../src/webhook.js";

const KEY = Buffer.alloc(32, 7);
const KID = "v1.wh_demo";
const NOW = 1_800_000_000;
const code = (c: string): unknown => expect.objectContaining({ code: c });

function delivery(
  over: {
    id?: string;
    headerId?: string;
    attempt?: number;
    signed?: string[];
    tamper?: boolean;
  } = {},
) {
  const id = over.id ?? randomUUID();
  const event = {
    id,
    type: "user.created",
    version: 1,
    occurredAt: "2026-12-20T10:00:00.000Z",
    sequence: 7,
    tenant: "t123",
    data: { id: "u1", email: "ana@example.com" },
  };
  const body = Buffer.from(JSON.stringify(event));
  const extra: Record<string, string> = {
    "guardian-event-id": over.headerId ?? id,
    "guardian-event-type": "user.created",
    "guardian-delivery-attempt": String(over.attempt ?? 1),
  };
  const signed = over.signed ?? ["host", "content-type", ...Object.keys(extra)];
  const { authorization } = signRequest({
    kid: KID,
    key: { alg: "hmac", key: KEY },
    request: {
      method: "POST",
      target: "/hooks/guardian",
      headers: [
        ["host", "app.example.com"],
        ["content-type", "application/json"],
        ...Object.entries(extra),
      ],
      body,
    },
    signedHeaders: signed,
    ts: NOW,
  });
  return {
    target: "/hooks/guardian",
    body:
      over.tamper === true ? Buffer.from(JSON.stringify({ ...event, type: "user.deleted" })) : body,
    headers: {
      host: "app.example.com",
      "content-type": "application/json",
      authorization,
      ...extra,
    },
  };
}

const base = () => ({
  keys: (kid: string) => (kid === KID ? ({ alg: "hmac", key: KEY } as const) : undefined),
  nonceStore: new MemoryNonceStore(() => NOW),
  events: new MemoryWebhookEventStore(() => NOW),
  now: NOW,
});

describe("verifyWebhook", () => {
  it("verifica la firma y devuelve el evento con el intento", async () => {
    const out = await verifyWebhook({ ...base(), ...delivery({ attempt: 3 }) });
    expect(out).toMatchObject({ kid: KID, attempt: 3, duplicate: false });
    expect(out.event).toMatchObject({ type: "user.created", sequence: 7, tenant: "t123" });
  });

  it("el mismo id de evento en otra entrega (reintento o reentrega) llega como duplicado", async () => {
    const shared = base();
    const id = randomUUID();
    const first = await verifyWebhook({ ...shared, ...delivery({ id }) });
    const again = await verifyWebhook({ ...shared, ...delivery({ id, attempt: 2 }) });
    expect(first.duplicate).toBe(false);
    expect(again.duplicate).toBe(true);
  });

  it("release() devuelve el id: si tu procesamiento falló, el reintento vuelve a entrar", async () => {
    const shared = base();
    const id = randomUUID();
    const first = await verifyWebhook({ ...shared, ...delivery({ id }) });
    await first.release();
    expect((await verifyWebhook({ ...shared, ...delivery({ id, attempt: 2 }) })).duplicate).toBe(
      false,
    );
  });

  it("rechaza el replay del mismo request (nonce)", async () => {
    const shared = base();
    const d = delivery();
    await verifyWebhook({ ...shared, ...d });
    await expect(verifyWebhook({ ...shared, ...d })).rejects.toEqual(code("REPLAYED_NONCE"));
  });

  it("rechaza cuerpo alterado, clave desconocida y reloj fuera de rango", async () => {
    await expect(verifyWebhook({ ...base(), ...delivery({ tamper: true }) })).rejects.toEqual(
      code("INVALID_SIGNATURE"),
    );
    await expect(
      verifyWebhook({ ...base(), keys: () => undefined, ...delivery() }),
    ).rejects.toEqual(code("UNKNOWN_KID"));
    await expect(verifyWebhook({ ...base(), now: NOW + 10_000, ...delivery() })).rejects.toEqual(
      code("TS_OUT_OF_SKEW"),
    );
  });

  it("exige que las cabeceras Guardian-Event-* entren en la firma", async () => {
    await expect(
      verifyWebhook({ ...base(), ...delivery({ signed: ["host", "content-type"] }) }),
    ).rejects.toEqual(code("WEBHOOK_HEADERS_NOT_SIGNED"));
  });

  it("sin Authorization o con cabeceras que no coinciden con el cuerpo, falla cerrado", async () => {
    const d = delivery();
    const noAuth: Record<string, string> = { ...d.headers };
    delete noAuth.authorization;
    await expect(verifyWebhook({ ...base(), ...d, headers: noAuth })).rejects.toEqual(
      code("MISSING_AUTHORIZATION"),
    );
    // El cuerpo dice otro id que la cabecera firmada (aunque la firma cubra el cuerpo que llegó).
    const other = delivery();
    const forged = { ...JSON.parse(other.body.toString()), id: randomUUID() } as Record<
      string,
      unknown
    >;
    const body = Buffer.from(JSON.stringify(forged));
    await expect(verifyWebhook({ ...base(), ...other, body })).rejects.toEqual(
      code("INVALID_SIGNATURE"),
    );
  });

  it("la cabecera firmada debe coincidir con el id del cuerpo", async () => {
    await expect(
      verifyWebhook({ ...base(), ...delivery({ headerId: randomUUID() }) }),
    ).rejects.toEqual(code("WEBHOOK_EVENT_MISMATCH"));
  });

  it("un store de eventos caído da STORE_UNAVAILABLE", async () => {
    const events = {
      claim: () => Promise.reject(new Error("redis caído")),
      release: () => Promise.resolve(),
    };
    await expect(verifyWebhook({ ...base(), events, ...delivery() })).rejects.toEqual(
      code("STORE_UNAVAILABLE"),
    );
  });
});
