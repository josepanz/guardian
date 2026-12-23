// Eventos de negocio por webhook (oleada 18c, e2e sin base): catálogo cerrado, outbox escrito en la
// misma transacción que el cambio, despachador (éxito, transitorio con backoff persistido, permanente,
// dead-letter, dos réplicas sin doble entrega), reentrega con el mismo id, evento de prueba y purga.
import { verifyRequestSignature, webhookSigningKey } from "@josepanz/guardian-core";
import {
  api,
  ensurePermission,
  makeRole,
  makeUser,
  seedAdminTenant,
  tokenFor,
  type AdminTenant,
} from "../support/admin-fixtures";
import { createTestApp, type TestApp } from "../support/app";
import { bodyOf, type JsonObject } from "../support/http";
import { KeyRingService } from "../../src/core/crypto/key-ring.service";
import { PurgeService } from "../../src/modules/maintenance/purge.service";
import {
  WebhookSignerService,
  webhookSigningId,
} from "../../src/modules/api-clients/webhook-signer.service";
import { OutboundError, OutboundService } from "../../src/modules/outbound/outbound.service";
import { WebhookDispatcherService } from "../../src/modules/webhooks/webhook-dispatcher.service";
import { WebhookEventsService } from "../../src/modules/webhooks/webhook-events.service";
import { WebhookMetricsService } from "../../src/modules/webhooks/webhook-metrics.service";

const HOOK = "https://hooks.example.com/in";

const res = (status: number, headers: Record<string, string> = {}) => ({
  status,
  headers: new Headers(headers),
  body: new Uint8Array(),
});

describe("eventos de negocio por webhook (e2e, sin base)", () => {
  let t: TestApp;
  let a: AdminTenant;
  let b: AdminTenant;
  let admin: ReturnType<typeof api>;
  let other: ReturnType<typeof api>;
  let viewer: ReturnType<typeof api>;
  let dispatcher: WebhookDispatcherService;
  let outbound: OutboundService;
  const tp = (x: AdminTenant): string => `/v1/admin/tenants/${x.tenant.publicId}`;

  beforeAll(async () => {
    t = await createTestApp({
      THROTTLE_LIMIT: "100000",
      OUTBOUND_ALLOWED_HOSTS: "hooks.example.com",
    });
    a = await seedAdminTenant(t, "alfa");
    b = await seedAdminTenant(t, "beta");
    const reader = await makeUser(t, a.tenant.id, "lector@alfa.example.com");
    const role = await makeRole(t, a.tenant.id, "lector", ["webhooks:read"]);
    await t.prisma.userRole.create({
      data: { userId: reader.id, roleId: role.id, tenantId: a.tenant.id, expiresAt: null },
    });
    admin = api(t, await tokenFor(t, a.admin, a.tenant));
    other = api(t, await tokenFor(t, b.admin, b.tenant));
    viewer = api(t, await tokenFor(t, reader, a.tenant));
    dispatcher = t.app.get(WebhookDispatcherService);
    dispatcher.random = () => 0; // sin jitter: el backoff es exp / 2
    outbound = t.app.get(OutboundService);
  });
  afterAll(async () => {
    await t.app.close();
  });

  beforeEach(() => {
    t.prisma.webhookEvent.rows.length = 0;
    t.prisma.webhookDelivery.rows.length = 0;
    t.prisma.webhookEndpoint.rows.length = 0;
  });
  afterEach(() => {
    vi.restoreAllMocks();
  });

  async function hook(
    events: string[],
    over: Record<string, unknown> = {},
    who = admin,
    at = a,
  ): Promise<JsonObject> {
    const r = await who
      .post(`${tp(at)}/webhooks`, { name: "Negocio", url: HOOK, events, ...over })
      .expect(201);
    return bodyOf(r);
  }

  let n = 0;
  const nextEmail = (): string => `u${String((n += 1))}@example.com`;
  const createUser = (email: string) =>
    admin.post(`${tp(a)}/users`, { email, displayName: "Ana" }).expect(201);

  describe("catálogo", () => {
    it("lo publica la API y solo acepta tipos conocidos o comodines de familia", async () => {
      const cat = bodyOf(await admin.get(`${tp(a)}/webhooks/events`).expect(200));
      const types = (cat.events as JsonObject[]).map((e) => e.type);
      expect(types).toContain("user.created");
      expect(types).not.toContain("webhook.test");
      expect(cat.wildcards).toEqual(["user.*", "role.*", "membership.*"]);
      expect(types).toEqual(
        expect.arrayContaining(["user.disabled", "user.enabled", "role.changed"]),
      );
      for (const events of [["client.updated"], ["MAL"], ["webhook.test"]]) {
        const r = await admin
          .post(`${tp(a)}/webhooks`, { name: "x", url: HOOK, events })
          .expect(422);
        expect(bodyOf(r).reasons).toEqual(expect.arrayContaining(["events", "events.unknown"]));
      }
      await hook(["user.*"]);
    });

    it("un valor viejo guardado no bloquea otras ediciones y se ignora al despachar", async () => {
      const created = await hook(["user.created"]);
      const row = t.prisma.webhookEndpoint.rows.at(-1);
      if (row === undefined) throw new Error("sin endpoint");
      row.events = ["client.updated", "user.created"]; // texto libre de antes de la 18c
      await admin
        .patch(`${tp(a)}/webhooks/${String(created.id)}`, { name: "Renombrado" })
        .expect(200);
      await admin
        .patch(`${tp(a)}/webhooks/${String(created.id)}`, { events: ["client.updated"] })
        .expect(422);
      row.events = ["client.updated"];
      await createUser("ana1@example.com");
      expect(t.prisma.webhookEvent.rows).toHaveLength(0);
    });
  });

  describe("outbox", () => {
    it("el alta de usuario escribe evento y entrega en la MISMA transacción", async () => {
      await hook(["user.created"]);
      let depth = 0;
      const inTx: boolean[] = [];
      const realTx = t.prisma.$transaction.bind(t.prisma);
      vi.spyOn(t.prisma, "$transaction").mockImplementation(
        (fn: (tx: never) => Promise<unknown>) => {
          depth += 1;
          return realTx(fn as never).finally(() => {
            depth -= 1;
          });
        },
      );
      const events = t.app.get(WebhookEventsService);
      const real = events.emit.bind(events);
      vi.spyOn(events, "emit").mockImplementation((db, input) => {
        inTx.push(depth > 0);
        return real(db, input);
      });
      await createUser("ana2@example.com");
      expect(inTx).toEqual([true]);
      expect(t.prisma.webhookEvent.rows).toHaveLength(1);
      expect(t.prisma.webhookDelivery.rows).toHaveLength(1);
    });

    it("el evento lleva datos mínimos: nunca hashes ni secretos", async () => {
      await hook(["user.created"]);
      await createUser("ana3@example.com");
      const ev = t.prisma.webhookEvent.rows[0];
      expect(ev).toMatchObject({ type: "user.created", version: 1 });
      const data = ev?.payload as Record<string, unknown>;
      expect(Object.keys(data).sort()).toEqual(
        ["attributes", "displayName", "email", "emailVerified", "id", "origin", "status"].sort(),
      );
      expect(data.origin).toBe("admin");
      expect(JSON.stringify(ev?.payload)).not.toMatch(/hash|secret|token|password/i);
    });

    it("solo suscriptos activos del mismo tenant; el comodín cubre la familia", async () => {
      await hook(["user.deleted"]); // otro tipo
      await hook(["user.*"], { name: "Comodín" });
      const paused = await hook(["user.created"], { name: "Pausado", status: "paused" });
      expect(paused.status).toBe("paused");
      await hook(["user.created"], {}, other, b); // otro tenant
      await createUser("ana4@example.com");
      expect(t.prisma.webhookEvent.rows).toHaveLength(1);
      expect(t.prisma.webhookDelivery.rows).toHaveLength(1);
      const target = t.prisma.webhookEndpoint.rows.find((r) => r.name === "Comodín");
      expect(t.prisma.webhookDelivery.rows[0]?.endpointId).toBe(target?.id);
    });

    it("sin suscriptores no escribe nada", async () => {
      await createUser("ana5@example.com");
      expect(t.prisma.webhookEvent.rows).toHaveLength(0);
    });

    it("update, delete y restore de usuario emiten sus eventos", async () => {
      await hook(["user.*"]);
      const u = bodyOf(await createUser("ana6@example.com"));
      const base = `${tp(a)}/users/${String(u.id)}`;
      await admin.patch(base, { displayName: "Otra" }).expect(200);
      await admin.delete(base).expect(204);
      await admin.post(`${base}/restore`).expect(200);
      expect(t.prisma.webhookEvent.rows.map((r) => r.type)).toEqual([
        "user.created",
        "user.updated",
        "user.deleted",
        "user.disabled",
        "user.restored",
      ]);
      expect(t.prisma.webhookEvent.rows[1]?.payload).toMatchObject({ changes: ["displayName"] });
      const seqs = t.prisma.webhookEvent.rows.map((r) => Number(r.seq));
      expect(seqs).toEqual([...seqs].sort((x, y) => x - y));
    });

    it("asignar y quitar un rol emite user.roles_changed", async () => {
      await hook(["user.roles_changed"]);
      const u = bodyOf(await createUser("ana7@example.com"));
      const role = await makeRole(t, a.tenant.id, "soporte", []);
      const base = `${tp(a)}/users/${String(u.id)}/roles/${role.publicId}`;
      await admin.put(base).expect(200);
      await admin.delete(base).expect(204);
      const changes = t.prisma.webhookEvent.rows.map((r) => (r.payload as JsonObject).change);
      expect(changes).toEqual(["assigned", "unassigned"]);
      expect(t.prisma.webhookEvent.rows[0]?.payload).toMatchObject({ roleName: "soporte" });
    });
  });

  describe("user.disabled / user.enabled / role.changed (21a)", () => {
    const events = (type: string) =>
      t.prisma.webhookEvent.rows.filter((r) => r.type === type) as {
        subject: string;
        payload: JsonObject;
      }[];

    it("deshabilitar y habilitar emiten el evento propio ADEMÁS de user.updated", async () => {
      await hook(["user.*"]);
      const u = bodyOf(await createUser(nextEmail()));
      const path = `${tp(a)}/users/${String(u.id)}`;
      await admin.patch(path, { status: "disabled" }).expect(200);
      await admin.patch(path, { displayName: "Otra" }).expect(200);
      await admin.patch(path, { status: "disabled" }).expect(200); // sin cambio: no emite
      await admin.patch(path, { status: "active" }).expect(200);
      expect(events("user.updated")).toHaveLength(3);
      expect(events("user.disabled")).toHaveLength(1);
      expect(events("user.enabled")).toHaveLength(1);
      const [d] = events("user.disabled");
      expect(d?.subject).toBe(String(u.id));
      expect(d?.payload).toMatchObject({ id: String(u.id), reason: "admin" });
      expect(typeof d?.payload.at).toBe("string");
      expect(events("user.enabled")[0]?.payload).toMatchObject({ reason: "admin" });
    });

    it("borrar un usuario activo emite user.disabled con reason deleted", async () => {
      await hook(["user.disabled"]);
      const u = bodyOf(await createUser(nextEmail()));
      await admin.delete(`${tp(a)}/users/${String(u.id)}`).expect(204);
      expect(events("user.disabled")).toHaveLength(1);
      expect(events("user.disabled")[0]?.payload).toMatchObject({ reason: "deleted" });
    });

    it("role.changed: crear, editar, permisos, borrar y restaurar; sin datos de usuarios", async () => {
      await hook(["role.*"]);
      for (const key of ["users:read", "roles:read"]) await ensurePermission(t, key);
      const roles = `${tp(a)}/roles`;
      const created = bodyOf(
        await admin
          .post(roles, { name: "mesa-ayuda", permissions: ["users:read", "roles:read"] })
          .expect(201),
      );
      const path = `${roles}/${String(created.id)}`;
      await admin.patch(path, { description: "Soporte" }).expect(200);
      await admin.put(`${path}/permissions`, { permissions: ["users:read"] }).expect(200);
      await admin.delete(path).expect(204);
      await admin.post(`${path}/restore`).expect(200);
      const rows = events("role.changed");
      expect(rows.map((r) => r.payload.change)).toEqual([
        "created",
        "updated",
        "updated",
        "deleted",
        "restored",
      ]);
      expect(rows[0]?.payload).toMatchObject({
        id: String(created.id),
        name: "mesa-ayuda",
        permissions: ["roles:read", "users:read"],
      });
      expect(rows[2]?.payload.permissions).toEqual(["users:read"]);
      expect(rows[3]?.payload.permissions).toEqual([]);
      expect(rows[4]?.payload.permissions).toEqual([]); // restaurar no repone permisos
      expect(JSON.stringify(rows.map((r) => r.payload))).not.toContain("@");
    });

    it("role.changed también por el MFA por rol (settings.mfa.roles del tenant)", async () => {
      await hook(["role.changed"]);
      await makeRole(t, a.tenant.id, "auditor", ["users:read"]);
      await admin
        .patch(tp(a), { mfa: { mode: "optional", roles: { auditor: { mode: "required" } } } })
        .expect(200);
      expect(events("role.changed")).toHaveLength(1);
      expect(events("role.changed")[0]?.payload).toMatchObject({
        name: "auditor",
        change: "updated",
        permissions: ["users:read"],
      });
      // El mismo documento otra vez no cambia ningún rol: no emite.
      await admin
        .patch(tp(a), { mfa: { mode: "required", roles: { auditor: { mode: "required" } } } })
        .expect(200);
      expect(events("role.changed")).toHaveLength(1);
    });
  });

  describe("despachador", () => {
    const sent = (): { headers: Record<string, string>; body: string }[] => [];

    async function setup(over: Record<string, unknown> = {}) {
      const w = await hook(["user.created"], over);
      await createUser(nextEmail());
      const calls = sent();
      return { w, calls };
    }

    it("éxito: cuerpo con el contrato, cabeceras firmadas y firma GRS-1 verificable", async () => {
      const { calls } = await setup();
      vi.spyOn(outbound, "request").mockImplementation((_url, init) => {
        calls.push({
          headers: init.headers as Record<string, string>,
          body: String(init.body),
        });
        return Promise.resolve(res(204));
      });
      const sum = await dispatcher.runOnce();
      expect(sum).toMatchObject({ claimed: 1, delivered: 1 });
      const delivery = t.prisma.webhookDelivery.rows[0];
      expect(delivery).toMatchObject({ status: "delivered", attempts: 1, lastStatus: 204 });
      const call = calls[0];
      if (call === undefined) throw new Error("sin entrega");
      const body = JSON.parse(call.body) as JsonObject;
      const ev = t.prisma.webhookEvent.rows[0];
      expect(body).toMatchObject({
        id: ev?.id,
        type: "user.created",
        version: 1,
        tenant: a.tenant.publicId,
        sequence: Number(ev?.seq),
      });
      expect(Object.keys(body).sort()).toEqual(
        ["data", "id", "occurredAt", "sequence", "tenant", "type", "version"].sort(),
      );
      expect(call.headers["guardian-event-id"]).toBe(ev?.id);
      expect(call.headers["guardian-event-type"]).toBe("user.created");
      expect(call.headers["guardian-delivery-attempt"]).toBe("1");
      // La firma cubre host, content-type y las tres cabeceras: el receptor la verifica con la clave.
      const ep = t.prisma.webhookEndpoint.rows[0];
      const ring = t.app.get(KeyRingService).ring;
      const key = webhookSigningKey(
        ring,
        ring.activeVersion(),
        a.tenant.publicId,
        webhookSigningId(String(ep?.endpointId), 1),
      );
      const auth = call.headers.Authorization ?? "";
      expect(auth).toContain(
        "headers=host;content-type;guardian-event-id;guardian-event-type;guardian-delivery-attempt",
      );
      const verified = verifyRequestSignature({
        request: {
          method: "POST",
          target: "/in",
          headers: [
            ["host", "hooks.example.com"],
            ["content-type", "application/json"],
            ["guardian-event-id", call.headers["guardian-event-id"] ?? ""],
            ["guardian-event-type", call.headers["guardian-event-type"] ?? ""],
            ["guardian-delivery-attempt", call.headers["guardian-delivery-attempt"] ?? ""],
          ],
          body: Buffer.from(call.body),
        },
        authorization: auth,
        keys: () => ({ alg: "hmac", key }),
        now: t.clock.nowSeconds(),
      });
      expect(verified.kid).toBe(
        `v${String(ring.activeVersion())}.${webhookSigningId(String(ep?.endpointId), 1)}`,
      );
      expect(ep).toMatchObject({ lastStatus: 204 });
      // un ciclo más no vuelve a entregar
      expect(await dispatcher.runOnce()).toMatchObject({ claimed: 0 });
    });

    it("métricas (20f): cada resultado y cada intento se cuentan con etiquetas acotadas", async () => {
      await setup({ backoffBaseMs: 1000, backoffMaxMs: 60_000, maxRetries: 3 });
      const metrics = t.app.get(WebhookMetricsService);
      const deliveries = vi.spyOn(metrics, "delivery");
      const attempts = vi.spyOn(metrics, "attempt");
      const spy = vi
        .spyOn(outbound, "request")
        .mockImplementation(() => Promise.resolve(res(spy.mock.calls.length < 2 ? 503 : 204)));
      await dispatcher.runOnce();
      t.clock.advanceSeconds(2);
      await dispatcher.runOnce();
      expect(deliveries.mock.calls).toEqual([
        ["retried", "HTTP_503"],
        ["delivered", null],
      ]);
      expect(attempts.mock.calls.map(([status]) => status)).toEqual([503, 204]);
      expect(await metrics.snapshot()).toEqual({ pending: 0, oldestAgeSeconds: 0 });
    });

    it('un 5xx real del receptor guarda su estado HTTP (no "red (0)") y se reintenta; un error de red real sigue siendo NETWORK', async () => {
      await setup({ backoffBaseMs: 1000, backoffMaxMs: 60_000, maxRetries: 3 });
      const spy = vi
        .spyOn(outbound, "request")
        .mockRejectedValueOnce(new OutboundError("NETWORK", 500))
        .mockRejectedValueOnce(new OutboundError("NETWORK"));
      expect(await dispatcher.runOnce()).toMatchObject({ retried: 1 });
      expect(t.prisma.webhookDelivery.rows[0]).toMatchObject({
        status: "pending",
        attempts: 1,
        lastStatus: 500,
        lastError: "HTTP_500",
      });
      t.clock.advanceSeconds(2);
      expect(await dispatcher.runOnce()).toMatchObject({ retried: 1 });
      expect(t.prisma.webhookDelivery.rows[0]).toMatchObject({
        attempts: 2,
        lastStatus: 0,
        lastError: "NETWORK",
      });
      expect(spy).toHaveBeenCalledTimes(2);
    });

    it("transitorio: reintenta con backoff persistido (sin dormir) y conserva el mismo id", async () => {
      await setup({ backoffBaseMs: 1000, backoffMaxMs: 60_000, maxRetries: 3 });
      const ids: string[] = [];
      const attempts: string[] = [];
      const spy = vi.spyOn(outbound, "request").mockImplementation((_u, init) => {
        const h = init.headers as Record<string, string>;
        ids.push(String(h["guardian-event-id"]));
        attempts.push(String(h["guardian-delivery-attempt"]));
        return Promise.resolve(res(spy.mock.calls.length < 3 ? 503 : 200));
      });
      expect(await dispatcher.runOnce()).toMatchObject({ retried: 1 });
      const row = t.prisma.webhookDelivery.rows[0];
      expect(row).toMatchObject({
        status: "pending",
        attempts: 1,
        lastStatus: 503,
        lastError: "HTTP_503",
      });
      // random=0 → base * 2^0 / 2 = 500 ms
      expect((row?.nextAttemptAt as Date).getTime() - t.clock.nowDate().getTime()).toBe(500);
      expect(await dispatcher.runOnce()).toMatchObject({ claimed: 0 }); // todavía no vence
      t.clock.advanceSeconds(1);
      expect(await dispatcher.runOnce()).toMatchObject({ retried: 1 });
      expect((row?.nextAttemptAt as Date).getTime() - t.clock.nowDate().getTime()).toBe(1000);
      t.clock.advanceSeconds(2);
      expect(await dispatcher.runOnce()).toMatchObject({ delivered: 1 });
      expect(row).toMatchObject({ status: "delivered", attempts: 3 });
      expect(new Set(ids).size).toBe(1);
      expect(attempts).toEqual(["1", "2", "3"]);
    });

    it("respeta Retry-After acotado por backoffMaxMs", async () => {
      await setup({ backoffBaseMs: 1000, backoffMaxMs: 10_000 });
      vi.spyOn(outbound, "request").mockResolvedValue(res(429, { "retry-after": "120" }));
      await dispatcher.runOnce();
      const row = t.prisma.webhookDelivery.rows[0];
      expect((row?.nextAttemptAt as Date).getTime() - t.clock.nowDate().getTime()).toBe(10_000);
    });

    it("permanente (4xx) y host no permitido: failed sin reintentar", async () => {
      await setup();
      const spy = vi.spyOn(outbound, "request").mockResolvedValueOnce(res(404));
      expect(await dispatcher.runOnce()).toMatchObject({ failed: 1 });
      expect(t.prisma.webhookDelivery.rows[0]).toMatchObject({
        status: "failed",
        attempts: 1,
        lastError: "HTTP_404",
      });
      await createUser("ana-b@example.com");
      spy.mockRejectedValueOnce(new OutboundError("HOST_NOT_ALLOWED"));
      expect(await dispatcher.runOnce()).toMatchObject({ failed: 1 });
      expect(t.prisma.webhookDelivery.rows[1]).toMatchObject({
        status: "failed",
        lastError: "HOST_NOT_ALLOWED",
      });
    });

    it("dead-letter: superados maxRetries queda failed con RETRIES_EXHAUSTED", async () => {
      await setup({ maxRetries: 1, backoffBaseMs: 100, backoffMaxMs: 200 });
      vi.spyOn(outbound, "request").mockRejectedValue(new OutboundError("TIMEOUT"));
      await dispatcher.runOnce();
      t.clock.advanceSeconds(5);
      expect(await dispatcher.runOnce()).toMatchObject({ failed: 1 });
      expect(t.prisma.webhookDelivery.rows[0]).toMatchObject({
        status: "failed",
        attempts: 2,
        lastError: "RETRIES_EXHAUSTED",
      });
      t.clock.advanceSeconds(5);
      expect(await dispatcher.runOnce()).toMatchObject({ claimed: 0 });
    });

    it("dos réplicas a la vez no entregan dos veces (lease)", async () => {
      await setup();
      let release: (() => void) | undefined;
      const gate = new Promise<void>((r) => {
        release = r;
      });
      const spy = vi.spyOn(outbound, "request").mockImplementation(async () => {
        await gate;
        return res(200);
      });
      const first = dispatcher.runOnce();
      const second = dispatcher.runOnce();
      await new Promise((r) => setTimeout(r, 20));
      release?.();
      const sums = await Promise.all([first, second]);
      expect(spy).toHaveBeenCalledTimes(1);
      expect(sums.reduce((n, s) => n + s.claimed, 0)).toBe(1);
    });

    it("un worker caído: vencido el lease otra réplica retoma la entrega", async () => {
      await setup();
      const row = t.prisma.webhookDelivery.rows[0];
      if (row === undefined) throw new Error("sin entrega");
      row.lockedUntil = new Date(t.clock.nowDate().getTime() + 60_000);
      const spy = vi.spyOn(outbound, "request").mockResolvedValue(res(200));
      expect(await dispatcher.runOnce()).toMatchObject({ claimed: 0 });
      t.clock.advanceSeconds(61);
      expect(await dispatcher.runOnce()).toMatchObject({ delivered: 1 });
      expect(spy).toHaveBeenCalledTimes(1);
    });

    it("endpoint pausado: no entrega y no gasta intentos; borrado: se descarta", async () => {
      const { w } = await setup();
      const spy = vi.spyOn(outbound, "request").mockResolvedValue(res(200));
      await admin
        .patch(`${tp(a)}/webhooks/${String(w.id)}/status`, { status: "paused" })
        .expect(200);
      expect(await dispatcher.runOnce()).toMatchObject({ retried: 1, delivered: 0 });
      expect(spy).not.toHaveBeenCalled();
      expect(t.prisma.webhookDelivery.rows[0]).toMatchObject({ status: "pending", attempts: 0 });
      t.clock.advanceSeconds(61);
      await admin
        .patch(`${tp(a)}/webhooks/${String(w.id)}/status`, { status: "active" })
        .expect(200);
      expect(await dispatcher.runOnce()).toMatchObject({ delivered: 1 });
      await createUser("ana-c@example.com");
      await admin.delete(`${tp(a)}/webhooks/${String(w.id)}`).expect(204);
      expect(await dispatcher.runOnce()).toMatchObject({ discarded: 1 });
      expect(t.prisma.webhookDelivery.rows[1]).toMatchObject({
        status: "discarded",
        lastError: "ENDPOINT_DELETED",
      });
    });
  });

  describe("API de entregas, reentrega y prueba", () => {
    it("lista con filtros, ve una con el payload y no expone firma ni cabeceras", async () => {
      const w = await hook(["user.*"]);
      await createUser("ana-d@example.com");
      vi.spyOn(outbound, "request").mockResolvedValue(res(200));
      await dispatcher.runOnce();
      const base = `${tp(a)}/webhooks/${String(w.id)}/deliveries`;
      const all = bodyOf(await admin.get(base).expect(200));
      const items = all.items as JsonObject[];
      expect(items).toHaveLength(1);
      expect(items[0]).toMatchObject({ type: "user.created", status: "delivered", manual: false });
      expect(bodyOf(await admin.get(`${base}?status=failed`).expect(200)).items).toEqual([]);
      expect(
        (bodyOf(await admin.get(`${base}?type=user.created`).expect(200)).items as unknown[])
          .length,
      ).toBe(1);
      await admin.get(`${base}?status=raro`).expect(400);
      await admin.get(`${base}?from=ayer`).expect(400);
      const one = bodyOf(await admin.get(`${base}/${String(items[0]?.id)}`).expect(200));
      expect(one.payload).toMatchObject({ type: "user.created", tenant: a.tenant.publicId });
      expect(JSON.stringify(one)).not.toMatch(/authorization|signature|sig=/i);
      await other.get(base.replace(tp(a), tp(b))).expect(404);
    });

    it("reentregar crea una entrega nueva del MISMO evento y se despacha", async () => {
      const w = await hook(["user.created"]);
      await createUser("ana-e@example.com");
      const spy = vi.spyOn(outbound, "request").mockResolvedValue(res(200));
      await dispatcher.runOnce();
      const first = t.prisma.webhookDelivery.rows[0];
      const url = `${tp(a)}/webhooks/${String(w.id)}/deliveries/${String(first?.publicId)}/redeliver`;
      await other.post(url.replace(tp(a), tp(b))).expect(404);
      await viewer.post(url).expect(403);
      const r = bodyOf(await admin.post(url).expect(202));
      expect(r).toMatchObject({ status: "pending", manual: true, eventId: first?.eventId });
      expect(t.prisma.webhookEvent.rows).toHaveLength(1);
      await dispatcher.runOnce();
      const ids = spy.mock.calls.map(
        (c) => (c[1].headers as Record<string, string>)["guardian-event-id"],
      );
      expect(ids).toHaveLength(2);
      expect(ids[0]).toBe(ids[1]);
      const attempts = spy.mock.calls.map(
        (c) => (c[1].headers as Record<string, string>)["guardian-delivery-attempt"],
      );
      expect(attempts).toEqual(["1", "1"]);
      expect(t.prisma.auditEvent.rows.some((e) => e.action === "admin.webhooks.redeliver")).toBe(
        true,
      );
    });

    it("enviar prueba: evento webhook.test solo a ese endpoint (aunque no esté suscripto); 409 si está pausado", async () => {
      const w = await hook(["user.deleted"]);
      const spy = vi.spyOn(outbound, "request").mockResolvedValue(res(200));
      const url = `${tp(a)}/webhooks/${String(w.id)}/test`;
      const r = bodyOf(await admin.post(url).expect(202));
      expect(r).toMatchObject({ type: "webhook.test", manual: true });
      await dispatcher.runOnce();
      const body = JSON.parse(String(spy.mock.calls[0]?.[1]?.body)) as JsonObject;
      expect(body).toMatchObject({
        type: "webhook.test",
        data: { message: "guardian webhook test" },
      });
      await admin
        .patch(`${tp(a)}/webhooks/${String(w.id)}/status`, { status: "paused" })
        .expect(200);
      await admin.post(url).expect(409);
    });
  });

  describe("purga", () => {
    it("borra entregas y eventos más viejos que la retención y conserva lo reciente", async () => {
      await hook(["user.created"]);
      await createUser("ana-f@example.com");
      t.clock.advanceSeconds(31 * 86_400);
      admin = api(t, await tokenFor(t, a.admin, a.tenant)); // el token anterior ya venció
      await createUser("ana-g@example.com");
      expect(t.prisma.webhookEvent.rows).toHaveLength(2);
      const result = await t.app.get(PurgeService).run();
      expect(result).toMatchObject({ purged: true });
      expect(t.prisma.webhookDelivery.rows).toHaveLength(1);
      expect(t.prisma.webhookEvent.rows).toHaveLength(1);
      expect(t.prisma.webhookEvent.rows[0]?.payload).toMatchObject({ email: "ana-g@example.com" });
    });
  });

  it("la firma del signer usa la misma clave que se entrega al registrar", () => {
    const signer = t.app.get(WebhookSignerService);
    expect(signer.registrationKey(a.tenant.publicId, "wh_x").kid).toMatch(/^v\d+\.wh_x$/);
  });
});
