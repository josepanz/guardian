// Rotación de credenciales GAK-1 / GAK-1A y revocación con push SSE (e2e, sin base ni Redis).
//   rotación : g y g-1 válidas dentro de la gracia; g-1 rechazada después (y g-2 nunca);
//   revocación: push por SSE en /v1/credentials/revocations/stream con latencia < 2 s, reanudación con
//              Last-Event-ID, feed de polling `?since`, aislamiento por tenant y `credentials/status`.
import { generateKeyPairSync, createPublicKey } from "node:crypto";
import type { AddressInfo } from "node:net";
import { ConflictException } from "@nestjs/common";
import type { ApiClient, ApiCredential } from "@prisma/client";
import { ApiCredentialService } from "../../src/modules/api-clients/api-credential.service";
import {
  basicAuth,
  call,
  createClient,
  hmacKeyOf,
  seedApiWorld,
  signedCall,
  whoami,
  type ApiWorld,
  type CreatedClient,
} from "../support/api-client-fixtures";
import { createTestApp, type TestApp } from "../support/app";
import { bodyOf } from "../support/http";
import { SseClient } from "../support/sse-client";

describe("rotación y revocación de credenciales (e2e, sin base)", () => {
  let t: TestApp;
  let w: ApiWorld;

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "100000" });
    w = await seedApiWorld(t);
  });
  afterAll(async () => {
    await t.app.close();
  });
  beforeEach(async () => {
    await w.refresh();
  });

  const rotate = (c: CreatedClient, body: Record<string, unknown> = {}, kid = c.kid) =>
    w.admin.post(`${w.base}/api-clients/${c.id}/credentials/${String(kid)}/rotate`, body);
  const keyHeader = (key: string) => ({ headers: { "x-api-key": key } });

  describe("GAK-1: rotación por generación con gracia", () => {
    it("g y g-1 son válidas dentro de la gracia y g-1 se rechaza después (api_key y signed)", async () => {
      const c = await createClient(w, {
        allowedAuthModes: ["api_key", "signed"],
        scopes: ["a:read"],
      });
      const g1 = String(c.apiKey);
      const res = bodyOf(await rotate(c, { graceSeconds: 600 }).expect(200));
      const issued = bodyOf({ body: res.apiKey });
      const g2 = String(issued.key);
      expect(issued).toMatchObject({ kid: c.kid, generation: 2 });
      expect(g2).not.toBe(g1);
      const target = "/v1/client/whoami";
      for (const key of [g1, g2]) {
        await whoami(t, keyHeader(key)).expect(200);
        await signedCall(t, { kid: String(c.kid), key: hmacKeyOf(key), target }).expect(200);
      }
      t.clock.advanceSeconds(599);
      await w.refresh();
      await whoami(t, keyHeader(g1)).expect(200);
      t.clock.advanceSeconds(2); // 601 s: vencida la gracia
      await whoami(t, keyHeader(g1)).expect(401);
      await signedCall(t, { kid: String(c.kid), key: hmacKeyOf(g1), target }).expect(401);
      await whoami(t, keyHeader(g2)).expect(200);
      await signedCall(t, { kid: String(c.kid), key: hmacKeyOf(g2), target }).expect(200);
    });

    it("sin gracia la generación anterior se rechaza de inmediato; g-2 nunca vale", async () => {
      const c = await createClient(w, { allowedAuthModes: ["api_key"], scopes: ["a:read"] });
      const g1 = String(c.apiKey);
      await whoami(t, keyHeader(g1)).expect(200); // queda en caché
      const g2 = String(
        bodyOf({ body: bodyOf(await rotate(c, { graceSeconds: 0 }).expect(200)).apiKey }).key,
      );
      await whoami(t, keyHeader(g1)).expect(401);
      await whoami(t, keyHeader(g2)).expect(200);
      const g3 = String(
        bodyOf({ body: bodyOf(await rotate(c, { graceSeconds: 3600 }).expect(200)).apiKey }).key,
      );
      await whoami(t, keyHeader(g1)).expect(401); // g-2
      await whoami(t, keyHeader(g2)).expect(200); // g-1 dentro de la gracia
      await whoami(t, keyHeader(g3)).expect(200);
    });

    it("el listado de credenciales muestra generación y gracia, nunca la key", async () => {
      const c = await createClient(w, { allowedAuthModes: ["api_key"], scopes: ["a:read"] });
      await rotate(c, { graceSeconds: 60 }).expect(200);
      const list = await w.admin.get(`${w.base}/api-clients/${c.id}/credentials`).expect(200);
      const rows = list.body as { id: string; generation: number; graceUntil: string | null }[];
      expect(rows).toHaveLength(1);
      expect(rows[0]).toMatchObject({ id: c.kid, generation: 2 });
      expect(rows[0]?.graceUntil).not.toBeNull();
      expect(JSON.stringify(list.body)).not.toContain(String(c.apiKey));
    });

    it("dos rotaciones concurrentes sobre la misma lectura: una gana y la otra recibe Conflict", async () => {
      const c = await createClient(w, { allowedAuthModes: ["api_key"], scopes: ["a:read"] });
      const credential = await t.prisma.apiCredential.findFirst({ where: { kid: c.kid } });
      const client = await t.prisma.apiClient.findFirst({ where: { publicId: c.id } });
      if (credential === null || client === null) throw new Error("fixture");
      const svc = t.app.get(ApiCredentialService);
      const tenant = w.adminTenant.tenant.publicId;
      // Lectura obsoleta compartida: la fila real se muta con la primera rotación.
      const stale = { ...credential } as unknown as ApiCredential;
      const attempt = (): Promise<unknown> =>
        t.prisma.$transaction((tx) =>
          svc.rotateDerived(tx as never, { ...stale }, client as unknown as ApiClient, tenant, 60),
        );
      const results = await Promise.allSettled([attempt(), attempt()]);
      expect(results.map((r) => r.status).sort()).toEqual(["fulfilled", "rejected"]);
      const lost = results.find((r) => r.status === "rejected");
      expect(lost?.status === "rejected" ? lost.reason : undefined).toBeInstanceOf(
        ConflictException,
      );
    });

    it("una credencial con la master key ya no activa no se puede rotar (422) y una revocada, tampoco (409)", async () => {
      const c = await createClient(w, { allowedAuthModes: ["api_key"], scopes: ["a:read"] });
      await t.prisma.apiCredential.updateMany({
        where: { kid: c.kid },
        data: { masterKeyVersion: 99 },
      });
      await rotate(c, {}).expect(422);
      await t.prisma.apiCredential.updateMany({
        where: { kid: c.kid },
        data: { masterKeyVersion: 1, status: "revoked" },
      });
      await rotate(c, {}).expect(409);
    });
  });

  describe("GAK-1A: rotación de clave pública", () => {
    it("la clave anterior vale hasta la gracia y la nueva desde ya", async () => {
      const a = generateKeyPairSync("ed25519");
      const b = generateKeyPairSync("ed25519");
      const jwk = (k: typeof a) => createPublicKey(k.privateKey).export({ format: "jwk" });
      const c = await createClient(w, {
        allowedAuthModes: ["signed"],
        scopes: ["a:read"],
        publicJwk: jwk(a),
      });
      const oldKid = String(bodyOf({ body: bodyOf({ body: c.body.credentials }).publicKey }).kid);
      const res = bodyOf(
        await w.admin
          .post(`${w.base}/api-clients/${c.id}/credentials/${oldKid}/rotate`, {
            graceSeconds: 300,
            publicJwk: jwk(b),
          })
          .expect(200),
      );
      const newKid = String(bodyOf({ body: res.publicKey }).kid);
      const target = "/v1/client/whoami";
      const keyA = { alg: "ed25519" as const, privateKey: a.privateKey };
      const keyB = { alg: "ed25519" as const, privateKey: b.privateKey };
      await signedCall(t, { kid: oldKid, key: keyA, target }).expect(200);
      await signedCall(t, { kid: newKid, key: keyB, target }).expect(200);
      t.clock.advanceSeconds(301);
      await w.refresh();
      await signedCall(t, { kid: oldKid, key: keyA, target }).expect(401);
      await signedCall(t, { kid: newKid, key: keyB, target }).expect(200);
      // Sin gracia: la anterior se revoca ya.
      const c2 = generateKeyPairSync("ed25519");
      const res2 = bodyOf(
        await w.admin
          .post(`${w.base}/api-clients/${c.id}/credentials/${newKid}/rotate`, {
            publicJwk: jwk(c2),
          })
          .expect(200),
      );
      await signedCall(t, { kid: newKid, key: keyB, target }).expect(401);
      await signedCall(t, {
        kid: String(bodyOf({ body: res2.publicKey }).kid),
        key: { alg: "ed25519", privateKey: c2.privateKey },
        target,
      }).expect(200);
    });

    it("agregar y revocar credenciales; una API key nueva comparte el cliente", async () => {
      const c = await createClient(w, { allowedAuthModes: ["api_key"], scopes: ["a:read"] });
      const added = bodyOf(
        await w.admin
          .post(`${w.base}/api-clients/${c.id}/credentials`, { type: "api_key" })
          .expect(201),
      );
      const second = bodyOf({ body: added.apiKey });
      await whoami(t, keyHeader(String(second.key))).expect(200);
      await w.admin
        .post(`${w.base}/api-clients/${c.id}/credentials/${String(second.kid)}/revoke`, {})
        .expect(204);
      await whoami(t, keyHeader(String(second.key))).expect(401);
      await whoami(t, keyHeader(String(c.apiKey))).expect(200);
      await w.admin
        .post(`${w.base}/api-clients/${c.id}/credentials/no-existe/revoke`, {})
        .expect(404);
    });
  });

  describe("revocación: feed de polling, push SSE y estado", () => {
    let base: string;
    let validator: CreatedClient;

    beforeAll(async () => {
      await t.app.listen(0, "127.0.0.1");
      base = `http://127.0.0.1:${String((t.app.getHttpServer().address() as AddressInfo).port)}`;
    });
    beforeEach(async () => {
      validator = await createClient(w, {
        name: "validador",
        allowedAuthModes: ["basic"],
        scopes: ["credentials:read"],
      });
    });

    const auth = (c: CreatedClient): Record<string, string> => ({
      Authorization: basicAuth(c.clientId, String(c.secret)),
    });
    const revoke = (c: CreatedClient, reason = "filtrada") =>
      w.admin.post(`${w.base}/api-clients/${c.id}/credentials/${String(c.kid)}/revoke`, { reason });

    it("el push por SSE llega en menos de 2 s y no lleva secretos", async () => {
      const victim = await createClient(w, { allowedAuthModes: ["api_key"], scopes: ["a:read"] });
      const sse = new SseClient(`${base}/v1/credentials/revocations/stream`, auth(validator));
      try {
        await sse.connected;
        expect(sse.statusCode).toBe(200);
        const t0 = Date.now();
        await revoke(victim).expect(204);
        const event = await sse.waitFor((e) => e.event === "revocation", 2000);
        expect(event.receivedAt - t0).toBeLessThan(2000);
        expect(event.data).toMatchObject({
          type: "credential.revoked",
          clientId: victim.clientId,
          kid: victim.kid,
          reason: "filtrada",
        });
        expect(JSON.stringify(event.data)).not.toContain(String(victim.apiKey));
        expect(event.id).toBe(String((event.data as { seq: number }).seq));
        // El validador que cachea la key deja de aceptarla en cuanto llega el evento.
        await whoami(t, keyHeader(String(victim.apiKey))).expect(401);
      } finally {
        sse.close();
      }
    });

    it("rechaza el stream sin credenciales o sin el scope credentials:read", async () => {
      const noScope = await createClient(w, {
        allowedAuthModes: ["basic"],
        scopes: ["a:read"],
      });
      const anon = new SseClient(`${base}/v1/credentials/revocations/stream`, {});
      const weak = new SseClient(`${base}/v1/credentials/revocations/stream`, auth(noScope));
      try {
        await anon.connected;
        await weak.connected;
        expect(anon.statusCode).toBe(401);
        expect(weak.statusCode).toBe(403);
      } finally {
        anon.close();
        weak.close();
      }
    });

    it("reanuda con Last-Event-ID: recibe lo que pasó mientras estaba desconectado", async () => {
      const v1 = await createClient(w, { allowedAuthModes: ["api_key"], scopes: ["a:read"] });
      const v2 = await createClient(w, { allowedAuthModes: ["api_key"], scopes: ["a:read"] });
      const first = new SseClient(`${base}/v1/credentials/revocations/stream`, auth(validator));
      let lastId: string;
      try {
        await first.connected;
        await revoke(v1).expect(204);
        const ev = await first.waitFor((e) => e.event === "revocation");
        lastId = String(ev.id);
      } finally {
        first.close();
      }
      await revoke(v2, "perdida").expect(204); // sin nadie escuchando
      const second = new SseClient(`${base}/v1/credentials/revocations/stream`, {
        ...auth(validator),
        "Last-Event-ID": lastId,
      });
      try {
        const ev = await second.waitFor((e) => e.event === "revocation");
        expect(ev.data).toMatchObject({ clientId: v2.clientId, reason: "perdida" });
        expect(second.events.filter((e) => e.event === "revocation")).toHaveLength(1);
      } finally {
        second.close();
      }
    });

    it("feed de polling: orden ascendente, ?since y paginación", async () => {
      const a = await createClient(w, { allowedAuthModes: ["api_key"], scopes: ["a:read"] });
      const b = await createClient(w, { allowedAuthModes: ["api_key"], scopes: ["a:read"] });
      const start = bodyOf(
        await call(t, "get", "/v1/credentials/revocations?since=0&limit=500", {
          headers: auth(validator),
        }).expect(200),
      ).nextSince as number;
      await revoke(a).expect(204);
      await revoke(b, "otra").expect(204);
      const feed = bodyOf(
        await call(t, "get", `/v1/credentials/revocations?since=${String(start)}`, {
          headers: auth(validator),
        }).expect(200),
      );
      const events = feed.events as { seq: number; clientId: string; reason: string }[];
      expect(events.map((e) => e.clientId)).toEqual([a.clientId, b.clientId]);
      expect(events[0]?.seq).toBeLessThan(events[1]?.seq ?? 0);
      expect(feed.nextSince).toBe(events[1]?.seq);
      const rest = bodyOf(
        await call(t, "get", `/v1/credentials/revocations?since=${String(feed.nextSince)}`, {
          headers: auth(validator),
        }).expect(200),
      );
      expect(rest.events).toEqual([]);
      await call(t, "get", "/v1/credentials/revocations?since=-1", {
        headers: auth(validator),
      }).expect(400);
    });

    it("los eventos de un tenant no llegan a otro (feed y SSE)", async () => {
      const other = await seedApiWorld(t, "otro");
      const foreignValidator = await createClient(other, {
        allowedAuthModes: ["basic"],
        scopes: ["credentials:read"],
      });
      const victim = await createClient(w, { allowedAuthModes: ["api_key"], scopes: ["a:read"] });
      const sse = new SseClient(
        `${base}/v1/credentials/revocations/stream`,
        auth(foreignValidator),
      );
      try {
        await sse.connected;
        await revoke(victim).expect(204);
        const feed = bodyOf(
          await call(t, "get", "/v1/credentials/revocations?since=0", {
            headers: auth(foreignValidator),
          }).expect(200),
        );
        const mine = (feed.events as { clientId: string }[]).map((e) => e.clientId);
        expect(mine).not.toContain(victim.clientId);
        await new Promise((r) => setTimeout(r, 150));
        expect(sse.events.filter((e) => e.event === "revocation")).toEqual([]);
      } finally {
        sse.close();
      }
    });

    it("el stream se corta solo cuando el propio validador deja de ser válido", async () => {
      const sse = new SseClient(`${base}/v1/credentials/revocations/stream`, auth(validator));
      try {
        await sse.connected;
        await w.admin
          .post(`${w.base}/api-clients/${validator.id}/status`, {
            status: "suspended",
            reason: "baja",
          })
          .expect(200);
        const ev = await sse.waitFor((e) => e.event === "revocation");
        expect(ev.data).toMatchObject({ type: "client.suspended", clientId: validator.clientId });
        await sse.waitForEnd();
      } finally {
        sse.close();
      }
    });

    it("credentials/status: activo, rotado, revocado, suspendido, vencido y 404 para lo ajeno", async () => {
      const c = await createClient(w, { allowedAuthModes: ["api_key"], scopes: ["a:read"] });
      const status = async (qs: string, expected = 200) =>
        bodyOf(
          await call(t, "get", `/v1/credentials/status?${qs}`, { headers: auth(validator) }).expect(
            expected,
          ),
        );
      expect(await status(`kid=${String(c.kid)}`)).toMatchObject({
        kid: c.kid,
        clientId: c.clientId,
        status: "active",
        generation: 1,
        scopes: ["a:read"],
        masterKeyVersion: 1,
      });
      // el validador remoto necesita env, versión, tenant y scopes para recalcular y autorizar
      const full = await status(`kid=${String(c.kid)}`);
      expect(typeof full.env).toBe("string");
      expect(typeof full.tenant).toBe("string");
      await rotate(c, { graceSeconds: 120 }).expect(200);
      expect(await status(`kid=${String(c.kid)}`)).toMatchObject({ generation: 2 });
      expect((await status(`kid=${String(c.kid)}`)).graceUntil).not.toBeNull();
      expect(await status(`clientId=${c.clientId}`)).toMatchObject({ status: "active" });
      await w.admin
        .post(`${w.base}/api-clients/${c.id}/status`, { status: "suspended", reason: "x" })
        .expect(200);
      expect(await status(`clientId=${c.clientId}`)).toMatchObject({ status: "suspended" });
      await revoke(c).expect(204);
      expect(await status(`kid=${String(c.kid)}`)).toMatchObject({ status: "revoked" });
      await status("kid=no-existe-0123", 404);
      await status("clientId=ac_ajeno", 404);
      await status("", 400);
      await status(`kid=${String(c.kid)}&clientId=${c.clientId}`, 400);
      // Vencido (lo último: mueve el reloj).
      const expiring = await createClient(w, {
        allowedAuthModes: ["api_key"],
        scopes: ["a:read"],
        expiresAt: new Date(t.clock.nowDate().getTime() + 3_600_000).toISOString(),
      });
      expect(await status(`kid=${String(expiring.kid)}`)).toMatchObject({ status: "active" });
      // Un validador de otro tenant no ve lo mío.
      const other = await seedApiWorld(t, "tercero");
      const foreign = await createClient(other, {
        allowedAuthModes: ["basic"],
        scopes: ["credentials:read"],
      });
      await call(t, "get", `/v1/credentials/status?kid=${String(c.kid)}`, {
        headers: auth(foreign),
      }).expect(404);
      t.clock.advanceSeconds(7200);
      expect(await status(`kid=${String(expiring.kid)}`)).toMatchObject({ status: "expired" });
    });
  });
});
