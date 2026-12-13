// Ciclo de vida de API Clients por la API de administración (e2e, sin base): consumers, sources y
// perfiles, alta con secreto mostrado una sola vez, edición, borrado lógico, listado paginado,
// anti-BOLA, auditoría y regeneración del secreto con y sin período de gracia.
import { ConflictException } from "@nestjs/common";
import type { ApiClient } from "@prisma/client";
import { ClientSecretService } from "../../src/modules/api-clients/client-secret.service";
import { seedAdminTenant, tokenFor, api } from "../support/admin-fixtures";
import {
  basicAuth,
  call,
  createClient,
  m2mToken,
  seedApiWorld,
  whoami,
  type ApiWorld,
} from "../support/api-client-fixtures";
import { createTestApp, type TestApp } from "../support/app";
import { bodyOf } from "../support/http";

describe("ciclo de vida de API Clients (e2e, sin base)", () => {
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

  describe("consumers y sources", () => {
    it("CRUD de consumers con borrado lógico y 409 si tiene clientes vivos", async () => {
      const created = bodyOf(
        await w.admin
          .post(`${w.base}/consumers`, { name: "billing", description: "facturación" })
          .expect(201),
      );
      await w.admin.post(`${w.base}/consumers`, { name: "billing" }).expect(409);
      const url = `${w.base}/consumers/${String(created.id)}`;
      expect(bodyOf(await w.admin.get(url).expect(200)).name).toBe("billing");
      await w.admin.patch(url, { description: "otra" }).expect(200);
      const client = await createClient(w, {
        consumerId: String(created.id),
        allowedAuthModes: ["basic"],
        scopes: ["a:read"],
      });
      await w.admin.delete(url).expect(409);
      await w.admin.delete(`${w.base}/api-clients/${client.id}`).expect(204);
      await w.admin.delete(url).expect(204);
      await w.admin.get(url).expect(404);
    });

    it("CRUD de sources: la audiencia es única por tenant y borrar lo deja revocado y fuera del listado", async () => {
      const s = bodyOf(
        await w.admin
          .post(`${w.base}/sources`, { name: "ledger", audience: "https://ledger.example.com" })
          .expect(201),
      );
      await w.admin
        .post(`${w.base}/sources`, { name: "otro", audience: "https://ledger.example.com" })
        .expect(409);
      const url = `${w.base}/sources/${String(s.id)}`;
      await w.admin.patch(url, { status: "suspended" }).expect(200);
      await w.admin.delete(url).expect(204);
      // Borrado lógico uniforme (14b): el source borrado ya no se ve ni se edita (404), sale del
      // listado por defecto y `includeDeleted` lo muestra `revoked` con su `deletedAt`.
      await w.admin.get(url).expect(404);
      await w.admin.patch(url, { status: "active" }).expect(404);
      const list = bodyOf(await w.admin.get(`${w.base}/sources`).expect(200));
      expect((list.items as { id: string }[]).map((x) => x.id)).not.toContain(s.id);
      const all = bodyOf(await w.admin.get(`${w.base}/sources?includeDeleted=true`).expect(200));
      expect(
        (all.items as { id: string; status: string }[]).find((x) => x.id === s.id),
      ).toMatchObject({
        status: "revoked",
      });
    });

    it("lo de otro tenant y lo inexistente responden igual: 404 (anti-BOLA)", async () => {
      const other = await seedAdminTenant(t, "otro");
      const otherApi = api(t, await tokenFor(t, other.admin, other.tenant));
      const mine = await createClient(w, { allowedAuthModes: ["basic"], scopes: ["a:read"] });
      const base = `/v1/admin/tenants/${other.tenant.publicId}`;
      for (const path of [
        `${base}/api-clients/${mine.id}`,
        `${base}/api-clients/${mine.id}/credentials`,
        `${base}/consumers/${w.consumerId}`,
        `${base}/client-profiles/${String(w.profiles.bff)}`,
        `${base}/api-clients/no-existe`,
      ]) {
        await otherApi.get(path).expect(404);
      }
      await otherApi
        .post(`${base}/api-clients/${mine.id}/status`, {
          status: "suspended",
          reason: "x",
        })
        .expect(404);
      await otherApi.post(`${base}/api-clients/${mine.id}/secret/regenerate`, {}).expect(404);
      // Y un administrador de otro tenant no puede apuntar a mi tenant.
      await otherApi.get(`${w.base}/api-clients/${mine.id}`).expect(404);
    });
  });

  describe("API Clients", () => {
    it("lista paginada por cursor, con filtro por estado", async () => {
      const ids: string[] = [];
      for (let i = 0; i < 5; i++) {
        ids.push(
          (
            await createClient(w, {
              name: `pag-${String(i)}`,
              allowedAuthModes: ["basic"],
              scopes: ["a:read"],
            })
          ).id,
        );
      }
      await w.admin
        .post(`${w.base}/api-clients/${String(ids[0])}/status`, {
          status: "suspended",
          reason: "x",
        })
        .expect(200);
      const seen: string[] = [];
      let cursor: string | null = null;
      for (let guard = 0; guard < 20; guard++) {
        const qs: string = cursor === null ? "limit=2" : `limit=2&cursor=${cursor}`;
        const page = bodyOf(await w.admin.get(`${w.base}/api-clients?${qs}`).expect(200));
        const items = page.items as { id: string }[];
        expect(items.length).toBeLessThanOrEqual(2);
        seen.push(...items.map((i) => i.id));
        cursor = typeof page.nextCursor === "string" ? page.nextCursor : null;
        if (cursor === null) break;
      }
      for (const id of ids) expect(seen).toContain(id);
      expect(new Set(seen).size).toBe(seen.length);
      const suspended = bodyOf(
        await w.admin.get(`${w.base}/api-clients?status=suspended`).expect(200),
      );
      expect((suspended.items as { id: string }[]).map((i) => i.id)).toContain(ids[0]);
    });

    it("valida la entrada: campos no declarados, scopes y CIDR inválidos", async () => {
      const base = { name: "x", consumerId: w.consumerId, allowedAuthModes: ["basic"] };
      await w.admin
        .post(`${w.base}/api-clients`, { ...base, scopes: ["a:read"], admin: true })
        .expect(400);
      await w.admin.post(`${w.base}/api-clients`, { ...base, scopes: ["Mal Scope"] }).expect(400);
      await w.admin
        .post(`${w.base}/api-clients`, { ...base, scopes: ["a:read"], allowedIps: ["no-es-cidr"] })
        .expect(422);
      await w.admin
        .post(`${w.base}/api-clients`, { ...base, scopes: ["a:read"], allowedIps: ["10.0.0.0/33"] })
        .expect(422);
      const many = Array.from({ length: 51 }, (_, i) => `a:s${String(i)}`);
      await w.admin.post(`${w.base}/api-clients`, { ...base, scopes: many }).expect(400);
      await w.admin
        .post(`${w.base}/api-clients`, { ...base, allowedAuthModes: [], scopes: ["a:read"] })
        .expect(422);
      await w.admin
        .post(`${w.base}/api-clients`, { ...base, scopes: ["a:read"], consumerId: "no-existe" })
        .expect(404);
    });

    it("edita ajustes; el borrado es lógico y deja al cliente sin acceso", async () => {
      const c = await createClient(w, { allowedAuthModes: ["basic"], scopes: ["a:read"] });
      const who = { headers: { Authorization: basicAuth(c.clientId, String(c.secret)) } };
      await whoami(t, who).expect(200);
      const upd = bodyOf(
        await w.admin
          .patch(`${w.base}/api-clients/${c.id}`, {
            name: "renombrado",
            scopes: ["a:read", "b:*"],
            allowedIps: ["198.51.100.0/24"],
            rateLimitPerMinute: 30,
            burst: 2,
          })
          .expect(200),
      );
      expect(bodyOf({ body: upd.client })).toMatchObject({
        name: "renombrado",
        scopes: ["a:read", "b:*"],
        allowedIps: ["198.51.100.0/24"],
        rateLimitPerMinute: 30,
        burst: 2,
      });
      await w.admin.delete(`${w.base}/api-clients/${c.id}`).expect(204);
      await whoami(t, who).expect(401);
      await w.admin.get(`${w.base}/api-clients/${c.id}`).expect(404);
    });

    it("toda operación queda en la auditoría, sin secretos", async () => {
      const c = await createClient(w, { allowedAuthModes: ["basic"], scopes: ["a:read"] });
      await w.admin.post(`${w.base}/api-clients/${c.id}/status`, {
        status: "suspended",
        reason: "auditar",
      });
      await w.admin.post(`${w.base}/api-clients/${c.id}/secret/regenerate`, {});
      await w.admin.delete(`${w.base}/api-clients/${c.id}`);
      const rows = await t.prisma.auditEvent.findMany({ where: {} });
      const actions = rows.map((r) => String(r.action));
      for (const a of [
        "admin.api-clients.create",
        "admin.api-clients.status.suspended",
        "admin.api-clients.secret.regenerate",
        "admin.api-clients.delete",
      ]) {
        expect(actions).toContain(a);
      }
      expect(JSON.stringify(rows)).not.toContain(String(c.secret));
    });
  });

  describe("regeneración del secreto", () => {
    const basicClient = () =>
      createClient(w, {
        allowedAuthModes: ["basic", "client_credentials"],
        scopes: ["a:read"],
        tokenAuthMethod: "client_secret_basic",
      });
    const regen = (id: string, body: Record<string, unknown> = {}) =>
      w.admin.post(`${w.base}/api-clients/${id}/secret/regenerate`, body);
    const authOf = (c: { clientId: string }, secret: string) => ({
      headers: { Authorization: basicAuth(c.clientId, secret) },
    });

    it("sin gracia: el secreto anterior queda revocado al instante (basic y token endpoint)", async () => {
      const c = await basicClient();
      const old = String(c.secret);
      await whoami(t, authOf(c, old)).expect(200); // queda en caché
      const res = bodyOf(await regen(c.id).expect(200));
      expect(res.secret).toMatch(/^gcs1_/);
      expect(res.secret).not.toBe(old);
      expect(res.graceUntil).toBeNull();
      expect(res.generation).toBe(2);
      await whoami(t, authOf(c, old)).expect(401);
      await whoami(t, authOf(c, String(res.secret))).expect(200);
      await expect(m2mToken(t, c.clientId, old)).rejects.toThrow();
      await expect(m2mToken(t, c.clientId, String(res.secret))).resolves.toBeDefined();
    });

    it("con gracia: los dos secretos valen hasta graceUntil y el anterior se rechaza después", async () => {
      const c = await basicClient();
      const old = String(c.secret);
      const res = bodyOf(await regen(c.id, { graceSeconds: 600 }).expect(200));
      const fresh = String(res.secret);
      expect(new Date(String(res.graceUntil)).getTime()).toBe(
        t.clock.nowDate().getTime() + 600_000,
      );
      await whoami(t, authOf(c, old)).expect(200);
      await whoami(t, authOf(c, fresh)).expect(200);
      await expect(m2mToken(t, c.clientId, old)).resolves.toBeDefined();
      t.clock.advanceSeconds(599);
      await whoami(t, authOf(c, old)).expect(200);
      t.clock.advanceSeconds(2); // 601 s: vencida la gracia (también la caché del header viejo)
      await w.refresh();
      await whoami(t, authOf(c, old)).expect(401);
      await whoami(t, authOf(c, fresh)).expect(200);
      await expect(m2mToken(t, c.clientId, old)).rejects.toThrow();
    });

    it("solo la generación inmediata anterior tiene gracia: g-2 no se acepta nunca", async () => {
      const c = await basicClient();
      const g1 = String(c.secret);
      const g2 = String(bodyOf(await regen(c.id, { graceSeconds: 3600 }).expect(200)).secret);
      const g3 = String(bodyOf(await regen(c.id, { graceSeconds: 3600 }).expect(200)).secret);
      await whoami(t, authOf(c, g1)).expect(401);
      await whoami(t, authOf(c, g2)).expect(200);
      await whoami(t, authOf(c, g3)).expect(200);
    });

    it("la gracia máxima es de 30 días y el valor negativo o excesivo se rechaza", async () => {
      const c = await basicClient();
      await regen(c.id, { graceSeconds: 2_592_001 }).expect(400);
      await regen(c.id, { graceSeconds: -1 }).expect(400);
      await regen(c.id, { graceSeconds: 2_592_000 }).expect(200);
    });

    it("dos regeneraciones concurrentes sobre la misma lectura: una gana y la otra recibe Conflict", async () => {
      const c = await basicClient();
      const row = await t.prisma.apiClient.findFirst({ where: { publicId: c.id } });
      if (row === null) throw new Error("cliente inexistente");
      const secrets = t.app.get(ClientSecretService);
      const stale = { ...row } as unknown as ApiClient;
      const results = await Promise.allSettled([
        t.prisma.$transaction((tx) => secrets.issue(tx as never, stale, 0)),
        t.prisma.$transaction((tx) => secrets.issue(tx as never, { ...stale }, 0)),
      ]);
      expect(results.map((r) => r.status).sort()).toEqual(["fulfilled", "rejected"]);
      const lost = results.find((r) => r.status === "rejected");
      expect(lost?.status === "rejected" ? lost.reason : undefined).toBeInstanceOf(
        ConflictException,
      );
    });

    it("un cliente sin basic ni client_credentials no tiene secreto que regenerar (409)", async () => {
      const c = await createClient(w, { allowedAuthModes: ["api_key"], scopes: ["a:read"] });
      await regen(c.id).expect(409);
    });

    it("el secreto nunca vuelve a mostrarse ni sale en los logs de la respuesta de lectura", async () => {
      const c = await basicClient();
      const list = JSON.stringify(
        (await w.admin.get(`${w.base}/api-clients/${c.id}/credentials`).expect(200)).body,
      );
      expect(list).not.toContain(String(c.secret));
      expect(list).toContain("secret-g1");
      await call(t, "get", "/v1/client/whoami", {}).expect(401);
    });
  });
});
