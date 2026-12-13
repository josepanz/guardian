// Integración con PostgreSQL REAL de la administración restante (oleada 14f): clientes OAuth, emisores
// de confianza, webhooks, claves de firma, purga, política de doble control y reglas `map`. Prueba lo
// que el fake no puede: únicos parciales, triggers de auditoría de datos (actor y SIN secretos en el
// log), carreras de rotación contra las restricciones únicas, JSONB y la migración del permiso viejo.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import request from "supertest";
import { PrismaService } from "../../src/core/prisma/prisma.service";
import { PLATFORM_PERMISSIONS } from "../../src/modules/authz/permission-catalog";
import {
  api,
  assign,
  makeRole,
  makeUser,
  seedAdminTenant,
  tokenFor,
  type AdminTenant,
} from "../support/admin-fixtures";
import { createTestApp, REAL_DB, type TestApp } from "../support/app";
import { bodyOf, jwksKeysOf, type JsonObject } from "../support/http";
import {
  ISSUER,
  basic,
  decodeJwt,
  ecKeyPair,
  signedJwt,
  tokenRequest,
} from "../support/oauth-fixtures";

const dump = (v: unknown): string =>
  JSON.stringify(v, (_k, x: unknown) => (typeof x === "bigint" ? String(x) : x));
const JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer";

interface LogRow {
  table_name: string;
  operation: string;
  actor: string;
  old_data: Record<string, unknown> | null;
  new_data: Record<string, unknown> | null;
  record_public_id: string | null;
}

describe.skipIf(!REAL_DB)("administración restante (PostgreSQL real)", () => {
  let t: TestApp;
  let prisma: PrismaService;
  let a: AdminTenant;
  let admin: ReturnType<typeof api>;
  let operator: ReturnType<typeof api>;
  const tp = (): string => `/v1/admin/tenants/${a.tenant.publicId}`;
  const logOf = (table: string, id?: string): Promise<LogRow[]> =>
    id === undefined
      ? prisma.$queryRaw<
          LogRow[]
        >`SELECT * FROM data_audit_log WHERE table_name = ${table} ORDER BY seq`
      : prisma.$queryRaw<
          LogRow[]
        >`SELECT * FROM data_audit_log WHERE table_name = ${table} AND record_public_id = ${id} ORDER BY seq`;
  const allLog = async (): Promise<string> =>
    dump(await prisma.$queryRaw`SELECT old_data, new_data FROM data_audit_log`);

  beforeAll(async () => {
    t = await createTestApp({
      THROTTLE_LIMIT: "100000",
      FORM_THROTTLE_LIMIT: "10000",
      OUTBOUND_ALLOWED_HOSTS: "hooks.example.com",
      GUARDIAN_MAPPED_CLAIMS_ALLOWED: "dept",
    });
    prisma = t.app.get(PrismaService);
    a = await seedAdminTenant(t, "gaps");
    admin = api(t, await tokenFor(t, a.admin, a.tenant));
    const op = await makeUser(t, a.tenant.id, "operador@gaps.example.com");
    await assign(
      t,
      a.tenant.id,
      op.id,
      (await makeRole(t, a.tenant.id, "operador", PLATFORM_PERMISSIONS)).id,
    );
    operator = api(t, await tokenFor(t, op, a.tenant));
  });
  afterAll(async () => {
    await t.app.close();
  });

  it("la migración dejó los únicos parciales, la tabla de reglas con su trigger y las columnas nuevas", async () => {
    const idx = await prisma.$queryRaw<{ indexname: string; indexdef: string }[]>`
      SELECT indexname, indexdef FROM pg_indexes WHERE tablename IN ('trusted_issuer', 'webhook_endpoint')`;
    const live = idx.filter((i) => i.indexname.endsWith("_live_key"));
    expect(live.map((i) => i.indexname).sort()).toEqual([
      "trusted_issuer_tenant_id_issuer_live_key",
      "webhook_endpoint_tenant_id_endpoint_id_live_key",
    ]);
    expect(live.every((i) => /WHERE \(?deleted_at IS NULL\)?/.test(i.indexdef))).toBe(true);
    const trig = await prisma.$queryRaw<{ n: bigint }[]>`
      SELECT count(*)::bigint AS n FROM pg_trigger WHERE tgrelid = 'identity_source_map_rule'::regclass AND NOT tgisinternal`;
    expect(Number(trig[0]?.n)).toBeGreaterThan(0);
    const cols = await prisma.$queryRaw<{ column_name: string }[]>`
      SELECT column_name FROM information_schema.columns WHERE
        (table_name = 'user' AND column_name = 'mapped_claims')
        OR (table_name = 'webhook_endpoint' AND column_name IN ('secret_generation', 'deleted_at'))
        OR (table_name = 'trusted_issuer' AND column_name = 'deleted_at')`;
    expect(cols).toHaveLength(4);
  });

  it("la migración da de baja el comodín viejo `signing-keys:*` y el admin de tenant no controla las claves", async () => {
    const sql = readFileSync(
      join(__dirname, "../../prisma/migrations/20261223000000_admin_gaps/migration.sql"),
      "utf8",
    );
    const stmt = /UPDATE "permission"[^;]+;/.exec(sql)?.[0];
    expect(stmt).toBeDefined();
    const perm = await prisma.permission.create({ data: { key: "signing-keys:*" } });
    await prisma.rolePermission.create({ data: { roleId: a.adminRole.id, permissionId: perm.id } });
    // sin migrar, el comodín viejo le daría a CUALQUIER admin de tenant el control de las claves globales
    await admin.get("/v1/admin/signing-keys").expect(200);
    await prisma.$executeRawUnsafe(stmt ?? "");
    const after = await prisma.permission.findFirst({ where: { id: perm.id } });
    expect(after).toMatchObject({ status: "deleted" });
    expect(after?.deletedAt).not.toBeNull();
    await admin.get("/v1/admin/signing-keys").expect(403);
    await operator.get("/v1/admin/signing-keys").expect(200);
  });

  describe("clientes OAuth", () => {
    it("el secreto funciona en el token endpoint y NO está en data_audit_log ni en la auditoría de eventos; el actor es quien lo creó", async () => {
      const created = bodyOf(
        await admin
          .post(`${tp()}/clients`, {
            name: "Servicio",
            type: "confidential",
            grantTypes: ["client_credentials"],
            scopes: ["reports:read"],
            audiences: ["https://api.example.com"],
          })
          .expect(201),
      );
      const secret = String(created.secret);
      await tokenRequest(t, { grant_type: "client_credentials", scope: "reports:read" })
        .set("Authorization", basic(String(created.clientId), secret))
        .expect(200);
      const rotated = bodyOf(
        await admin.post(`${tp()}/clients/${String(created.id)}/secret`, {}).expect(200),
      );
      expect(await allLog()).not.toContain(secret);
      expect(await allLog()).not.toContain(String(rotated.secret));
      const events = dump(await prisma.auditEvent.findMany());
      expect(events).not.toContain(secret);
      expect(events).not.toContain(String(rotated.secret));
      const rows = await logOf("client", String(created.id));
      expect(rows[0]).toMatchObject({ operation: "I", actor: `user:${a.admin.publicId}` });
      expect(dump(rows)).not.toMatch(/gcs1_/);
      // solo queda el hash con clave en la base
      const stored = await prisma.clientSecret.findMany({
        where: { client: { publicId: String(created.id) } },
      });
      expect(stored).toHaveLength(2);
      expect(dump(stored)).not.toContain(secret);
    });

    it("rotaciones concurrentes: la restricción única (client_id, generation) deja pasar una por generación (409 al resto)", async () => {
      const c = bodyOf(
        await admin
          .post(`${tp()}/clients`, {
            name: "Carrera",
            type: "confidential",
            grantTypes: ["client_credentials"],
          })
          .expect(201),
      );
      const results = await Promise.all(
        Array.from({ length: 4 }, () =>
          admin.post(`${tp()}/clients/${String(c.id)}/secret`, { graceSeconds: 60 }),
        ),
      );
      for (const r of results) expect([200, 409]).toContain(r.status);
      const gens = (
        await prisma.clientSecret.findMany({
          where: { client: { publicId: String(c.id) } },
          orderBy: { generation: "asc" },
        })
      ).map((s) => s.generation);
      expect(new Set(gens).size).toBe(gens.length); // nunca dos filas de la misma generación
      expect(gens).toEqual(Array.from({ length: gens.length }, (_, i) => i + 1));
      expect(results.filter((r) => r.status === 200).length).toBe(gens.length - 1);
    });

    it("borrado lógico + restore dejan el rastro en data_audit_log (U) y el restore vuelve suspendido", async () => {
      const c = bodyOf(
        await admin
          .post(`${tp()}/clients`, {
            name: "Vida",
            type: "confidential",
            grantTypes: ["client_credentials"],
          })
          .expect(201),
      );
      await admin
        .delete(`${tp()}/clients/${String(c.id)}`)
        .set("X-Change-Reason", "baja de prueba")
        .expect(204);
      await admin.post(`${tp()}/clients/${String(c.id)}/restore`).expect(200);
      const rows = await logOf("client", String(c.id));
      expect(rows.map((r) => r.operation)).toEqual(["I", "U", "U"]);
      expect(rows[1]?.new_data).toMatchObject({ status: "revoked" });
      expect(rows[2]?.new_data).toMatchObject({ status: "suspended", deleted_at: null });
    });
  });

  describe("emisores de confianza y mapeo de atributos", () => {
    const EXT = "https://idp.example.com";
    const key = ecKeyPair();
    let clientId: string;
    let secret: string;
    let sourceId: string;
    let roleId: string;

    it("únicos parciales: re-registrar tras borrar funciona y restaurar sobre un vivo da 409", async () => {
      const client = bodyOf(
        await admin
          .post(`${tp()}/clients`, {
            name: "Puente",
            type: "confidential",
            grantTypes: [JWT_BEARER],
            scopes: ["reports:read"],
            audiences: ["https://api.example.com"],
          })
          .expect(201),
      );
      clientId = String(client.clientId);
      secret = String(client.secret);
      sourceId = String(
        bodyOf(
          await admin
            .post(`${tp()}/identity-sources`, { kind: "trusted_issuer", name: "externo" })
            .expect(201),
        ).id,
      );
      await admin
        .post(`${tp()}/identity-sources/${sourceId}/rules`, {
          effect: "allow",
          field: "domain",
          operator: "equals",
          pattern: "example.com",
        })
        .expect(201);
      roleId = String(bodyOf(await admin.post(`${tp()}/roles`, { name: "lector" }).expect(201)).id);
      const body = {
        issuer: EXT,
        jwks: { keys: [{ ...key.jwk, kid: "k1", alg: "ES256" }] },
        allowedAlgs: ["ES256"],
        allowedAudiences: [ISSUER],
        allowedClientIds: [clientId],
        identitySourceId: sourceId,
      };
      const first = bodyOf(await admin.post(`${tp()}/trusted-issuers`, body).expect(201));
      await admin.post(`${tp()}/trusted-issuers`, body).expect(409); // el único vivo
      await admin.delete(`${tp()}/trusted-issuers/${String(first.id)}`).expect(204);
      const second = bodyOf(await admin.post(`${tp()}/trusted-issuers`, body).expect(201));
      await admin.post(`${tp()}/trusted-issuers/${String(first.id)}/restore`).expect(409);
      await admin.delete(`${tp()}/trusted-issuers/${String(second.id)}`).expect(204);
      await admin.post(`${tp()}/trusted-issuers/${String(first.id)}/restore`).expect(200);
      await admin
        .patch(`${tp()}/trusted-issuers/${String(first.id)}/status`, { status: "active" })
        .expect(200);
      const log = await logOf("trusted_issuer", String(first.id));
      expect(log.map((r) => r.operation)).toEqual(["I", "U", "U", "U"]);
      expect(log[0]?.actor).toBe(`user:${a.admin.publicId}`);
    });

    it("JIT con jwt-bearer: rol y claim mapeados (user_role/jsonb reales), resincronizados y auditados", async () => {
      await admin
        .post(`${tp()}/identity-sources/${sourceId}/map-rules`, {
          attribute: "groups",
          operator: "equals",
          pattern: "lectores",
          action: "assign_role",
          target: roleId,
        })
        .expect(201);
      await admin
        .post(`${tp()}/identity-sources/${sourceId}/map-rules`, {
          attribute: "groups",
          operator: "suffix",
          pattern: "-ops",
          action: "add_claim",
          target: "dept",
          claimValue: "operaciones",
        })
        .expect(201);
      const now = (): number => t.clock.nowSeconds();
      const exchange = async (groups: string[]) => {
        const assertion = await signedJwt(key, "k1", {
          iss: EXT,
          sub: "ext-int",
          aud: ISSUER,
          iat: now(),
          exp: now() + 120,
          jti: `j-${String(Math.random())}`,
          email: "ana@example.com",
          email_verified: true,
          groups,
        });
        return tokenRequest(t, { grant_type: JWT_BEARER, assertion })
          .set("Authorization", basic(clientId, secret))
          .expect(200);
      };
      const first = await exchange(["lectores", "db-ops"]);
      expect(decodeJwt(String(bodyOf(first).access_token)).payload.dept).toBe("operaciones");
      const user = await prisma.user.findFirstOrThrow({
        where: { tenantId: a.tenant.id, externalId: "ext-int" },
      });
      expect(user.mappedClaims).toEqual({ dept: "operaciones" });
      const roles = await prisma.userRole.findMany({ where: { userId: user.id } });
      expect(roles).toHaveLength(1);
      expect(roles[0]?.assignedBy).toBe(`map:${sourceId}`);
      const second = await exchange(["otros"]);
      expect(decodeJwt(String(bodyOf(second).access_token)).payload).not.toHaveProperty("dept");
      expect(await prisma.userRole.count({ where: { userId: user.id } })).toBe(0);
      expect((await prisma.user.findFirstOrThrow({ where: { id: user.id } })).mappedClaims).toEqual(
        {},
      );
      // el trigger de auditoría de datos cubre las reglas nuevas, con actor y sin atributos del usuario
      const ruleLog = await logOf("identity_source_map_rule");
      expect(ruleLog.length).toBeGreaterThanOrEqual(2);
      expect(ruleLog[0]?.actor).toBe(`user:${a.admin.publicId}`);
      const sync = (
        await prisma.auditEvent.findMany({ where: { action: "identity.mapping.sync" } })
      ).map((e) => e.code);
      expect(sync.length).toBeGreaterThanOrEqual(2);
      expect(new Set(sync)).toEqual(new Set(["IDENTITY_MAPPING_SYNCED"]));
    });
  });

  describe("webhooks", () => {
    it("la clave de firma viaja una vez, rotar sube la generación y nada de eso llega a data_audit_log", async () => {
      const created = bodyOf(
        await admin
          .post(`${tp()}/webhooks`, {
            name: "Eventos",
            url: "https://hooks.example.com/in",
            events: ["user.created"],
          })
          .expect(201),
      );
      const first = (created.signingKey as JsonObject).key;
      const rotated = bodyOf(
        await admin.post(`${tp()}/webhooks/${String(created.id)}/rotate-secret`).expect(200),
      );
      const second = (rotated.signingKey as JsonObject).key;
      expect(second).not.toBe(first);
      const log = await allLog();
      expect(log).not.toContain(String(first));
      expect(log).not.toContain(String(second));
      const row = await prisma.webhookEndpoint.findFirstOrThrow({
        where: { publicId: String(created.id) },
      });
      expect(row.secretGeneration).toBe(2);
      // dos rotaciones concurrentes: gana una, la otra 409 (updateMany con la generación leída)
      const race = await Promise.all([
        admin.post(`${tp()}/webhooks/${String(created.id)}/rotate-secret`),
        admin.post(`${tp()}/webhooks/${String(created.id)}/rotate-secret`),
      ]);
      expect(race.map((r) => r.status).sort()).toContain(200);
      const final = await prisma.webhookEndpoint.findFirstOrThrow({
        where: { publicId: String(created.id) },
      });
      expect(final.secretGeneration).toBe(2 + race.filter((r) => r.status === 200).length);
      // borrar y volver a crear el mismo nombre/URL es válido; el restore rota otra vez
      await admin.delete(`${tp()}/webhooks/${String(created.id)}`).expect(204);
      const back = bodyOf(
        await admin.post(`${tp()}/webhooks/${String(created.id)}/restore`).expect(200),
      );
      expect(back.status).toBe("disabled");
      expect(Number((back.signingKey as JsonObject).generation)).toBe(final.secretGeneration + 1);
    });
  });

  describe("plataforma", () => {
    it("claves de firma: rotar crea UNA pendiente (índice único parcial), se publica en la JWKS y se cancela", async () => {
      const jwks = async (): Promise<string[]> =>
        jwksKeysOf(
          await request(t.app.getHttpServer()).get("/.well-known/jwks.json").expect(200),
        ).map((k) => String(k.kid));
      const before = await jwks();
      const pending = bodyOf(await operator.post("/v1/admin/signing-keys/rotate").expect(202));
      expect(await jwks()).toContain(String(pending.kid));
      const race = await Promise.all([
        operator.post("/v1/admin/signing-keys/rotate"),
        operator.post("/v1/admin/signing-keys/rotate"),
      ]);
      expect(race.map((r) => r.status)).toEqual([409, 409]);
      expect(await prisma.signingKey.count({ where: { state: "pending" } })).toBe(1);
      await operator.post(`/v1/admin/signing-keys/${String(pending.kid)}/retire`).expect(204);
      expect(await jwks()).toEqual(before);
      const listed = dump(
        (await operator.get("/v1/admin/signing-keys").expect(200)).body as unknown,
      );
      expect(listed).not.toMatch(/gkb1/);
    });

    it("purga bajo demanda: borra lo vencido en la base real, devuelve conteos y deja el evento", async () => {
      await prisma.jtiRecord.create({
        data: { scope: "int", jti: "viejo", expiresAt: new Date(Date.now() - 60_000) },
      });
      const res = bodyOf(await operator.post("/v1/admin/maintenance/purge").expect(200));
      expect(res.purged).toBe(true);
      expect(Number((res.counts as JsonObject).jtiRecord)).toBeGreaterThanOrEqual(1);
      expect(await prisma.jtiRecord.count({ where: { jti: "viejo" } })).toBe(0);
      const ev = await prisma.auditEvent.findMany({ where: { action: "admin.maintenance.purge" } });
      expect(ev[0]).toMatchObject({ code: "PURGE_REQUESTED" });
    });

    it("la política de doble control queda en tenant.settings (JSONB), con versión de auditoría y sin pisar otras secciones", async () => {
      await admin.put(`${tp()}/branding`, { radius: 6 }).expect(200);
      await admin
        .put(`${tp()}/maker-checker/policy`, {
          enabled: true,
          actions: ["role.assign", "permission.grant"],
        })
        .expect(200);
      const tenant = await prisma.tenant.findFirstOrThrow({ where: { id: a.tenant.id } });
      expect(tenant.settings).toMatchObject({
        branding: { radius: 6 },
        makerChecker: { enabled: true, actions: ["role.assign", "permission.grant"] },
      });
      expect(tenant.audVersion).toBeGreaterThan(1);
      expect(bodyOf(await admin.get(`${tp()}/maker-checker/policy`).expect(200))).toMatchObject({
        enabled: true,
        source: "tenant",
        actions: ["role.assign", "permission.grant"],
      });
      await admin.put(`${tp()}/maker-checker/policy`, {}).expect(200);
    });

    it("GET del branding de plataforma con permiso de plataforma", async () => {
      await operator.put("/v1/admin/platform/branding", { radius: 3 }).expect(200);
      expect(bodyOf(await operator.get("/v1/admin/platform/branding").expect(200))).toMatchObject({
        radius: 3,
      });
      await admin.get("/v1/admin/platform/branding").expect(403);
    });
  });
});
