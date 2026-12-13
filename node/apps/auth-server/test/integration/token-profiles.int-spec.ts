// Perfiles de firma de tokens y permisos de la 14f contra PostgreSQL REAL: los únicos parciales por
// FAMILIA de clave (una activa clásica y una activa PQ a la vez, nunca dos de la misma), la clave PQ
// creada al configurar el perfil por API, el token `hybrid`/`pq` de punta a punta con la base y la
// migración que reparte los permisos nuevos a los `admin` existentes sin re-seed.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import request from "supertest";
import { verifyTokenProfile, type ProfileJwk } from "@josepanz/guardian-core";
import { PrismaService } from "../../src/core/prisma/prisma.service";
import { api, seedAdminTenant, tokenFor, type AdminTenant } from "../support/admin-fixtures";
import { createTestApp, REAL_DB, type TestApp } from "../support/app";
import { bodyOf, jwksKeysOf } from "../support/http";
import {
  AUDIENCE,
  ISSUER,
  decodeJwt,
  obtainCode,
  redeem,
  seedClient,
  seedWorld,
} from "../support/oauth-fixtures";

describe.skipIf(!REAL_DB)("perfiles de firma y permisos 14f (PostgreSQL real)", () => {
  let t: TestApp;
  let prisma: PrismaService;
  let a: AdminTenant;
  let admin: ReturnType<typeof api>;

  /** Token nuevo del administrador con el tenant leído de la base (el perfil puede haber cambiado). */
  const fresh = async (): Promise<string> =>
    tokenFor(
      t,
      a.admin,
      (await prisma.tenant.findFirst({
        where: { id: a.tenant.id },
      })) as unknown as typeof a.tenant,
    );

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "100000", FORM_THROTTLE_LIMIT: "10000" });
    prisma = t.app.get(PrismaService);
    a = await seedAdminTenant(t, "profiles");
    admin = api(t, await tokenFor(t, a.admin, a.tenant));
  });
  afterAll(async () => {
    await t.app.close();
  });

  it("las migraciones dejaron el enum ML-DSA-65, las columnas de perfil y los únicos por familia", async () => {
    const enums = await prisma.$queryRaw<{ enumlabel: string }[]>`
      SELECT e.enumlabel FROM pg_enum e JOIN pg_type ty ON ty.oid = e.enumtypid WHERE ty.typname = 'signing_alg'`;
    expect(enums.map((e) => e.enumlabel)).toContain("ML-DSA-65");
    const cols = await prisma.$queryRaw<{ table_name: string; column_name: string }[]>`
      SELECT table_name, column_name FROM information_schema.columns
      WHERE column_name = 'token_profile' AND table_name IN ('tenant', 'client') ORDER BY table_name`;
    expect(cols.map((c) => c.table_name)).toEqual(["client", "tenant"]);
    const idx = await prisma.$queryRaw<{ indexname: string; indexdef: string }[]>`
      SELECT indexname, indexdef FROM pg_indexes WHERE tablename = 'signing_key' AND indexname LIKE 'signing_key_single_%'`;
    expect(idx.map((i) => i.indexname).sort()).toEqual([
      "signing_key_single_active",
      "signing_key_single_pending",
    ]);
    expect(idx.every((i) => i.indexdef.includes("ML-DSA-65"))).toBe(true);
  });

  it("PATCH del perfil del tenant crea UNA clave ML-DSA-65 activa (idempotente) y la JWKS la publica como AKP", async () => {
    const base = `/v1/admin/tenants/${a.tenant.publicId}`;
    expect(await prisma.signingKey.count({ where: { alg: "ML_DSA_65" } })).toBe(0);
    const body = bodyOf(await admin.patch(base, { tokenProfile: "hybrid" }).expect(200));
    expect(body.tokenProfile).toBe("hybrid");
    // cambiar el perfil invalida los access tokens vigentes del tenant (la política manda): hay
    // que volver a emitir, y el nuevo es hybrid (≈ 6 KB) y la API lo acepta igual
    await admin.get(base).expect(401);
    admin = api(t, await fresh());
    expect(bodyOf(await admin.get(base).expect(200)).tokenProfile).toBe("hybrid");
    await admin.patch(base, { tokenProfile: "pq" }).expect(200);
    admin = api(t, await fresh());
    const rows = await prisma.signingKey.findMany({ where: { alg: "ML_DSA_65" } });
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ state: "active" });
    expect(rows[0]?.privateKeyBlock.startsWith("gkb1.")).toBe(true);
    const keys = jwksKeysOf(await request(t.app.getHttpServer()).get("/.well-known/jwks.json"));
    expect(keys.filter((k) => k.kty === "AKP")).toHaveLength(1);
    expect(JSON.stringify(keys)).not.toContain("priv");
    await admin.patch(base, { tokenProfile: "classic" }).expect(200);
    admin = api(t, await fresh());
    await admin.get(base).expect(200);
  });

  it("el índice único es por familia: una activa clásica y una PQ conviven; una segunda de la misma, no", async () => {
    const actives = await prisma.signingKey.findMany({ where: { state: "active" } });
    expect(actives.map((r) => r.alg).sort()).toEqual(["ES256", "ML_DSA_65"]);
    const pq = actives.find((r) => r.alg === "ML_DSA_65");
    if (pq === undefined) throw new Error("falta la clave PQ");
    await expect(
      prisma.signingKey.create({
        data: {
          kid: "duplicada",
          alg: "ML_DSA_65",
          state: "active",
          publicJwk: {},
          privateKeyBlock: pq.privateKeyBlock,
          masterKeyVersion: pq.masterKeyVersion,
        },
      }),
    ).rejects.toMatchObject({ code: "P2002" });
  });

  it("un cliente hybrid y uno pq: token de punta a punta con la base, verificado con la JWKS publicada", async () => {
    const world = await seedWorld(t);
    const hybrid = await seedClient(t, world, { tokenProfile: "hybrid" });
    const pq = await seedClient(t, world, { tokenProfile: "pq" });
    const keys = jwksKeysOf(
      await request(t.app.getHttpServer()).get("/.well-known/jwks.json"),
    ) as unknown as ProfileJwk[];
    for (const [client, profile, alg] of [
      [hybrid, "hybrid", "ES256"],
      [pq, "pq", "ML-DSA-65"],
    ] as const) {
      const flow = await obtainCode(t, { client, scope: "openid reports:read" });
      const tokens = bodyOf(await redeem(t, client, flow).expect(200));
      const at = String(tokens.access_token);
      expect(decodeJwt(at).header.alg).toBe(alg);
      expect(
        verifyTokenProfile({
          token: at,
          profile,
          jwks: keys,
          issuer: ISSUER,
          audience: AUDIENCE,
          now: t.clock.nowSeconds(),
        }).claims.client_id,
      ).toBe(client.clientId);
    }
  });

  it("la migración de permisos: admin de sistema recibe los de tenant; los de plataforma solo quien ya opera la plataforma; es idempotente", async () => {
    const sql = readFileSync(
      join(
        __dirname,
        "../../prisma/migrations/20261224000200_admin_permissions_grants/migration.sql",
      ),
      "utf8",
    );
    const statements = sql
      .split("\n")
      .filter((l) => !l.trimStart().startsWith("--"))
      .join("\n")
      .split(/;\s*\n/)
      .map((s) => s.trim())
      .filter((s) => s !== "");
    const run = (): Promise<void> =>
      prisma.$transaction(async (tx) => {
        for (const stmt of statements) await tx.$executeRawUnsafe(stmt);
      });
    const mk = async (slug: string, perms: string[]): Promise<string> => {
      const tenant = await prisma.tenant.create({ data: { slug, name: slug } });
      const role = await prisma.role.create({
        data: { tenantId: tenant.id, name: "admin", system: true },
      });
      for (const key of perms) {
        const perm =
          (await prisma.permission.findFirst({ where: { key, deletedAt: null } })) ??
          (await prisma.permission.create({ data: { key } }));
        await prisma.rolePermission.create({ data: { roleId: role.id, permissionId: perm.id } });
      }
      return role.id;
    };
    const keysOf = async (roleId: string): Promise<string[]> =>
      (
        await prisma.rolePermission.findMany({
          where: { roleId },
          include: { permission: true },
        })
      )
        .map((rp) => rp.permission.key)
        .sort();
    const plain = await mk("mig-plain", ["tenants:*"]);
    const platform = await mk("mig-platform", ["tenants:*", "master-keys:read"]);
    await run();
    await run();
    expect(await keysOf(plain)).toEqual(
      ["clients:*", "maker-checker:*", "tenants:*", "trusted-issuers:*", "webhooks:*"].sort(),
    );
    const op = await keysOf(platform);
    for (const k of [
      "signing-keys:read",
      "signing-keys:rotate",
      "signing-keys:retire",
      "maintenance:purge",
      "trusted-issuers:*",
      "webhooks:*",
    ]) {
      expect(op).toContain(k);
    }
    expect(new Set(op).size).toBe(op.length);
    // quedó asentado en la auditoría de datos con el actor de la migración
    const log = await prisma.$queryRaw<{ n: bigint }[]>`
      SELECT count(*)::bigint AS n FROM data_audit_log WHERE table_name = 'role_permission' AND actor = 'system:migration'`;
    expect(Number(log[0]?.n)).toBeGreaterThan(0);
  });
});
