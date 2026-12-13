// Integración con PostgreSQL REAL de la master key versionada en base (oleada 14c): arranque con el
// provider `db` (bootstrap, KEK incorrecta y KCV que no coincide fallan cerrado), rotación completa
// pending -> aprobación -> active -> retire -> re-cifrado de TODO lo cifrado con la master key,
// maker-checker y step-up obligatorios, rewrap de la KEK en una transacción y ausencia de material
// en respuestas, logs y data_audit_log.
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Logger } from "@nestjs/common";
import { decrypt, encrypt } from "@josepanz/guardian-core";
import { ACR_SINGLE } from "../../src/modules/mfa/acr";
import { KekSet } from "../../src/core/crypto/kek";
import { KeyRingService } from "../../src/core/crypto/key-ring.service";
import { AuditService } from "../../src/modules/audit/audit.service";
import { PrismaService } from "../../src/core/prisma/prisma.service";
import { PLATFORM_PERMISSIONS } from "../../src/modules/authz/permission-catalog";
import { SOURCE_SECRET_CONTEXT } from "../../src/modules/identity/source-secret.service";
import { rewrapKek } from "../../src/modules/master-keys/kek-rewrap";
import { importRoots, loadSourceRoots } from "../../src/modules/master-keys/master-key-import";
import { MasterKeyReencryptService } from "../../src/modules/master-keys/reencrypt.service";
import { MFA_SECRET_CONTEXT } from "../../src/modules/mfa/secret-box.service";
import { ProviderSecretService } from "../../src/modules/notifications/provider-secret.service";
import {
  api,
  assign,
  makeRole,
  makeUser,
  seedAdminTenant,
  tokenFor,
  type AdminTenant,
  type Row,
} from "../support/admin-fixtures";
import { createTestApp, REAL_DB, type TestApp } from "../support/app";
import { bodyOf } from "../support/http";

const KEK1 = "a1".repeat(32);
const KEK2 = "b2".repeat(32);
const KEK_WRONG = "c3".repeat(32);
const NOTIFY_SECRET = "tok-notify-14c-secreto-4d5e6f";
const DB_ENV = {
  THROTTLE_LIMIT: "100000",
  MASTER_KEY_PROVIDER: "db",
  GUARDIAN_MASTER_KEY_BOOTSTRAP: "true",
};

const dump = (v: unknown): string =>
  JSON.stringify(v, (_k, x: unknown) => (typeof x === "bigint" ? String(x) : x));

describe.skipIf(!REAL_DB)("master key versionada en base (PostgreSQL real)", () => {
  const logged: string[] = [];
  let t: TestApp;
  let prisma: PrismaService;
  let a: AdminTenant;
  let maker: ReturnType<typeof api>;
  let checker: ReturnType<typeof api>;
  let checkerUser: Row;
  let siteId = "";
  let sourceId = "";
  let factorId = "";
  let providerId = "";

  const roots = async (): Promise<
    { version: number; state: string; kek_version: number | null; wrapped: string | null }[]
  > =>
    prisma.$queryRaw`SELECT version, state::text AS state, kek_version,
      encode(wrapped_root, 'hex') AS wrapped FROM master_key_version ORDER BY version`;

  const approve = async (requestId: string, over: Parameters<typeof tokenFor>[3] = {}) =>
    api(t, await tokenFor(t, checkerUser, a.tenant, over)).post(
      `/v1/admin/tenants/${a.tenant.publicId}/maker-checker/${requestId}/approve`,
      {},
    );

  beforeAll(() => {
    for (const level of ["log", "warn", "error", "debug", "verbose"] as const) {
      vi.spyOn(Logger.prototype, level).mockImplementation((...args: unknown[]) => {
        logged.push(dump(args));
      });
    }
  });
  afterAll(() => {
    vi.restoreAllMocks();
  });

  describe("arranque", () => {
    it("base vacía sin GUARDIAN_MASTER_KEY_BOOTSTRAP: el arranque falla cerrado", async () => {
      await expect(
        createTestApp({ ...DB_ENV, GUARDIAN_MASTER_KEY_BOOTSTRAP: "false", GUARDIAN_KEK_V1: KEK1 }),
      ).rejects.toThrow(/MASTER_KEY_MISSING/);
    });

    it("con bootstrap crea la v1 activa; la ROOT está cifrada en la base y no en claro", async () => {
      t = await createTestApp({ ...DB_ENV, GUARDIAN_KEK_V1: KEK1 });
      prisma = t.app.get(PrismaService);
      const rows = await roots();
      expect(rows).toHaveLength(1);
      expect(rows[0]).toMatchObject({ version: 1, state: "active", kek_version: 1 });
      expect(rows[0]?.wrapped).toMatch(/^[0-9a-f]{120}$/); // iv 12 + ct 32 + tag 16 = 60 bytes
      expect(t.app.get(KeyRingService).ring.activeVersion()).toBe(1);
      expect(logged.join(" ")).toContain("Master keys cargadas");
    });

    it("KEK incorrecta: el arranque falla cerrado y no toca la base", async () => {
      const before = await roots();
      await expect(
        createTestApp({ ...DB_ENV, GUARDIAN_KEK_V1: KEK_WRONG }, [], { reset: false }),
      ).rejects.toThrow(/ROOT_UNWRAP_FAILED/);
      expect(await roots()).toEqual(before);
    });

    it("KCV que no coincide: el arranque falla cerrado", async () => {
      await prisma.$executeRawUnsafe(
        `UPDATE master_key_version SET kcv = '000000' WHERE version = 1`,
      );
      await expect(
        createTestApp({ ...DB_ENV, GUARDIAN_KEK_V1: KEK1 }, [], { reset: false }),
      ).rejects.toThrow(/MASTER_KEY_KCV_MISMATCH/);
    });
  });

  describe("rotación completa", () => {
    beforeAll(async () => {
      // El KCV se restaura recalculándolo con el del ring en memoria (la app sigue viva).
      const kcvNow = t.app.get(KeyRingService).versions()[0]?.kcv ?? "";
      await prisma.$executeRawUnsafe(
        `UPDATE master_key_version SET kcv = '${kcvNow}' WHERE version = 1`,
      );
      a = await seedAdminTenant(t, "mk14c");
      const ops = await makeRole(t, a.tenant.id, "operador", [
        ...PLATFORM_PERMISSIONS,
        "maker-checker:*",
        "captcha:*",
      ]);
      const makerUser = await makeUser(t, a.tenant.id, "maker@mk14c.example.com");
      checkerUser = await makeUser(t, a.tenant.id, "checker@mk14c.example.com");
      await assign(t, a.tenant.id, makerUser.id, ops.id);
      await assign(t, a.tenant.id, checkerUser.id, ops.id);
      maker = api(t, await tokenFor(t, makerUser, a.tenant));
      checker = api(t, await tokenFor(t, checkerUser, a.tenant));
      // Todo lo cifrado con la master key en la versión 1.
      const ring = t.app.get(KeyRingService).ring;
      const source = await prisma.identitySource.create({
        data: { tenantId: a.tenant.id, kind: "ldap", name: "dir", config: {} },
      });
      sourceId = source.id;
      await prisma.identitySource.update({
        where: { id: source.id },
        data: {
          secretCiphertext: encrypt(ring, {
            context: SOURCE_SECRET_CONTEXT,
            recordId: source.id,
            plaintext: Buffer.from("bind-password-14c"),
          }),
        },
      });
      const factor = await prisma.mfaFactor.create({
        data: {
          tenantId: a.tenant.id,
          userId: makerUser.id,
          type: "totp",
          secretCiphertext: encrypt(ring, {
            context: MFA_SECRET_CONTEXT,
            recordId: "pending",
            plaintext: Buffer.from("seed"),
          }),
        },
      });
      factorId = factor.id;
      await prisma.mfaFactor.update({
        where: { id: factor.id },
        data: {
          secretCiphertext: encrypt(ring, {
            context: MFA_SECRET_CONTEXT,
            recordId: factor.id,
            plaintext: Buffer.from("seed"),
          }),
        },
      });
      const site = await maker.post(`/v1/admin/tenants/${a.tenant.publicId}/captcha-sites`, {
        name: "principal",
        allowedHosts: ["app.example.org"],
        gatewaySecret: "gateway-secret-14c",
      });
      expect(site.status).toBe(201);
      const created = await prisma.captchaSite.findFirst({ where: { tenantId: a.tenant.id } });
      siteId = created?.id ?? "";
      expect(created?.gatewaySecret).toMatch(/^gee1\.1\./);
      const provider = await maker
        .post("/v1/admin/notification-providers", {
          channel: "sms",
          type: "twilio",
          name: "sms-14c",
          settings: { accountSid: "AC1234567890", from: "+15550100" },
          secret: { authToken: NOTIFY_SECRET },
        })
        .expect(201);
      providerId = String(bodyOf(provider).id);
    });

    it("lista versión, estado, KCV y provider; jamás material", async () => {
      const res = await maker.get("/v1/admin/master-keys").expect(200);
      const item = (bodyOf(res).items as Record<string, unknown>[])[0] ?? {};
      expect(item).toMatchObject({ version: 1, state: "active", provider: "db" });
      expect(Object.keys(item).sort()).toEqual(
        ["activatedAt", "kcv", "provider", "retiredAt", "state", "version"].sort(),
      );
      const rows = await roots();
      expect(dump(res.body)).not.toContain(rows[0]?.wrapped ?? "?");
    });

    it("rotar exige step-up MFA (401) y el permiso propio (403)", async () => {
      const weak = api(t, await tokenFor(t, checkerUser, a.tenant, { acr: ACR_SINGLE }));
      await weak.post("/v1/admin/master-keys").expect(401);
      const plain = api(t, await tokenFor(t, a.admin, a.tenant));
      await plain.post("/v1/admin/master-keys").expect(403);
      expect(await roots()).toHaveLength(1);
    });

    let requestId = "";
    it("POST crea la versión pending con KCV y un pedido; no activa nada", async () => {
      const res = await maker.post("/v1/admin/master-keys").expect(202);
      const body = bodyOf(res);
      expect(body).toMatchObject({ status: "pending", version: 2 });
      expect(body.kcv).toMatch(/^[0-9a-f]{6}$/);
      expect(Object.keys(body).sort()).toEqual(["kcv", "requestId", "status", "version"]);
      requestId = String(body.requestId);
      const rows = await roots();
      expect(rows.map((r) => [r.version, r.state])).toEqual([
        [1, "active"],
        [2, "pending"],
      ]);
      expect(t.app.get(KeyRingService).ring.activeVersion()).toBe(1);
      await maker.post("/v1/admin/master-keys").expect(409); // ya hay una pendiente
    });

    it("el maker no se aprueba a sí mismo; el checker sin step-up reciente tampoco", async () => {
      const own = await maker.post(
        `/v1/admin/tenants/${a.tenant.publicId}/maker-checker/${requestId}/approve`,
        {},
      );
      expect(own.status).toBe(409);
      const stale = await approve(requestId, { authTime: t.clock.nowSeconds() - 7200 });
      expect(stale.status).toBe(401);
      const weak = await approve(requestId, { acr: ACR_SINGLE });
      expect(weak.status).toBe(401);
      expect((await roots())[1]?.state).toBe("pending");
    });

    it("rechazar descarta el pedido; una rotación nueva reemplaza la pendiente vencida/rechazada", async () => {
      await checker
        .post(`/v1/admin/tenants/${a.tenant.publicId}/maker-checker/${requestId}/reject`, {})
        .expect(200);
      const again = await maker.post("/v1/admin/master-keys").expect(202);
      requestId = String(bodyOf(again).requestId);
      expect(bodyOf(again).version).toBe(2);
      expect((await roots()).map((r) => r.state)).toEqual(["active", "pending"]);
    });

    it("al aprobarse: v2 active, v1 verify-only, el ring en memoria y el evento MASTER_KEY_ROTATED", async () => {
      const res = await approve(requestId);
      expect(res.status).toBe(200);
      expect((await roots()).map((r) => [r.version, r.state])).toEqual([
        [1, "verify-only"],
        [2, "active"],
      ]);
      const keys = t.app.get(KeyRingService);
      expect(keys.ring.activeVersion()).toBe(2);
      expect(keys.ring.stateOf(1)).toBe("verify-only");
      const events = await prisma.auditEvent.findMany({ where: { code: "MASTER_KEY_ROTATED" } });
      expect(events).toHaveLength(1);
      expect(events[0]).toMatchObject({
        canonVersion: 2,
        detail: { version: 2 },
        outcome: "success",
      });
      // Lo cifrado en v1 sigue abriéndose (verify-only); el token de administración se firma igual.
      await tokenFor(t, checkerUser, a.tenant);
    });

    it("verify: recalcula el KCV con la KEK; con una ROOT dañada marca ok:false y audita", async () => {
      const good = await maker.post("/v1/admin/master-keys/verify", {}).expect(200);
      expect(bodyOf(good).items).toEqual([
        expect.objectContaining({ version: 1, ok: true }),
        expect.objectContaining({ version: 2, ok: true }),
      ]);
      expect(dump(good.body)).not.toContain((await roots())[0]?.wrapped ?? "?");
      await prisma.$executeRawUnsafe(
        `UPDATE master_key_version SET kcv = 'ffffff' WHERE version = 1`,
      );
      const bad = await maker.post("/v1/admin/master-keys/verify", { version: 1 }).expect(200);
      expect(bodyOf(bad).items).toEqual([expect.objectContaining({ version: 1, ok: false })]);
      await prisma.$executeRawUnsafe(
        `UPDATE master_key_version SET kcv = '${t.app.get(KeyRingService).versions()[0]?.kcv ?? ""}' WHERE version = 1`,
      );
      await maker.post("/v1/admin/master-keys/verify", { version: 99 }).expect(404);
      const events = await prisma.auditEvent.findMany({ where: { code: "MASTER_KEY_VERIFIED" } });
      expect(events.map((e) => e.outcome)).toEqual(["success", "success", "failure"]);
    });

    it("retirar: no se puede la activa ni una inexistente; con credenciales vivas atadas da 422", async () => {
      await maker.post("/v1/admin/master-keys/2/retire").expect(409);
      await maker.post("/v1/admin/master-keys/99/retire").expect(404);
      const blocked = await maker.post("/v1/admin/master-keys/1/retire");
      expect(blocked.status).toBe(422);
      expect(dump(blocked.body)).toContain("captcha_site:1");
      expect((await roots())[0]?.state).toBe("verify-only");
    });

    it("retiro completo: re-cifra TODO (fuentes, MFA, captcha, firma, notificaciones) y retira", async () => {
      await maker
        .delete(
          `/v1/admin/tenants/${a.tenant.publicId}/captcha-sites/${(await prisma.captchaSite.findFirstOrThrow({ where: { id: siteId } })).publicId}`,
        )
        .expect(204);
      const res = await maker.post("/v1/admin/master-keys/1/retire").expect(202);
      const retireId = String(bodyOf(res).requestId);
      expect((await roots())[0]?.state).toBe("verify-only"); // nada cambia hasta aprobar
      expect((await approve(retireId)).status).toBe(200);
      const rows = await roots();
      expect(rows[0]).toMatchObject({ version: 1, state: "retired" });
      expect(t.app.get(KeyRingService).ring.stateOf(1)).toBeUndefined();

      const source = await prisma.identitySource.findFirstOrThrow({ where: { id: sourceId } });
      expect(source.secretCiphertext).toMatch(/^gee1\.2\./);
      const factor = await prisma.mfaFactor.findFirstOrThrow({ where: { id: factorId } });
      expect(factor.secretCiphertext).toMatch(/^gee1\.2\./);
      const site = await prisma.captchaSite.findFirstOrThrow({ where: { id: siteId } });
      expect(site.gatewaySecret).toMatch(/^gee1\.2\./);
      const keys = await prisma.signingKey.findMany();
      expect(keys.length).toBeGreaterThan(0);
      expect(keys.every((k) => k.masterKeyVersion === 2)).toBe(true);
      const provider = await prisma.notificationProvider.findFirstOrThrow({
        where: { publicId: providerId },
      });
      expect(provider.secretBlock).toMatch(/^gkb1\./);
      expect(t.app.get(ProviderSecretService).open(providerId, provider.secretBlock ?? "")).toEqual(
        { authToken: NOTIFY_SECRET },
      );
      // El servidor sigue firmando con la clave re-envuelta.
      await tokenFor(t, checkerUser, a.tenant);
      const events = await prisma.auditEvent.findMany({ where: { code: "MASTER_KEY_RETIRED" } });
      expect(events).toEqual([
        expect.objectContaining({ outcome: "success", detail: { version: 1 } }),
      ]);
    });

    it("retirar la v1 deposita el escrow de auditoría y los eventos viejos siguen verificando", async () => {
      const sealedWithV1 = await prisma.auditEvent.count({ where: { masterKeyVersion: 1 } });
      expect(sealedWithV1).toBeGreaterThan(0);
      const escrow = await prisma.$queryRaw<
        { version: number; purpose: string; kek_version: number }[]
      >`SELECT version, purpose, kek_version FROM master_key_audit_escrow`;
      expect(escrow).toEqual([{ version: 1, purpose: "audit-chain", kek_version: 1 }]);
      const audit = t.app.get(AuditService);
      expect((await audit.verifyScope(`tenant:${a.tenant.publicId}`)).length).toBeGreaterThan(0);
      expect((await audit.verifyScope("scope:global")).length).toBeGreaterThan(0);
      // La API de verificación del tenant lo confirma de punta a punta.
      const tenantAdmin = api(t, await tokenFor(t, a.admin, a.tenant));
      const res = await tenantAdmin
        .post(`/v1/admin/tenants/${a.tenant.publicId}/audit/verify`, {})
        .expect(200);
      expect(bodyOf(res).ok).toBe(true);
    });

    it("el escrow solo sirve para verificar auditoría: no emite ni deriva otros propósitos", () => {
      const v = t.app.get(KeyRingService).auditVerifier;
      expect(() => v.derive("audit-chain", 1, ["scope:global"], "issue")).toThrow(
        /VERSION_RETIRED/,
      );
      expect(() => v.derive("session", 1, [], "validate")).toThrow(/VERSION_RETIRED/);
      expect(() => v.derive("audit-chain", 7, [], "validate")).toThrow(/UNKNOWN_VERSION/);
    });

    it("el re-cifrado es idempotente: una segunda pasada no reescribe nada", async () => {
      const report = await t.app.get(MasterKeyReencryptService).run();
      expect(Object.values(report.rewritten).reduce((x, y) => x + y, 0)).toBe(0);
      expect(Object.values(report.failed).reduce((x, y) => x + y, 0)).toBe(0);
    });
  });

  describe("rewrap de la KEK (una sola transacción)", () => {
    const keksOf = (...pairs: [number, string][]): KekSet =>
      new KekSet(pairs.map(([v, hex]) => [v, Buffer.from(hex, "hex")] as const));

    it("un ensayo (dry-run) no cambia nada", async () => {
      const before = await roots();
      const report = await rewrapKek(prisma, keksOf([1, KEK1], [2, KEK2]), { dryRun: true });
      expect(report).toMatchObject({ toKek: 2, dryRun: true });
      expect(report.rewrapped.map((r) => r.version)).toEqual([1, 2]);
      expect(await roots()).toEqual(before);
    });

    it("si una fila falla, se revierte TODO (ninguna ROOT queda con la KEK nueva)", async () => {
      const before = await roots();
      await prisma.$executeRawUnsafe(
        `UPDATE master_key_version SET kcv = '123456' WHERE version = 2`,
      );
      await expect(rewrapKek(prisma, keksOf([1, KEK1], [2, KEK2]), {})).rejects.toThrow(
        /MASTER_KEY_KCV_MISMATCH/,
      );
      await prisma.$executeRawUnsafe(
        `UPDATE master_key_version SET kcv = '${
          t.app
            .get(KeyRingService)
            .versions()
            .find((v) => v.version === 2)?.kcv ?? ""
        }' WHERE version = 2`,
      );
      expect((await roots()).map((r) => [r.version, r.kek_version, r.wrapped])).toEqual(
        before.map((r) => [r.version, r.kek_version, r.wrapped]),
      );
    });

    it("sin la KEK de origen falla cerrado; con ambas re-cifra todas las ROOT (incluida la retirada)", async () => {
      await expect(rewrapKek(prisma, keksOf([2, KEK2]), {})).rejects.toThrow(/KEK_VERSION_UNKNOWN/);
      const before = await roots();
      const report = await rewrapKek(prisma, keksOf([1, KEK1], [2, KEK2]), {});
      expect(report.rewrapped).toEqual([
        { version: 1, fromKek: 1 },
        { version: 2, fromKek: 1 },
      ]);
      expect(report.escrowRewrapped).toEqual([1]);
      const after = await roots();
      expect(after.every((r) => r.kek_version === 2)).toBe(true);
      expect(after.map((r) => r.wrapped)).not.toEqual(before.map((r) => r.wrapped));
      expect(dump(report)).not.toContain(after[1]?.wrapped ?? "?");
      // Idempotente.
      expect((await rewrapKek(prisma, keksOf([1, KEK1], [2, KEK2]), {})).unchanged).toEqual([1, 2]);
    });

    it("una réplica nueva arranca solo con la KEK nueva y ve la misma master key", async () => {
      const dir = await mkdtemp(join(tmpdir(), "kek14c-"));
      try {
        const file = join(dir, "kek_v2");
        await writeFile(file, KEK2);
        const b = await createTestApp(
          { ...DB_ENV, GUARDIAN_MASTER_KEY_BOOTSTRAP: "false", GUARDIAN_KEK_FILES: `2:${file}` },
          [],
          { reset: false },
        );
        try {
          const ring = b.app.get(KeyRingService);
          expect(ring.ring.activeVersion()).toBe(2);
          expect(ring.versions().map((v) => v.version)).toEqual([2]);
          // Con la KEK rotada (y solo la nueva) lo sellado con la v1 retirada sigue verificando.
          expect(
            (await b.app.get(AuditService).verifyScope(`tenant:${a.tenant.publicId}`)).length,
          ).toBeGreaterThan(0);
          const escrow = await prisma.$queryRaw<{ kek_version: number }[]>`
            SELECT kek_version FROM master_key_audit_escrow`;
          expect(escrow).toEqual([{ kek_version: 2 }]);
        } finally {
          await b.app.close();
        }
      } finally {
        await rm(dir, { recursive: true, force: true });
      }
    });
  });

  describe("escrow adulterado", () => {
    const KEK2_ENV = { ...DB_ENV, GUARDIAN_MASTER_KEY_BOOTSTRAP: "false", GUARDIAN_KEK_V2: KEK2 };

    it("un wrapped_key alterado o con otro KCV impide el arranque (falla cerrado)", async () => {
      const [orig] = await prisma.$queryRaw<{ h: string; kcv: string }[]>`
        SELECT encode(wrapped_key, 'hex') AS h, kcv FROM master_key_audit_escrow`;
      const flipped = `${orig?.h.slice(0, 40) ?? ""}${orig?.h.at(40) === "0" ? "1" : "0"}${orig?.h.slice(41) ?? ""}`;
      try {
        await prisma.$executeRawUnsafe(
          `UPDATE master_key_audit_escrow SET wrapped_key = decode('${flipped}', 'hex')`,
        );
        await expect(createTestApp(KEK2_ENV, [], { reset: false })).rejects.toThrow(
          /ESCROW_UNWRAP_FAILED/,
        );
        await prisma.$executeRawUnsafe(
          `UPDATE master_key_audit_escrow SET wrapped_key = decode('${orig?.h ?? ""}', 'hex'), kcv = '000000'`,
        );
        await expect(createTestApp(KEK2_ENV, [], { reset: false })).rejects.toThrow(
          /ESCROW_KCV_MISMATCH/,
        );
      } finally {
        await prisma.$executeRawUnsafe(
          `UPDATE master_key_audit_escrow SET wrapped_key = decode('${orig?.h ?? ""}', 'hex'), kcv = '${orig?.kcv ?? ""}'`,
        );
      }
      const ok = await createTestApp(KEK2_ENV, [], { reset: false });
      await ok.app.close();
    });
  });

  describe("sin material en ningún lado", () => {
    it("data_audit_log redacta wrapped_root; ni respuestas ni logs ni auditoría llevan ROOT o KEK", async () => {
      const rows = await prisma.$queryRaw<
        {
          new_data: Record<string, unknown> | null;
          old_data: Record<string, unknown> | null;
          changed_columns: string[];
        }[]
      >`SELECT new_data, old_data, changed_columns FROM data_audit_log WHERE table_name = 'master_key_version'`;
      expect(rows.length).toBeGreaterThan(3);
      for (const r of rows) {
        expect(r.new_data ?? {}).not.toHaveProperty("wrapped_root");
        expect(r.old_data ?? {}).not.toHaveProperty("wrapped_root");
      }
      const escrowHex = await prisma.$queryRaw<{ h: string }[]>`
        SELECT encode(wrapped_key, 'hex') AS h FROM master_key_audit_escrow`;
      const wrapped = [
        ...(await roots()).map((r) => r.wrapped ?? "?"),
        ...escrowHex.map((e) => e.h),
      ];
      const escrowLog = await prisma.$queryRaw<{ new_data: Record<string, unknown> | null }[]>`
        SELECT new_data FROM data_audit_log WHERE table_name = 'master_key_audit_escrow'`;
      expect(escrowLog.length).toBeGreaterThan(0);
      for (const r of escrowLog) expect(r.new_data ?? {}).not.toHaveProperty("wrapped_key");
      const everything = dump([
        rows,
        await prisma.$queryRaw`SELECT * FROM data_audit_log`,
        await prisma.auditEvent.findMany(),
        logged,
      ]);
      for (const w of wrapped) expect(everything).not.toContain(w);
      for (const secret of [KEK1, KEK2, KEK_WRONG, NOTIFY_SECRET]) {
        expect(everything).not.toContain(secret);
      }
      // El material ROOT (descifrado) no se puede conocer desde fuera: se comprueba contra su derivación.
      expect(everything).not.toMatch(/\\x[0-9a-f]{64}/);
    });
  });

  describe("migración env -> db (guardian-master-key-import)", () => {
    const keksOf = (): KekSet => new KekSet([[1, Buffer.from(KEK1, "hex")]]);

    it("importa las ROOT del provider actual, conserva KCV y estado, y lo ya cifrado sigue abriendo", async () => {
      const old = await createTestApp({ THROTTLE_LIMIT: "100000", GUARDIAN_KEK_V1: KEK1 });
      try {
        const db = old.app.get(PrismaService);
        const ring = old.app.get(KeyRingService);
        const blob = encrypt(ring.ring, {
          context: SOURCE_SECRET_CONTEXT,
          recordId: "rec-1",
          plaintext: Buffer.from("secreto-previo"),
        });
        const before = ring.versions();
        // El provider env sincronizó una fila espejo sin ROOT en base.
        expect((await db.masterKeyVersion.findMany()).map((r) => r.wrappedRoot)).toEqual([null]);
        // Con un KCV espejo distinto, la importación se niega (nunca pisa ni adivina).
        await db.$executeRawUnsafe(`UPDATE master_key_version SET kcv = '000000'`);
        await expect(importRoots(db, keksOf(), await loadSourceRoots(old.config))).rejects.toThrow(
          /MASTER_KEY_KCV_MISMATCH/,
        );
        await db.$executeRawUnsafe(`UPDATE master_key_version SET kcv = '${before[0]?.kcv ?? ""}'`);
        const dry = await importRoots(db, keksOf(), await loadSourceRoots(old.config), {
          dryRun: true,
        });
        expect(dry).toMatchObject({ dryRun: true, imported: [{ version: 1, state: "active" }] });
        expect((await db.masterKeyVersion.findMany()).map((r) => r.wrappedRoot)).toEqual([null]);
        const report = await importRoots(db, keksOf(), await loadSourceRoots(old.config));
        expect(report.imported).toEqual([{ version: 1, state: "active", kcv: before[0]?.kcv }]);
        expect(dump(report)).not.toContain("11".repeat(32));
        const again = await importRoots(db, keksOf(), await loadSourceRoots(old.config));
        expect(again).toMatchObject({ imported: [], unchanged: [1] });

        // Se cambia el provider: arranca con la ROOT de la base y abre lo cifrado antes.
        const next = await createTestApp(
          { ...DB_ENV, GUARDIAN_MASTER_KEY_BOOTSTRAP: "false", GUARDIAN_KEK_V1: KEK1 },
          [],
          { reset: false },
        );
        try {
          const ring2 = next.app.get(KeyRingService);
          expect(ring2.versions()).toEqual(before);
          const plain = decrypt(ring2.ring, {
            blob,
            context: SOURCE_SECRET_CONTEXT,
            recordId: "rec-1",
          });
          expect(plain.toString()).toBe("secreto-previo");
        } finally {
          await next.app.close();
        }
      } finally {
        await old.app.close();
      }
    });
  });

  afterAll(async () => {
    await t.app.close();
  });
});
