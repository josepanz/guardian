// Integración con PostgreSQL real: trigger de auditoría de datos (versionado, checksum, cadena de
// firmas, redacción), contexto por transacción, append-only del log, purga por retención y
// verificación de las dos cadenas con anclaje. Requiere TEST_DATABASE_URL (la CI lo provee).
import { createHash } from "node:crypto";
import { PrismaService } from "../../src/core/prisma/prisma.service";
import { runWithAuditContext, withAuditContext } from "../../src/core/prisma/audit-context";
import { DataAuditService } from "../../src/modules/data-audit/data-audit.service";
import { PurgeService } from "../../src/modules/maintenance/purge.service";
import { createTestApp, REAL_DB, type TestApp } from "../support/app";

interface LogRow {
  seq: bigint;
  table_name: string;
  record_id: string;
  operation: string;
  aud_version: number | null;
  changed_columns: string[];
  old_data: Record<string, unknown> | null;
  new_data: Record<string, unknown> | null;
  checksum: string | null;
  prev_signature: string | null;
  change_signature: string | null;
  actor: string;
  reason: string | null;
  trace_id: string | null;
  ip: string | null;
  prev_row_hash: string;
  row_hash: string;
}

const sha256 = (s: string): string => createHash("sha256").update(s, "utf8").digest("hex");

describe.skipIf(!REAL_DB)("auditoría de datos por trigger (PostgreSQL real)", () => {
  let t: TestApp;
  let prisma: PrismaService;
  let dataAudit: DataAuditService;

  beforeAll(async () => {
    t = await createTestApp();
    prisma = t.app.get(PrismaService);
    dataAudit = t.app.get(DataAuditService);
  });
  afterAll(async () => {
    await t.app.close();
  });

  const logOf = (table: string, id: string): Promise<LogRow[]> =>
    prisma.$queryRaw<LogRow[]>`
      SELECT * FROM data_audit_log WHERE table_name = ${table} AND record_id = ${id} ORDER BY seq`;

  it("registra alta, cambios y baja con versión, checksum y cadena de firmas verificable sin clave", async () => {
    const tenant = await prisma.tenant.create({ data: { slug: "audit-a", name: "Audit A" } });
    await prisma.tenant.update({ where: { id: tenant.id }, data: { name: "Audit A2" } });
    await prisma.tenant.update({ where: { id: tenant.id }, data: { name: "Audit A3" } });
    const rows = await logOf("tenant", tenant.id);
    expect(rows.map((r) => r.operation)).toEqual(["I", "U", "U"]);
    expect(rows.map((r) => r.aud_version)).toEqual([1, 2, 3]);
    expect(rows[1]?.changed_columns).toEqual(["name"]);
    expect(rows[1]?.old_data?.name).toBe("Audit A");
    expect(rows[1]?.new_data?.name).toBe("Audit A2");
    // actor por defecto: system:<application_name> (lo fija PrismaService)
    expect(rows[0]?.actor).toBe("system:guardian-auth-server");
    // firma = sha256(prev || '|' || id || '|' || checksum || '|' || versión), sin clave ni pimienta
    let prev = "";
    for (const r of rows) {
      expect(r.prev_signature).toBe(prev);
      expect(r.change_signature).toBe(
        sha256(`${prev}|${tenant.id}|${r.checksum ?? ""}|${String(r.aud_version)}`),
      );
      prev = r.change_signature ?? "";
    }
    const live = await prisma.tenant.findUniqueOrThrow({ where: { id: tenant.id } });
    expect(live.audVersion).toBe(3);
    expect(live.changeSignature).toBe(prev);
    expect(live.createdBy).toBe("system:guardian-auth-server");
    await prisma.tenant.delete({ where: { id: tenant.id } });
    const after = await logOf("tenant", tenant.id);
    expect(after.at(-1)?.operation).toBe("D");
    expect(after.at(-1)?.new_data).toBeNull();
    expect(after.at(-1)?.aud_version).toBe(4);
  });

  it("toma actor, motivo, trace e IP del contexto, en escrituras sueltas y dentro de transacciones", async () => {
    const ctx = {
      actor: "user:abc123",
      reason: "ticket-42",
      traceId: "t".repeat(32),
      ip: "203.0.113.9",
    };
    const tenant = await runWithAuditContext(
      ctx,
      async () =>
        // `await` DENTRO del contexto: las promesas de Prisma son perezosas
        await prisma.tenant.create({ data: { slug: "audit-ctx", name: "Ctx" } }),
    );
    await runWithAuditContext({ ...ctx, reason: "dentro-de-tx" }, () =>
      prisma.$transaction(async (tx) => {
        await tx.tenant.update({ where: { id: tenant.id }, data: { name: "Ctx2" } });
      }),
    );
    await withAuditContext(prisma, { actor: "system:job", reason: "helper" }, async (tx) => {
      await tx.tenant.update({ where: { id: tenant.id }, data: { name: "Ctx3" } });
    });
    const rows = await logOf("tenant", tenant.id);
    expect(rows.map((r) => [r.actor, r.reason])).toEqual([
      ["user:abc123", "ticket-42"],
      ["user:abc123", "dentro-de-tx"],
      ["system:job", "helper"],
    ]);
    expect(rows[0]?.trace_id).toBe("t".repeat(32));
    expect(rows[0]?.ip).toBe("203.0.113.9");
    const live = await prisma.tenant.findUniqueOrThrow({ where: { id: tenant.id } });
    expect(live.lastChangedBy).toBe("system:job");
    expect(live.changedReason).toBe("helper");
    // el contexto no se filtra a una escritura posterior sin contexto
    await prisma.tenant.update({ where: { id: tenant.id }, data: { name: "Ctx4" } });
    expect((await logOf("tenant", tenant.id)).at(-1)?.actor).toBe("system:guardian-auth-server");
  });

  it("las versiones no tienen carreras: N cambios concurrentes dan versiones consecutivas", async () => {
    const tenant = await prisma.tenant.create({ data: { slug: "audit-race", name: "Race" } });
    await Promise.all(
      Array.from({ length: 10 }, (_, i) =>
        prisma.tenant.update({ where: { id: tenant.id }, data: { name: `Race ${String(i)}` } }),
      ),
    );
    const rows = await logOf("tenant", tenant.id);
    expect(rows.map((r) => r.aud_version)).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
  });

  it("no audita el ruido operativo salvo que haya actor explícito", async () => {
    const tenant = await prisma.tenant.create({ data: { slug: "audit-noise", name: "Noise" } });
    const user = await prisma.user.create({
      data: { tenantId: tenant.id, email: "u@example.com" },
    });
    await prisma.user.update({ where: { id: user.id }, data: { failedLoginCount: 3 } });
    expect(await logOf("user", user.id)).toHaveLength(1);
    await runWithAuditContext(
      { actor: "user:admin1", reason: "desbloqueo" },
      async () =>
        await prisma.user.update({ where: { id: user.id }, data: { failedLoginCount: 0 } }),
    );
    const rows = await logOf("user", user.id);
    expect(rows).toHaveLength(2);
    expect(rows[1]?.changed_columns).toEqual(["failed_login_count"]);
  });

  it("redacta secretos: columnas sembradas y por convención de nombre", async () => {
    const tenant = await prisma.tenant.create({ data: { slug: "audit-redact", name: "Redact" } });
    const source = await prisma.identitySource.create({
      data: {
        tenantId: tenant.id,
        kind: "ldap",
        name: "dir",
        secretCiphertext: "gee1.SUPER-SECRETO",
        config: { host: "ldap.example.com" },
      },
    });
    const client = await prisma.apiClient.create({
      data: {
        tenant: { connect: { id: tenant.id } },
        consumer: { create: { tenantId: tenant.id, name: "c" } },
        clientId: "cli_redact",
        name: "n",
        allowedAuthModes: ["api_key"],
        scopes: [],
        allowedIps: [],
      },
    });
    await prisma.apiCredential.create({
      data: {
        apiClientId: client.id,
        kind: "api_key_imported",
        lookupHash: "HASH-SECRETO",
        hint: "abcd",
      },
    });
    const all = JSON.stringify(
      await prisma.$queryRaw`SELECT old_data, new_data FROM data_audit_log`,
    );
    expect(all).not.toContain("SUPER-SECRETO");
    expect(all).not.toContain("HASH-SECRETO");
    const [row] = await logOf("identity_source", source.id);
    expect(row?.new_data).toBeDefined();
    expect(row?.new_data).not.toHaveProperty("secret_ciphertext");
    expect(row?.new_data).toMatchObject({ name: "dir", kind: "ldap" });
    // el checksum sí cambia con el secreto (commitea al contenido completo)
    await prisma.identitySource.update({
      where: { id: source.id },
      data: { secretCiphertext: "gee1.OTRO" },
    });
    const rows = await logOf("identity_source", source.id);
    expect(rows[1]?.checksum).not.toBe(rows[0]?.checksum);
    expect(rows[1]?.changed_columns).toEqual(["secret_ciphertext"]);
  });

  it("audita también las tablas de vínculo (borrado físico incluido)", async () => {
    const tenant = await prisma.tenant.create({ data: { slug: "audit-link", name: "Link" } });
    const role = await prisma.role.create({ data: { tenantId: tenant.id, name: "r" } });
    const perm = await prisma.permission.create({ data: { key: "demo:read" } });
    await prisma.rolePermission.create({ data: { roleId: role.id, permissionId: perm.id } });
    await prisma.rolePermission.deleteMany({ where: { roleId: role.id } });
    const rows = await logOf("role_permission", `${role.id}:${perm.id}`);
    expect(rows.map((r) => r.operation)).toEqual(["I", "D"]);
    expect(rows[0]?.change_signature).toBeNull();
  });

  it("data_audit_log es append-only: UPDATE, DELETE y TRUNCATE fallan", async () => {
    await expect(
      prisma.$executeRawUnsafe("UPDATE data_audit_log SET actor = actor"),
    ).rejects.toThrow(/append-only/);
    await expect(prisma.$executeRawUnsafe("DELETE FROM data_audit_log")).rejects.toThrow(
      /append-only/,
    );
    await expect(prisma.$executeRawUnsafe("TRUNCATE data_audit_log")).rejects.toThrow(
      /append-only/,
    );
  });

  it("la cadena es verificable, el anclaje la fija y la manipulación se detecta", async () => {
    expect(await dataAudit.anchor()).toBe(true);
    expect(await dataAudit.anchor()).toBe(false); // idempotente: misma cabeza
    const ok = await dataAudit.verify();
    expect(ok).toMatchObject({ ok: true });
    if (ok.ok) {
      expect(ok.anchorsChecked).toBe(1);
      expect(ok.dataRows).toBeGreaterThan(10);
    }
    // Un atacante con acceso a la base (triggers desactivados) edita el contenido de una fila...
    await prisma.$transaction([
      prisma.$executeRawUnsafe("SET LOCAL session_replication_role = replica"),
      prisma.$executeRawUnsafe(
        "UPDATE data_audit_log SET new_data = jsonb_set(new_data, '{name}', '\"falso\"') WHERE seq = (SELECT min(seq) FROM data_audit_log WHERE new_data ? 'name')",
      ),
    ]);
    const bad = await dataAudit.verify();
    expect(bad).toMatchObject({ ok: false, code: "DATA_CHAIN_BROKEN" });
  });

  it("detecta el truncado de la cola respecto del último anclaje", async () => {
    await prisma.$transaction([
      prisma.$executeRawUnsafe("SET LOCAL session_replication_role = replica"),
      prisma.$executeRawUnsafe("TRUNCATE data_audit_log"),
    ]);
    await prisma.$queryRaw`SELECT 1`;
    const res = await dataAudit.verify();
    expect(res).toMatchObject({ ok: false, code: "ANCHOR_HEAD_MISSING" });
  });

  it("la purga por retención borra solo el prefijo viejo y la cadena sigue válida", async () => {
    // base limpia para este caso (con el rol de purga, la única excepción permitida)
    await prisma.$transaction([
      prisma.$executeRawUnsafe("SET LOCAL session_replication_role = replica"),
      prisma.$executeRawUnsafe("TRUNCATE data_audit_log, audit_event"),
    ]);
    const tenant = await prisma.tenant.create({ data: { slug: "audit-purge", name: "P0" } });
    for (let i = 1; i <= 4; i++) {
      await prisma.tenant.update({ where: { id: tenant.id }, data: { name: `P${String(i)}` } });
    }
    // envejece las dos primeras filas más allá de los 365 días de retención
    await prisma.$transaction([
      prisma.$executeRawUnsafe("SET LOCAL session_replication_role = replica"),
      prisma.$executeRawUnsafe(
        "UPDATE data_audit_log SET occurred_at = now() - interval '400 days' WHERE aud_version <= 2",
      ),
    ]);
    // fuera del rol de purga, el DELETE directo sigue prohibido
    await expect(
      prisma.$executeRawUnsafe("DELETE FROM data_audit_log WHERE aud_version <= 2"),
    ).rejects.toThrow(/append-only/);
    const result = await t.app.get(PurgeService).run();
    expect(result).toMatchObject({ purged: true });
    const left = await logOf("tenant", tenant.id);
    expect(left.map((r) => r.aud_version)).toEqual([3, 4, 5]);
    expect(await dataAudit.verify()).toMatchObject({ ok: true });
  });
});
