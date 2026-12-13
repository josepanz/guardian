// Cadena con eventos `ac1` (anteriores) y `ac2` (con código, trace id y detalle) mezclados: ambos
// verifican, y alterar cualquiera de los campos nuevos o degradar un `ac2` a `ac1` rompe la cadena.
import { auditChainHash } from "@josepanz/guardian-core";
import { runWithContext } from "../../common/http/request-context";
import { buildHarness } from "../../../test/support/harness";
import type { AuditInput } from "./audit.service";

const SCOPE = "tenant:demo";
const runWithTraceId = <T>(traceId: string, fn: () => T): T => runWithContext({ traceId }, fn);
const input = (n: number, over: Partial<AuditInput> = {}): AuditInput => ({
  scope: SCOPE,
  actor: `user:u${String(n)}`,
  action: "admin.users.update",
  resource: `user:u${String(n)}`,
  outcome: "success",
  ...over,
});

/** Evento `ac1` como lo dejaba la versión anterior (sin código, ni detalle, ni versión de canon). */
async function seedLegacy(h: Awaited<ReturnType<typeof buildHarness>>, n: number): Promise<void> {
  const last = h.prisma.auditEvent.rows.at(-1);
  const seq = n;
  const prevHex = typeof last?.hash === "string" ? last.hash : "0".repeat(64);
  const at = h.clock.nowSeconds();
  const hash = auditChainHash(h.keys.ring, 1, SCOPE, {
    seq,
    at,
    prevHex,
    actor: "legacy",
    action: "login",
    resource: "client:web",
    outcome: "success",
    reason: "",
  });
  await h.prisma.auditEvent.create({
    data: {
      scope: SCOPE,
      seq,
      at: new Date(at * 1000),
      actor: "legacy",
      action: "login",
      resource: "client:web",
      outcome: "success",
      reason: "",
      traceId: null,
      prevHash: prevHex,
      hash,
      masterKeyVersion: 1,
      canonVersion: 1,
      code: null,
      detail: null,
    },
  });
}

describe("auditoría con catálogo (ac2) y eventos viejos (ac1)", () => {
  it("un evento nuevo guarda código, detalle y trace id, y marca canon_version = 2", async () => {
    const h = await buildHarness();
    await runWithTraceId("4bf92f3577b34da6a3ce929d0e0e4736", () => h.audit.record(input(1)));
    const row = h.prisma.auditEvent.rows[0];
    expect(row).toMatchObject({
      canonVersion: 2,
      code: "CONFIG_UPDATED",
      traceId: "4bf92f3577b34da6a3ce929d0e0e4736",
      detail: { resource: "users", verb: "update", resourceId: "u1" },
    });
    expect(await h.audit.verifyScope(SCOPE)).toMatchObject({ length: 1 });
  });

  it("cadena mezclada v1 y v2 verifica completa y por tramos", async () => {
    const h = await buildHarness();
    await seedLegacy(h, 1);
    await seedLegacy(h, 2);
    await runWithTraceId("a".repeat(32), () => h.audit.record(input(3)));
    await h.audit.record(input(4, { code: "KEY_ROTATED", detail: { resourceId: "k1" } }));
    await seedLegacy(h, 5); // otro viejo después de un nuevo (la cadena no distingue por posición)
    expect(h.prisma.auditEvent.rows.map((r) => r.canonVersion)).toEqual([1, 1, 2, 2, 1]);
    expect((await h.audit.verifyScope(SCOPE)).length).toBe(5);
  });

  it("alterar el código, el detalle o el trace id de un ac2 rompe la cadena (HASH_MISMATCH)", async () => {
    for (const tamper of [
      (r: Record<string, unknown>) => (r.code = "LOGIN_BLOCKED"),
      (r: Record<string, unknown>) => (r.detail = { resource: "users", verb: "delete" }),
      (r: Record<string, unknown>) => (r.traceId = "b".repeat(32)),
      (r: Record<string, unknown>) => (r.traceId = null),
    ]) {
      const h = await buildHarness();
      await seedLegacy(h, 1);
      await runWithTraceId("a".repeat(32), () => h.audit.record(input(2)));
      const row = h.prisma.auditEvent.rows[1];
      if (row === undefined) throw new Error("fila");
      tamper(row);
      await expect(h.audit.verifyScope(SCOPE)).rejects.toMatchObject({ code: "HASH_MISMATCH" });
    }
  });

  it("degradar un ac2 a ac1 (canon_version = 1) o dejarlo sin código no verifica", async () => {
    const h = await buildHarness();
    await h.audit.record(input(1));
    const row = h.prisma.auditEvent.rows[0];
    if (row === undefined) throw new Error("fila");
    row.canonVersion = 1;
    await expect(h.audit.verifyScope(SCOPE)).rejects.toMatchObject({ code: "HASH_MISMATCH" });
    row.canonVersion = 2;
    row.code = null;
    await expect(h.audit.verifyScope(SCOPE)).rejects.toMatchObject({ code: "BAD_FORMAT" });
  });

  it("agregarle código y detalle a un evento viejo (promoverlo a ac2) tampoco verifica", async () => {
    const h = await buildHarness();
    await seedLegacy(h, 1);
    const row = h.prisma.auditEvent.rows[0];
    if (row === undefined) throw new Error("fila");
    row.canonVersion = 2;
    row.code = "LOGIN_SUCCEEDED";
    row.detail = {};
    await expect(h.audit.verifyScope(SCOPE)).rejects.toMatchObject({ code: "HASH_MISMATCH" });
  });

  it("un detalle que no cumple el esquema se omite y el evento igual se registra y verifica", async () => {
    const h = await buildHarness();
    await h.audit.record(input(1, { code: "KEY_ROTATED", detail: { resourceId: "<script>" } }));
    expect(h.prisma.auditEvent.rows[0]).toMatchObject({ code: "KEY_ROTATED", detail: {} });
    expect((await h.audit.verifyScope(SCOPE)).length).toBe(1);
  });

  it("el orden de las claves del detalle no cambia el hash", async () => {
    const a = await buildHarness();
    const b = await buildHarness();
    // mismo reloj/seq: se compara el hash de dos altas con el mismo detalle en distinto orden
    await a.audit.record(
      input(1, {
        code: "NOTIFICATION_PROVIDER_TESTED",
        detail: { ok: true, resourceId: "p1", reason: "X" },
      }),
    );
    await b.audit.record(
      input(1, {
        code: "NOTIFICATION_PROVIDER_TESTED",
        detail: { reason: "X", resourceId: "p1", ok: true },
      }),
    );
    expect(a.prisma.auditEvent.rows[0]?.hash).toBe(b.prisma.auditEvent.rows[0]?.hash);
  });
});
