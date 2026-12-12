import type { GuardianError } from "@josepanz/guardian-core";
import { AUDIT_CHAIN_GENESIS } from "@josepanz/guardian-core";
import { buildHarness } from "../../../test/support/harness";
import { AuditSinkAdapter } from "./audit-sink.adapter";
import type { AuditInput } from "./audit.service";

const ev = (n: number): AuditInput => ({
  scope: "tenant:demo",
  actor: `user-${n}`,
  action: "user.update",
  resource: `user:${n}`,
  outcome: "success",
});

describe("AuditService", () => {
  it("encadena los eventos: seq consecutivo y prev = hash anterior", async () => {
    const h = await buildHarness();
    for (let i = 1; i <= 3; i++) await h.audit.record(ev(i));
    const rows = h.prisma.auditEvent.rows;
    expect(rows.map((r) => r["seq"])).toEqual([1, 2, 3]);
    expect(rows[0]?.["prevHash"]).toBe(AUDIT_CHAIN_GENESIS);
    expect(rows[1]?.["prevHash"]).toBe(rows[0]?.["hash"]);
    expect(rows[2]?.["prevHash"]).toBe(rows[1]?.["hash"]);
    expect(await h.audit.verifyScope("tenant:demo")).toEqual({
      length: 3,
      headHex: String(rows[2]?.["hash"]),
    });
  });

  it("las cadenas de distintos ámbitos son independientes", async () => {
    const h = await buildHarness();
    await h.audit.record(ev(1));
    await h.audit.record({ ...ev(2), scope: "tenant:otro" });
    expect(h.prisma.auditEvent.rows.map((r) => r["seq"])).toEqual([1, 1]);
  });

  it("detecta un evento alterado en la base", async () => {
    const h = await buildHarness();
    for (let i = 1; i <= 3; i++) await h.audit.record(ev(i));
    const middle = h.prisma.auditEvent.rows[1];
    if (middle !== undefined) middle["actor"] = "intruso";
    await expect(h.audit.verifyScope("tenant:demo")).rejects.toMatchObject({
      code: "HASH_MISMATCH",
    } satisfies Partial<GuardianError>);
  });

  it("detecta un evento borrado (hueco de seq)", async () => {
    const h = await buildHarness();
    for (let i = 1; i <= 3; i++) await h.audit.record(ev(i));
    h.prisma.auditEvent.rows.splice(1, 1);
    await expect(h.audit.verifyScope("tenant:demo")).rejects.toMatchObject({ code: "SEQ_GAP" });
  });

  it("reintenta cuando otro proceso ganó la carrera por el mismo seq", async () => {
    const h = await buildHarness();
    await h.audit.record(ev(1));
    // Dos altas concurrentes: ambas leen seq=1; una choca con la restricción única y reintenta.
    await Promise.all([h.audit.record(ev(2)), h.audit.record(ev(3))]);
    expect(h.prisma.auditEvent.rows.map((r) => r["seq"])).toEqual([1, 2, 3]);
    expect((await h.audit.verifyScope("tenant:demo")).length).toBe(3);
  });

  it("recordSafe no propaga errores de la base", async () => {
    const h = await buildHarness();
    h.prisma.auditEvent.create = () => Promise.reject(new Error("boom"));
    await expect(h.audit.recordSafe(ev(1))).resolves.toBeUndefined();
  });

  it("no guarda reason con secretos: solo lo que el llamador pasa (códigos)", async () => {
    const h = await buildHarness();
    await h.audit.record({ ...ev(1), reason: "sign:MODE_VIOLATION" });
    expect(JSON.stringify(h.prisma.auditEvent.rows)).not.toContain("privateKeyBlock");
  });
});

describe("AuditSinkAdapter", () => {
  it("reenvía rechazos y exportaciones, y omite use/wrap/unwrap/destroy", async () => {
    const h = await buildHarness();
    const sink = new AuditSinkAdapter(h.audit);
    const at = 1_700_000_000;
    sink.record({ action: "use", actor: "a", kid: "k", kcv: "abcdef", at });
    sink.record({ action: "destroy", actor: "a", kid: "k", at });
    sink.record({
      action: "reject",
      actor: "a",
      kid: "k",
      kcv: "abcdef",
      reason: "sign:MODE_VIOLATION",
      at,
    });
    sink.record({ action: "export", actor: "a", kid: "k", at });
    await sink.flush();
    const rows = h.prisma.auditEvent.rows;
    expect(rows.map((r) => r["action"])).toEqual(["key.reject", "key.export"]);
    expect(rows[0]).toMatchObject({
      outcome: "denied",
      resource: "signing_key:k",
      reason: "kcv=abcdef sign:MODE_VIOLATION",
    });
  });
});
