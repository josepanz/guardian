// Purga programada (e2e, sin base): borra solo lo vencido, respeta la retención de refresh tokens y
// un solo pod purga a la vez (advisory lock).
import { createTestApp, type TestApp } from "../support/app";
import { PurgeScheduler } from "../../src/modules/maintenance/purge.scheduler";
import { PurgeService } from "../../src/modules/maintenance/purge.service";

describe("purga programada de filas vencidas (e2e, sin base)", () => {
  let t: TestApp;
  const past = (s: number): Date => new Date(t.clock.nowDate().getTime() - s * 1000);
  const future = (s: number): Date => new Date(t.clock.nowDate().getTime() + s * 1000);

  beforeAll(async () => {
    t = await createTestApp({ PURGE_REFRESH_RETENTION_SECONDS: "3600" });
  });
  afterAll(async () => {
    await t.app.close();
  });

  it("borra lo vencido en cada tabla y conserva lo vigente", async () => {
    const p = t.prisma;
    const id = "00000000-0000-4000-8000-000000000001";
    await p.jtiRecord.create({ data: { scope: "a", jti: "viejo", expiresAt: past(10) } });
    await p.jtiRecord.create({ data: { scope: "a", jti: "vigente", expiresAt: future(10) } });
    await p.parRequest.create({ data: { requestUriHash: "h1", expiresAt: past(1) } });
    await p.oAuthInteraction.create({ data: { idHash: "i1", expiresAt: past(1) } });
    await p.oAuthInteraction.create({ data: { idHash: "i2", expiresAt: future(60) } });
    await p.authorizationCode.create({ data: { codeHash: "c1", expiresAt: past(1) } });
    await p.userToken.create({ data: { tokenHash: "u1", expiresAt: past(1) } });
    await p.federationTransaction.create({ data: { stateHash: "f1", expiresAt: past(1) } });
    await p.ssoSession.create({ data: { tokenHash: "s1", userId: id, expiresAt: past(1) } });
    await p.ssoSession.create({ data: { tokenHash: "s2", userId: id, expiresAt: future(60) } });
    await p.revokedToken.create({ data: { jti: "r1", expiresAt: past(1) } });
    await p.refreshToken.create({ data: { tokenHash: "rt-old", expiresAt: past(7200) } });
    // vencido hace poco: se conserva para detectar reuso tardío
    await p.refreshToken.create({ data: { tokenHash: "rt-recent", expiresAt: past(60) } });
    await p.makerCheckerRequest.create({ data: { action: "x", expiresAt: past(1) } });

    const result = await t.app.get(PurgeService).run();
    expect(result).toMatchObject({ purged: true });
    expect(p.jtiRecord.rows.map((r) => r.jti)).toEqual(["vigente"]);
    expect(p.parRequest.rows).toHaveLength(0);
    expect(p.oAuthInteraction.rows.map((r) => r.idHash)).toEqual(["i2"]);
    expect(p.authorizationCode.rows).toHaveLength(0);
    expect(p.userToken.rows).toHaveLength(0);
    expect(p.federationTransaction.rows).toHaveLength(0);
    expect(p.ssoSession.rows.map((r) => r.tokenHash)).toEqual(["s2"]);
    expect(p.revokedToken.rows).toHaveLength(0);
    expect(p.refreshToken.rows.map((r) => r.tokenHash)).toEqual(["rt-recent"]);
    expect(p.makerCheckerRequest.rows[0]?.status).toBe("expired");
  });

  it("es idempotente: una segunda corrida no encuentra nada", async () => {
    const again = await t.app.get(PurgeService).run();
    expect(again).toMatchObject({ purged: true });
    if (again.purged) expect(Object.values(again.counts).reduce((a, b) => a + b, 0)).toBe(0);
  });

  it("con dos pods a la vez, el advisory lock deja purgar a uno solo", async () => {
    await t.prisma.jtiRecord.create({ data: { scope: "b", jti: "x", expiresAt: past(5) } });
    const before = { ...t.prisma.lockAttempts };
    const results = await Promise.all([
      t.app.get(PurgeService).run(),
      t.app.get(PurgeService).run(),
    ]);
    expect(results.filter((r) => r.purged)).toHaveLength(1);
    expect(t.prisma.lockAttempts.tried - before.tried).toBe(2);
    expect(t.prisma.lockAttempts.acquired - before.acquired).toBe(1);
  });

  it("el scheduler dispara la purga y un fallo no tumba el proceso", async () => {
    const scheduler = t.app.get(PurgeScheduler);
    await t.prisma.jtiRecord.create({ data: { scope: "c", jti: "y", expiresAt: past(5) } });
    await scheduler.tick();
    expect(t.prisma.jtiRecord.rows.some((r) => r.jti === "y")).toBe(false);
    t.prisma.databaseDown = true;
    await expect(scheduler.tick()).resolves.toBeUndefined();
    t.prisma.databaseDown = false;
  });

  it("PURGE_ENABLED=false no registra el intervalo", async () => {
    const off = await createTestApp({ PURGE_ENABLED: "false" });
    try {
      const { SchedulerRegistry } = await import("@nestjs/schedule");
      expect(off.app.get(SchedulerRegistry).doesExist("interval", "expired-rows-purge")).toBe(
        false,
      );
      expect(t.app.get(SchedulerRegistry).doesExist("interval", "expired-rows-purge")).toBe(true);
    } finally {
      await off.app.close();
    }
  });
});
