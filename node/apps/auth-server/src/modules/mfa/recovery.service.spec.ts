// Códigos de recuperación: 10 por usuario, de un solo uso, y regenerarlos invalida los anteriores.
import { buildHarness } from "../../../test/support/harness";
import { RecoveryService } from "./recovery.service";

describe("RecoveryService", () => {
  it("genera 10 códigos con Argon2id, cada uno vale una sola vez y regenerar invalida los viejos", async () => {
    const h = await buildHarness();
    const service = new RecoveryService(h.prisma.asPrisma(), h.clock);
    const first = await service.regenerate("tenant-1", "user-1");
    expect(first).toHaveLength(10);
    expect(new Set(first).size).toBe(10);
    expect(
      h.prisma.recoveryCode.rows.every((r) => String(r.codeHash).startsWith("$argon2id$")),
    ).toBe(true);

    const code = first[0] ?? "";
    expect(await service.consume("user-1", code.toLowerCase().replace("-", " "))).toBe(true);
    expect(await service.consume("user-1", code)).toBe(false); // un solo uso
    expect(await service.remaining("user-1")).toBe(9);
    expect(await service.consume("user-1", "ZZZZZ-ZZZZZ")).toBe(false);
    expect(await service.consume("otro-usuario", first[1] ?? "")).toBe(false); // ajeno

    const second = await service.regenerate("tenant-1", "user-1");
    expect(await service.remaining("user-1")).toBe(10);
    expect(await service.consume("user-1", first[1] ?? "")).toBe(false); // los anteriores murieron
    expect(await service.consume("user-1", second[0] ?? "")).toBe(true);
  });
});
