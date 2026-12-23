// Fallo cerrado del espejo de master keys: una ROOT que no coincide con el KCV registrado aborta el
// arranque y no toca la fila; una coincidente (o una versión nueva) se sincroniza como siempre.
import { describe, expect, it, vi } from "vitest";
import type { ClockService } from "../../core/crypto/clock.service";
import type { KeyRingService } from "../../core/crypto/key-ring.service";
import type { PrismaService } from "../../core/prisma/prisma.service";
import { GuardianError } from "@josepanz/guardian-core";
import { MasterKeySyncService } from "./master-key-sync.service";

interface Row {
  version: number;
  kcv: string;
}

function build(registered: Row[], loaded: { version: number; kcv: string; state?: string }[]) {
  const upsert = vi.fn().mockResolvedValue({});
  const updateMany = vi.fn().mockResolvedValue({ count: 0 });
  const findMany = vi.fn().mockResolvedValue(registered);
  const prisma = { masterKeyVersion: { findMany, upsert, updateMany } } as unknown as PrismaService;
  const keys = {
    providerName: "env",
    versions: () => loaded.map((l) => ({ state: "active", ...l })),
  } as unknown as KeyRingService;
  const clock = { nowDate: () => new Date("2026-01-01T00:00:00Z") } as unknown as ClockService;
  return { service: new MasterKeySyncService(prisma, keys, clock), upsert, findMany };
}

describe("MasterKeySyncService (fallo cerrado ante una ROOT equivocada)", () => {
  it("el KCV registrado coincide: sincroniza sin tocar el KCV", async () => {
    const { service, upsert } = build(
      [{ version: 1, kcv: "aaaaaa" }],
      [{ version: 1, kcv: "aaaaaa" }],
    );
    await service.sync();
    expect(upsert).toHaveBeenCalledTimes(1);
    const call = upsert.mock.calls[0]?.[0] as { update: Record<string, unknown> };
    expect(call.update).not.toHaveProperty("kcv");
  });

  it("versión nueva (sin fila): se registra con su KCV", async () => {
    const { service, upsert } = build([], [{ version: 1, kcv: "aaaaaa" }]);
    await service.sync();
    expect(upsert.mock.calls[0]?.[0]).toMatchObject({ create: { version: 1, kcv: "aaaaaa" } });
  });

  it("el KCV registrado NO coincide: aborta sin escribir nada y sin revelar valores", async () => {
    const { service, upsert } = build(
      [{ version: 1, kcv: "aaaaaa" }],
      [
        { version: 1, kcv: "bbbbbb" },
        { version: 2, kcv: "cccccc" },
      ],
    );
    const error = await service.sync().then(
      () => undefined,
      (e: unknown) => e,
    );
    expect(error).toBeInstanceOf(GuardianError);
    expect((error as GuardianError).code).toBe("MASTER_KEY_KCV_MISMATCH");
    expect((error as Error).message).not.toMatch(/aaaaaa|bbbbbb|cccccc/);
    expect(upsert).not.toHaveBeenCalled();
  });

  it("con el provider db no se sincroniza nada", async () => {
    const { service, findMany } = build([], []);
    (service as unknown as { keys: { providerName: string } }).keys.providerName = "db";
    await service.sync();
    expect(findMany).not.toHaveBeenCalled();
  });
});
