// Carga del escrow de auditoría (provider `db`). Fallo cerrado: una clave depositada que no abre con
// la KEK o cuyo KCV no coincide impide el arranque (no se verifica "a medias" una cadena).
import { GuardianError, wipe } from "@josepanz/guardian-core";
import type { PrismaService } from "../prisma/prisma.service";
import { openEscrowKey, ESCROW_PURPOSE } from "./audit-escrow";
import type { KekSet } from "./kek";

export async function loadEscrow(
  prisma: PrismaService,
  keks: KekSet,
): Promise<Map<number, Buffer>> {
  const rows = await prisma.masterKeyAuditEscrow.findMany({
    where: { purpose: ESCROW_PURPOSE },
    orderBy: { version: "asc" },
  });
  const out = new Map<number, Buffer>();
  try {
    for (const row of rows) {
      if (!keks.has(row.kekVersion)) throw new GuardianError("KEK_VERSION_UNKNOWN");
      const kek = keks.copyOf(row.kekVersion);
      try {
        out.set(row.version, openEscrowKey(kek, row));
      } finally {
        wipe(kek);
      }
    }
    return out;
  } catch (e) {
    for (const k of out.values()) wipe(k);
    throw e;
  }
}
