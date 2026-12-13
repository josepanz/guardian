// Rotación de la KEK del provider `db`: re-cifra TODAS las ROOT de `master_key_version` con la KEK
// nueva, en UNA transacción (todo o nada). Patrón: command sobre una transacción con
// compare-and-set — cada fila se descifra con la KEK con la que está guardada, se verifica su KCV,
// se vuelve a cifrar con la destino y se guarda solo si la fila no cambió; cualquier fallo revierte
// todo. Se incluyen las versiones `pending` y `retired` (si no, la KEK vieja no se podría retirar).
// Nunca devuelve ni registra material: solo versiones, conteos y KCV.
import { GuardianError, ctEqual, kcv, wipe } from "@josepanz/guardian-core";
import { openEscrowKey, wrapEscrowKey } from "../../core/crypto/audit-escrow";
import type { KekSet } from "../../core/crypto/kek";
import { unwrapRoot, wrapRoot } from "../../core/crypto/kek";
import type { PrismaService } from "../../core/prisma/prisma.service";

export interface RewrapReport {
  readonly toKek: number;
  /** Versiones de ROOT re-cifradas (con su KEK de origen). */
  readonly rewrapped: readonly { readonly version: number; readonly fromKek: number }[];
  /** Versiones que ya estaban con la KEK destino. */
  readonly unchanged: readonly number[];
  /** Versiones cuyo escrow de auditoría se re-envolvió con la KEK destino. */
  readonly escrowRewrapped: readonly number[];
  readonly dryRun: boolean;
}

/** Aborta la transacción en el ensayo (`--dry-run`): se revierte todo y se informa lo que habría hecho. */
class DryRun extends Error {
  constructor(readonly report: RewrapReport) {
    super("DRY_RUN");
  }
}

export async function rewrapKek(
  prisma: PrismaService,
  keks: KekSet,
  opts: { readonly toKek?: number | undefined; readonly dryRun?: boolean | undefined },
): Promise<RewrapReport> {
  const toKek = opts.toKek ?? keks.latest();
  if (!keks.has(toKek)) throw new GuardianError("KEK_VERSION_UNKNOWN");
  const dryRun = opts.dryRun === true;
  return prisma
    .$transaction(
      async (tx) => {
        const rows = await tx.masterKeyVersion.findMany({ orderBy: { version: "asc" } });
        const rewrapped: { version: number; fromKek: number }[] = [];
        const unchanged: number[] = [];
        const escrowRewrapped: number[] = [];
        const target = keks.copyOf(toKek);
        try {
          for (const row of rows) {
            if (row.wrappedRoot === null || row.kekVersion === null) {
              // Fila espejo de otro provider (sin ROOT en base): no hay nada que re-cifrar.
              continue;
            }
            if (row.kekVersion === toKek) {
              unchanged.push(row.version);
              continue;
            }
            if (!keks.has(row.kekVersion)) throw new GuardianError("KEK_VERSION_UNKNOWN");
            const source = keks.copyOf(row.kekVersion);
            let root: Buffer;
            try {
              root = unwrapRoot(source, row.version, row.wrappedRoot);
            } finally {
              wipe(source);
            }
            try {
              if (!ctEqual(kcv(root), row.kcv)) throw new GuardianError("MASTER_KEY_KCV_MISMATCH");
              const next = wrapRoot(target, row.version, root);
              // Comprobación de ida y vuelta antes de guardar.
              const check = unwrapRoot(target, row.version, next);
              const same = ctEqual(kcv(check), row.kcv);
              wipe(check);
              if (!same) throw new GuardianError("MASTER_KEY_KCV_MISMATCH");
              const saved = await tx.masterKeyVersion.updateMany({
                where: { id: row.id, kekVersion: row.kekVersion },
                data: { wrappedRoot: next, kekVersion: toKek },
              });
              if (saved.count !== 1) throw new GuardianError("MASTER_KEY_CHANGED_CONCURRENTLY");
            } finally {
              wipe(root);
            }
            rewrapped.push({ version: row.version, fromKek: row.kekVersion });
          }
          // El escrow de auditoría va con la misma KEK: si no, retirar la KEK vieja lo dejaría ilegible.
          for (const esc of await tx.masterKeyAuditEscrow.findMany({
            orderBy: { version: "asc" },
          })) {
            if (esc.kekVersion === toKek) continue;
            if (!keks.has(esc.kekVersion)) throw new GuardianError("KEK_VERSION_UNKNOWN");
            const source = keks.copyOf(esc.kekVersion);
            let key: Buffer;
            try {
              key = openEscrowKey(source, esc);
            } finally {
              wipe(source);
            }
            try {
              const saved = await tx.masterKeyAuditEscrow.updateMany({
                where: { id: esc.id, kekVersion: esc.kekVersion },
                data: {
                  wrappedKey: wrapEscrowKey(target, esc.version, esc.purpose, key),
                  kekVersion: toKek,
                },
              });
              if (saved.count !== 1) throw new GuardianError("MASTER_KEY_CHANGED_CONCURRENTLY");
            } finally {
              wipe(key);
            }
            escrowRewrapped.push(esc.version);
          }
        } finally {
          wipe(target);
        }
        if (dryRun) throw new DryRun({ toKek, rewrapped, unchanged, escrowRewrapped, dryRun });
        return { toKek, rewrapped, unchanged, escrowRewrapped, dryRun };
      },
      { timeout: 60_000 },
    )
    .catch((e: unknown) => {
      if (e instanceof DryRun) return e.report;
      throw e;
    });
}
