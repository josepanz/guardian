// Migración `env`/`file` -> `db`: toma las ROOT que hoy cargan los providers actuales y las guarda
// envueltas con la KEK en `master_key_version`, en UNA transacción. Patrón: command idempotente —
// una versión ya importada con el mismo KCV no se toca; con otro KCV es un error (nunca se pisa una
// ROOT). Preserva los estados y los KCV: lo cifrado con esas versiones sigue abriéndose. Nunca
// devuelve ni registra material: solo versiones, estados y KCV.
import {
  EnvMasterKeyProvider,
  FileMasterKeyProvider,
  GuardianError,
  ctEqual,
  gkdK,
  kcv,
  wipe,
  type MasterKeyMaterial,
  type VersionState,
} from "@josepanz/guardian-core";
import type { AppConfig } from "../../core/config";
import { ESCROW_PURPOSE, wrapEscrowKey } from "../../core/crypto/audit-escrow";
import type { KekSet } from "../../core/crypto/kek";
import { wrapRoot } from "../../core/crypto/kek";
import type { PrismaService } from "../../core/prisma/prisma.service";

export interface ImportReport {
  readonly kek: number;
  readonly imported: readonly {
    readonly version: number;
    readonly state: string;
    readonly kcv: string;
  }[];
  readonly unchanged: readonly number[];
  readonly dryRun: boolean;
}

const toDb = (s: VersionState): "active" | "verify_only" | "retired" =>
  s === "verify-only" ? "verify_only" : s;

class DryRun extends Error {
  constructor(readonly report: ImportReport) {
    super("DRY_RUN");
  }
}

/** ROOT del provider actual (`env` o `file`); los demás providers no tienen ROOT que importar. */
export async function loadSourceRoots(config: AppConfig): Promise<MasterKeyMaterial[]> {
  const mk = config.masterKey;
  if (mk.provider === "env") {
    return new EnvMasterKeyProvider({ env: mk.env, onWarn: () => undefined }).load();
  }
  if (mk.provider === "file") {
    const states: Record<number, VersionState> = {};
    for (const pair of (mk.states ?? "").split(",")) {
      const [v, state] = pair.trim().split(":");
      if (state === "active" || state === "verify-only" || state === "retired") {
        states[Number(v)] = state;
      }
    }
    return new FileMasterKeyProvider({ files: mk.files, states }).load();
  }
  throw new GuardianError("IMPORT_UNSUPPORTED_PROVIDER");
}

export async function importRoots(
  prisma: PrismaService,
  keks: KekSet,
  materials: readonly MasterKeyMaterial[],
  opts: { readonly dryRun?: boolean | undefined } = {},
): Promise<ImportReport> {
  const dryRun = opts.dryRun === true;
  const kekVersion = keks.latest();
  const kek = keks.copyOf(kekVersion);
  try {
    return await prisma
      .$transaction(
        async (tx) => {
          const imported: { version: number; state: string; kcv: string }[] = [];
          const unchanged: number[] = [];
          for (const m of materials) {
            const check = kcv(m.root);
            const row = await tx.masterKeyVersion.findFirst({ where: { version: m.version } });
            if (row?.wrappedRoot !== null && row?.wrappedRoot !== undefined) {
              if (!ctEqual(row.kcv, check)) throw new GuardianError("MASTER_KEY_KCV_MISMATCH");
              unchanged.push(m.version);
              continue;
            }
            const data = {
              state: toDb(m.state),
              kcv: check,
              provider: "db",
              wrappedRoot: wrapRoot(kek, m.version, m.root),
              kekVersion,
              ...(m.state === "retired" ? { retiredAt: new Date() } : {}),
            };
            if (row === null) {
              await tx.masterKeyVersion.create({
                data: {
                  version: m.version,
                  ...data,
                  ...(m.state === "active" ? { activatedAt: new Date() } : {}),
                },
              });
            } else {
              // Fila espejo del provider anterior: el KCV guardado debe ser el de la ROOT.
              if (!ctEqual(row.kcv, check)) throw new GuardianError("MASTER_KEY_KCV_MISMATCH");
              await tx.masterKeyVersion.update({ where: { id: row.id }, data });
            }
            if (m.state === "retired") {
              // Versión ya retirada en el entorno anterior: se conserva su verificación de auditoría.
              const key = gkdK(m.root, ESCROW_PURPOSE, m.version);
              try {
                const esc = {
                  wrappedKey: wrapEscrowKey(kek, m.version, ESCROW_PURPOSE, key),
                  kekVersion,
                  kcv: kcv(key),
                };
                await tx.masterKeyAuditEscrow.upsert({
                  where: { version_purpose: { version: m.version, purpose: ESCROW_PURPOSE } },
                  create: { version: m.version, purpose: ESCROW_PURPOSE, ...esc },
                  update: esc,
                });
              } finally {
                wipe(key);
              }
            }
            imported.push({ version: m.version, state: data.state, kcv: check });
          }
          const report: ImportReport = { kek: kekVersion, imported, unchanged, dryRun };
          if (dryRun) throw new DryRun(report);
          return report;
        },
        { timeout: 60_000 },
      )
      .catch((e: unknown) => {
        if (e instanceof DryRun) return e.report;
        throw e;
      });
  } finally {
    wipe(kek);
    for (const m of materials) wipe(m.root);
  }
}
