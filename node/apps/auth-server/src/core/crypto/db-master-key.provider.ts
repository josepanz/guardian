// Provider `db` del MasterKeyProvider (strategy, como `env`/`file`/`pkcs11`). Las ROOT viven en
// `master_key_version.wrapped_root`, cifradas con la KEK (AES-256-GCM, AAD con la versión) que sale
// de fuera de la base. Fallo cerrado: si la KEK no descifra una ROOT, o el KCV recalculado no
// coincide con el guardado, el arranque falla; nunca se carga una versión a medias.
import { randomBytes } from "node:crypto";
import { GuardianError, kcv, wipe, ctEqual } from "@josepanz/guardian-core";
import type { MasterKeyMaterial, MasterKeyProvider, VersionState } from "@josepanz/guardian-core";
import { Prisma } from "@prisma/client";
import type { PrismaService } from "../prisma/prisma.service";
import { type KekSet, ROOT_LEN, unwrapRoot, wrapRoot } from "./kek";

const LOADABLE: Readonly<Record<string, VersionState | undefined>> = {
  active: "active",
  verify_only: "verify-only",
};

export class DbMasterKeyProvider implements MasterKeyProvider {
  readonly name = "db";

  constructor(
    private readonly prisma: PrismaService,
    private readonly keks: KekSet,
    private readonly opts: { readonly bootstrap: boolean },
  ) {}

  async load(): Promise<MasterKeyMaterial[]> {
    let rows = await this.prisma.masterKeyVersion.findMany({ orderBy: { version: "asc" } });
    if (rows.length === 0) {
      if (!this.opts.bootstrap) throw new GuardianError("MASTER_KEY_MISSING");
      await this.bootstrap();
      rows = await this.prisma.masterKeyVersion.findMany({ orderBy: { version: "asc" } });
    }
    const out: MasterKeyMaterial[] = [];
    try {
      for (const row of rows) {
        const state = LOADABLE[row.state];
        if (state === undefined) continue; // `pending` no firma ni cifra; `retired` no se carga
        if (row.wrappedRoot === null || row.kekVersion === null) {
          // Fila espejo de otro provider (env/file): no hay ROOT en base; hay que importarla.
          throw new GuardianError("MASTER_KEY_NOT_WRAPPED");
        }
        if (!this.keks.has(row.kekVersion)) throw new GuardianError("KEK_VERSION_UNKNOWN");
        const kek = this.keks.copyOf(row.kekVersion);
        let root: Buffer;
        try {
          root = unwrapRoot(kek, row.version, row.wrappedRoot);
        } finally {
          wipe(kek);
        }
        if (!ctEqual(kcv(root), row.kcv)) {
          wipe(root);
          throw new GuardianError("MASTER_KEY_KCV_MISMATCH");
        }
        out.push({ version: row.version, root, state });
      }
      if (out.length === 0) throw new GuardianError("MASTER_KEY_MISSING");
      return out;
    } catch (e) {
      for (const m of out) wipe(m.root);
      throw e;
    }
  }

  /** Base sin ninguna versión: crea la v1 `active` (solo con `GUARDIAN_MASTER_KEY_BOOTSTRAP`). */
  private async bootstrap(): Promise<void> {
    const root = randomBytes(ROOT_LEN);
    const kek = this.keks.copyOf(this.keks.latest());
    try {
      await this.prisma.masterKeyVersion.create({
        data: {
          version: 1,
          state: "active",
          kcv: kcv(root),
          provider: this.name,
          wrappedRoot: wrapRoot(kek, 1, root),
          kekVersion: this.keks.latest(),
          activatedAt: new Date(),
        },
      });
    } catch (e) {
      // Otro pod ganó la carrera del primer arranque: su fila vale.
      if (!(e instanceof Prisma.PrismaClientKnownRequestError) || e.code !== "P2002") throw e;
    } finally {
      wipe(root);
      wipe(kek);
    }
  }
}
