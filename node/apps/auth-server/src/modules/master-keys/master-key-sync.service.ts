// Espejo en DB de las versiones de master key. Patrón: sincronización idempotente al arrancar —
// la configuración (provider) es la fuente de verdad; la tabla permite a la consola y a los jobs
// de retiro ver estados y KCV sin tocar la ROOT. Nunca se guarda material de clave. Con el provider
// `db` la tabla ES la fuente de verdad (estados, KCV y ROOT envuelta): no se sincroniza nada.
// Fallo cerrado: el KCV de una versión ya registrada NO cambia nunca (la ROOT de una versión es
// inmutable). Si la ROOT cargada no coincide con el KCV guardado, se aborta el arranque en lugar de
// servir (y firmar o cifrar datos nuevos) con una clave equivocada y de sobrescribir la evidencia.
import { Injectable, Logger, type OnApplicationBootstrap } from "@nestjs/common";
import { GuardianError } from "@josepanz/guardian-core";
import { ClockService } from "../../core/crypto/clock.service";
import { KeyRingService } from "../../core/crypto/key-ring.service";
import { PrismaService } from "../../core/prisma/prisma.service";

type DbKeyState = "active" | "verify_only" | "retired";
const toDb = (s: "active" | "verify-only" | "retired"): DbKeyState =>
  s === "verify-only" ? "verify_only" : s;

@Injectable()
export class MasterKeySyncService implements OnApplicationBootstrap {
  private readonly logger = new Logger(MasterKeySyncService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly keys: KeyRingService,
    private readonly clock: ClockService,
  ) {}

  async onApplicationBootstrap(): Promise<void> {
    await this.sync();
  }

  async sync(): Promise<void> {
    if (this.keys.providerName === "db") return;
    const now = this.clock.nowDate();
    const versions = this.keys.versions();
    // Primero se verifica TODO: nada se escribe si alguna versión no coincide.
    const registered = await this.prisma.masterKeyVersion.findMany({
      where: { version: { in: versions.map((v) => v.version) } },
      select: { version: true, kcv: true },
    });
    const kcvOf = new Map(registered.map((r) => [r.version, r.kcv]));
    const mismatched = versions
      .filter((v) => kcvOf.has(v.version) && kcvOf.get(v.version) !== v.kcv)
      .map((v) => v.version);
    if (mismatched.length > 0) {
      // Solo versiones (nunca KCV ni material): el código es el mismo que usa el provider `db`.
      this.logger.error(
        `La master key ${mismatched.map((v) => `v${String(v)}`).join(", ")} no coincide con el KCV registrado: se cargó una ROOT distinta de la que protege los datos; se aborta el arranque`,
      );
      throw new GuardianError("MASTER_KEY_KCV_MISMATCH");
    }
    for (const info of versions) {
      const state = toDb(info.state);
      await this.prisma.masterKeyVersion.upsert({
        where: { version: info.version },
        create: {
          version: info.version,
          state,
          kcv: info.kcv,
          provider: this.keys.providerName,
          activatedAt: info.state === "active" ? now : null,
          retiredAt: info.state === "retired" ? now : null,
        },
        update: {
          state,
          provider: this.keys.providerName,
        },
      });
      if (info.state === "retired") {
        await this.prisma.masterKeyVersion.updateMany({
          where: { version: info.version, retiredAt: null },
          data: { retiredAt: now },
        });
      }
    }
  }
}
