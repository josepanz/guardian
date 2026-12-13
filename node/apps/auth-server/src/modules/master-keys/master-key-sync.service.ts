// Espejo en DB de las versiones de master key. Patrón: sincronización idempotente al arrancar —
// la configuración (provider) es la fuente de verdad; la tabla permite a la consola y a los jobs
// de retiro ver estados y KCV sin tocar la ROOT. Nunca se guarda material de clave. Con el provider
// `db` la tabla ES la fuente de verdad (estados, KCV y ROOT envuelta): no se sincroniza nada.
import { Injectable, type OnApplicationBootstrap } from "@nestjs/common";
import { ClockService } from "../../core/crypto/clock.service";
import { KeyRingService } from "../../core/crypto/key-ring.service";
import { PrismaService } from "../../core/prisma/prisma.service";

type DbKeyState = "active" | "verify_only" | "retired";
const toDb = (s: "active" | "verify-only" | "retired"): DbKeyState =>
  s === "verify-only" ? "verify_only" : s;

@Injectable()
export class MasterKeySyncService implements OnApplicationBootstrap {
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
    for (const info of this.keys.versions()) {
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
          kcv: info.kcv,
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
