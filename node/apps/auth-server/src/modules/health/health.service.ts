// Comprobaciones de salud. Patrón: checks independientes que nunca revelan detalles internos —
// solo `up`/`down` por dependencia. `live` no toca dependencias (el proceso responde); `ready`
// exige DB y una clave de firma activa (fail-closed) y comprueba Redis solo si está configurado.
import { Injectable } from "@nestjs/common";
import { RedisService } from "../../core/redis/redis.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { SigningKeyRepository } from "../signing-keys/signing-key.repository";

export interface ReadinessReport {
  readonly ready: boolean;
  readonly checks: {
    readonly database: "up" | "down";
    readonly signingKey: "up" | "down";
    readonly redis: "up" | "down" | "memory";
  };
}

@Injectable()
export class HealthService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly redis: RedisService,
    private readonly keys: SigningKeyRepository,
  ) {}

  async readiness(): Promise<ReadinessReport> {
    let database: "up" | "down" = "down";
    let signingKey: "up" | "down" = "down";
    try {
      await this.prisma.$queryRaw`SELECT 1`;
      database = "up";
      signingKey = (await this.keys.findActive("classic")) === null ? "down" : "up";
    } catch {
      // detalle omitido a propósito: el estado ya queda en `down`
    }
    const redis = this.redis.shared ? ((await this.redis.ping()) ? "up" : "down") : "memory";
    return {
      ready: database === "up" && signingKey === "up" && redis !== "down",
      checks: { database, signingKey, redis },
    };
  }
}
