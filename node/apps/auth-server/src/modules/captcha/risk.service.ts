// Escalera de riesgo por sitio. Patrón: puntaje 0..100 = fallos recientes de la IP (contador en
// Redis con TTL = ventana, para no golpear la base durante un ataque; si Redis no está configurado
// o falla, cae a `captcha_failure` en la base, compartido entre pods) + reputación de IP opcional (interfaz inyectable,
// sin proveedor por defecto) + señales presentes (honeypot). Cada umbral de la escalera del sitio
// escala al siguiente tipo de desafío y el último puede ser el gateway. La IP nunca se guarda: solo
// su HMAC con fecha (`ipH` de GCT-1).
import { Inject, Injectable, Optional } from "@nestjs/common";
import { ipHashForIat } from "@josepanz/guardian-core";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { KeyRingService } from "../../core/crypto/key-ring.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { RedisService } from "../../core/redis/redis.service";
import type { KindId, SiteConfig } from "./captcha.types";
import { signalScore } from "./signals";

/** Reputación de IP o ASN (opcional): 0 = limpia … 100 = muy sospechosa; `undefined` = sin dato. */
export interface IpReputationProvider {
  score(ip: string): Promise<number | undefined>;
}
export const IP_REPUTATION = Symbol("IP_REPUTATION");

export interface LadderChoice {
  readonly kind: KindId;
  /** Posición en la escalera (`lvl` del token). */
  readonly level: number;
}

/** Último escalón cuyo umbral alcanza el puntaje y que el sitio puede servir (`available`). */
export function chooseStep(
  config: SiteConfig,
  score: number,
  available: (kind: KindId) => boolean,
): LadderChoice {
  let chosen = 0;
  config.ladder.forEach((step, i) => {
    if (step.minScore <= score) chosen = i;
  });
  for (let i = chosen; i >= 0; i--) {
    const step = config.ladder[i];
    if (step !== undefined && available(step.kind)) return { kind: step.kind, level: i };
  }
  return { kind: "arithmetic", level: 0 };
}

@Injectable()
export class RiskService {
  constructor(
    @Inject(APP_CONFIG) private readonly appConfig: AppConfig,
    private readonly prisma: PrismaService,
    private readonly keys: KeyRingService,
    private readonly clock: ClockService,
    private readonly redis: RedisService,
    @Optional() @Inject(IP_REPUTATION) private readonly reputation?: IpReputationProvider,
  ) {}

  private ipHash(ip: string): string {
    const ring = this.keys.ring;
    return ipHashForIat(ring, ring.activeVersion(), ip, this.clock.nowSeconds());
  }

  async score(
    siteId: string,
    config: SiteConfig,
    ip: string | undefined,
    honeypot: string | undefined,
  ): Promise<number> {
    let score = signalScore(honeypot);
    if (ip !== undefined) {
      const failures = await this.failureCount(siteId, this.ipHash(ip));
      score += failures * config.scoring.perFailure;
      score += await this.reputationOf(ip);
    }
    return Math.min(100, score);
  }

  private async reputationOf(ip: string): Promise<number> {
    if (this.reputation === undefined) return 0;
    try {
      const value = await this.reputation.score(ip);
      return typeof value === "number" && Number.isFinite(value)
        ? Math.min(100, Math.max(0, value))
        : 0;
    } catch {
      return 0; // señal opcional: si el proveedor falla no se bloquea a nadie por eso
    }
  }

  private counterKey(siteId: string, ipHash: string): string {
    return `gdn:captcha:fail:${siteId}:${ipHash}`;
  }

  /** Fallos recientes: Redis si responde; si no (o sin Redis), la tabla `captcha_failure`. */
  private async failureCount(siteId: string, ipHash: string): Promise<number> {
    const redis = this.redis.client;
    if (redis !== undefined) {
      try {
        const raw = await redis.get(this.counterKey(siteId, ipHash));
        const n = Number(raw ?? "0");
        return Number.isFinite(n) ? n : 0;
      } catch {
        // Redis caído: se degrada a la base (mismo resultado, más costo)
      }
    }
    const since = new Date(
      this.clock.nowDate().getTime() - this.appConfig.captcha.failureWindowSeconds * 1000,
    );
    return this.prisma.captchaFailure.count({
      where: { siteId, ipHash, createdAt: { gte: since } },
    });
  }

  async recordFailure(siteId: string, ip: string | undefined, kind: string): Promise<void> {
    if (ip === undefined) return;
    const ipHash = this.ipHash(ip);
    const redis = this.redis.client;
    if (redis !== undefined) {
      try {
        const key = this.counterKey(siteId, ipHash);
        // INCR + EXPIRE en un MULTI: el TTL se fija con el primer fallo (ventana fija).
        const results = await redis
          .multi()
          .incr(key)
          .expire(key, this.appConfig.captcha.failureWindowSeconds, "NX")
          .exec();
        if (results?.every(([err]) => err === null) === true) return;
      } catch {
        // cae a la base
      }
    }
    await this.prisma.captchaFailure.create({ data: { siteId, ipHash, kind } });
  }
}
