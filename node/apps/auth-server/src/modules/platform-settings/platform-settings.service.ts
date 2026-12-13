// Ajustes de plataforma (`platform_setting`: clave/valor JSON). Patrón: repositorio con caché corta
// — la lectura pasa por `ConfigCacheService`; el cambio es un upsert dentro del contexto de
// auditoría de la request (el trigger deja actor, motivo y diff) e invalida la caché. `null` en
// la base y "sin fila" son lo mismo: la capa de arriba cae al valor de entorno.
import { Injectable } from "@nestjs/common";
import type { Prisma } from "@prisma/client";
import { PrismaService } from "../../core/prisma/prisma.service";
import { isUniqueViolation } from "../admin/admin-support";
import { ConfigCacheService } from "./config-cache.service";

@Injectable()
export class PlatformSettingsService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly cache: ConfigCacheService,
  ) {}

  private static cacheKey(key: string): string {
    return `platform:${key}`;
  }

  /** Valor guardado, o `null` si no hay (o es JSON `null`). */
  async get(key: string): Promise<unknown> {
    const cached = await this.cache.get(PlatformSettingsService.cacheKey(key));
    if (cached.hit) return cached.value;
    const row = await this.prisma.platformSetting.findFirst({ where: { key } });
    const value = row?.value ?? null;
    await this.cache.set(PlatformSettingsService.cacheKey(key), value);
    return value;
  }

  /**
   * Alta o cambio. No usa `upsert`: Prisma lo traduce a `INSERT ... ON CONFLICT` y el trigger
   * BEFORE INSERT de la auditoría de datos dejaría una fila `I` espuria en cada cambio.
   */
  async put(key: string, value: Prisma.InputJsonValue): Promise<void> {
    const update = (): Promise<{ count: number }> =>
      this.prisma.platformSetting.updateMany({ where: { key }, data: { value } });
    if ((await update()).count === 0) {
      try {
        await this.prisma.platformSetting.create({ data: { key, value } });
      } catch (e) {
        if (!isUniqueViolation(e)) throw e;
        await update(); // alta concurrente de la misma clave
      }
    }
    await this.cache.invalidate(PlatformSettingsService.cacheKey(key));
  }
}
