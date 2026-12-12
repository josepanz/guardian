// `lastUsedAt` de un API Client con throttle: como mucho una escritura por minuto y cliente.
// Patrón: write-behind acotado — primero un filtro en memoria (evita el viaje a la base) y después
// un `updateMany` condicional (`lastUsedAt` nulo o más viejo que el umbral) que hace atómico el
// throttle entre réplicas. Un fallo de escritura nunca rechaza la request.
import { Injectable, Logger } from "@nestjs/common";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";

export const LAST_USED_THROTTLE_SECONDS = 60;

@Injectable()
export class LastUsedService {
  private readonly logger = new Logger(LastUsedService.name);
  private readonly touched = new Map<string, number>();

  constructor(
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
  ) {}

  async touch(apiClientId: string): Promise<void> {
    const now = this.clock.nowDate();
    const nowMs = now.getTime();
    const last = this.touched.get(apiClientId);
    if (last !== undefined && nowMs - last < LAST_USED_THROTTLE_SECONDS * 1000) return;
    this.touched.set(apiClientId, nowMs);
    try {
      await this.prisma.apiClient.updateMany({
        where: {
          id: apiClientId,
          OR: [
            { lastUsedAt: null },
            { lastUsedAt: { lt: new Date(nowMs - LAST_USED_THROTTLE_SECONDS * 1000) } },
          ],
        },
        data: { lastUsedAt: now },
      });
    } catch {
      this.logger.warn("No se pudo actualizar lastUsedAt de un API Client");
    }
  }
}
