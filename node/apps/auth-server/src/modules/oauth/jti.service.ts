// Anti-replay de `jti` (client assertions, jwt-bearer, DPoP). Patrón: INSERT con clave única —
// la restricción de la base hace el consumo atómico: el segundo intento falla con P2002 y se
// trata como replay (nunca leer y después escribir). Las filas vencidas las purga un job.
import { Injectable } from "@nestjs/common";
import { PrismaService } from "../../core/prisma/prisma.service";

export function isUniqueViolation(e: unknown): boolean {
  return typeof e === "object" && e !== null && "code" in e && e.code === "P2002";
}

@Injectable()
export class JtiService {
  constructor(private readonly prisma: PrismaService) {}

  /** `true` si es la primera vez que se ve el `jti` en ese ámbito; `false` si es un replay. */
  async consume(scope: string, jti: string, expiresAt: Date): Promise<boolean> {
    try {
      await this.prisma.jtiRecord.create({ data: { scope, jti, expiresAt } });
      return true;
    } catch (e) {
      if (isUniqueViolation(e)) return false;
      throw e;
    }
  }
}
