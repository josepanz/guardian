// Store de canje atómico compartido entre pods. Patrón: INSERT con restricción única (GCT-1 §3.1):
// la clave primaria `cid` hace el canje atómico, sin leer y escribir. Un solo almacén sirve a tres
// usos, con claves de prefijo distinto: `s:<cid>` (intento de resolver un desafío, uno por
// desafío), `t:<cid>` (canje del ticket) y `<cid>` pelado (canje del token GCT-1 en siteverify).
// `i:<cid>:<hash>` guarda la clave de idempotencia de siteverify. Un store caído rechaza (fallo cerrado).
import { Injectable } from "@nestjs/common";
import { GuardianError } from "@josepanz/guardian-core";
import { PrismaService } from "../../core/prisma/prisma.service";

const isUniqueViolation = (e: unknown): boolean =>
  typeof e === "object" && e !== null && "code" in e && e.code === "P2002";

@Injectable()
export class CaptchaStoreService {
  constructor(private readonly prisma: PrismaService) {}

  /** `true` si es la primera vez que se reclama la clave. */
  async claim(siteId: string, key: string, expiresAtSeconds: number): Promise<boolean> {
    try {
      await this.prisma.captchaRedemption.create({
        data: { cid: key, siteId, expiresAt: new Date(expiresAtSeconds * 1000) },
      });
      return true;
    } catch (e) {
      if (isUniqueViolation(e)) return false;
      throw new GuardianError("STORE_UNAVAILABLE", { cause: e });
    }
  }

  async exists(key: string): Promise<boolean> {
    try {
      return (await this.prisma.captchaRedemption.count({ where: { cid: key } })) > 0;
    } catch (e) {
      throw new GuardianError("STORE_UNAVAILABLE", { cause: e });
    }
  }
}
