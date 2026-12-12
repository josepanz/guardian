// Códigos de recuperación (spec/OTP.md §4). Patrón: servicio de dominio sobre el core — 10 códigos
// de un solo uso con Argon2id (`hashRecoveryCode`). Se muestran UNA vez. Regenerar borra los
// anteriores en la misma transacción; consumir es atómico (`updateMany where usedAt is null`).
import { Injectable } from "@nestjs/common";
import {
  generateRecoveryCodes,
  hashRecoveryCode,
  verifyRecoveryCode,
} from "@josepanz/guardian-core";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";

@Injectable()
export class RecoveryService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
  ) {}

  /** Genera 10 códigos nuevos e invalida los anteriores. Devuelve los códigos en claro (una vez). */
  async regenerate(tenantId: string, userId: string): Promise<string[]> {
    const codes = generateRecoveryCodes();
    const hashes = await Promise.all(codes.map((c) => hashRecoveryCode(c)));
    await this.prisma.$transaction(async (tx) => {
      await tx.recoveryCode.deleteMany({ where: { userId } });
      for (const codeHash of hashes) {
        await tx.recoveryCode.create({ data: { tenantId, userId, codeHash } });
      }
    });
    return codes;
  }

  remaining(userId: string): Promise<number> {
    return this.prisma.recoveryCode.count({ where: { userId, usedAt: null } });
  }

  /** Consume el código si coincide con uno sin usar. Formato inválido o ajeno es `false`. */
  async consume(userId: string, code: string): Promise<boolean> {
    const rows = await this.prisma.recoveryCode.findMany({ where: { userId, usedAt: null } });
    for (const row of rows) {
      if (!(await verifyRecoveryCode(row.codeHash, code))) continue;
      const claimed = await this.prisma.recoveryCode.updateMany({
        where: { id: row.id, usedAt: null },
        data: { usedAt: this.clock.nowDate() },
      });
      return claimed.count === 1;
    }
    return false;
  }
}
