// Challenge de WebAuthn de un solo uso fuera de una interacción de login (autoservicio de cuenta).
// Patrón: store efímero sobre `JtiRecord` (clave única + vencimiento, purgado por el job existente):
// `issue` guarda el challenge generado por la librería y `take` lo consume de forma atómica
// (`deleteMany` por clave: solo un request gana), acotado al usuario y al propósito.
import { Injectable } from "@nestjs/common";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";

export const CHALLENGE_TTL_SECONDS = 300;

export type ChallengePurpose = "register";

@Injectable()
export class WebauthnChallengeService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
  ) {}

  private scope(userId: string, purpose: ChallengePurpose): string {
    return `webauthn:${purpose}:${userId}`;
  }

  /** Guarda el challenge; descarta cualquiera previo del mismo usuario y propósito. */
  async issue(userId: string, purpose: ChallengePurpose, challenge: string): Promise<void> {
    const scope = this.scope(userId, purpose);
    await this.prisma.jtiRecord.deleteMany({ where: { scope } });
    await this.prisma.jtiRecord.create({
      data: {
        scope,
        jti: challenge,
        expiresAt: new Date(this.clock.nowDate().getTime() + CHALLENGE_TTL_SECONDS * 1000),
      },
    });
  }

  /** Consume el challenge vigente (un solo uso); `undefined` si no hay o venció. */
  async take(userId: string, purpose: ChallengePurpose): Promise<string | undefined> {
    const row = await this.prisma.jtiRecord.findFirst({
      where: { scope: this.scope(userId, purpose) },
    });
    if (row === null) return undefined;
    const claimed = await this.prisma.jtiRecord.deleteMany({
      where: { scope: row.scope, jti: row.jti },
    });
    return claimed.count === 1 && row.expiresAt.getTime() > this.clock.nowDate().getTime()
      ? row.jti
      : undefined;
  }
}
