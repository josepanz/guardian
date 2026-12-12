// Passkey como primer factor (login sin contraseña), habilitable por tenant (`settings.auth.
// passkeyLogin`). Patrón: máquina de estados sobre la interacción, igual que el segundo factor:
//  - `options` genera un challenge de credencial DESCUBRIBLE (sin `allowCredentials`: el usuario no
//    escribe su correo) y lo guarda en la interacción, de un solo uso y con TTL corto;
//  - `verify` consume el challenge, verifica la aserción (verificación de usuario obligatoria,
//    contador que solo avanza) y recién ahí cierra el login con `amr` `hwk` + `mfa`: la passkey con
//    verificación de usuario es posesión + inherencia/conocimiento, resistente a phishing (acr 3);
//  - los fallos cuentan contra el mismo tope de intentos de la interacción y responden siempre un
//    401 genérico, sin distinguir credencial desconocida de firma inválida.
import { Injectable, NotFoundException, UnauthorizedException } from "@nestjs/common";
import type { User } from "@prisma/client";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import { MfaService } from "../mfa/mfa.service";
import { WebAuthnService } from "../mfa/webauthn.service";
import { parseAuthSettings } from "../tenants/auth-settings";
import {
  InteractionService,
  type LoadedInteraction,
  type LoginResult,
} from "./interaction.service";
import { MFA_MAX_ATTEMPTS } from "./mfa-flow.service";

const CHALLENGE_TTL_MS = 5 * 60_000;

/** `amr` de un login con passkey: llave de hardware/plataforma + factor múltiple. */
export const PASSKEY_AMR: readonly string[] = ["hwk", "mfa"];

@Injectable()
export class PasskeyLoginService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly interactions: InteractionService,
    private readonly mfa: MfaService,
    private readonly webauthn: WebAuthnService,
    private readonly audit: AuditService,
  ) {}

  /** Interacción de login sin primer factor todavía, de un tenant con passkey habilitado. */
  private async eligible(id: string): Promise<LoadedInteraction> {
    const i = await this.interactions.load(id);
    if (
      i.row.status !== "pending" ||
      i.row.pendingUserId !== null ||
      !parseAuthSettings(i.tenant.settings).passkeyLogin
    ) {
      throw new NotFoundException();
    }
    return i;
  }

  async options(id: string): Promise<unknown> {
    const i = await this.eligible(id);
    const options = await this.webauthn.discoverableOptions();
    await this.prisma.oAuthInteraction.update({
      where: { id: i.row.id },
      data: {
        mfaChallenge: options.challenge,
        mfaChallengeExpiresAt: new Date(this.clock.nowDate().getTime() + CHALLENGE_TTL_MS),
      },
    });
    return options;
  }

  /** Consume el challenge vigente (un solo uso); `undefined` si no hay o venció. */
  private async takeChallenge(i: LoadedInteraction): Promise<string | undefined> {
    const row = await this.prisma.oAuthInteraction.findFirst({ where: { id: i.row.id } });
    const challenge = row?.mfaChallenge ?? null;
    const expiresAt = row?.mfaChallengeExpiresAt ?? null;
    if (challenge === null || expiresAt === null) return undefined;
    const claimed = await this.prisma.oAuthInteraction.updateMany({
      where: { id: i.row.id, mfaChallenge: challenge },
      data: { mfaChallenge: null, mfaChallengeExpiresAt: null },
    });
    return claimed.count === 1 && expiresAt.getTime() > this.clock.nowDate().getTime()
      ? challenge
      : undefined;
  }

  private async usable(userId: string, i: LoadedInteraction): Promise<User | null> {
    const user = await this.prisma.user.findFirst({
      where: { id: userId, tenantId: i.tenant.id, status: "active", deletedAt: null },
    });
    if (user === null) return null;
    if (user.lockedUntil !== null && user.lockedUntil.getTime() > this.clock.nowDate().getTime()) {
      return null;
    }
    return (await this.mfa.passkeyLoginAllowed(user, i.tenant)) ? user : null;
  }

  private async failure(i: LoadedInteraction, reason: string): Promise<never> {
    await this.audit.recordSafe({
      scope: `tenant:${i.tenant.publicId}`,
      tenantId: i.tenant.id,
      actor: "anonymous",
      action: "login.passkey",
      resource: `client:${i.client.clientId}`,
      outcome: "failure",
      reason,
    });
    const counted = await this.prisma.oAuthInteraction.updateMany({
      where: { id: i.row.id, mfaAttempts: { lt: MFA_MAX_ATTEMPTS - 1 } },
      data: { mfaAttempts: { increment: 1 } },
    });
    if (counted.count === 0) {
      await this.prisma.oAuthInteraction.updateMany({
        where: { id: i.row.id, status: "pending" },
        data: { status: "completed" },
      });
    }
    throw new UnauthorizedException();
  }

  async verify(id: string, response: unknown): Promise<LoginResult> {
    const i = await this.eligible(id);
    const challenge = await this.takeChallenge(i);
    const userId =
      challenge === undefined
        ? undefined
        : await this.webauthn.authenticateByCredential(i.tenant.id, response, challenge);
    const user = userId === undefined ? null : await this.usable(userId, i);
    if (user === null) return this.failure(i, "PASSKEY_INVALID");
    await this.prisma.user.update({
      where: { id: user.id },
      data: { failedLoginCount: 0, lockedUntil: null, lastLoginAt: this.clock.nowDate() },
    });
    return this.interactions.finishLogin(i, user, PASSKEY_AMR);
  }
}
