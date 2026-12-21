// Segundo factor dentro de una interacción de login o de step-up. Patrón: máquina de estados sobre
// `OAuthInteraction` — la interacción `pending` con `pendingUserId` espera un factor; cada
// verificación correcta cierra el login (`finishLogin`) con los `amr` acumulados, de modo que la
// sesión y los tokens llevan `amr`/`acr` reales. Reglas:
//  - intentos fallidos acotados por interacción (`MFA_MAX_ATTEMPTS`): al agotarlos la interacción
//    se cierra y hay que empezar de nuevo (frena la fuerza bruta de un TOTP de 6 dígitos);
//  - el challenge de WebAuthn se guarda en la interacción y se consume una sola vez, con TTL corto;
//  - enrolar solo está permitido sin factor usable previo (ver `MfaService.canEnroll`);
//  - la respuesta de error es siempre 401 genérico: no distingue código inválido de vencido.
import { Injectable, NotFoundException, UnauthorizedException } from "@nestjs/common";
import type { MfaFactor, Tenant, User } from "@prisma/client";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import { type ClientMfaPolicy, type FactorKind, parseClientMfa } from "../mfa/mfa-policy";
import { MfaService, type MfaStateView, type VerifyMethod } from "../mfa/mfa.service";
import { WebAuthnService } from "../mfa/webauthn.service";
import {
  InteractionService,
  type LoadedInteraction,
  type LoginResult,
} from "./interaction.service";

export const MFA_MAX_ATTEMPTS = 5;
const CHALLENGE_TTL_MS = 5 * 60_000;

/** Política MFA del cliente de la interacción (nada si no la tiene). */
const clientMfa = (p: Pending): ClientMfaPolicy | undefined => parseClientMfa(p.i.client.mfa);

interface Pending {
  readonly i: LoadedInteraction;
  readonly user: User;
  readonly tenant: Tenant;
}

export type MfaOutcome = LoginResult & { readonly recoveryCodes?: readonly string[] };

@Injectable()
export class MfaFlowService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly interactions: InteractionService,
    private readonly mfa: MfaService,
    private readonly webauthn: WebAuthnService,
    private readonly audit: AuditService,
  ) {}

  private async pending(id: string): Promise<Pending> {
    const i = await this.interactions.load(id);
    if (i.row.status !== "pending" || i.row.pendingUserId === null) throw new NotFoundException();
    const user = await this.interactions.pendingUser(i);
    if (user === null) throw new NotFoundException();
    return { i, user, tenant: i.tenant };
  }

  private async record(p: Pending, action: string, ok: boolean, reason?: string): Promise<void> {
    await this.audit.recordSafe({
      scope: `tenant:${p.tenant.publicId}`,
      tenantId: p.tenant.id,
      actor: `user:${p.user.publicId}`,
      action,
      resource: `client:${p.i.client.clientId}`,
      outcome: ok ? "success" : "failure",
      ...(reason === undefined ? {} : { reason }),
      ...(p.i.params.native === true ? { origin: "native" } : {}),
    });
  }

  /** Cuenta un fallo; al agotar los intentos cierra la interacción. Siempre responde 401. */
  private async failure(p: Pending, action: string, reason: string): Promise<never> {
    await this.record(p, action, false, reason);
    const counted = await this.prisma.oAuthInteraction.updateMany({
      where: { id: p.i.row.id, mfaAttempts: { lt: MFA_MAX_ATTEMPTS - 1 } },
      data: { mfaAttempts: { increment: 1 } },
    });
    if (counted.count === 0) {
      await this.prisma.oAuthInteraction.updateMany({
        where: { id: p.i.row.id, status: "pending" },
        data: { status: "completed" },
      });
    }
    throw new UnauthorizedException();
  }

  private async complete(
    p: Pending,
    action: string,
    tokens: readonly string[],
    recoveryCodes?: readonly string[],
  ): Promise<MfaOutcome> {
    await this.record(p, action, true);
    const amr = [...new Set([...p.i.row.pendingAmr, ...tokens])];
    const result = await this.interactions.finishLogin(p.i, p.user, amr);
    return { ...result, ...(recoveryCodes === undefined ? {} : { recoveryCodes }) };
  }

  async state(id: string): Promise<MfaStateView & { readonly stepUp: boolean }> {
    const p = await this.pending(id);
    return {
      ...(await this.mfa.describe(p.user, p.tenant, clientMfa(p))),
      stepUp: p.i.row.pendingStepUp,
    };
  }

  // ------------------------------------------------------------------ verificación

  async sendOtp(id: string, factorId: string): Promise<void> {
    const p = await this.pending(id);
    if (!(await this.mfa.sendLoginOtp(p.user, p.tenant, factorId, clientMfa(p))))
      throw new NotFoundException();
  }

  async verify(
    id: string,
    method: VerifyMethod,
    code: string,
    factorId: string | undefined,
  ): Promise<MfaOutcome> {
    const p = await this.pending(id);
    const tokens = await this.mfa.verify(p.user, p.tenant, method, code, factorId, clientMfa(p));
    if (tokens === undefined) return this.failure(p, `mfa.verify.${method}`, "MFA_INVALID");
    return this.complete(p, `mfa.verify.${method}`, tokens);
  }

  private async issueChallenge(p: Pending, challenge: string): Promise<void> {
    await this.prisma.oAuthInteraction.update({
      where: { id: p.i.row.id },
      data: {
        mfaChallenge: challenge,
        mfaChallengeExpiresAt: new Date(this.clock.nowDate().getTime() + CHALLENGE_TTL_MS),
      },
    });
  }

  /** Consume el challenge vigente (un solo uso); `undefined` si no hay o venció. */
  private async takeChallenge(p: Pending): Promise<string | undefined> {
    const row = await this.prisma.oAuthInteraction.findFirst({ where: { id: p.i.row.id } });
    const challenge = row?.mfaChallenge ?? null;
    const expiresAt = row?.mfaChallengeExpiresAt ?? null;
    if (challenge === null || expiresAt === null) return undefined;
    const claimed = await this.prisma.oAuthInteraction.updateMany({
      where: { id: p.i.row.id, mfaChallenge: challenge },
      data: { mfaChallenge: null, mfaChallengeExpiresAt: null },
    });
    return claimed.count === 1 && expiresAt.getTime() > this.clock.nowDate().getTime()
      ? challenge
      : undefined;
  }

  async webauthnOptions(id: string): Promise<unknown> {
    const p = await this.pending(id);
    const state = await this.mfa.describe(p.user, p.tenant, clientMfa(p));
    if (!state.methods.some((m) => m.type === "webauthn")) throw new NotFoundException();
    const options = await this.webauthn.authenticationOptions(p.user.id);
    await this.issueChallenge(p, options.challenge);
    return options;
  }

  async webauthnVerify(id: string, response: unknown): Promise<MfaOutcome> {
    const p = await this.pending(id);
    const state = await this.mfa.describe(p.user, p.tenant, clientMfa(p));
    const challenge = await this.takeChallenge(p);
    const ok =
      challenge !== undefined &&
      state.methods.some((m) => m.type === "webauthn") &&
      (await this.webauthn.authenticate(p.user.id, response, challenge));
    if (!ok) return this.failure(p, "mfa.verify.webauthn", "MFA_INVALID");
    return this.complete(p, "mfa.verify.webauthn", this.mfa.webauthnAmr());
  }

  // ------------------------------------------------------------------ enrolamiento

  private async allowEnroll(p: Pending, type: FactorKind): Promise<void> {
    if (!(await this.mfa.canEnroll(p.user, p.tenant, type, clientMfa(p))))
      throw new NotFoundException();
  }

  async enrollTotp(id: string) {
    const p = await this.pending(id);
    await this.allowEnroll(p, "totp");
    const enrollment = await this.mfa.enrollTotp(p.user);
    return {
      factorId: enrollment.factor.publicId,
      otpauthUri: enrollment.otpauthUri,
      secret: enrollment.secretBase32,
    };
  }

  private async finishEnroll(
    p: Pending,
    factor: MfaFactor | null,
    type: FactorKind,
    tokens: readonly string[],
  ): Promise<MfaOutcome> {
    if (factor === null) return this.failure(p, `mfa.enroll.${type}`, "MFA_ENROLL_INVALID");
    const recoveryCodes = await this.mfa.finishEnrollment(p.user, p.tenant, type);
    return this.complete(p, `mfa.enroll.${type}`, tokens, recoveryCodes);
  }

  async confirmTotp(id: string, factorId: string, code: string): Promise<MfaOutcome> {
    const p = await this.pending(id);
    await this.allowEnroll(p, "totp");
    const factor = await this.mfa.confirmTotp(p.user, factorId, code);
    return this.finishEnroll(p, factor, "totp", ["otp", "mfa"]);
  }

  async enrollOtp(id: string, type: "email" | "sms", phone: string | undefined) {
    const p = await this.pending(id);
    await this.allowEnroll(p, type);
    const factor = await this.mfa.enrollOtp(p.user, p.tenant, type, phone);
    if (factor === null) throw new NotFoundException();
    return { factorId: factor.publicId, destination: factor.destinationMasked };
  }

  async confirmOtp(id: string, factorId: string, code: string): Promise<MfaOutcome> {
    const p = await this.pending(id);
    const factor = await this.mfa.confirmOtp(p.user, p.tenant, factorId, code, clientMfa(p));
    return this.finishEnroll(p, factor, factor?.type ?? "email", [
      factor?.type === "sms" ? "sms" : "otp",
      "mfa",
    ]);
  }

  async enrollWebauthnOptions(id: string): Promise<unknown> {
    const p = await this.pending(id);
    await this.allowEnroll(p, "webauthn");
    const options = await this.webauthn.registrationOptions(p.user);
    await this.issueChallenge(p, options.challenge);
    return options;
  }

  async enrollWebauthnVerify(
    id: string,
    response: unknown,
    label: string | undefined,
  ): Promise<MfaOutcome> {
    const p = await this.pending(id);
    await this.allowEnroll(p, "webauthn");
    const challenge = await this.takeChallenge(p);
    const factor =
      challenge === undefined
        ? undefined
        : await this.webauthn.register(p.user, response, challenge, label ?? "Passkey");
    return this.finishEnroll(p, factor ?? null, "webauthn", this.mfa.webauthnAmr());
  }
}
