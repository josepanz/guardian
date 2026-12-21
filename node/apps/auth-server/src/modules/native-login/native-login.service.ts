// Login nativo sin navegador para apps móviles propias (oleada 20b). Patrón: fachada JSON sobre la
// MISMA máquina de interacción de `/oauth2/authorize` — no hay un flujo paralelo:
//  - `start` valida la solicitud con el validador de `/authorize` (redirect_uri registrada, PKCE S256
//    obligatorio, scope, acr, prompt) y crea la interacción marcada `native`; su id opaco es el `flow_id`;
//  - contraseña, MFA y términos delegan en `InteractionService`/`MfaFlowService`: mismo captcha, mismo
//    bloqueo, misma política de login, mismo rehash y misma auditoría (con `origin: native`);
//  - NUNCA hay grant `password` (ROPC): el final es un authorization code atado a PKCE y a la
//    `redirect_uri` que la app canjea en `POST /oauth2/token` (refresh rotation, DPoP, claims, etc.);
//  - solo clientes `native` + `trustedFirstParty` (apps propias): el resto es 403 `unauthorized_client`;
//  - sin cookies (no hay SSO ni sesión de navegador), de modo que tampoco hay CSRF que defender: la
//    credencial es el `flow_id` (256 bits CSPRNG, HMAC en la base) ligado a un `client_id`.
import { Inject, Injectable, NotFoundException, UnauthorizedException } from "@nestjs/common";
import type { Client } from "@prisma/client";
import { NativeLoginError } from "../../common/http/native-login.error";
import { OAuthError } from "../../common/oauth/oauth-error";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import {
  AppAttestationService,
  type AttestationOffer,
} from "../attestation/app-attestation.service";
import { CaptchaEnforcementService } from "../captcha/captcha-enforcement.service";
import { asConfig } from "../identity/source-config";
import { providerOf, nativeClientIdsOf } from "../federation/federation-provider";
import { AuthorizationCodeIssuer } from "../interaction/authorization-code.issuer";
import {
  AuthorizeRedirectError,
  AuthorizeRequestService,
} from "../interaction/authorize-request.service";
import {
  InteractionService,
  type InteractionNext,
  type LoadedInteraction,
} from "../interaction/interaction.service";
import { MFA_MAX_ATTEMPTS, MfaFlowService } from "../interaction/mfa-flow.service";
import { parseClientMfa } from "../mfa/mfa-policy";
import { MfaService, type VerifyMethod } from "../mfa/mfa.service";
import { OAuthParams } from "../oauth/params";
import { OpaqueTokenService } from "../oauth/opaque-token.service";
import { TenantService } from "../tenants/tenant.service";
import type { LegalDocumentPublic } from "../legal/legal.service";

const ID_MAX = 128;

export interface NativeStartInput {
  readonly clientId: string;
  readonly redirectUri: string;
  readonly scope?: string | undefined;
  readonly codeChallenge: string;
  readonly codeChallengeMethod: string;
  readonly state?: string | undefined;
  readonly nonce?: string | undefined;
  readonly acrValues?: string | undefined;
  readonly prompt?: string | undefined;
}

export interface NativeFactor {
  readonly id: string;
  readonly type: string;
  readonly label: string | null;
  readonly destination: string | null;
}

export type NativeStep =
  | {
      readonly next: "mfa";
      readonly mfa: { readonly factors: readonly NativeFactor[]; readonly recovery: boolean };
    }
  | { readonly next: "terms"; readonly documents: readonly LegalDocumentPublic[] }
  | {
      readonly next: "done";
      readonly code: string;
      readonly state?: string;
      readonly iss: string;
    };

@Injectable()
export class NativeLoginService {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly validator: AuthorizeRequestService,
    private readonly interactions: InteractionService,
    private readonly mfaFlow: MfaFlowService,
    private readonly mfa: MfaService,
    private readonly issuer: AuthorizationCodeIssuer,
    private readonly tenants: TenantService,
    private readonly audit: AuditService,
    private readonly captcha: CaptchaEnforcementService,
    private readonly opaque: OpaqueTokenService,
    private readonly attestation: AppAttestationService,
  ) {}

  /** Nonce que la app debe pasar al SDK del IdP (derivado del flujo con HMAC: sin estado extra). */
  federationNonce(flowId: string): string {
    return this.opaque.hashForStorage("native-fed-nonce", flowId).hash;
  }

  /** Nonces válidos de un flujo (una por versión de master key no retirada). */
  federationNonceCandidates(flowId: string): readonly string[] {
    return this.opaque.candidates("native-fed-nonce", flowId).map((c) => c.hash);
  }

  private async deny(client: Client | null, reason: string): Promise<never> {
    const tenant = client === null ? null : await this.tenants.findActiveById(client.tenantId);
    await this.audit.recordSafe({
      scope: tenant === null ? "scope:global" : `tenant:${tenant.publicId}`,
      ...(tenant === null ? {} : { tenantId: tenant.id }),
      actor: "anonymous",
      action: "native.login.start",
      ...(client === null ? {} : { resource: `client:${client.clientId}` }),
      outcome: "denied",
      reason,
    });
    throw new NativeLoginError("unauthorized_client", 403, reason);
  }

  async start(input: NativeStartInput): Promise<{
    readonly flow_id: string;
    readonly expires_in: number;
    readonly next: "password";
    readonly captcha: unknown;
    readonly attestation: AttestationOffer;
    readonly federation: readonly unknown[];
    readonly federation_nonce?: string;
  }> {
    const client = await this.prisma.client.findFirst({
      where: { clientId: input.clientId.slice(0, 255), deletedAt: null },
    });
    // Cliente inexistente, inactivo, web o no confiable: la misma respuesta (no se enumeran clientes).
    if (client?.status !== "active") return this.deny(null, "NATIVE_CLIENT_UNKNOWN");
    if (client.applicationType !== "native" || !client.trustedFirstParty) {
      return this.deny(client, "NATIVE_CLIENT_NOT_TRUSTED");
    }
    if (client.requireConsent) return this.deny(client, "NATIVE_CONSENT_REQUIRED");
    const tenant = await this.tenants.findActiveById(client.tenantId);
    if (tenant === null) return this.deny(client, "NATIVE_TENANT_INACTIVE");
    if (input.codeChallengeMethod !== "S256") {
      throw new NativeLoginError("invalid_request", 400, "PKCE_METHOD");
    }
    let flowId: string;
    try {
      const params = this.validator.validate(
        client,
        OAuthParams.from({
          response_type: "code",
          client_id: client.clientId,
          redirect_uri: input.redirectUri,
          scope: input.scope ?? "",
          code_challenge: input.codeChallenge,
          code_challenge_method: "S256",
          state: input.state ?? "",
          nonce: input.nonce ?? "",
          acr_values: input.acrValues ?? "",
          prompt: input.prompt ?? "",
        }),
      );
      // Sin pantalla no hay consentimiento ni selección de cuenta que mostrar.
      if (params.prompt.includes("consent") || params.prompt.includes("select_account")) {
        throw new NativeLoginError("invalid_request", 400, "PROMPT_UNSUPPORTED");
      }
      flowId = await this.interactions.beginNative(client, params);
    } catch (e) {
      if (e instanceof AuthorizeRedirectError) {
        throw e.code === "login_required"
          ? new NativeLoginError("login_required", 400, "PROMPT_NONE")
          : new NativeLoginError("invalid_request", 400, `AUTHORIZE_${e.code}`.slice(0, 60));
      }
      if (e instanceof OAuthError) throw new NativeLoginError("invalid_request", 400, e.reason);
      throw e;
    }
    const policy = await this.captcha.policyFor(tenant.id);
    const login = policy.actions.login;
    const sources = (
      await this.prisma.identitySource.findMany({
        where: { tenantId: tenant.id, kind: "oidc_federation", enabled: true },
        orderBy: { priority: "asc" },
      })
    )
      .map((src) => ({ src, cfg: asConfig(src.config) }))
      .filter(({ cfg }) => nativeClientIdsOf(cfg).length > 0);
    return {
      flow_id: flowId,
      expires_in: this.config.oauth.interactionTtlSeconds,
      // Un solo paso de credenciales: un paso "identify" previo revelaría si la cuenta existe.
      next: "password",
      captcha: {
        header: "X-Captcha-Token",
        actions: login === undefined ? {} : { login: { site_key: login.siteKey } },
      },
      attestation: this.attestation.offer(client, flowId),
      federation: sources.map(({ src, cfg }) => ({
        source: src.publicId,
        kind: providerOf(cfg) ?? "oidc",
        name: src.name,
        native_client_ids: nativeClientIdsOf(cfg),
      })),
      ...(sources.length === 0 ? {} : { federation_nonce: this.federationNonce(flowId) }),
    };
  }

  /**
   * Interacción nativa viva del cliente indicado. Inexistente, vencida, de otro cliente o de
   * navegador: siempre 404 (no se distingue). El cliente se revalida en cada paso.
   */
  async load(flowId: string, clientId: string): Promise<LoadedInteraction> {
    const i = await this.interactions.load(flowId.slice(0, ID_MAX));
    if (
      i.params.native !== true ||
      i.client.clientId !== clientId ||
      i.client.applicationType !== "native" ||
      !i.client.trustedFirstParty
    ) {
      throw new NotFoundException();
    }
    return i;
  }

  /** Cuenta un intento fallido del paso actual; al agotarlos la interacción se cierra (hay que reiniciar). */
  async countFailure(i: LoadedInteraction): Promise<void> {
    const counted = await this.prisma.oAuthInteraction.updateMany({
      where: { id: i.row.id, mfaAttempts: { lt: MFA_MAX_ATTEMPTS - 1 } },
      data: { mfaAttempts: { increment: 1 } },
    });
    if (counted.count === 0) {
      await this.prisma.oAuthInteraction.updateMany({
        where: { id: i.row.id, status: { not: "completed" } },
        data: { status: "completed" },
      });
    }
  }

  /**
   * Atestación de app del paso de credenciales (oleada 20c). Una prueba mala cuenta como intento fallido
   * del flujo (limita las llamadas a Google por flujo); "no se pudo verificar" (503) no cuenta.
   */
  async attest(i: LoadedInteraction, evidence: unknown): Promise<void> {
    try {
      await this.attestation.check(i, evidence);
    } catch (e) {
      if (e instanceof NativeLoginError && e.nativeCode === "attestation_failed") {
        await this.countFailure(i);
      }
      throw e;
    }
  }

  async password(
    flowId: string,
    clientId: string,
    username: string,
    password: string,
    ip: string | undefined,
    attestation?: unknown,
  ): Promise<NativeStep> {
    const i = await this.load(flowId, clientId);
    await this.attest(i, attestation);
    try {
      const result = await this.interactions.login(flowId.slice(0, ID_MAX), username, password, ip);
      return await this.advance(i.rawId, result.next);
    } catch (e) {
      if (e instanceof UnauthorizedException) await this.countFailure(i);
      throw e;
    }
  }

  async mfaSend(flowId: string, clientId: string, factorId: string): Promise<void> {
    await this.load(flowId, clientId);
    await this.mfaFlow.sendOtp(flowId.slice(0, ID_MAX), factorId);
  }

  async mfaVerify(
    flowId: string,
    clientId: string,
    method: VerifyMethod,
    code: string,
    factorId: string | undefined,
  ): Promise<NativeStep> {
    await this.load(flowId, clientId);
    const outcome = await this.mfaFlow.verify(flowId.slice(0, ID_MAX), method, code, factorId);
    return this.advance(flowId.slice(0, ID_MAX), outcome.next);
  }

  async acceptTerms(
    flowId: string,
    clientId: string,
    accept: readonly { readonly id: string; readonly version: number }[],
  ): Promise<NativeStep> {
    await this.load(flowId, clientId);
    const id = flowId.slice(0, ID_MAX);
    const { documents } = await this.interactions.termsView(id);
    // Se acepta una versión concreta: si el documento cambió mientras la app lo mostraba, se reintenta.
    const covered = documents.every((d) =>
      accept.some((a) => a.id === d.id && a.version === d.version),
    );
    if (!covered) throw new NativeLoginError("invalid_request", 400, "TERMS_VERSION_MISMATCH");
    const next = await this.interactions.acceptTerms(
      id,
      accept.map((a) => a.id),
    );
    return this.advance(id, next);
  }

  async declineTerms(flowId: string, clientId: string): Promise<never> {
    await this.load(flowId, clientId);
    await this.interactions.declineTerms(flowId.slice(0, ID_MAX));
    throw new NativeLoginError("access_denied", 403, "TERMS_DECLINED");
  }

  /** Traduce el siguiente paso de la interacción a la respuesta JSON del login nativo. */
  async advance(id: string, next: InteractionNext): Promise<NativeStep> {
    const i = await this.interactions.load(id);
    switch (next.next) {
      case "mfa":
        return this.mfaStep(i);
      case "terms":
        return { next: "terms", ...(await this.interactions.termsView(id)) };
      case "notice": // sin pantalla no hay aviso que mostrar: el aviso no bloquea
      case "resume": {
        const done = await this.issuer.issueNative(id);
        return {
          next: "done",
          code: done.code,
          ...(done.state === null ? {} : { state: done.state }),
          iss: done.iss,
        };
      }
      case "consent":
      case "redirect":
        // El consentimiento no existe en el flujo nativo (cliente de confianza sin consentimiento).
        throw new NativeLoginError("access_denied", 403, "NATIVE_CONSENT_UNSUPPORTED");
    }
  }

  private async mfaStep(i: LoadedInteraction): Promise<NativeStep> {
    const user = await this.interactions.pendingUser(i);
    if (user === null) throw new NotFoundException();
    const state = await this.mfa.describe(user, i.tenant, parseClientMfa(i.client.mfa));
    // Registrar un factor necesita pantallas (QR, passkey): se hace con el flujo de navegador.
    if (state.mustEnroll) throw new NativeLoginError("mfa_enrollment_required", 403, "MFA_ENROLL");
    // WebAuthn no se ofrece en el flujo nativo (necesita el origen de una página web).
    const factors = state.methods.filter((m) => m.type !== "webauthn");
    if (factors.length === 0 && !state.recovery) {
      throw new NativeLoginError("mfa_enrollment_required", 403, "MFA_NO_NATIVE_FACTOR");
    }
    return {
      next: "mfa",
      mfa: {
        factors: factors.map((f) => ({
          id: f.id,
          type: f.type,
          label: f.label,
          destination: f.destination,
        })),
        recovery: state.recovery,
      },
    };
  }
}
