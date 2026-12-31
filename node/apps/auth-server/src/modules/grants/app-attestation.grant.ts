// Grant `urn:guardian:grant-type:app-attestation`: token de cliente sin usuario para la app oficial.
// Patrón: strategy. El cliente es nativo y público (no hay secreto que extraer del binario): lo que
// prueba es la atestación de la app (Play Integrity / App Attest) sobre un desafío de un solo uso, con
// los mismos verificadores que el login nativo. Scope y audiencia como en `client_credentials`; `sub`
// es el client_id; sin refresh ni id_token. En `enforce` sin prueba válida no hay token; en `shadow` se
// emite igual con `att_verdict: "fail"` (ese token NO prueba nada); en `off` el grant se rechaza.
// Límites: ver `AppAttestationRateLimiter` (por IP, y por cliente solo contra los fallos). DPoP lo
// resuelve el token endpoint igual que en los demás grants: con prueba válida el token sale ligado
// (`cnf.jkt`, `token_type: DPoP`).
import { Inject, Injectable } from "@nestjs/common";
import { OAuthError } from "../../common/oauth/oauth-error";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { AppAttestationService, parseEvidence } from "../attestation/app-attestation.service";
import { parseAttestation } from "../attestation/attestation-config";
import { resolveAudience, resolveScope } from "../oauth/resolve";
import type { OAuthParams } from "../oauth/params";
import { TokenIssuerService } from "../tokens/token-issuer.service";
import { AppAttestationChallengeService } from "./app-attestation-challenge.service";
import { AppAttestationRateLimiter } from "./app-attestation-rate-limiter";
import { GRANT, GrantHandler, type GrantContext, type TokenResult } from "./grant";

const EVIDENCE_PARAMS = [
  "integrity_token",
  "key_id",
  "attestation_object",
  "assertion",
  "client_data_hash",
] as const;

/** Mismo lector (y mismos límites) que el login nativo, armado desde los parámetros del formulario. */
function evidenceOf(platform: "android" | "ios", params: OAuthParams) {
  if (!EVIDENCE_PARAMS.some((p) => params.has(p))) return undefined;
  return parseEvidence(
    Object.fromEntries([
      ["platform", platform],
      ...EVIDENCE_PARAMS.map((p) => [p, params.get(p)] as const),
    ]),
  );
}

@Injectable()
export class AppAttestationGrant extends GrantHandler {
  readonly grantType = GRANT.appAttestation;

  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly attestation: AppAttestationService,
    private readonly challenges: AppAttestationChallengeService,
    private readonly limiter: AppAttestationRateLimiter,
    private readonly issuer: TokenIssuerService,
  ) {
    super();
  }

  async handle(ctx: GrantContext): Promise<TokenResult> {
    const { client, tenant, params } = ctx;
    await this.limiter.ip("token", ctx.ip);
    await this.limiter.client("token", client.id);
    await this.limiter.guard(client.id, ctx.ip);
    if (client.applicationType !== "native" || client.type !== "public" || ctx.method !== "none") {
      throw new OAuthError("unauthorized_client", { reason: "ATTEST_CLIENT_NOT_NATIVE" });
    }
    const cfg = parseAttestation(client.attestation);
    if (cfg === undefined) {
      throw new OAuthError("unauthorized_client", { reason: "ATTEST_MODE_OFF" });
    }
    const challenge = params.require("challenge");
    const platform = params.require("platform");
    if (platform !== "android" && platform !== "ios") {
      throw new OAuthError("invalid_request", { reason: "PLATFORM" });
    }
    // Scope y audiencia antes de consumir el desafío: un pedido mal armado no lo quema.
    const scope = resolveScope(params.get("scope"), client.scopes);
    const audience = resolveAudience(client, params);

    const target = { client, tenant, mode: cfg.mode, origin: "token" } as const;
    const rejected = await this.challenges.redeem(client.id, challenge);
    if (rejected !== undefined) {
      await this.attestation.record(target, { ok: false, reason: rejected, unavailable: false });
      await this.limiter.failure(client.id, ctx.ip);
      throw new OAuthError("invalid_grant", { reason: rejected });
    }
    const outcome = await this.attestation.evaluate(target, cfg, evidenceOf(platform, params), [
      challenge,
    ]);
    if (!outcome.ok && cfg.mode === "enforce") {
      // Un proveedor caído no es culpa de la IP: solo la prueba rechazada cuenta como fallo.
      if (!outcome.unavailable) await this.limiter.failure(client.id, ctx.ip);
      throw new OAuthError(outcome.unavailable ? "temporarily_unavailable" : "invalid_grant", {
        reason: outcome.reason,
      });
    }

    const issued = await this.issuer.issueAccessToken({
      client,
      tenant,
      subject: client.clientId,
      audience,
      scope,
      amr: ["attest"],
      attestation: { platform, verdict: outcome.ok ? "pass" : "fail" },
      ttlSeconds: this.config.attestation.tokenTtlSeconds,
      dpopJkt: ctx.dpopJkt,
    });
    return {
      accessToken: issued.token,
      tokenType: ctx.dpopJkt === undefined ? "Bearer" : "DPoP",
      expiresIn: issued.expiresIn,
      scope,
    };
  }
}
