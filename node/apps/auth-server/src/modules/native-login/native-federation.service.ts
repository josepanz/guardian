// Login nativo con `id_token` de Google/Apple (oleada 20b). La app obtiene el `id_token` con el SDK
// nativo del IdP y lo entrega acá; el servidor lo verifica y recién entonces corre EXACTAMENTE la
// misma lógica que el callback web (`FederationService.loginWithClaims`: JIT, vínculo por email
// verificado, MFA, auditoría) para cerrar la interacción y emitir el authorization code.
// Verificación (fail-closed, sin confiar en nada del cliente):
//  - firma con la JWKS del emisor de la fuente y algoritmos permitidos (nunca `none` ni simétricos);
//  - `iss` = emisor de la fuente (Google también publica `accounts.google.com` sin esquema);
//  - `aud` ∈ `nativeClientIds` de la fuente (los client IDs de iOS/Android; no el client web);
//  - `exp`/`iat`/`nbf` con el skew configurado; `sub` obligatorio;
//  - `nonce` ligado al flujo: Google lo copia literal, Apple pone su SHA-256 hexadecimal;
//  - `hd` si la fuente restringe dominios de Workspace;
//  - un `id_token` se acepta UNA sola vez (hash del token en el almacén anti-replay, TTL = exp).
import { createHash } from "node:crypto";
import { Inject, Injectable, Logger } from "@nestjs/common";
import type { IdentitySource } from "@prisma/client";
import { GuardianError, sha256B64u, verifyJwtWithJwks } from "@josepanz/guardian-core";
import { NativeLoginError } from "../../common/http/native-login.error";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import {
  APPLE_ISSUER,
  GOOGLE_ISSUER,
  hostedDomainAllowed,
  nativeClientIdsOf,
  providerOf,
} from "../federation/federation-provider";
import { FederationService } from "../federation/federation.service";
import { asConfig, cfgString, cfgStrings } from "../identity/source-config";
import { JtiService } from "../oauth/jti.service";
import { NativeLoginService, type NativeStep } from "./native-login.service";

const ALLOWED_ALGS = new Set(["RS256", "ES256", "EdDSA"]);
const DEFAULT_ALGS = ["RS256", "ES256"];
const ID_TOKEN_MAX = 8192;

export interface NativeFederatedInput {
  readonly clientId: string;
  readonly sourceId: string;
  readonly idToken: string;
  /** Nonce que la app dice haber pasado al SDK; si viene, debe ser el del flujo. */
  readonly nonce?: string | undefined;
  /** Solo Apple, primer login: `{ name: { firstName, lastName } }`. NO verificado. */
  readonly user?: Readonly<Record<string, unknown>> | undefined;
  /** Prueba de atestación de app (cuerpo o cabecera); ver `AppAttestationService`. */
  readonly attestation?: unknown;
}

@Injectable()
export class NativeFederationService {
  private readonly logger = new Logger(NativeFederationService.name);

  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly native: NativeLoginService,
    private readonly federation: FederationService,
    private readonly jti: JtiService,
    private readonly audit: AuditService,
  ) {}

  async login(flowId: string, input: NativeFederatedInput): Promise<NativeStep> {
    const i = await this.native.load(flowId, input.clientId);
    if (i.row.status !== "pending")
      throw new NativeLoginError("invalid_request", 400, "FLOW_STATE");
    await this.native.attest(i, input.attestation);
    const source = await this.prisma.identitySource.findFirst({
      where: {
        publicId: input.sourceId.slice(0, 64),
        tenantId: i.tenant.id,
        kind: "oidc_federation",
        enabled: true,
      },
    });
    if (source === null) throw new NativeLoginError("invalid_request", 400, "SOURCE_UNKNOWN");
    const cfg = asConfig(source.config);
    // Una fuente sin `nativeClientIds` no acepta id_tokens nativos (el login web sigue igual).
    if (nativeClientIdsOf(cfg).length === 0) {
      throw new NativeLoginError("invalid_request", 400, "SOURCE_NOT_NATIVE");
    }
    const fail = async (reason: string): Promise<never> => {
      await this.native.countFailure(i);
      await this.audit.recordSafe({
        scope: `tenant:${i.tenant.publicId}`,
        tenantId: i.tenant.id,
        actor: "anonymous",
        action: "login",
        resource: `client:${i.client.clientId}`,
        outcome: "failure",
        reason,
        origin: "native",
      });
      throw new NativeLoginError("invalid_grant", 401, reason);
    };
    if (
      input.idToken.length > ID_TOKEN_MAX ||
      (input.nonce !== undefined &&
        !this.native.federationNonceCandidates(i.rawId).includes(input.nonce))
    ) {
      return fail("FEDERATION_NONCE");
    }
    let payload: Readonly<Record<string, unknown>>;
    try {
      payload = await this.verify(i.rawId, source, input.idToken);
    } catch (e) {
      return fail(e instanceof GuardianError ? e.code.slice(0, 60) : "FEDERATION_FAILED");
    }
    // Anti-replay: el mismo id_token no entra dos veces (ni siquiera en otro flujo).
    const exp = payload.exp as number;
    const fresh = await this.jti.consume(
      `native-id-token:${source.id}`,
      sha256B64u(input.idToken),
      new Date((exp + this.config.signing.clockSkewSeconds) * 1000),
    );
    if (!fresh) return fail("FEDERATION_REPLAY");
    let login;
    try {
      login = await this.federation.loginWithClaims(
        i,
        source,
        payload,
        input.user === undefined ? undefined : JSON.stringify(input.user),
      );
    } catch (e) {
      this.logger.warn(
        `Login nativo federado rechazado (${e instanceof Error ? e.name : "ERROR"})`,
      );
      return fail("FEDERATION_FAILED");
    }
    if (login === null) return fail("FEDERATION_NO_USER");
    return this.native.advance(i.rawId, login.next);
  }

  /** Firma, emisor, audiencia, tiempos, nonce y `hd` del id_token. Lanza `GuardianError` si algo falla. */
  private async verify(
    flowId: string,
    source: IdentitySource,
    idToken: string,
  ): Promise<Readonly<Record<string, unknown>>> {
    const cfg = asConfig(source.config);
    const issuer = cfgString(cfg, "issuer");
    if (issuer === undefined) throw new GuardianError("FEDERATION_CONFIG");
    const algorithms = cfgStrings(cfg, "allowedAlgs").filter((a) => ALLOWED_ALGS.has(a));
    const { payload } = verifyJwtWithJwks(idToken, await this.federation.jwksFor(source, cfg), {
      algorithms: algorithms.length > 0 ? algorithms : DEFAULT_ALGS,
    });
    const issuers = issuer === GOOGLE_ISSUER ? [GOOGLE_ISSUER, "accounts.google.com"] : [issuer];
    const wanted = nativeClientIdsOf(cfg);
    const now = this.clock.nowSeconds();
    const skew = Math.min(this.config.signing.clockSkewSeconds, 120);
    const aud = payload.aud;
    const audiences = (Array.isArray(aud) ? aud : [aud]).filter(
      (a): a is string => typeof a === "string",
    );
    const { exp, iat, nbf } = payload;
    if (typeof payload.iss !== "string" || !issuers.includes(payload.iss)) {
      throw new GuardianError("FEDERATION_ISS");
    }
    if (!audiences.some((a) => wanted.includes(a))) throw new GuardianError("FEDERATION_AUD");
    if (
      audiences.length > 1 &&
      (typeof payload.azp !== "string" || !wanted.includes(payload.azp))
    ) {
      throw new GuardianError("FEDERATION_AZP");
    }
    if (typeof exp !== "number" || now >= exp + skew) throw new GuardianError("FEDERATION_EXP");
    if (typeof iat !== "number" || iat > now + skew) throw new GuardianError("FEDERATION_IAT");
    if (typeof nbf === "number" && now < nbf - skew) throw new GuardianError("FEDERATION_NBF");
    if (typeof payload.sub !== "string" || payload.sub === "") {
      throw new GuardianError("FEDERATION_SUB");
    }
    const nonces = this.native.federationNonceCandidates(flowId);
    const apple = providerOf(cfg) === "apple" || issuer === APPLE_ISSUER;
    const given = payload.nonce;
    const nonceOk =
      typeof given === "string" &&
      nonces.some(
        (n) => (apple ? createHash("sha256").update(n, "utf8").digest("hex") : n) === given,
      );
    if (!nonceOk) throw new GuardianError("FEDERATION_NONCE");
    if (!hostedDomainAllowed(cfg, payload)) throw new GuardianError("FEDERATION_HD");
    return payload;
  }
}
