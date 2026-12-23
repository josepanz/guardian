// Fuente `oidc-federation`: IdP OIDC externo con authorization_code + PKCE S256 + `state` + `nonce`
// y aprovisionamiento JIT. Patrón: servicio de flujo en dos pasos (start / complete) con una
// transacción persistida (`FederationTransaction`):
//  - `state` solo como HMAC con clave; verificador PKCE, `nonce` e `interaction_id` cifrados con
//    GEE-1 (contexto federation_transaction.secret_ciphertext); un solo uso atómico;
//  - el `id_token` se verifica con la JWKS del IdP (estática en la config o `jwksUri` por la
//    allowlist de salida), algoritmos permitidos (nunca `none` ni simétricos), `iss`, `aud`,
//    `azp`, `exp`, `iat` y `nonce`;
//  - el email del IdP solo habilita el JIT si viene verificado (`email_verified`), salvo que la
//    fuente declare `trustUnverifiedEmail`;
//  - MFA: la fuente declara `federatedMfaPolicy` (`trust_idp_amr` | `require_local_mfa`, default el
//    segundo); solo con confianza explícita Y `amr` fuerte del IdP se omite el factor local;
//  - binding al navegador (login CSRF, RFC 6749 §10.12): `start` fija una cookie `__Secure-gd_fed_<id>`
//    y `complete` la exige antes de canjear el código (ver `federation-binding.ts`);
//  - toda falla vuelve a login-ui con un error genérico; el texto del IdP nunca sale;
//  - variantes de proveedor (`config.provider`, oleada 19c): Google (`hd` de Workspace) y Apple
//    (`client_secret` JWT ES256, callback `form_post` con `user` no verificado, `audiences`,
//    `email_verified` como texto); ver `federation-provider.ts` y `apple-client-secret.ts`.
import { Inject, Injectable, Logger, NotFoundException } from "@nestjs/common";
import type {
  FederationTransaction,
  IdentitySource as IdentitySourceRow,
  User,
} from "@prisma/client";
import {
  GuardianError,
  decrypt,
  encrypt,
  pkceS256Challenge,
  randomToken,
  verifyJwtWithJwks,
  type PublicJwk,
} from "@josepanz/guardian-core";
import { parseCookies } from "../../common/http/cookies";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { KeyRingService } from "../../core/crypto/key-ring.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import {
  asConfig,
  cfgBool,
  cfgString,
  cfgStrings,
  type ConfigObject,
} from "../identity/source-config";
import { SourceSecretService } from "../identity/source-secret.service";
import {
  InteractionService,
  type LoadedInteraction,
  type LoginResult,
} from "../interaction/interaction.service";
import { requestedAcrLevel } from "../mfa/acr";
import { decideFederatedMfa } from "../mfa/federated-mfa";
import { parseClientMfa } from "../mfa/mfa-policy";
import { MfaService } from "../mfa/mfa.service";
import { ExternalUserResolver } from "../jit/external-user-resolver.service";
import { OpaqueTokenService } from "../oauth/opaque-token.service";
import { OutboundService, jsonObjectOf } from "../outbound/outbound.service";
import { publicJwksFrom } from "../tokens/jwks";
import { buildAppleClientSecret, parseApplePrivateKey } from "./apple-client-secret";
import { AuditService } from "../audit/audit.service";
import { bindingCookieName, bindingMatches, serializeBindingCookie } from "./federation-binding";
import {
  acceptedAudiences,
  appleDisplayName,
  claimIsTrue,
  hostedDomainAllowed,
  providerOf,
} from "./federation-provider";

const CONTEXT = "federation_transaction.secret_ciphertext";
const TX_TTL_SECONDS = 600;
const DEFAULT_ALGS = ["RS256", "ES256"];
const ALLOWED_ALGS = new Set(["RS256", "ES256", "EdDSA"]);

interface TxSecret {
  readonly verifier: string;
  readonly nonce: string;
  readonly interactionId: string;
  /** HMAC (clave del anillo) del binding al navegador; el valor en claro solo viaja en la cookie. */
  readonly binding: string;
}

export type FederationOutcome =
  | {
      readonly ok: true;
      readonly redirectUrl: string;
      readonly login: LoginResult;
      readonly clearCookie?: string;
    }
  | { readonly ok: false; readonly redirectUrl: string; readonly clearCookie?: string };

function isTxSecret(v: unknown): v is TxSecret {
  return (
    typeof v === "object" &&
    v !== null &&
    typeof (v as TxSecret).verifier === "string" &&
    typeof (v as TxSecret).nonce === "string" &&
    typeof (v as TxSecret).interactionId === "string" &&
    typeof (v as TxSecret).binding === "string"
  );
}

@Injectable()
export class FederationService {
  private readonly logger = new Logger(FederationService.name);
  private readonly jwksCache = new Map<string, { keys: PublicJwk[]; until: number }>();

  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly keys: KeyRingService,
    private readonly opaque: OpaqueTokenService,
    private readonly outbound: OutboundService,
    private readonly interactions: InteractionService,
    private readonly resolver: ExternalUserResolver,
    private readonly secrets: SourceSecretService,
    private readonly mfa: MfaService,
    private readonly audit: AuditService,
  ) {}

  redirectUri(): string {
    return `${this.config.issuer}/v1/federation/callback`;
  }

  /**
   * Auditoría de un binding que no coincide (posible login CSRF o cookie perdida): solo ids internos
   * de la fuente y de la interacción; NUNCA el valor de la cookie, su hash ni el `state`.
   */
  private async auditBindingMismatch(
    tx: FederationTransaction,
    interactionId: string,
  ): Promise<void> {
    try {
      const [tenant, source, interaction] = await Promise.all([
        this.prisma.tenant.findFirst({ where: { id: tx.tenantId } }),
        this.prisma.identitySource.findFirst({ where: { id: tx.identitySourceId } }),
        this.prisma.oAuthInteraction.findFirst({
          where: {
            idHash: { in: this.opaque.candidates("interaction", interactionId).map((c) => c.hash) },
          },
        }),
      ]);
      await this.audit.recordSafe({
        scope: tenant === null ? "scope:global" : `tenant:${tenant.publicId}`,
        tenantId: tx.tenantId,
        actor: "anonymous",
        action: "federation.binding-mismatch",
        ...(source === null ? {} : { resource: `identity-source:${source.publicId}` }),
        outcome: "denied",
        reason: "BINDING_MISMATCH",
        detail: {
          ...(source === null ? {} : { source: source.publicId }),
          ...(interaction === null ? {} : { interaction: interaction.id }),
        },
      });
    } catch {
      this.logger.error("No se pudo auditar federation-binding-mismatch");
    }
  }

  private fail(interactionId: string | undefined): FederationOutcome {
    const url =
      interactionId === undefined
        ? new URL(`${this.config.oauth.loginUiUrl}/error`)
        : new URL(`${this.config.oauth.loginUiUrl}/login`);
    if (interactionId !== undefined) {
      url.searchParams.set("interaction_id", interactionId);
      url.searchParams.set("error", "federation_failed");
    }
    return { ok: false, redirectUrl: url.toString() };
  }

  /** Valida interacción y fuente; 404 si no existe, no es de ese tenant o el IdP no es utilizable. */
  private async prepare(interactionId: string, sourcePublicId: string) {
    const i = await this.interactions.load(interactionId);
    if (i.row.status !== "pending") throw new NotFoundException();
    const source = await this.prisma.identitySource.findFirst({
      where: {
        publicId: sourcePublicId,
        tenantId: i.tenant.id,
        kind: "oidc_federation",
        enabled: true,
      },
    });
    if (source === null) throw new NotFoundException();
    const cfg = asConfig(source.config);
    const endpoint = cfgString(cfg, "authorizationEndpoint");
    const clientId = cfgString(cfg, "clientId");
    if (endpoint === undefined || clientId === undefined) throw new NotFoundException();
    const url = new URL(endpoint);
    if (url.protocol !== "https:" && (this.config.isProduction || url.protocol !== "http:")) {
      throw new NotFoundException();
    }
    return { i, source, cfg, url, clientId };
  }

  /**
   * URL de inicio a la que navega el navegador (top-level, en el origen del issuer, donde está el
   * callback): `GET /v1/federation/start`. Solo valida; la transacción y la cookie de binding las crea
   * `start` en esa navegación, para que la cookie quede en el origen del callback aunque login-ui
   * viva en otro origen.
   */
  async startUrl(interactionId: string, sourcePublicId: string): Promise<string> {
    await this.prepare(interactionId, sourcePublicId);
    const url = new URL(`${this.config.issuer}/v1/federation/start`);
    url.searchParams.set("interaction_id", interactionId);
    url.searchParams.set("source", sourcePublicId);
    return url.toString();
  }

  /** URL del IdP y cookie de binding; 404 si la fuente no existe o no es de ese tenant. */
  async start(
    interactionId: string,
    sourcePublicId: string,
    cookieHeader?: string,
  ): Promise<{ readonly redirectUrl: string; readonly setCookie: string }> {
    // Binding de la interacción al navegador (20d): el inicio es una navegación top-level (cookie Lax).
    await this.interactions.assertBrowser(interactionId, cookieHeader);
    const { i, source, cfg, url, clientId } = await this.prepare(interactionId, sourcePublicId);

    const state = randomToken(32);
    const verifier = randomToken(32);
    const nonce = randomToken(16);
    const binding = randomToken(32);
    const { hash, version } = this.opaque.hashForStorage("federation-state", state);
    const secret: TxSecret = {
      verifier,
      nonce,
      interactionId,
      binding: this.opaque.hashForStorage("federation-binding", binding).hash,
    };
    await this.prisma.federationTransaction.create({
      data: {
        tenantId: i.tenant.id,
        identitySourceId: source.id,
        stateHash: hash,
        masterKeyVersion: version,
        secretCiphertext: encrypt(this.keys.ring, {
          context: CONTEXT,
          recordId: hash,
          plaintext: Buffer.from(JSON.stringify(secret), "utf8"),
        }),
        expiresAt: new Date(this.clock.nowDate().getTime() + TX_TTL_SECONDS * 1000),
      },
    });
    url.searchParams.set("response_type", "code");
    url.searchParams.set("client_id", clientId);
    url.searchParams.set("redirect_uri", this.redirectUri());
    const provider = providerOf(cfg);
    const scope =
      cfgString(cfg, "scope") ?? (provider === "apple" ? "name email" : "openid email profile");
    url.searchParams.set("scope", scope);
    // Apple exige `form_post` cuando se piden `name` o `email`: el callback llega por POST.
    if (provider === "apple" && /(^|\s)(name|email)(\s|$)/.test(scope)) {
      url.searchParams.set("response_mode", "form_post");
    }
    const hosted = cfgStrings(cfg, "allowedHostedDomains");
    if (provider === "google" && hosted.length === 1 && hosted[0] !== undefined) {
      url.searchParams.set("hd", hosted[0]); // solo una pista de la pantalla de Google: se exige el claim `hd`
    }
    url.searchParams.set("state", state);
    url.searchParams.set("nonce", nonce);
    url.searchParams.set("code_challenge", pkceS256Challenge(verifier));
    url.searchParams.set("code_challenge_method", "S256");
    return {
      redirectUrl: url.toString(),
      setCookie: serializeBindingCookie(bindingCookieName(hash), binding, TX_TTL_SECONDS),
    };
  }

  /**
   * Callback del IdP: exige la cookie de binding del navegador que inició el flujo, canjea el código,
   * valida el `id_token` y cierra el login de la interacción. `cookieHeader` es la cabecera `Cookie`.
   * Si la transacción existe, la salida trae `clearCookie` para borrar la cookie de binding (éxito o fallo).
   */
  async complete(
    query: {
      code?: string;
      state?: string;
      error?: string;
      /** Solo Apple (`form_post`, primera autorización): JSON con el nombre, NO verificado. */
      user?: string;
    },
    cookieHeader: string | undefined,
  ): Promise<FederationOutcome> {
    const { state } = query;
    if (state === undefined || state === "") return this.fail(undefined);
    const hashes = this.opaque.candidates("federation-state", state).map((c) => c.hash);
    const tx = await this.prisma.federationTransaction.findFirst({
      where: { stateHash: { in: hashes } },
    });
    if (tx === null) return this.fail(undefined);
    const cookieName = bindingCookieName(tx.stateHash);
    const outcome = await this.completeTx(tx, query, parseCookies(cookieHeader)[cookieName]);
    // Un callback que no trae la cookie del dueño NO consume la transacción (ni borra su cookie).
    if (outcome.kept) return { ok: false, redirectUrl: outcome.redirectUrl };
    return { ...outcome, clearCookie: serializeBindingCookie(cookieName, "", 0) };
  }

  private async completeTx(
    tx: FederationTransaction,
    query: { code?: string; error?: string; user?: string },
    binding: string | undefined,
  ): Promise<FederationOutcome & { readonly kept?: true }> {
    const { code } = query;
    if (tx.expiresAt.getTime() <= this.clock.nowDate().getTime()) return this.fail(undefined);
    if (tx.usedAt !== null) return this.fail(undefined);

    let secret: TxSecret;
    try {
      const parsed: unknown = JSON.parse(
        decrypt(this.keys.ring, {
          blob: tx.secretCiphertext,
          context: CONTEXT,
          recordId: tx.stateHash,
        }).toString("utf8"),
      );
      if (!isTxSecret(parsed)) return this.fail(undefined);
      secret = parsed;
    } catch {
      return this.fail(undefined);
    }
    // Login CSRF: el navegador que vuelve del IdP debe ser el que inició el flujo. Sin cookie o con
    // otra, se descarta sin tocar el código ni revelar la interacción (error genérico) y SIN consumir
    // la transacción: quien conozca el `state` no puede invalidar el login del dueño (DoS dirigido).
    const presented =
      binding === undefined || binding === ""
        ? []
        : this.opaque.candidates("federation-binding", binding).map((c) => c.hash);
    if (!bindingMatches(secret.binding, presented)) {
      this.logger.warn("federation-binding-mismatch");
      await this.auditBindingMismatch(tx, secret.interactionId);
      return { ...this.fail(undefined), kept: true };
    }
    // Solo con el binding correcto se consume (un solo uso; la carrera la gana quien actualiza).
    const claimed = await this.prisma.federationTransaction.updateMany({
      where: { id: tx.id, usedAt: null },
      data: { usedAt: this.clock.nowDate() },
    });
    if (claimed.count === 0) return this.fail(undefined);
    const back = secret.interactionId;
    if (query.error !== undefined || code === undefined || code === "") return this.fail(back);
    try {
      const loaded = await this.interactions.load(back);
      const source = await this.prisma.identitySource.findFirst({
        where: { id: tx.identitySourceId, tenantId: tx.tenantId, enabled: true },
      });
      if (source === null || loaded.tenant.id !== tx.tenantId || loaded.row.status !== "pending") {
        return this.fail(undefined);
      }
      const payload = await this.exchange(source, code, secret);
      const login = await this.loginWithClaims(loaded, source, payload, query.user);
      if (login === null) return this.fail(back);
      const next =
        login.next.next === "mfa"
          ? this.uiUrl("/login", back) // login-ui elige `mfa` o `enroll` según el estado del usuario
          : login.next.next === "terms"
            ? this.uiUrl("/terms", back)
            : login.next.next === "consent"
              ? this.uiUrl("/consent", back)
              : login.next.next === "notice"
                ? this.uiUrl("/notice", back)
                : login.next.next === "resume"
                  ? login.next.resumeUrl
                  : this.fail(back).redirectUrl;
      return { ok: true, redirectUrl: next, login };
    } catch (e) {
      const code2 = e instanceof GuardianError ? e.code : e instanceof Error ? e.name : "ERROR";
      this.logger.warn(`Federación rechazada (${code2})`);
      return this.fail(back);
    }
  }

  /**
   * Claims YA verificados del IdP -> usuario local (JIT, vínculo por email verificado, resincronización)
   * y cierre o desafío MFA de la interacción. Es el tramo común del callback web y del login nativo con
   * `id_token` (`NativeFederationService`): una sola lógica de aprovisionamiento y vínculo. `null` si
   * no hay usuario utilizable (sin email, JIT denegado o usuario no activo).
   */
  async loginWithClaims(
    loaded: LoadedInteraction,
    source: IdentitySourceRow,
    payload: Readonly<Record<string, unknown>>,
    appleUser: string | undefined,
  ): Promise<LoginResult | null> {
    const cfg = asConfig(source.config);
    const email = payload[cfgString(cfg, "emailClaim") ?? "email"];
    const claimName = payload[cfgString(cfg, "nameClaim") ?? "name"];
    // El nombre de Apple (`user`) no está verificado: solo rellena si el id_token no trae uno.
    const name =
      typeof claimName === "string" && claimName !== ""
        ? claimName
        : providerOf(cfg) === "apple"
          ? appleDisplayName(appleUser)
          : undefined;
    const idpVerified = claimIsTrue(payload.email_verified);
    const verified = idpVerified || cfgBool(cfg, "trustUnverifiedEmail") === true;
    const user = await this.resolver.resolve(source, {
      subject: String(payload.sub),
      email: verified && typeof email === "string" ? email : undefined,
      emailVerified: verified,
      emailVerifiedByIdp: idpVerified,
      displayName: name,
      attributes: { ...payload },
    });
    if (user === null) return null;
    return this.closeOrChallenge(loaded, source, user, payload.amr);
  }

  /**
   * MFA del login federado según la política de la fuente: con `trust_idp_amr` y un `amr` fuerte del
   * IdP se cierra el login con ese `amr`; en cualquier otro caso rige la política MFA local del
   * tenant (sin factor requerido cierra; con factor, la interacción espera el segundo factor).
   */
  private async closeOrChallenge(
    loaded: LoadedInteraction,
    source: IdentitySourceRow,
    user: User,
    idpAmr: unknown,
  ): Promise<LoginResult> {
    const decision = decideFederatedMfa(source.federatedMfaPolicy, idpAmr);
    if (decision.trusted) return this.interactions.finishLogin(loaded, user, decision.amr);
    const required = await this.mfa.requirementFor(
      user,
      loaded.tenant,
      requestedAcrLevel(loaded.params.acrValues),
      parseClientMfa(loaded.client.mfa),
    );
    return required === "none"
      ? this.interactions.finishLogin(loaded, user, decision.amr)
      : this.interactions.beginSecondFactor(loaded, user, decision.amr);
  }

  private uiUrl(path: string, interactionId: string): string {
    const url = new URL(`${this.config.oauth.loginUiUrl}${path}`);
    url.searchParams.set("interaction_id", interactionId);
    return url.toString();
  }

  private async exchange(
    source: IdentitySourceRow,
    code: string,
    secret: TxSecret,
  ): Promise<Record<string, unknown>> {
    const cfg = asConfig(source.config);
    const tokenEndpoint = cfgString(cfg, "tokenEndpoint");
    const clientId = cfgString(cfg, "clientId");
    const issuer = cfgString(cfg, "issuer");
    if (tokenEndpoint === undefined || clientId === undefined || issuer === undefined) {
      throw new GuardianError("FEDERATION_CONFIG");
    }
    const form = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: this.redirectUri(),
      client_id: clientId,
      code_verifier: secret.verifier,
    });
    const clientSecret =
      providerOf(cfg) === "apple"
        ? this.appleClientSecret(source, cfg, clientId)
        : this.secrets.open(source);
    if (
      (source.secretCiphertext !== null || providerOf(cfg) === "apple") &&
      clientSecret === undefined
    ) {
      throw new GuardianError("FEDERATION_SECRET");
    }
    const headers: Record<string, string> = { "Content-Type": "application/x-www-form-urlencoded" };
    if (clientSecret !== undefined) {
      if (cfgString(cfg, "tokenAuthMethod") === "client_secret_basic") {
        headers.Authorization = `Basic ${Buffer.from(`${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret)}`).toString("base64")}`;
      } else {
        form.set("client_secret", clientSecret);
      }
    }
    const res = await this.outbound.request(tokenEndpoint, {
      method: "POST",
      headers,
      body: form.toString(),
      tenant: source.tenantId,
      purpose: "idp-token",
    });
    const body = res.status === 200 ? jsonObjectOf(res) : undefined;
    const idToken = body?.id_token;
    if (typeof idToken !== "string") throw new GuardianError("FEDERATION_NO_ID_TOKEN");

    const algorithms = cfgStrings(cfg, "allowedAlgs").filter((a) => ALLOWED_ALGS.has(a));
    const { payload } = verifyJwtWithJwks(idToken, await this.jwksFor(source, cfg), {
      algorithms: algorithms.length > 0 ? algorithms : DEFAULT_ALGS,
    });
    this.checkClaims(payload, { issuer, audiences: acceptedAudiences(cfg), nonce: secret.nonce });
    if (!hostedDomainAllowed(cfg, payload)) throw new GuardianError("FEDERATION_HD");
    return payload;
  }

  /** JWT ES256 firmado con la `.p8` cifrada de la fuente; `undefined` si falta o no es una clave P-256. */
  private appleClientSecret(
    source: IdentitySourceRow,
    cfg: ConfigObject,
    clientId: string,
  ): string | undefined {
    const pem = this.secrets.open(source);
    const teamId = cfgString(cfg, "teamId");
    const keyId = cfgString(cfg, "keyId");
    const key = pem === undefined ? undefined : parseApplePrivateKey(pem);
    if (key === undefined || teamId === undefined || keyId === undefined) return undefined;
    return buildAppleClientSecret({
      teamId,
      keyId,
      clientId,
      key,
      nowSeconds: this.clock.nowSeconds(),
    });
  }

  private checkClaims(
    payload: Readonly<Record<string, unknown>>,
    want: { issuer: string; audiences: readonly string[]; nonce: string },
  ): void {
    const now = this.clock.nowSeconds();
    const skew = this.config.signing.clockSkewSeconds;
    const aud = payload.aud;
    const audiences = (Array.isArray(aud) ? aud : [aud]).filter(
      (a): a is string => typeof a === "string",
    );
    const { exp, iat, nbf } = payload;
    if (payload.iss !== want.issuer) throw new GuardianError("FEDERATION_ISS");
    if (!audiences.some((a) => want.audiences.includes(a)))
      throw new GuardianError("FEDERATION_AUD");
    if (
      audiences.length > 1 &&
      (typeof payload.azp !== "string" || !want.audiences.includes(payload.azp))
    )
      throw new GuardianError("FEDERATION_AZP");
    if (typeof exp !== "number" || now >= exp + skew) throw new GuardianError("FEDERATION_EXP");
    if (typeof iat !== "number" || iat > now + skew) throw new GuardianError("FEDERATION_IAT");
    if (typeof nbf === "number" && now < nbf - skew) throw new GuardianError("FEDERATION_NBF");
    if (payload.nonce !== want.nonce) throw new GuardianError("FEDERATION_NONCE");
    if (typeof payload.sub !== "string" || payload.sub === "")
      throw new GuardianError("FEDERATION_SUB");
  }

  /** JWKS del IdP de la fuente (estática en la config o por `jwksUri`, con caché corta). */
  async jwksFor(source: IdentitySourceRow, cfg: ConfigObject): Promise<PublicJwk[]> {
    const inline = publicJwksFrom(cfg.jwks);
    if (inline.length > 0) return inline;
    const uri = cfgString(cfg, "jwksUri");
    if (uri === undefined) throw new GuardianError("FEDERATION_NO_JWKS");
    const now = this.clock.nowDate().getTime();
    const cached = this.jwksCache.get(source.id);
    if (cached !== undefined && cached.until > now) return cached.keys;
    const res = await this.outbound.request(uri, {
      tenant: source.tenantId,
      purpose: "idp-jwks",
    });
    const keys = res.status === 200 ? publicJwksFrom(jsonObjectOf(res)) : [];
    if (keys.length === 0) throw new GuardianError("FEDERATION_JWKS");
    this.jwksCache.set(source.id, {
      keys,
      until: now + Math.max(this.config.signing.jwksCacheSeconds, 30) * 1000,
    });
    return keys;
  }
}
