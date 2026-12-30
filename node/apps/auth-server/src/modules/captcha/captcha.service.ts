// Orquestador del captcha: issue -> solve -> redeem -> siteverify. Patrón: pipeline con estado firmado
// (sin base entre pasos) y dos tipos de sello de ámbito distinto:
//   issue   emite un DESAFÍO sellado (`gch1`) elegido por la escalera de riesgo;
//   solve   verifica la respuesta EN EL SERVIDOR (cada tipo) y, solo si es correcta, emite un TICKET
//           (`gtk1`); un desafío sin resolver no sirve como ticket (otra clave), así que ningún
//           nivel se canjea sin verificación. Cada desafío admite un único intento (`s:<cid>`);
//   redeem  canjea el ticket UNA vez (`t:<cid>`) por el token GCT-1 de un solo uso;
//   siteverify (y el guard) verifican el token y lo consumen una vez (`<cid>`, GCT-1 §3.1).
// Sin PII en logs: solo ids de sitio y nombres de tipo. En los sellos y tokens la IP viaja solo como
// `ipH` (HMAC con fecha); en claro, junto con el User-Agent, solo queda en los eventos y el sitio
// puede apagarlo.
import { RateLimitedException } from "../../common/http/problem.exceptions";
import { ForbiddenException, Inject, Injectable, Logger, NotFoundException } from "@nestjs/common";
import type { CaptchaSite } from "@prisma/client";
import {
  GuardianError,
  ipHashForIat,
  issueCaptchaToken,
  randomToken,
  sha256B64u,
  verifyCaptchaToken,
  type CaptchaPayload,
} from "@josepanz/guardian-core";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { KeyRingService } from "../../core/crypto/key-ring.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { CaptchaKeysService, type OpenedSeal } from "./captcha-keys.service";
import { CaptchaEventsService, type EventOutcome } from "./captcha-events.service";
import {
  boundedDims,
  CaptchaMetricsService,
  providerOf,
  type MetricDims,
  type MetricField,
} from "./captcha-metrics.service";
import { CaptchaSiteService } from "./captcha-site.service";
import { normalizeIp, storableUserAgent } from "./client-ip";
import { currentClientUserAgent, runWithClientUserAgent } from "./client-context";
import { EscalationService } from "./escalation.service";
import { SiteRateLimiter } from "./site-rate-limiter.service";
import { CaptchaStoreService } from "./captcha-store.service";
import type { ForwardedOrigin } from "./forwarded-origin.service";
import {
  BYPASS_KIND,
  DEFAULT_ACTION,
  GATEWAY_ACTION,
  isKindId,
  isProviderFailure,
  isRecord,
  type JsonRecord,
  type KindId,
  type ProviderFailure,
  type SiteConfig,
} from "./captcha.types";
import { GatewayService } from "./gateway/gateway.service";
import { GATEWAY_FRONT_END, type GatewayVerdict } from "./gateway/gateway.types";
import { hostAllowed } from "./hosts";
import { ChallengeKindRegistry } from "./kinds/registry";
import { chooseStep, RiskService } from "./risk.service";
import {
  clickRequired,
  interactionScore,
  readSignals,
  type Interaction,
  type InteractionSignals,
} from "./interaction";
import { evaluateSignals } from "./signals";
import { readSiteConfig } from "./site-config";
import { isBrowser, isOs, suspiciousClient, uaBuckets } from "./ua";

const TICKET_TTL_SECONDS = 60;
/** Contexto de evento cuando aún no hay desafío abierto (sellos inválidos, volumen). */
const ANON_BASE = { action: DEFAULT_ACTION, host: "", browser: "other", os: "other" } as const;

export interface IssueRequest {
  readonly siteKey: string;
  readonly host: string;
  readonly action?: string | undefined;
  readonly locale?: string | undefined;
  readonly honeypot?: string | undefined;
  /** Dato del integrador: viaja firmado y `siteverify` lo devuelve. */
  readonly cdata?: string | undefined;
}

/** Datos del cliente HTTP que usan el riesgo y los eventos (nunca se guardan crudos). */
export interface ClientMeta {
  readonly userAgent?: string | undefined;
  readonly acceptLanguage?: string | undefined;
}

export interface IssueResult {
  readonly challenge: string;
  /** `bypass`: sitio suspendido con `onSuspended: bypass` (no hay desafío que resolver). */
  readonly kind: KindId | typeof BYPASS_KIND;
  readonly level: number;
  readonly expiresAt: number;
  readonly params: JsonRecord;
  /** `click`: el widget debe pedir la casilla antes de arrancar el desafío. */
  readonly interaction: Interaction;
}

export type SolveResult =
  | { readonly success: true; readonly ticket: string }
  | { readonly success: false; readonly next?: IssueResult };

export interface SolveRequest {
  readonly siteKey: string;
  readonly challenge: string;
  readonly answer: unknown;
  readonly honeypot?: string | undefined;
}

export type VerifyOutcome =
  | { readonly ok: true; readonly payload: CaptchaPayload }
  | { readonly ok: false; readonly code: SiteverifyErrorCode };

export type SiteverifyErrorCode =
  | "missing-input-secret"
  | "invalid-input-secret"
  | "missing-input-response"
  | "invalid-input-response"
  | "timeout-or-duplicate"
  | "internal-error";

interface Envelope {
  readonly sid: string;
  readonly cid: string;
  readonly kind: string;
  readonly lvl: number;
  readonly act: string;
  readonly host: string;
  readonly ipH: string;
  readonly iat: number;
  readonly exp: number;
  readonly t0: number;
  /** Instante (ms) en que se emitió el desafío; en un ticket, `t0` es el de su emisión. */
  readonly ti: number;
  /** Interacción exigida (claim del desafío: el canje sin ella falla). */
  readonly ix: Interaction;
  /** Buckets de navegador y SO del issue (para métricas y eventos). */
  readonly br: string;
  readonly os: string;
  /** Desafío local endurecido por un fallo del proveedor en el navegador (nivel `failover`). */
  readonly fo: boolean;
  /** `cdata` del integrador. */
  readonly cd: string | undefined;
  readonly st: Readonly<Record<string, unknown>>;
}

function readEnvelope(p: Readonly<Record<string, unknown>>): Envelope | undefined {
  const { sid, cid, kind, lvl, act, host, ipH, iat, exp, t0, st, ix, br, os, ti, fo, cd } = p;
  if (
    typeof sid === "string" &&
    typeof cid === "string" &&
    cid !== "" &&
    typeof kind === "string" &&
    typeof lvl === "number" &&
    typeof act === "string" &&
    typeof host === "string" &&
    typeof ipH === "string" &&
    typeof iat === "number" &&
    typeof exp === "number" &&
    typeof t0 === "number"
  ) {
    return {
      sid,
      cid,
      kind,
      lvl,
      act,
      host,
      ipH,
      iat,
      exp,
      t0,
      ti: typeof ti === "number" ? ti : t0,
      ix: ix === "click" ? "click" : "auto",
      br: typeof br === "string" ? br.slice(0, 16) : "other",
      os: typeof os === "string" ? os.slice(0, 16) : "other",
      fo: fo === true,
      cd: typeof cd === "string" ? cd : undefined,
      st: isRecord(st) ? st : {},
    };
  }
  return undefined;
}

@Injectable()
export class CaptchaService {
  private readonly logger = new Logger(CaptchaService.name);

  constructor(
    @Inject(APP_CONFIG) private readonly appConfig: AppConfig,
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly keyRing: KeyRingService,
    private readonly keys: CaptchaKeysService,
    private readonly sites: CaptchaSiteService,
    private readonly store: CaptchaStoreService,
    private readonly risk: RiskService,
    private readonly metrics: CaptchaMetricsService,
    private readonly events: CaptchaEventsService,
    private readonly registry: ChallengeKindRegistry,
    private readonly gateway: GatewayService,
    private readonly limiter: SiteRateLimiter,
    private readonly escalation: EscalationService,
  ) {}

  /**
   * Sitio de la sitekey. Un sitio suspendido solo sigue en el flujo con `onSuspended: bypass`; con
   * `reject` (default) responde igual que uno inexistente (404) y deja el evento `rejected-suspended`.
   */
  private async siteByKey(
    siteKey: string,
    ctx: {
      ip?: string | undefined;
      host?: string | undefined;
      action?: string | undefined;
    } = {},
  ): Promise<CaptchaSite> {
    const site = await this.sites.findBySiteKeyAnyStatus(siteKey.slice(0, 128));
    if (site === null) throw new NotFoundException();
    const config = readSiteConfig(site.config);
    if (site.status === "suspended" && config.onSuspended !== "bypass") {
      this.events.record(
        {
          siteId: site.id,
          outcome: "rejected-suspended",
          action: ctx.action ?? DEFAULT_ACTION,
          hostname: ctx.host ?? "",
          ipH: this.eventIpH(ctx.ip),
          browser: "other",
          os: "other",
          ...this.clientData(config, ctx.ip),
        },
        this.clock.nowDate(),
      );
      throw new NotFoundException();
    }
    return site;
  }

  /** `true` si el sitio está suspendido y su política es dejar pasar (kill switch). */
  private bypassActive(site: CaptchaSite, config: SiteConfig): boolean {
    return site.status === "suspended" && config.onSuspended === "bypass";
  }

  private eventIpH(ip: string | undefined): string {
    if (ip === undefined) return "";
    const ring = this.keyRing.ring;
    return ipHashForIat(ring, ring.activeVersion(), ip, this.clock.nowSeconds());
  }

  /** IP y User-Agent en claro para el evento: ambos salvo que el sitio los haya apagado. */
  private clientData(
    config: SiteConfig,
    ip: string | undefined,
  ): { ip?: string; userAgent?: string } {
    const ipText = config.events.storeClientIp && ip !== undefined ? normalizeIp(ip) : undefined;
    const ua = config.events.storeUserAgent
      ? storableUserAgent(currentClientUserAgent())
      : undefined;
    return {
      ...(ipText === undefined ? {} : { ip: ipText }),
      ...(ua === undefined ? {} : { userAgent: ua }),
    };
  }

  /** Límite por sitio e IP (opcional): 429 con `Retry-After` si se supera. */
  private limit(
    site: CaptchaSite,
    config: SiteConfig,
    route: "issue" | "solve" | "redeem" | "siteverify",
    ip: string | undefined,
  ): Promise<void> {
    const value =
      route === "issue"
        ? config.rateLimit.issuePerMinute
        : route === "siteverify"
          ? config.rateLimit.siteverifyPerMinute
          : config.rateLimit.redeemPerMinute;
    return this.limiter.check(site.id, route, value, this.eventIpH(ip));
  }

  /**
   * Volumen de la IP (escalada por volumen). `hit` (solo en `issue`) suma un intento; `peek` (en
   * `solve` y `redeem`) solo lo lee, así un intento completo cuenta una vez. Con la escalada apagada
   * o sin IP es 0. Desde `blockAt` responde 429 con `Retry-After` hasta el fin de la ventana; el
   * evento `volume-blocked` se registra una sola vez, al cruzar el umbral (no uno por pedido
   * bloqueado, que bajo ataque amplificaría la escritura en la base).
   */
  private async volume(
    site: CaptchaSite,
    config: SiteConfig,
    ip: string | undefined,
    base: { action: string; host: string; browser: string; os: string },
    mode: "hit" | "peek",
  ): Promise<number> {
    const esc = config.escalation;
    if (!esc.enabled || ip === undefined) return 0;
    const volume = await this.escalation[mode]("vol", site.id, this.eventIpH(ip), esc);
    if (esc.blockAt !== null && volume >= esc.blockAt) {
      if (mode === "hit" && volume === esc.blockAt) {
        await this.note(
          site,
          config,
          ip,
          base,
          "failed",
          { errorCode: "volume-blocked" },
          "failed",
        );
      }
      throw new RateLimitedException(this.escalation.retryAfterSeconds(esc));
    }
    return volume;
  }

  /** Registra un evento y, si corresponde, las métricas (dimensiones acotadas). */
  private async note(
    site: CaptchaSite,
    config: SiteConfig,
    ip: string | undefined,
    base: {
      readonly action: string;
      readonly host: string;
      readonly browser: string;
      readonly os: string;
      readonly kind?: string | undefined;
      readonly level?: number | undefined;
      readonly interaction?: Interaction | undefined;
      readonly failover?: boolean | undefined;
      readonly cid?: string | undefined;
    },
    outcome: EventOutcome,
    extra: {
      readonly interacted?: boolean | undefined;
      readonly solveMs?: number | undefined;
      readonly score?: number | undefined;
      readonly errorCode?: string | undefined;
    } = {},
    metric?: MetricField | readonly MetricField[],
  ): Promise<void> {
    this.events.record(
      {
        siteId: site.id,
        outcome,
        kind: base.kind,
        level: base.level,
        action: base.action,
        hostname: base.host,
        ipH: this.eventIpH(ip),
        browser: base.browser,
        os: base.os,
        interaction: base.interaction,
        cid: base.cid,
        provider: base.kind === undefined ? undefined : providerOf(config, base.kind),
        ...this.clientData(config, ip),
        ...extra,
      },
      this.clock.nowDate(),
    );
    const fields: MetricField[] =
      metric === undefined ? [] : typeof metric === "string" ? [metric] : [...metric];
    // Cada uno de estos resultados tiene su contador, con el mismo significado que en el evento.
    if (
      outcome === "verified" ||
      outcome === "invalid" ||
      outcome === "duplicate" ||
      outcome === "expired" ||
      outcome === "bypass"
    ) {
      fields.push(outcome);
    }
    if (fields.length > 0) {
      await this.metrics.bump(
        site.id,
        fields,
        boundedDims(site, config, base) satisfies MetricDims,
      );
    }
  }

  private baseOf(env: Envelope): {
    action: string;
    host: string;
    browser: string;
    os: string;
    kind: string;
    level: number;
    interaction: Interaction;
    failover: boolean;
    cid: string;
  } {
    return {
      cid: env.cid,
      failover: env.fo,
      action: env.act,
      host: env.host,
      browser: isBrowser(env.br) ? env.br : "other",
      os: isOs(env.os) ? env.os : "other",
      kind: env.kind,
      level: env.lvl,
      interaction: env.ix,
    };
  }

  /** ipH ligado al día de `iat` si el sitio liga la IP y hay IP conocida; si no, cadena vacía. */
  private boundIpH(config: SiteConfig, ip: string | undefined, iat: number): string {
    if (!config.bindIp || ip === undefined) return "";
    const ring = this.keyRing.ring;
    return ipHashForIat(ring, ring.activeVersion(), ip, iat);
  }

  /** Comprueba la ligadura de IP de un sello con la versión con la que se emitió. */
  private ipMatches(opened: OpenedSeal, env: Envelope, ip: string | undefined): boolean {
    if (env.ipH === "") return true;
    if (ip === undefined) return false;
    const want = ipHashForIat(this.keyRing.ring, opened.version, ip, env.iat);
    return want === env.ipH;
  }

  private isAvailable(config: SiteConfig, kind: KindId): boolean {
    if (kind === "gateway") return config.gateway !== undefined;
    return this.registry.get(kind)?.isAvailable(config) ?? false;
  }

  // ---------------------------------------------------------------- issue

  async issue(
    req: IssueRequest,
    ip: string | undefined,
    meta: ClientMeta = {},
  ): Promise<IssueResult> {
    const site = await this.siteByKey(req.siteKey, { ip, host: req.host, action: req.action });
    if (!hostAllowed(req.host, site.allowedHosts)) throw new ForbiddenException();
    const config = readSiteConfig(site.config);
    await this.limit(site, config, "issue", ip);
    const { browser, os } = uaBuckets(meta.userAgent);
    const action = req.action ?? DEFAULT_ACTION;
    const base = { action, host: req.host.toLowerCase(), browser, os };
    if (this.bypassActive(site, config)) {
      const { result, cid } = this.mint(site, config, BYPASS_KIND, 0, 0, req, ip, {
        ix: "auto",
        browser,
        os,
      });
      await this.note(
        site,
        config,
        ip,
        { ...base, kind: BYPASS_KIND, level: 0, interaction: "auto", cid },
        "bypass",
      );
      return result;
    }
    const volume = await this.volume(site, config, ip, base, "hit");
    const score = await this.risk.score(site.id, config, ip, req.honeypot);
    const avail = (k: KindId): boolean => this.isAvailable(config, k);
    const plan = this.planStep(config, score, volume, avail);
    const step = plan.step;
    const ix: Interaction = clickRequired(
      config.interaction.clickMode,
      config.interaction.riskThreshold,
      score,
      suspiciousClient(meta.userAgent, meta.acceptLanguage),
    )
      ? "click"
      : "auto";
    const { result, cid } = this.mint(site, config, step.kind, step.level, score, req, ip, {
      ix,
      browser,
      os,
      ...(plan.powBits === undefined ? {} : { powBits: plan.powBits }),
    });
    await this.note(
      site,
      config,
      ip,
      { ...base, kind: step.kind, level: step.level, interaction: ix, cid },
      "issued",
      { score, ...(plan.reason === undefined ? {} : { errorCode: plan.reason }) },
      step.level > 0 ? ["issued", "escalated"] : "issued",
    );
    return result;
  }

  /**
   * Escalón del `issue` según puntaje y volumen. Un tramo de volumen sube un escalón; al pasar el tope
   * se va al gateway (si el sitio lo tiene) o queda el último tipo local con PoW al máximo. Desde
   * `requireGatewayAt` se exige el gateway sin importar la escalera. Mientras el escalón sea `pow`,
   * cada tramo suma `powBitsPerStep` bits (tope absoluto 24).
   */
  private planStep(
    config: SiteConfig,
    score: number,
    volume: number,
    avail: (k: KindId) => boolean,
  ): {
    step: { kind: KindId; level: number };
    powBits?: { min: number; max: number };
    reason?: "volume-escalated" | "gateway-forced";
  } {
    const esc = config.escalation;
    const tramos = esc.enabled ? Math.floor(volume / esc.everyAttempts) : 0;
    const choice = chooseStep(config, score, avail, tramos);
    let step: { kind: KindId; level: number } = { kind: choice.kind, level: choice.level };
    let reason: "volume-escalated" | "gateway-forced" | undefined;
    const hasGateway = config.gateway !== undefined;
    const forced =
      esc.enabled && hasGateway && esc.requireGatewayAt !== null && volume >= esc.requireGatewayAt;
    if (hasGateway && step.kind !== "gateway" && (forced || (tramos > 0 && choice.overflow))) {
      const at = config.ladder.findIndex((s) => s.kind === "gateway");
      step = { kind: "gateway", level: at >= 0 ? at : config.ladder.length };
      reason = "gateway-forced";
    } else if (tramos > 0 && step.kind !== "gateway") {
      const base = chooseStep(config, score, avail);
      if (
        choice.level > base.level ||
        choice.hardened ||
        (step.kind === "pow" && esc.powBitsPerStep > 0)
      ) {
        reason = "volume-escalated";
      }
    }
    if (step.kind !== "pow") return { step, ...(reason === undefined ? {} : { reason }) };
    const boost = tramos * esc.powBitsPerStep;
    const { min, max } = config.powBits;
    const powBits = choice.hardened
      ? { min: Math.min(24, max + boost), max: Math.min(24, max + boost) }
      : { min: Math.min(24, min + boost), max: Math.min(24, max + boost) };
    return { step, powBits, ...(reason === undefined ? {} : { reason }) };
  }

  private mint(
    site: CaptchaSite,
    config: SiteConfig,
    kind: KindId | typeof BYPASS_KIND,
    level: number,
    score: number,
    req: Pick<IssueRequest, "host" | "action" | "locale" | "cdata">,
    ip: string | undefined,
    extra: {
      readonly ix: Interaction;
      readonly browser: string;
      readonly os: string;
      /** Desafío local endurecido tras un fallo del proveedor: bits de PoW fijos y marca `fo`. */
      readonly failoverBits?: number;
      /** Rango de bits de PoW de la escalada por volumen (ya con tope 24). */
      readonly powBits?: { readonly min: number; readonly max: number };
    },
  ): { result: IssueResult; cid: string } {
    const nowMs = this.clock.nowDate().getTime();
    const iat = Math.floor(nowMs / 1000);
    const exp = iat + this.appConfig.captcha.challengeTtlSeconds;
    const cid = randomToken(16);
    const version = this.keys.activeVersion();
    const { params, state } =
      kind === BYPASS_KIND
        ? { params: {}, state: {} }
        : this.build(
            site,
            extra.failoverBits !== undefined
              ? { ...config, powBits: { min: extra.failoverBits, max: extra.failoverBits } }
              : extra.powBits === undefined
                ? config
                : { ...config, powBits: extra.powBits },
            kind,
            cid,
            score,
            req.locale,
            version,
          );
    const challenge = this.keys.seal(site.id, "challenge", {
      sid: site.id,
      cid,
      kind,
      lvl: level,
      act: req.action ?? DEFAULT_ACTION,
      host: req.host.toLowerCase(),
      ipH: this.boundIpH(config, ip, iat),
      iat,
      exp,
      t0: nowMs,
      ix: extra.ix,
      br: extra.browser,
      os: extra.os,
      ...(extra.failoverBits === undefined ? {} : { fo: true }),
      ...(req.cdata === undefined ? {} : { cd: req.cdata }),
      st: state,
    });
    return {
      cid,
      result: { challenge, kind, level, expiresAt: exp, params, interaction: extra.ix },
    };
  }

  private build(
    site: CaptchaSite,
    config: SiteConfig,
    kind: KindId,
    cid: string,
    score: number,
    locale: string | undefined,
    version: number,
  ): { params: JsonRecord; state: JsonRecord } {
    if (kind === "gateway") {
      const gw = config.gateway;
      if (gw === undefined) throw new Error("GATEWAY_NOT_CONFIGURED");
      return {
        params: {
          provider: gw.provider,
          siteKey: gw.siteKey,
          scriptUrl: GATEWAY_FRONT_END[gw.provider].scriptUrl,
          // Convención: el widget renderiza el proveedor con esta acción y `cdata` = id del desafío.
          action: GATEWAY_ACTION,
          cdata: cid,
          providerRender: config.widget.providerRender,
          ...(gw.appearance === undefined ? {} : { appearance: gw.appearance }),
        },
        state: {},
      };
    }
    const plugin = this.registry.get(kind);
    if (plugin === undefined) throw new Error("KIND_NOT_REGISTERED");
    return plugin.issue({
      cid,
      config,
      score,
      locale: locale ?? config.defaultLocale,
      services: this.keys.servicesFor(site.id, site.masterKeyVersion, version, true),
    });
  }

  // ---------------------------------------------------------------- solve

  async solve(req: SolveRequest, ip: string | undefined): Promise<SolveResult> {
    const site = await this.siteByKey(req.siteKey, { ip });
    const config = readSiteConfig(site.config);
    // El límite del sitio cuenta también los sellos inválidos (es justo lo que hace un ataque).
    await this.limit(site, config, "solve", ip);
    const volume = this.bypassActive(site, config)
      ? 0
      : await this.volume(site, config, ip, ANON_BASE, "peek");
    const opened = this.keys.open(site.id, "challenge", req.challenge);
    const env = opened === undefined ? undefined : readEnvelope(opened.payload);
    const nowMs = this.clock.nowDate().getTime();
    if (env?.sid !== site.id || opened === undefined) {
      return { success: false };
    }
    if (Math.floor(nowMs / 1000) >= env.exp) {
      await this.note(site, config, ip, this.baseOf(env), "expired", { errorCode: "expired" });
      return { success: false };
    }
    if (!hostAllowed(env.host, site.allowedHosts)) return { success: false };
    // Un único intento por desafío: reclamar antes de verificar cierra la carrera de reintentos.
    if (!(await this.store.claim(site.id, `s:${env.cid}`, env.exp))) return { success: false };
    if (!this.ipMatches(opened, env, ip)) return this.reject(site, config, env, ip, "ip_mismatch");

    if (env.kind === BYPASS_KIND) {
      // El bypass solo vale mientras el sitio siga suspendido con esa política.
      if (!this.bypassActive(site, config)) return this.reject(site, config, env, ip, "bypass_off");
      return this.accept(site, config, env, ip);
    }
    const kind = isKindId(env.kind) ? env.kind : undefined;
    if (kind === undefined) return this.reject(site, config, env, ip, "kind");
    const elapsedMs = nowMs - env.t0;
    const minSolveMs = kind === "gateway" ? 0 : config.minSolveMs[kind];
    const signals = evaluateSignals({ honeypot: req.honeypot, elapsedMs, minSolveMs });
    if (!signals.ok) return this.reject(site, config, env, ip, signals.reason);

    if (kind === "gateway") return this.solveGateway(site, config, env, req.answer, ip, volume);
    const plugin = this.registry.get(kind);
    if (plugin === undefined) return this.reject(site, config, env, ip, "kind");
    const outcome = plugin.verify({
      cid: env.cid,
      state: env.st,
      answer: req.answer,
      elapsedMs,
      config,
      services: this.keys.servicesFor(site.id, site.masterKeyVersion, opened.version, false),
    });
    if (!outcome.ok) return this.reject(site, config, env, ip, outcome.reason);
    return this.accept(site, config, env, ip);
  }

  private async accept(
    site: CaptchaSite,
    config: SiteConfig,
    env: Envelope,
    ip: string | undefined,
  ): Promise<SolveResult> {
    const now = this.clock.nowSeconds();
    const ticket = this.keys.seal(site.id, "ticket", {
      sid: site.id,
      cid: env.cid,
      kind: env.kind,
      lvl: env.lvl,
      act: env.act,
      host: env.host,
      ipH: env.ipH,
      iat: now,
      exp: now + TICKET_TTL_SECONDS,
      t0: this.clock.nowDate().getTime(),
      ti: env.ti,
      ix: env.ix,
      br: env.br,
      os: env.os,
      ...(env.fo ? { fo: true } : {}),
      ...(env.cd === undefined ? {} : { cd: env.cd }),
    });
    if (env.kind === BYPASS_KIND) {
      await this.note(site, config, ip, this.baseOf(env), "bypass", {}, "solved");
    } else {
      // El evento `solved` se emite al canjear el ticket (ahí llegan las señales del cliente).
      await this.metrics.bump(
        site.id,
        "solved",
        boundedDims(site, config, { ...this.baseOf(env), action: env.act, host: env.host }),
      );
    }
    return { success: true, ticket };
  }

  private async reject(
    site: CaptchaSite,
    config: SiteConfig,
    env: Envelope,
    ip: string | undefined,
    code: string,
    next?: IssueResult,
  ): Promise<SolveResult> {
    try {
      await this.risk.recordFailure(site.id, ip, env.kind);
    } catch (e) {
      this.logger.warn(`No se pudo registrar el fallo: ${e instanceof Error ? e.name : "error"}`);
    }
    await this.note(site, config, ip, this.baseOf(env), "failed", { errorCode: code }, "failed");
    return next === undefined ? { success: false } : { success: false, next };
  }

  private async solveGateway(
    site: CaptchaSite,
    config: SiteConfig,
    env: Envelope,
    answer: unknown,
    ip: string | undefined,
    volume: number,
  ): Promise<SolveResult> {
    const gw = config.gateway;
    const secret = this.sites.gatewaySecretOf(site);
    const token = isRecord(answer) && typeof answer.token === "string" ? answer.token : undefined;
    // El widget informa que el proveedor falló EN EL NAVEGADOR (no cargó, dio error o venció). Es
    // una afirmación del cliente: nunca equivale a aprobar, solo habilita el desafío local endurecido.
    const reported = isRecord(answer) ? answer.providerFailed : undefined;
    const providerFailed: ProviderFailure | undefined = isProviderFailure(reported)
      ? reported
      : undefined;
    const clientDown =
      providerFailed !== undefined || (isRecord(answer) && answer.unavailable === true);
    if (gw === undefined || secret === undefined) {
      return this.reject(site, config, env, ip, "gateway_config");
    }
    if (clientDown) {
      if (!gw.failover) return this.reject(site, config, env, ip, "unavailable");
      return this.clientFailover(site, config, env, ip, gw.clientFailoverExtraBits, volume);
    }
    let verdict: GatewayVerdict = { status: "unavailable" };
    if (token !== undefined) {
      verdict = await this.gateway.verify(gw.provider, {
        secret,
        response: token.slice(0, 4096),
        remoteIp: ip,
        expect: {
          host: env.host,
          allowedHosts: site.allowedHosts,
          // En modo `host` el proveedor corre en la página del sitio: el host del servidor no vale.
          frameHost: config.widget.providerRender === "host" ? undefined : this.frameHost(),
          action: GATEWAY_ACTION,
          cdata: env.cid,
          minScore: gw.minScore,
        },
      });
    }
    if (verdict.status === "ok") return this.accept(site, config, env, ip);
    if (verdict.status === "unavailable" && gw.failover) {
      // Failover: el proveedor no respondió y el sitio lo permite; se sigue con el motor local en su
      // escalón más alto (el desafío local se verifica igual, en el servidor).
      this.logger.warn(`Gateway sin respuesta (sitio ${site.publicId}): failover al motor local`);
      const local = this.localFallback(site, config, env, ip);
      return this.reject(site, config, env, ip, "gateway_unavailable", local);
    }
    const code = verdict.status === "rejected" ? (verdict.code ?? "rejected") : "unavailable";
    return this.reject(site, config, env, ip, code);
  }

  /** Hostname del propio servidor (donde corre el iframe del widget del proveedor). */
  private frameHost(): string | undefined {
    try {
      return new URL(this.appConfig.issuer).hostname;
    } catch {
      return undefined;
    }
  }

  /**
   * Fallo del proveedor informado por el navegador con failover permitido: desafío local endurecido
   * (PoW con bits extra y casilla forzada), un fallo más para la IP y evento `gateway-client-failover`.
   */
  private async clientFailover(
    site: CaptchaSite,
    config: SiteConfig,
    env: Envelope,
    ip: string | undefined,
    extraBits: number,
    volume: number,
  ): Promise<SolveResult> {
    const esc = config.escalation;
    if (esc.enabled && ip !== undefined) {
      // El navegador puede declarar que el proveedor falló SIN prueba: solo se acepta mientras el
      // volumen de la IP sea bajo y quede cupo en la ventana; si no, se sigue exigiendo el gateway.
      const uses = await this.escalation.hit("fo", site.id, this.eventIpH(ip), esc);
      if (volume >= esc.everyAttempts || uses > esc.failoverQuota) {
        const again = this.mint(
          site,
          config,
          "gateway",
          env.lvl,
          100,
          { host: env.host, action: env.act, cdata: env.cd },
          ip,
          { ix: env.ix, browser: env.br, os: env.os },
        ).result;
        return this.reject(site, config, env, ip, "gateway-client-failover-denied", again);
      }
    }
    this.logger.warn(
      `Proveedor caído en el navegador (sitio ${site.publicId}): failover endurecido`,
    );
    const bits = Math.min(24, config.powBits.max + extraBits);
    const next = this.mint(
      site,
      config,
      "pow",
      env.lvl,
      100,
      { host: env.host, action: env.act, cdata: env.cd },
      ip,
      { ix: "click", browser: env.br, os: env.os, failoverBits: bits },
    ).result;
    await this.metrics.bump(
      site.id,
      "issued",
      boundedDims(site, config, {
        ...this.baseOf(env),
        kind: "pow",
        failover: true,
      }),
    );
    return this.reject(site, config, env, ip, "gateway-client-failover", next);
  }

  private localFallback(
    site: CaptchaSite,
    config: SiteConfig,
    env: Envelope,
    ip: string | undefined,
  ): IssueResult {
    const ladder = config.ladder;
    let chosen: { kind: KindId; level: number } = { kind: "arithmetic", level: 0 };
    ladder.forEach((s, i) => {
      if (s.kind !== "gateway" && this.isAvailable(config, s.kind))
        chosen = { kind: s.kind, level: i };
    });
    return this.mint(
      site,
      config,
      chosen.kind,
      chosen.level,
      100,
      { host: env.host, action: env.act, cdata: env.cd },
      ip,
      // El click ya se dio (o no se exigía) al arrancar el desafío original: se conserva el claim.
      { ix: env.ix, browser: env.br, os: env.os },
    ).result;
  }

  // ---------------------------------------------------------------- redeem

  /**
   * Canjea el ticket (una vez) por el token GCT-1. Con `ix=click` el canje exige `interacted: true`;
   * además suma las señales del cliente al puntaje (nunca confía en ellas para el timing).
   */
  async redeem(
    req: {
      readonly siteKey: string;
      readonly ticket: string;
      readonly signals?: unknown;
    },
    ip: string | undefined,
  ): Promise<{ token: string; expiresAt: number }> {
    const site = await this.siteByKey(req.siteKey, { ip });
    const config = readSiteConfig(site.config);
    await this.limit(site, config, "redeem", ip);
    if (!this.bypassActive(site, config)) await this.volume(site, config, ip, ANON_BASE, "peek");
    const opened = this.keys.open(site.id, "ticket", req.ticket);
    const env = opened === undefined ? undefined : readEnvelope(opened.payload);
    const now = this.clock.nowSeconds();
    if (opened === undefined || env?.sid !== site.id || !this.ipMatches(opened, env, ip)) {
      throw new ForbiddenException();
    }
    if (now >= env.exp) {
      await this.note(site, config, ip, this.baseOf(env), "expired", {
        errorCode: "ticket_expired",
      });
      throw new ForbiddenException();
    }
    if (!(await this.store.claim(site.id, `t:${env.cid}`, env.exp))) {
      await this.note(site, config, ip, this.baseOf(env), "duplicate", {
        errorCode: "already-redeemed",
      });
      throw new ForbiddenException();
    }
    const sig = readSignals(req.signals);
    await this.checkInteraction(site, config, env, sig, ip);
    const version = this.keys.activeVersion();
    const exp = now + Math.min(this.appConfig.captcha.tokenTtlSeconds, 600);
    const token = issueCaptchaToken(this.keyRing.ring, {
      v: version,
      sid: site.id,
      cid: env.cid,
      kind: env.kind,
      lvl: env.lvl,
      act: env.act,
      host: env.host,
      ipH: this.boundIpH(config, ip, now),
      iat: now,
      exp,
      ...(env.cd === undefined ? {} : { cdata: env.cd }),
    });
    if (env.kind !== BYPASS_KIND) {
      await this.note(site, config, ip, this.baseOf(env), "solved", {
        interacted: sig.interacted,
        // reloj del servidor: del issue a la resolución, no lo que diga el cliente
        solveMs: Math.max(0, env.t0 - env.ti),
        score: interactionScore(sig, this.scoreCtx(config, env), config.scoring).score,
      });
    }
    return { token, expiresAt: exp };
  }

  private scoreCtx(
    config: SiteConfig,
    env: Envelope,
  ): { interaction: Interaction; minSolveMs: number } {
    const kind = isKindId(env.kind) && env.kind !== "gateway" ? env.kind : undefined;
    return {
      interaction: env.ix,
      minSolveMs: kind === undefined ? 0 : config.minSolveMs[kind],
    };
  }

  /** Falla (403) si el click exigido falta o si las señales suman riesgo máximo; suma el resto al riesgo de la IP. */
  private async checkInteraction(
    site: CaptchaSite,
    config: SiteConfig,
    env: Envelope,
    sig: InteractionSignals,
    ip: string | undefined,
  ): Promise<void> {
    if (env.kind === BYPASS_KIND) {
      if (this.bypassActive(site, config)) return;
      await this.note(
        site,
        config,
        ip,
        this.baseOf(env),
        "failed",
        { errorCode: "bypass_off" },
        "failed",
      );
      throw new ForbiddenException();
    }
    const verdict = interactionScore(sig, this.scoreCtx(config, env), config.scoring);
    const clickMissing = env.ix === "click" && !sig.interacted;
    if (clickMissing || verdict.score >= 100) {
      try {
        await this.risk.recordFailure(site.id, ip, env.kind);
      } catch {
        // el riesgo es una señal auxiliar: no se pierde el rechazo por esto
      }
      await this.note(
        site,
        config,
        ip,
        this.baseOf(env),
        "failed",
        {
          interacted: sig.interacted,
          score: verdict.score,
          errorCode: clickMissing ? "click_required" : "risk_signals",
        },
        "failed",
      );
      throw new ForbiddenException();
    }
    if (verdict.score >= config.interaction.riskThreshold && verdict.score > 0) {
      // Pasa, pero la IP queda más cerca de la siguiente escalera en su próximo issue.
      try {
        await this.risk.recordFailure(site.id, ip, "signals");
      } catch {
        // idem
      }
    }
  }

  // ---------------------------------------------------------------- verificación del token

  /**
   * Verifica un token GCT-1 y lo consume (un solo uso). Orden: MAC y reglas del token, host vigente
   * del sitio, acción esperada y, al final, el canje atómico. Con `idempotencyKey`, un reintento de
   * la misma verificación ya exitosa devuelve el mismo resultado (semántica de siteverify).
   */
  async consumeToken(
    site: CaptchaSite,
    token: string,
    opts: {
      ip?: string | undefined;
      idempotencyKey?: string | undefined;
      action?: string | undefined;
      /** User-Agent del cliente final (no el del backend que llama). */
      userAgent?: string | undefined;
    },
  ): Promise<VerifyOutcome> {
    return runWithClientUserAgent(opts.userAgent, () => this.consume(site, token, opts));
  }

  private async consume(
    site: CaptchaSite,
    token: string,
    opts: {
      ip?: string | undefined;
      idempotencyKey?: string | undefined;
      action?: string | undefined;
      userAgent?: string | undefined;
    },
  ): Promise<VerifyOutcome> {
    const config = readSiteConfig(site.config);
    const client = uaBuckets(opts.userAgent);
    const anon = { ...ANON_BASE, ...client };
    let payload: CaptchaPayload;
    try {
      payload = verifyCaptchaToken(this.keyRing.ring, {
        token,
        expectedSite: site.id,
        ip: config.bindIp ? opts.ip : undefined,
        now: this.clock.nowSeconds(),
      });
    } catch (e) {
      const outcome: EventOutcome =
        e instanceof GuardianError && e.code === "EXPIRED"
          ? "expired"
          : e instanceof GuardianError && e.code === "REPLAYED_CID"
            ? "duplicate"
            : "invalid";
      await this.note(
        site,
        config,
        opts.ip,
        { ...anon, cid: authenticatedCid(e, token) },
        outcome,
        {
          errorCode: eventCodeOf(e),
        },
      );
      return { ok: false, code: errorCodeOf(e) };
    }
    const base = {
      action: payload.act,
      host: payload.host,
      ...client,
      kind: payload.kind,
      level: payload.lvl,
      cid: payload.cid,
    };
    if (!hostAllowed(payload.host, site.allowedHosts)) {
      await this.note(site, config, opts.ip, base, "invalid", { errorCode: "host" });
      return { ok: false, code: "invalid-input-response" };
    }
    if (opts.action !== undefined && payload.act !== opts.action) {
      await this.note(site, config, opts.ip, base, "invalid", { errorCode: "action" });
      return { ok: false, code: "invalid-input-response" };
    }
    // Un token de bypass solo vale mientras el sitio siga suspendido con esa política.
    if (payload.kind === BYPASS_KIND && !this.bypassActive(site, config)) {
      await this.note(site, config, opts.ip, base, "invalid", { errorCode: "bypass_off" });
      return { ok: false, code: "invalid-input-response" };
    }
    const idem =
      opts.idempotencyKey === undefined
        ? undefined
        : `i:${payload.cid}:${sha256B64u(opts.idempotencyKey.slice(0, 256)).slice(0, 22)}`;
    try {
      if (await this.store.claim(site.id, payload.cid, payload.exp)) {
        if (idem !== undefined) await this.store.claim(site.id, idem, payload.exp);
        await this.note(
          site,
          config,
          opts.ip,
          base,
          payload.kind === BYPASS_KIND ? "bypass" : "verified",
          {},
          "redeemed",
        );
        return { ok: true, payload };
      }
      if (idem !== undefined && (await this.store.exists(idem))) return { ok: true, payload };
      await this.note(site, config, opts.ip, base, "duplicate", {
        errorCode: "already-verified",
      });
      return { ok: false, code: "timeout-or-duplicate" };
    } catch {
      return { ok: false, code: "internal-error" };
    }
  }

  // ---------------------------------------------------------------- siteverify

  async siteverify(input: {
    readonly secret?: string | undefined;
    readonly response?: string | undefined;
    readonly remoteip?: string | undefined;
    readonly idempotencyKey?: string | undefined;
    /** User-Agent del cliente final. */
    readonly remoteua?: string | undefined;
    /** Origen informado por un API Client de confianza: solo vale para sitios de su tenant. */
    readonly forwarded?: ForwardedOrigin | undefined;
  }): Promise<Record<string, unknown>> {
    const fail = (code: SiteverifyErrorCode): Record<string, unknown> => ({
      success: false,
      "error-codes": [code],
    });
    if (input.secret === undefined || input.secret === "") return fail("missing-input-secret");
    if (input.response === undefined || input.response === "")
      return fail("missing-input-response");
    const site = await this.sites.authenticateSecret(input.secret);
    if (site === undefined) return fail("invalid-input-secret");
    const config = readSiteConfig(site.config);
    const forwarded = input.forwarded?.tenantId === site.tenantId ? input.forwarded : undefined;
    const ip = forwarded?.ip ?? input.remoteip;
    await this.limit(site, config, "siteverify", ip);
    const outcome = await this.consumeToken(site, input.response, {
      ip,
      idempotencyKey: input.idempotencyKey,
      userAgent: forwarded?.userAgent ?? input.remoteua,
    });
    if (!outcome.ok) return fail(outcome.code);
    const p = outcome.payload;
    return {
      success: true,
      challenge_ts: new Date(p.iat * 1000).toISOString(),
      hostname: p.host,
      "error-codes": [],
      action: p.act,
      cdata: p.cdata ?? "",
      metadata: {
        kind: p.kind,
        level: p.lvl,
        provider: providerOf(config, p.kind),
        ...(p.kind === BYPASS_KIND ? { bypass: true } : {}),
      },
    };
  }
}

/** Código interno del evento: más fino que el de la respuesta pública. */
function eventCodeOf(e: unknown): string {
  if (e instanceof GuardianError) {
    if (e.code === "EXPIRED") return "token-expired";
    if (e.code === "SITE_MISMATCH") return "site-mismatch";
    if (e.code === "REPLAYED_CID") return "already-verified";
  }
  return errorCodeOf(e);
}

/** Fallos que GCT-1 detecta DESPUÉS de validar el MAC: recién ahí el `cid` del token es confiable. */
const AFTER_MAC = new Set([
  "SITE_MISMATCH",
  "INVALID_TTL",
  "EXPIRED",
  "NOT_YET_VALID",
  "IP_MISMATCH",
]);

function authenticatedCid(e: unknown, token: string): string | undefined {
  if (!(e instanceof GuardianError) || !AFTER_MAC.has(e.code)) return undefined;
  try {
    const p: unknown = JSON.parse(
      Buffer.from(token.split(".")[1] ?? "", "base64url").toString("utf8"),
    );
    return isRecord(p) && typeof p.cid === "string" ? p.cid : undefined;
  } catch {
    return undefined;
  }
}

function errorCodeOf(e: unknown): SiteverifyErrorCode {
  if (!(e instanceof GuardianError)) return "internal-error";
  if (e.code === "EXPIRED" || e.code === "REPLAYED_CID") return "timeout-or-duplicate";
  if (e.code === "STORE_UNAVAILABLE") return "internal-error";
  return "invalid-input-response";
}
