// Sitios de captcha: alta, rotación y búsqueda. Patrón: servicio de aplicación sobre Prisma, siempre
// acotado por tenant (lo ajeno y lo inexistente son 404, anti-BOLA).
//  - sitekey pública `gck_…` y secreta `gcs.<publicId>.<aleatorio>`; de la secreta solo se guarda
//    el HMAC con clave del sitio (GKD-1, propósito `captcha`). La secreta se muestra UNA vez.
//  - rotación con gracia: la anterior (sitekey o secreta) sigue valiendo hasta su `graceUntil`.
//  - la secreta del proveedor del modo gateway se guarda cifrada con GEE-1 (`captcha_site.gateway_secret`).
import { BadRequestException, ConflictException, Inject, Injectable } from "@nestjs/common";
import {
  PolicyViolationException,
  PreconditionFailedException,
} from "../../common/http/problem.exceptions";
import type { CaptchaSite, Prisma } from "@prisma/client";
import { decrypt, encrypt, randomToken, wipe } from "@josepanz/guardian-core";
import type { AdminPrincipal } from "../../common/auth/principal";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { KeyRingService } from "../../core/crypto/key-ring.service";
import {
  currentAuditContext,
  REASON_MAX,
  runWithAuditContext,
} from "../../core/prisma/audit-context";
import { PrismaService } from "../../core/prisma/prisma.service";
import {
  decodeCursor,
  isUniqueViolation,
  type ListOptions,
  notFound,
  pageLimit,
  toPage,
  type Page,
} from "../admin/admin-support";
import { AuditService } from "../audit/audit.service";
import { CaptchaKeysService } from "./captcha-keys.service";
import { CaptchaMetricsService, type MetricBucketView } from "./captcha-metrics.service";
import type { SiteConfig } from "./captcha.types";
import { normalizeHostPattern } from "./hosts";
import { answerRefs, readSiteConfig, storableConfig, validateSiteConfigInput } from "./site-config";

export const GATEWAY_SECRET_CONTEXT = "captcha_site.gateway_secret";
export const SITE_KEY_PREFIX = "gck_";
export const SECRET_PREFIX = "gcs";
const SECRET_MAX = 200;

export interface SiteView {
  readonly id: string;
  readonly name: string;
  readonly siteKey: string;
  readonly allowedHosts: readonly string[];
  readonly status: string;
  readonly config: Record<string, unknown>;
  readonly hasGatewaySecret: boolean;
  /** La secreta anterior sigue válida hasta este instante (rotación con gracia). */
  readonly secretGraceUntil: string | null;
  readonly siteKeyGraceUntil: string | null;
  /** Versión optimista (`aud_version`); es el valor del `ETag` y de `If-Match`. */
  readonly version: number;
  readonly createdAt: string;
  readonly deletedAt: string | null;
}

export interface CreateSiteInput {
  readonly name: string;
  readonly allowedHosts: readonly string[];
  readonly config?: unknown;
  readonly gatewaySecret?: string | undefined;
}

export interface UpdateSiteInput {
  readonly name?: string | undefined;
  readonly allowedHosts?: readonly string[] | undefined;
  readonly config?: unknown;
  readonly status?: "active" | "suspended" | undefined;
  readonly gatewaySecret?: string | undefined;
}

export interface UpdateOptions {
  /** Versión esperada (`If-Match`): si no coincide, 412. Sin ella, la última escritura gana. */
  readonly ifMatch?: number | undefined;
  /** Motivo del cambio; va al contexto de auditoría de datos (`changed_reason`). */
  readonly reason?: string | undefined;
  /** Valida y devuelve el resultado sin escribir. */
  readonly dryRun?: boolean | undefined;
}

const MAX_WRITE_ATTEMPTS = 3;

function publicConfig(c: SiteConfig): Record<string, unknown> {
  return {
    ...c,
    riddles: c.riddles.map((r) => ({
      id: r.id,
      prompts: r.prompts,
      answers: r.answerMacs.length,
      answerRefs: answerRefs(r.answerMacs.length),
    })),
  };
}

@Injectable()
export class CaptchaSiteService {
  constructor(
    @Inject(APP_CONFIG) private readonly appConfig: AppConfig,
    private readonly prisma: PrismaService,
    private readonly keys: CaptchaKeysService,
    private readonly keyRing: KeyRingService,
    private readonly clock: ClockService,
    private readonly audit: AuditService,
    private readonly metrics: CaptchaMetricsService,
  ) {}

  view(site: CaptchaSite): SiteView {
    return {
      id: site.publicId,
      name: site.name,
      siteKey: site.siteKey,
      allowedHosts: site.allowedHosts,
      status: site.status,
      config: publicConfig(readSiteConfig(site.config)),
      hasGatewaySecret: site.gatewaySecret !== null,
      version: site.audVersion,
      secretGraceUntil: site.graceUntil?.toISOString() ?? null,
      siteKeyGraceUntil: site.siteKeyGraceUntil?.toISOString() ?? null,
      createdAt: site.createdAt.toISOString(),
      deletedAt: site.deletedAt?.toISOString() ?? null,
    };
  }

  private hosts(raw: readonly string[]): string[] {
    const out = raw.map((h) => normalizeHostPattern(h));
    if (out.length === 0 || out.some((h) => h === undefined)) {
      throw new BadRequestException("allowedHosts inválido");
    }
    return [...new Set(out as string[])];
  }

  private sealRiddle(site: CaptchaSite): (id: string, answer: string) => string {
    const services = this.keys.servicesFor(
      site.id,
      site.masterKeyVersion,
      site.masterKeyVersion,
      true,
    );
    return services.riddleMac;
  }

  private sealGatewaySecret(siteId: string, secret: string): string {
    return encrypt(this.keyRing.ring, {
      context: GATEWAY_SECRET_CONTEXT,
      recordId: siteId,
      plaintext: Buffer.from(secret, "utf8"),
    });
  }

  /** Secreta del proveedor del modo gateway, o `undefined` si no hay o es ilegible. */
  gatewaySecretOf(site: CaptchaSite): string | undefined {
    if (site.gatewaySecret === null) return undefined;
    try {
      const plain = decrypt(this.keyRing.ring, {
        blob: site.gatewaySecret,
        context: GATEWAY_SECRET_CONTEXT,
        recordId: site.id,
      });
      try {
        return plain.toString("utf8");
      } finally {
        wipe(plain);
      }
    } catch {
      return undefined;
    }
  }

  private newSecret(site: CaptchaSite): { plain: string; hash: string } {
    const plain = `${SECRET_PREFIX}.${site.publicId}.${randomToken(24)}`;
    return { plain, hash: this.keys.secretHash(site.id, site.masterKeyVersion, plain) };
  }

  async create(
    admin: AdminPrincipal,
    input: CreateSiteInput,
  ): Promise<{ site: SiteView; secret: string }> {
    const allowedHosts = this.hosts(input.allowedHosts);
    // Validación previa sin base (el HMAC real de las respuestas necesita el id del sitio).
    const pre = validateSiteConfigInput(input.config ?? {}, (_id, answer) => answer);
    if (!pre.ok) throw new BadRequestException({ problems: pre.problems });
    try {
      const { row, secret } = await this.prisma.$transaction(async (tx) => {
        const created = await tx.captchaSite.create({
          data: {
            tenantId: admin.tenantId,
            name: input.name,
            siteKey: `${SITE_KEY_PREFIX}${randomToken(16)}`,
            secretHash: "",
            masterKeyVersion: this.keys.activeVersion(),
            allowedHosts,
            config: {},
          },
        });
        const parsed = validateSiteConfigInput(input.config ?? {}, this.sealRiddle(created));
        if (!parsed.ok) throw new BadRequestException({ problems: parsed.problems });
        const secretPair = this.newSecret(created);
        const updated = await tx.captchaSite.update({
          where: { id: created.id },
          data: {
            secretHash: secretPair.hash,
            config: storableConfig(parsed.config) as Prisma.InputJsonObject,
            ...(input.gatewaySecret === undefined
              ? {}
              : { gatewaySecret: this.sealGatewaySecret(created.id, input.gatewaySecret) }),
          },
        });
        return { row: updated, secret: secretPair.plain };
      });
      await this.record(admin, "create", row.publicId);
      return { site: this.view(row), secret };
    } catch (e) {
      if (isUniqueViolation(e)) throw new ConflictException();
      throw e;
    }
  }

  async list(tenantId: string, opts: ListOptions) {
    const limit = pageLimit(opts.limit);
    const after = decodeCursor(opts.cursor);
    const rows = await this.prisma.captchaSite.findMany({
      where: {
        tenantId,
        ...(opts.includeDeleted === true ? {} : { deletedAt: null }),
        ...(after === undefined ? {} : { AND: [{ id: { gt: after } }] }),
      },
      orderBy: { id: "asc" },
      take: limit + 1,
    });
    const page: Page<SiteView> = toPage(rows, limit, (r) => this.view(r));
    return page;
  }

  async find(tenantId: string, publicId: string, includeDeleted = false): Promise<CaptchaSite> {
    const row = await this.prisma.captchaSite.findFirst({
      where: {
        publicId: publicId.slice(0, 64),
        tenantId,
        ...(includeDeleted ? {} : { deletedAt: null }),
      },
    });
    return row ?? notFound();
  }

  async get(tenantId: string, publicId: string): Promise<SiteView> {
    return this.view(await this.find(tenantId, publicId));
  }

  /**
   * Actualización parcial. La escritura es atómica sobre la versión leída (`aud_version` en el
   * WHERE; el trigger de auditoría la incrementa): con `ifMatch` una carrera da 412; sin él se
   * relee y reintenta (la última escritura gana, sin pisar a medias).
   */
  async update(
    admin: AdminPrincipal,
    publicId: string,
    input: UpdateSiteInput,
    opts: UpdateOptions = {},
  ): Promise<SiteView> {
    try {
      for (let attempt = 0; attempt < MAX_WRITE_ATTEMPTS; attempt++) {
        const site = await this.find(admin.tenantId, publicId);
        if (opts.ifMatch !== undefined && opts.ifMatch !== site.audVersion) {
          throw new PreconditionFailedException("VERSION_CONFLICT");
        }
        let config: SiteConfig | undefined;
        if (input.config !== undefined) {
          const parsed = validateSiteConfigInput(
            input.config,
            this.sealRiddle(site),
            readSiteConfig(site.config),
          );
          if (!parsed.ok)
            throw new PolicyViolationException("CAPTCHA_CONFIG_INVALID", parsed.problems);
          config = parsed.config;
        }
        const data = {
          ...(input.name === undefined ? {} : { name: input.name }),
          ...(input.allowedHosts === undefined
            ? {}
            : { allowedHosts: this.hosts(input.allowedHosts) }),
          ...(input.status === undefined ? {} : { status: input.status }),
          ...(config === undefined
            ? {}
            : { config: storableConfig(config) as Prisma.InputJsonObject }),
          ...(input.gatewaySecret === undefined
            ? {}
            : { gatewaySecret: this.sealGatewaySecret(site.id, input.gatewaySecret) }),
        };
        if (opts.dryRun === true) {
          return this.view({
            ...site,
            ...(input.name === undefined ? {} : { name: input.name }),
            ...(data.allowedHosts === undefined ? {} : { allowedHosts: data.allowedHosts }),
            ...(input.status === undefined ? {} : { status: input.status }),
            ...(config === undefined
              ? {}
              : { config: storableConfig(config) as Prisma.JsonObject }),
            ...(input.gatewaySecret === undefined ? {} : { gatewaySecret: "pending" }),
          });
        }
        const write = (): Promise<{ count: number }> =>
          this.prisma.captchaSite.updateMany({
            where: { id: site.id, audVersion: site.audVersion },
            data,
          });
        const base = currentAuditContext() ?? { actor: `user:${admin.userPublicId}` };
        const reason = opts.reason?.slice(0, REASON_MAX);
        const done = await (reason === undefined || reason.trim() === ""
          ? write()
          : runWithAuditContext({ ...base, reason }, write));
        if (done.count === 1) {
          const row = await this.find(admin.tenantId, publicId);
          await this.record(admin, "update", row.publicId);
          return this.view(row);
        }
        if (opts.ifMatch !== undefined) throw new PreconditionFailedException("VERSION_CONFLICT");
      }
      throw new ConflictException();
    } catch (e) {
      if (isUniqueViolation(e)) throw new ConflictException();
      throw e;
    }
  }

  /** Rota la secreta: la anterior sigue válida durante la gracia. Devuelve la nueva UNA vez. */
  async rotateSecret(
    admin: AdminPrincipal,
    publicId: string,
  ): Promise<{ site: SiteView; secret: string }> {
    const site = await this.find(admin.tenantId, publicId);
    const next = this.newSecret(site);
    const graceMs = this.appConfig.captcha.secretGraceSeconds * 1000;
    const row = await this.prisma.captchaSite.update({
      where: { id: site.id },
      data: {
        secretHash: next.hash,
        previousSecretHash: site.secretHash,
        graceUntil: new Date(this.clock.nowDate().getTime() + graceMs),
      },
    });
    await this.record(admin, "rotate-secret", row.publicId);
    return { site: this.view(row), secret: next.plain };
  }

  async rotateSiteKey(admin: AdminPrincipal, publicId: string): Promise<SiteView> {
    const site = await this.find(admin.tenantId, publicId);
    const graceMs = this.appConfig.captcha.siteKeyGraceSeconds * 1000;
    const row = await this.prisma.captchaSite.update({
      where: { id: site.id },
      data: {
        siteKey: `${SITE_KEY_PREFIX}${randomToken(16)}`,
        previousSiteKey: site.siteKey,
        siteKeyGraceUntil: new Date(this.clock.nowDate().getTime() + graceMs),
      },
    });
    await this.record(admin, "rotate-sitekey", row.publicId);
    return this.view(row);
  }

  async remove(admin: AdminPrincipal, publicId: string): Promise<void> {
    const site = await this.find(admin.tenantId, publicId);
    await this.prisma.captchaSite.update({
      where: { id: site.id },
      data: { status: "revoked", deletedAt: this.clock.nowDate() },
    });
    await this.record(admin, "delete", site.publicId);
  }

  /** Restaura un sitio borrado: vuelve `suspended` (se reactiva a propósito). 409 si no estaba borrado. */
  async restore(admin: AdminPrincipal, publicId: string): Promise<SiteView> {
    const site = await this.find(admin.tenantId, publicId, true);
    if (site.deletedAt === null) throw new ConflictException();
    const restored = await this.prisma.captchaSite.update({
      where: { id: site.id },
      data: { status: "suspended", deletedAt: null },
    });
    await this.record(admin, "restore", restored.publicId);
    return this.view(restored);
  }

  async metricsOf(
    tenantId: string,
    publicId: string,
    hours: number,
  ): Promise<readonly MetricBucketView[]> {
    const site = await this.find(tenantId, publicId);
    return this.metrics.recent(site.id, Math.min(Math.max(hours, 1), 24 * 30));
  }

  // ------------------------------------------------------------ búsquedas públicas

  /** Sitio activo por sitekey: la vigente o la anterior dentro de su gracia. */
  findBySiteKey(siteKey: string): Promise<CaptchaSite | null> {
    const now = this.clock.nowDate();
    return this.prisma.captchaSite.findFirst({
      where: {
        status: "active",
        OR: [{ siteKey }, { previousSiteKey: siteKey, siteKeyGraceUntil: { gt: now } }],
      },
    });
  }

  /** Autentica una secreta (`siteverify`): vigente, o anterior dentro de su gracia. */
  async authenticateSecret(secret: string): Promise<CaptchaSite | undefined> {
    if (secret.length === 0 || secret.length > SECRET_MAX) return undefined;
    const [prefix, publicId, random, ...rest] = secret.split(".");
    if (
      prefix !== SECRET_PREFIX ||
      publicId === undefined ||
      random === undefined ||
      rest.length > 0
    ) {
      return undefined;
    }
    const site = await this.prisma.captchaSite.findFirst({
      where: { publicId: publicId.slice(0, 64), status: "active" },
    });
    if (site === null) return undefined;
    const version = site.masterKeyVersion;
    if (this.keys.secretMatches(site.id, version, secret, site.secretHash)) return site;
    const inGrace =
      site.graceUntil !== null && site.graceUntil.getTime() > this.clock.nowDate().getTime();
    if (
      inGrace &&
      site.previousSecretHash !== null &&
      this.keys.secretMatches(site.id, version, secret, site.previousSecretHash)
    ) {
      return site;
    }
    return undefined;
  }

  private record(admin: AdminPrincipal, action: string, publicId: string): Promise<void> {
    return this.audit.recordSafe({
      scope: `tenant:${admin.tenantPublicId}`,
      tenantId: admin.tenantId,
      actor: `user:${admin.userPublicId}`,
      action: `admin.captcha-sites.${action}`,
      resource: `captcha-site:${publicId}`,
      outcome: "success",
    });
  }
}
