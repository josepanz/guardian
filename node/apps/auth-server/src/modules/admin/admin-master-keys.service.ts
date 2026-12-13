// Ciclo de vida de las master keys del provider `db` desde la API (recurso de plataforma). Patrón:
// servicio de aplicación + command pattern — rotar y retirar SIEMPRE pasan por maker-checker (sin
// importar el interruptor del tenant) y exigen step-up MFA al pedirlos y al aprobarlos; quien pide
// no aprueba. Nunca devuelve ni registra material de clave: solo versión, estado y KCV.
//   rotar:  POST crea la versión `pending` (ROOT por CSPRNG, envuelta con la KEK) y un pedido; al
//           aprobarse la versión pasa a `active` y la anterior a `verify-only`.
//   retirar: solo una versión `verify-only`; al aprobarse se re-cifra todo lo cifrado con ella, se
//           comprueba que no queden credenciales vivas atadas y recién ahí pasa a `retired`.
//   verificar: recalcula el KCV de cada versión (descifrando con la KEK) y lo compara.
import { ConflictException, Inject, Injectable, type OnModuleInit } from "@nestjs/common";
import { randomBytes } from "node:crypto";
import { ctEqual, kcv, wipe } from "@josepanz/guardian-core";
import type { MasterKeyVersion } from "@prisma/client";
import type { AdminPrincipal } from "../../common/auth/principal";
import { PolicyViolationException } from "../../common/http/problem.exceptions";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { ESCROW_PURPOSE, wrapEscrowKey } from "../../core/crypto/audit-escrow";
import { ROOT_LEN, unwrapRoot, wrapRoot } from "../../core/crypto/kek";
import { KeyRingService } from "../../core/crypto/key-ring.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import type { AuditCode } from "../audit/audit-codes";
import { AuditService } from "../audit/audit.service";
import { MasterKeyReencryptService } from "../master-keys/reencrypt.service";
import { isUniqueViolation, notFound } from "./admin-support";
import { MakerCheckerService, type MakerPayload } from "./maker-checker.service";

export interface MasterKeyPending {
  readonly status: "pending";
  readonly requestId: string;
  readonly version: number;
  /** KCV de la ROOT nueva: permite contrastarlo con el aprobado sin exponerla. */
  readonly kcv: string;
}

export interface MasterKeyCheck {
  readonly version: number;
  readonly state: string;
  readonly kcv: string;
  readonly ok: boolean;
}

@Injectable()
export class AdminMasterKeysService implements OnModuleInit {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly keys: KeyRingService,
    private readonly clock: ClockService,
    private readonly audit: AuditService,
    private readonly makerChecker: MakerCheckerService,
    private readonly reencrypt: MasterKeyReencryptService,
  ) {}

  onModuleInit(): void {
    this.makerChecker.register("master-key.rotate", (p, maker) => this.applyRotate(p, maker));
    this.makerChecker.register("master-key.retire", (p, maker) => this.applyRetire(p, maker));
  }

  private assertDb(): void {
    if (this.config.masterKey.provider !== "db") {
      throw new PolicyViolationException("MASTER_KEY_PROVIDER_UNSUPPORTED", ["PROVIDER_NOT_DB"]);
    }
  }

  private async record(
    scope: { tenantId: string; tenantPublicId: string },
    actor: string,
    action: string,
    code: AuditCode,
    version: number,
    outcome: "success" | "failure",
    detail: Readonly<Record<string, number | boolean>>,
    reason?: string,
  ): Promise<void> {
    await this.audit.recordSafe({
      scope: `tenant:${scope.tenantPublicId}`,
      tenantId: scope.tenantId,
      actor,
      action,
      resource: `master-key:${String(version)}`,
      outcome,
      code,
      detail,
      ...(reason === undefined ? {} : { reason }),
    });
  }

  // ------------------------------------------------------------ rotar

  /** Crea la versión `pending` y el pedido de maker-checker. Nada se activa hasta que se aprueba. */
  async rotate(admin: AdminPrincipal): Promise<MasterKeyPending> {
    this.assertDb();
    const now = this.clock.nowDate();
    const stale = await this.prisma.masterKeyVersion.findFirst({ where: { state: "pending" } });
    if (stale !== null) {
      const request =
        stale.pendingRequestId === null
          ? null
          : await this.prisma.makerCheckerRequest.findFirst({
              where: { publicId: stale.pendingRequestId },
            });
      if (request?.status === "pending" && request.expiresAt.getTime() > now.getTime()) {
        throw new ConflictException(); // ya hay una rotación esperando aprobación
      }
      // Rechazada o vencida: la ROOT nunca se activó y se descarta.
      await this.prisma.masterKeyVersion.deleteMany({
        where: { id: stale.id, state: "pending" },
      });
    }
    const top = await this.prisma.masterKeyVersion.aggregate({ _max: { version: true } });
    const version = (top._max.version ?? 0) + 1;
    const root = randomBytes(ROOT_LEN);
    const kekVersion = this.keys.kekSet.latest();
    const kek = this.keys.kekSet.copyOf(kekVersion);
    let row: MasterKeyVersion;
    try {
      row = await this.prisma.masterKeyVersion.create({
        data: {
          version,
          state: "pending",
          kcv: kcv(root),
          provider: "db",
          wrappedRoot: wrapRoot(kek, version, root),
          kekVersion,
        },
      });
    } catch (e) {
      if (isUniqueViolation(e)) throw new ConflictException();
      throw e;
    } finally {
      wipe(root);
      wipe(kek);
    }
    const payload: MakerPayload = {
      version: String(version),
      tenantId: admin.homeTenantId,
      tenantPublicId: admin.tenantPublicId,
    };
    const { id } = await this.makerChecker.submit(
      admin.homeTenantId,
      admin,
      "master-key.rotate",
      payload,
    );
    await this.prisma.masterKeyVersion.update({
      where: { id: row.id },
      data: { pendingRequestId: id },
    });
    return { status: "pending", requestId: id, version, kcv: row.kcv };
  }

  private async applyRotate(p: MakerPayload, maker: { userPublicId: string }): Promise<void> {
    const version = Number(p.version);
    const scope = { tenantId: p.tenantId ?? "", tenantPublicId: p.tenantPublicId ?? "" };
    const actor = `user:${maker.userPublicId}`;
    const now = this.clock.nowDate();
    await this.prisma.$transaction(async (tx) => {
      const row = await tx.masterKeyVersion.findFirst({ where: { version, state: "pending" } });
      if (row === null) throw new ConflictException();
      await tx.masterKeyVersion.updateMany({
        where: { state: "active" },
        data: { state: "verify_only" },
      });
      await tx.masterKeyVersion.update({
        where: { id: row.id },
        data: { state: "active", activatedAt: now, pendingRequestId: null },
      });
    });
    await this.keys.reload();
    // El re-cifrado NO se dispara acá: otros pods pueden tardar hasta MASTER_KEY_RELOAD_SECONDS en
    // conocer la versión nueva y no podrían abrir lo que ya esté en ella. Lo hace el retiro.
    await this.record(
      scope,
      actor,
      "admin.master-key.rotate",
      "MASTER_KEY_ROTATED",
      version,
      "success",
      {
        version,
      },
    );
  }

  // ------------------------------------------------------------ retirar

  /** Pide el retiro de una versión `verify-only`; falla ya si hay credenciales vivas atadas. */
  async retire(admin: AdminPrincipal, version: number): Promise<MasterKeyPending> {
    this.assertDb();
    const row = await this.prisma.masterKeyVersion.findFirst({ where: { version } });
    if (row === null) return notFound();
    if (row.state !== "verify_only") throw new ConflictException();
    const usage = await this.reencrypt.usageOf(version);
    const blocking = Object.entries(usage.live).filter(([, n]) => n > 0);
    if (blocking.length > 0) {
      throw new PolicyViolationException(
        "MASTER_KEY_IN_USE",
        blocking.map(([store, n]) => `${store}:${String(n)}`),
      );
    }
    const { id } = await this.makerChecker.submit(admin.homeTenantId, admin, "master-key.retire", {
      version: String(version),
      tenantId: admin.homeTenantId,
      tenantPublicId: admin.tenantPublicId,
    });
    return { status: "pending", requestId: id, version, kcv: row.kcv };
  }

  private async applyRetire(p: MakerPayload, maker: { userPublicId: string }): Promise<void> {
    const version = Number(p.version);
    const scope = { tenantId: p.tenantId ?? "", tenantPublicId: p.tenantPublicId ?? "" };
    const actor = `user:${maker.userPublicId}`;
    const row = await this.prisma.masterKeyVersion.findFirst({ where: { version } });
    if (row?.state !== "verify_only") throw new ConflictException();
    // Job de re-cifrado: todo lo cifrado con la versión pasa a la activa antes de retirarla.
    await this.reencrypt.run();
    const usage = await this.reencrypt.usageOf(version);
    const remaining = [
      ...Object.entries(usage.blobs).filter(([, n]) => n > 0),
      ...Object.entries(usage.live).filter(([, n]) => n > 0),
    ];
    if (remaining.length > 0) {
      await this.record(
        scope,
        actor,
        "admin.master-key.retire",
        "MASTER_KEY_RETIRED",
        version,
        "failure",
        { version },
        "IN_USE",
      );
      throw new PolicyViolationException(
        "MASTER_KEY_IN_USE",
        remaining.map(([store, n]) => `${store}:${String(n)}`),
      );
    }
    // Escrow: la verificación de auditoría de lo sellado con esta versión sobrevive al retiro. Se
    // deposita SOLO K("audit-chain", v) (GKD-1), envuelta con la KEK; la ROOT no se toca.
    const auditKey = this.keys.ring.derive(ESCROW_PURPOSE, version, [], "validate");
    const kekVersion = this.keys.kekSet.latest();
    const kek = this.keys.kekSet.copyOf(kekVersion);
    let escrowData: { wrappedKey: Uint8Array<ArrayBuffer>; kcv: string };
    try {
      escrowData = {
        wrappedKey: wrapEscrowKey(kek, version, ESCROW_PURPOSE, auditKey),
        kcv: kcv(auditKey),
      };
    } finally {
      wipe(auditKey);
      wipe(kek);
    }
    const retired = await this.prisma.$transaction(async (tx) => {
      await tx.masterKeyAuditEscrow.upsert({
        where: { version_purpose: { version, purpose: ESCROW_PURPOSE } },
        create: { version, purpose: ESCROW_PURPOSE, kekVersion, ...escrowData },
        update: { kekVersion, ...escrowData },
      });
      const done = await tx.masterKeyVersion.updateMany({
        where: { id: row.id, state: "verify_only" },
        data: { state: "retired", retiredAt: this.clock.nowDate() },
      });
      return done.count;
    });
    if (retired !== 1) throw new ConflictException();
    await this.keys.reload();
    await this.record(
      scope,
      actor,
      "admin.master-key.retire",
      "MASTER_KEY_RETIRED",
      version,
      "success",
      { version },
    );
  }

  // ------------------------------------------------------------ verificar

  /** Recalcula el KCV de las versiones vigentes (y descifra con la KEK en `db`). Sin cambios. */
  async verify(
    admin: AdminPrincipal,
    version?: number,
  ): Promise<{ items: readonly MasterKeyCheck[] }> {
    const rows = await this.prisma.masterKeyVersion.findMany({
      where: {
        state: { in: ["active", "verify_only"] },
        ...(version === undefined ? {} : { version }),
      },
      orderBy: { version: "asc" },
    });
    if (version !== undefined && rows.length === 0) return notFound();
    const loaded = new Map(this.keys.versions().map((i) => [i.version, i.kcv]));
    const items: MasterKeyCheck[] = [];
    for (const row of rows) {
      const ok = this.rowIsIntact(row) && ctEqual(loaded.get(row.version) ?? "", row.kcv);
      items.push({ version: row.version, state: row.state, kcv: row.kcv, ok });
      await this.record(
        { tenantId: admin.tenantId, tenantPublicId: admin.tenantPublicId },
        `user:${admin.userPublicId}`,
        "admin.master-key.verify",
        "MASTER_KEY_VERIFIED",
        row.version,
        ok ? "success" : "failure",
        { version: row.version, ok },
      );
    }
    return { items };
  }

  /** Con `db`: la ROOT guardada descifra con la KEK y su KCV coincide. Con otros providers, vale. */
  private rowIsIntact(row: MasterKeyVersion): boolean {
    if (this.config.masterKey.provider !== "db") return true;
    if (row.wrappedRoot === null || row.kekVersion === null) return false;
    if (!this.keys.kekSet.has(row.kekVersion)) return false;
    const kek = this.keys.kekSet.copyOf(row.kekVersion);
    try {
      const root = unwrapRoot(kek, row.version, row.wrappedRoot);
      try {
        return ctEqual(kcv(root), row.kcv);
      } finally {
        wipe(root);
      }
    } catch {
      return false;
    } finally {
      wipe(kek);
    }
  }
}
