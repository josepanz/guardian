// KeyRing del servidor, cableado por configuración. Patrón: strategy (`MasterKeyProvider` del core:
// env, file, pkcs11 y `db`) + fachada — la config elige la fuente; el resto del servidor solo ve
// `KeyRing`. Fail-closed: sin ROOT cargada el arranque falla. Los buffers de ROOT se borran tras
// copiarlos al KeyRing. Con `db`, los estados viven en la base: un pod relee periódicamente
// (`MASTER_KEY_RELOAD_SECONDS`) para ver las rotaciones y retiros hechos por otro pod; si esa
// relectura falla conserva el ring vigente (no tumba un servicio sano) y lo registra.
import {
  Inject,
  Injectable,
  Logger,
  Optional,
  type OnModuleDestroy,
  type OnModuleInit,
} from "@nestjs/common";
import {
  EnvMasterKeyProvider,
  FileMasterKeyProvider,
  KeyRing,
  Pkcs11MasterKeyProvider,
  kcv,
  wipe,
  type MasterKeyProvider,
  type VersionState,
} from "@josepanz/guardian-core";
import { APP_CONFIG, type AppConfig } from "../config";
import { PrismaService } from "../prisma/prisma.service";
import { AuditKeyDeriver } from "./audit-escrow";
import { DbMasterKeyProvider } from "./db-master-key.provider";
import { loadEscrow } from "./escrow-store";
import { KekSet } from "./kek";

export interface MasterKeyInfo {
  readonly version: number;
  readonly state: VersionState;
  /** KCV de la ROOT (6 hex): verificable sin exponerla. */
  readonly kcv: string;
}

const STATE_NAMES: readonly VersionState[] = ["active", "verify-only", "retired"];

function parseStates(raw: string | undefined): Record<number, VersionState> {
  const out: Record<number, VersionState> = {};
  for (const pair of (raw ?? "").split(",")) {
    if (pair.trim() === "") continue;
    const [v, state] = pair.trim().split(":");
    const found = STATE_NAMES.find((s) => s === state);
    if (found !== undefined) out[Number(v)] = found;
  }
  return out;
}

@Injectable()
export class KeyRingService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(KeyRingService.name);
  private keyRing: KeyRing | undefined;
  private info: readonly MasterKeyInfo[] = [];
  private keks: KekSet | undefined;
  private escrow: ReadonlyMap<number, Buffer> = new Map();
  private timer: NodeJS.Timeout | undefined;
  readonly providerName: string;

  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    @Optional() private readonly prisma?: PrismaService,
  ) {
    this.providerName = config.masterKey.provider;
  }

  private async createProvider(): Promise<MasterKeyProvider> {
    const mk = this.config.masterKey;
    switch (mk.provider) {
      case "env":
        return new EnvMasterKeyProvider({
          env: mk.env,
          onWarn: (message) => {
            this.logger.warn(message);
          },
        });
      case "file":
        return new FileMasterKeyProvider({ files: mk.files, states: parseStates(mk.states) });
      case "pkcs11":
        // `parseEnv` ya lo rechaza al arrancar; esto es defensa en profundidad (fallo cerrado).
        return new Pkcs11MasterKeyProvider();
      case "db": {
        if (this.prisma === undefined) throw new Error("MASTER_KEY_PROVIDER=db requiere la base");
        // La KEK se relee en cada carga: un archivo montado nuevo (rotación de KEK) se ve sin reiniciar.
        const fresh = await KekSet.load(mk.kek);
        const old = this.keks;
        this.keks = fresh;
        old?.destroy();
        return new DbMasterKeyProvider(this.prisma, fresh, { bootstrap: mk.bootstrap });
      }
    }
  }

  async onModuleInit(): Promise<void> {
    await this.reload();
    if (this.providerName === "db") {
      this.timer = setInterval(() => {
        this.reload().catch(() => {
          this.logger.error("No se pudo releer la master key; se conserva la vigente");
        });
      }, this.config.masterKey.reloadSeconds * 1000);
      this.timer.unref();
    }
  }

  onModuleDestroy(): void {
    if (this.timer !== undefined) clearInterval(this.timer);
    this.timer = undefined;
  }

  /** Carga (o recarga) las ROOT del provider y reemplaza el ring. Un fallo deja el ring anterior. */
  async reload(): Promise<void> {
    const materials = await (await this.createProvider()).load();
    const info = materials
      .map((m) => ({ version: m.version, state: m.state, kcv: kcv(m.root) }))
      .sort((a, b) => a.version - b.version);
    const next = new KeyRing(materials);
    for (const m of materials) wipe(m.root);
    // Versiones retiradas: solo su clave de verificación de auditoría (escrow), nunca la ROOT.
    const escrow =
      this.providerName === "db" && this.prisma !== undefined && this.keks !== undefined
        ? await loadEscrow(this.prisma, this.keks)
        : new Map<number, Buffer>();
    const oldEscrow = this.escrow;
    this.escrow = escrow;
    for (const k of oldEscrow.values()) wipe(k);
    const previous = this.keyRing;
    const before = this.info.map((i) => `${String(i.version)}${i.state}${i.kcv}`).join(",");
    this.keyRing = next;
    this.info = info;
    // Quien ya tomó `ring` puede estar a mitad de una operación: se borra el anterior más tarde.
    if (previous !== undefined) {
      setTimeout(() => {
        previous.destroy();
      }, 10_000).unref();
    }
    if (before !== info.map((i) => `${String(i.version)}${i.state}${i.kcv}`).join(",")) {
      this.logger.log(
        `Master keys cargadas: ${info.map((i) => `v${String(i.version)}=${i.state}(kcv ${i.kcv})`).join(", ")}`,
      );
    }
  }

  /** Verifica la cadena de auditoría: ring para versiones vivas, escrow para las retiradas. */
  readonly auditVerifier = new AuditKeyDeriver(
    () => this.ring,
    () => this.escrow,
  );

  /** KEK del provider `db` (para envolver ROOT nuevas); no existe con los otros providers. */
  get kekSet(): KekSet {
    if (this.keks === undefined) throw new Error("KEK_NOT_AVAILABLE");
    return this.keks;
  }

  get ring(): KeyRing {
    if (this.keyRing === undefined) throw new Error("KEY_RING_NOT_LOADED");
    return this.keyRing;
  }

  versions(): readonly MasterKeyInfo[] {
    return this.info;
  }
}
