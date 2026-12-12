// KeyRing del servidor, cableado por configuración. Patrón: strategy (`MasterKeyProvider` del core:
// env, file, pkcs11) + fachada — la config elige la fuente; el resto del servidor solo ve
// `KeyRing`. Fail-closed: sin ROOT cargada el arranque falla. Los buffers de ROOT se borran tras
// copiarlos al KeyRing.
import { Inject, Injectable, Logger, type OnModuleInit } from "@nestjs/common";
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
export class KeyRingService implements OnModuleInit {
  private readonly logger = new Logger(KeyRingService.name);
  private keyRing: KeyRing | undefined;
  private info: readonly MasterKeyInfo[] = [];
  readonly providerName: string;

  constructor(@Inject(APP_CONFIG) private readonly config: AppConfig) {
    this.providerName = config.masterKey.provider;
  }

  private createProvider(): MasterKeyProvider {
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
        return new Pkcs11MasterKeyProvider();
    }
  }

  async onModuleInit(): Promise<void> {
    const materials = await this.createProvider().load();
    this.info = materials
      .map((m) => ({ version: m.version, state: m.state, kcv: kcv(m.root) }))
      .sort((a, b) => a.version - b.version);
    this.keyRing = new KeyRing(materials);
    for (const m of materials) wipe(m.root);
    this.logger.log(
      `Master keys cargadas: ${this.info.map((i) => `v${String(i.version)}=${i.state}(kcv ${i.kcv})`).join(", ")}`,
    );
  }

  get ring(): KeyRing {
    if (this.keyRing === undefined) throw new Error("KEY_RING_NOT_LOADED");
    return this.keyRing;
  }

  versions(): readonly MasterKeyInfo[] {
    return this.info;
  }
}
