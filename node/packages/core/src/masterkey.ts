// MasterKeyProvider (GKD-1 §3.6). Patrón: strategy — cada fuente de ROOT_v es una implementación
// de la misma interfaz; el KeyRing no sabe de dónde vienen los bytes. `pkcs11` solo se declara.
import { readFile } from "node:fs/promises";
import { fromHex, wipe } from "./bytes.js";
import { fail, NotImplementedError } from "./errors.js";
import { KeyRing, type MasterKeyMaterial, type VersionState } from "./gkd.js";

export interface MasterKeyProvider {
  readonly name: string;
  load(): Promise<MasterKeyMaterial[]>;
}

export async function keyRingFromProvider(provider: MasterKeyProvider): Promise<KeyRing> {
  return new KeyRing(await provider.load());
}

function parseStates(raw: string | undefined, versions: number[]): Map<number, VersionState> {
  const states = new Map<number, VersionState>();
  const top = Math.max(...versions);
  for (const v of versions) states.set(v, v === top ? "active" : "verify-only");
  if (raw !== undefined && raw !== "") {
    for (const pair of raw.split(",")) {
      const [v, st] = pair.split(":");
      const n = Number(v);
      if (!states.has(n) || !["active", "verify-only", "retired"].includes(st ?? "")) {
        fail("BAD_PROVIDER_CONFIG");
      }
      states.set(n, st as VersionState); // validado arriba contra la lista cerrada
    }
  }
  return states;
}

export interface EnvProviderOptions {
  /** Entorno a leer (inyectable para pruebas). */
  readonly env: Readonly<Record<string, string | undefined>>;
  /** Prefijo de las variables: `<prefix><n>` = ROOT en hex. Default `GUARDIAN_ROOT_V`. */
  readonly prefix?: string;
  /** Warning de arranque: `env` solo es apto para desarrollo. */
  readonly onWarn: (message: string) => void;
}

/**
 * ROOT desde variables de entorno: `GUARDIAN_ROOT_V1=<hex>`, `GUARDIAN_ROOT_V2=<hex>`.
 * Estados: `GUARDIAN_ROOT_STATES=1:verify-only,2:active`; por defecto la mayor versión es `active`
 * y las demás `verify-only`. Solo para desarrollo (emite un warning al cargar).
 */
export class EnvMasterKeyProvider implements MasterKeyProvider {
  readonly name = "env";
  constructor(private readonly opts: EnvProviderOptions) {}

  load(): Promise<MasterKeyMaterial[]> {
    return Promise.resolve().then(() => this.loadSync());
  }

  private loadSync(): MasterKeyMaterial[] {
    const prefix = this.opts.prefix ?? "GUARDIAN_ROOT_V";
    this.opts.onWarn("MasterKeyProvider `env` es solo para desarrollo; usar un KMS o `file`");
    const found: { version: number; root: Buffer }[] = [];
    for (const [name, value] of Object.entries(this.opts.env)) {
      const m = new RegExp(`^${prefix}([1-9][0-9]{0,9})$`).exec(name);
      if (m?.[1] === undefined || value === undefined) continue;
      found.push({ version: Number(m[1]), root: fromHex(value.trim()) });
    }
    if (found.length === 0) fail("MASTER_KEY_MISSING");
    const states = parseStates(
      this.opts.env.GUARDIAN_ROOT_STATES,
      found.map((f) => f.version),
    );
    return found.map((f) => ({ ...f, state: states.get(f.version) ?? ("retired" as const) }));
  }
}

export interface FileProviderOptions {
  /** Un archivo por versión: ruta de cada ROOT (hex en texto). */
  readonly files: Readonly<Record<number, string>>;
  /** Estados por versión; si falta, la mayor es `active` y las demás `verify-only`. */
  readonly states?: Readonly<Record<number, VersionState>>;
}

/** ROOT desde archivos (montados por el orquestador, p. ej. secretos de K8s). */
export class FileMasterKeyProvider implements MasterKeyProvider {
  readonly name = "file";
  constructor(private readonly opts: FileProviderOptions) {}

  async load(): Promise<MasterKeyMaterial[]> {
    const versions = Object.keys(this.opts.files).map(Number);
    if (versions.length === 0) fail("MASTER_KEY_MISSING");
    const defaults = parseStates(undefined, versions);
    const out: MasterKeyMaterial[] = [];
    for (const v of versions) {
      const path = this.opts.files[v];
      if (path === undefined) continue;
      const text = (await readFile(path, "utf8")).trim();
      const root = fromHex(text);
      out.push({
        version: v,
        root,
        state: this.opts.states?.[v] ?? defaults.get(v) ?? "retired",
      });
    }
    return out;
  }
}

/** Interfaz para KMS (aws-kms, gcp-kms, azure-kv, vault): desenvuelve la ROOT cifrada al arrancar. */
export interface KmsUnwrapper {
  readonly name: string;
  unwrap(wrapped: Uint8Array): Promise<Uint8Array>;
}

export interface KmsProviderOptions {
  readonly kms: KmsUnwrapper;
  /** ROOT envuelta por versión. */
  readonly wrapped: Readonly<Record<number, Uint8Array>>;
  readonly states?: Readonly<Record<number, VersionState>>;
}

export class KmsMasterKeyProvider implements MasterKeyProvider {
  readonly name: string;
  constructor(private readonly opts: KmsProviderOptions) {
    this.name = opts.kms.name;
  }

  async load(): Promise<MasterKeyMaterial[]> {
    const versions = Object.keys(this.opts.wrapped).map(Number);
    if (versions.length === 0) fail("MASTER_KEY_MISSING");
    const defaults = parseStates(undefined, versions);
    const out: MasterKeyMaterial[] = [];
    for (const v of versions) {
      const wrapped = this.opts.wrapped[v];
      if (wrapped === undefined) continue;
      const root = await this.opts.kms.unwrap(wrapped);
      out.push({
        version: v,
        root: Buffer.from(root),
        state: this.opts.states?.[v] ?? defaults.get(v) ?? "retired",
      });
      wipe(root);
    }
    return out;
  }
}

/** Provider PKCS#11 (Luna u otro HSM): declarado, sin implementación hasta la etapa HSM. */
export class Pkcs11MasterKeyProvider implements MasterKeyProvider {
  readonly name = "pkcs11";
  load(): Promise<MasterKeyMaterial[]> {
    return Promise.reject(new NotImplementedError("MasterKeyProvider pkcs11"));
  }
}
