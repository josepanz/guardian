// Escrow de las claves de verificación de auditoría de una versión de master key RETIRADA.
// Patrón: decorator sobre `KeyDeriver` — retirar la versión N descarta su ROOT, pero lo sellado con
// ella en `audit_event` (y los anclajes de `data_audit_log`, que viven en esa misma cadena) tiene que
// seguir verificando. Se guarda SOLO `K("audit-chain", N)` (derivada con GKD-1, nunca la ROOT),
// envuelta con la KEK (AES-256-GCM, AAD `gkesc1 ‖ LP(versión) ‖ LP(propósito)`) con su KCV. Desde esa
// clave se derivan los hijos por ámbito (`child`) y nada más: no sirve para emitir (solo `validate`)
// ni para otro propósito. Sin primitivas nuevas.
import {
  GuardianError,
  ctEqual,
  decVersion,
  gkdChild,
  kcv,
  lp,
  wipe,
  type KeyDeriver,
  type Purpose,
  type VersionOperation,
  type VersionState,
} from "@josepanz/guardian-core";
import { unwrapBytes, wrapBytes } from "./kek";

/** Único propósito que se deposita: la cadena de auditoría (eventos y anclaje del log de datos). */
export const ESCROW_PURPOSE = "audit-chain";

export const escrowAad = (version: number, purpose: string): Buffer =>
  Buffer.concat([Buffer.from("gkesc1", "utf8"), lp(decVersion(version)), lp(purpose)]);

export const wrapEscrowKey = (
  kek: Uint8Array,
  version: number,
  purpose: string,
  key: Uint8Array,
): Uint8Array<ArrayBuffer> => wrapBytes(kek, escrowAad(version, purpose), key);

/** Abre y verifica el KCV; cualquier desvío es un error de fallo cerrado. */
export function openEscrowKey(
  kek: Uint8Array,
  row: { version: number; purpose: string; wrappedKey: Uint8Array; kcv: string },
): Buffer {
  const key = unwrapBytes(
    kek,
    escrowAad(row.version, row.purpose),
    row.wrappedKey,
    "ESCROW_UNWRAP_FAILED",
  );
  if (!ctEqual(kcv(key), row.kcv)) {
    wipe(key);
    throw new GuardianError("ESCROW_KCV_MISMATCH");
  }
  return key;
}

/** Usa el ring para las versiones vivas y el escrow para las retiradas (solo verificar `audit-chain`). */
export class AuditKeyDeriver implements KeyDeriver {
  constructor(
    private readonly ring: () => KeyDeriver,
    private readonly escrow: () => ReadonlyMap<number, Buffer>,
  ) {}

  stateOf(version: number): VersionState | undefined {
    return this.ring().stateOf(version) ?? (this.escrow().has(version) ? "verify-only" : undefined);
  }

  activeVersion(): number {
    return this.ring().activeVersion();
  }

  derive(
    purpose: Purpose,
    version: number,
    segments: readonly string[],
    operation: VersionOperation,
  ): Buffer {
    const ring = this.ring();
    if (ring.stateOf(version) !== undefined)
      return ring.derive(purpose, version, segments, operation);
    const root = this.escrow().get(version);
    if (root === undefined) throw new GuardianError("UNKNOWN_VERSION");
    if (purpose !== ESCROW_PURPOSE || operation !== "validate") {
      throw new GuardianError("VERSION_RETIRED");
    }
    let key: Buffer = Buffer.from(root);
    for (const seg of segments) {
      const next = gkdChild(key, seg);
      wipe(key);
      key = next;
    }
    return key;
  }
}
