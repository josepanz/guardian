// Claves y sellos del captcha, todo derivado del KeyRing con GKD-1 (propósito `captcha`, ruta
// `site:<id>` y un segmento `scope:` por uso, así una clave no sirve para otra cosa) y firmado con
// HMAC-SHA256 del core. Patrón: fachada — el resto del módulo no toca el KeyRing.
//  - `challenge` / `ticket`: estado firmado sin base (el desafío y la prueba de resolución). Son
//    scopes distintos: un desafío sin resolver NO se puede presentar como ticket (sin verificación
//    no hay canje).
//  - `answer` / `riddle` / `secret`: HMAC con clave de respuestas y de la secreta del sitio.
import { Injectable } from "@nestjs/common";
import {
  b64uDecode,
  b64uEncode,
  ctEqual,
  hmacSha256,
  wipe,
  type VersionOperation,
} from "@josepanz/guardian-core";
import { KeyRingService } from "../../core/crypto/key-ring.service";
import { isRecord, type KindServices } from "./captcha.types";

export type SealScope = "challenge" | "ticket";
const SEAL_PREFIX: Readonly<Record<SealScope, string>> = { challenge: "gch1", ticket: "gtk1" };

export interface OpenedSeal {
  readonly version: number;
  readonly payload: Readonly<Record<string, unknown>>;
}

@Injectable()
export class CaptchaKeysService {
  constructor(private readonly keys: KeyRingService) {}

  activeVersion(): number {
    return this.keys.ring.activeVersion();
  }

  private mac(
    siteId: string,
    version: number,
    scope: string,
    op: VersionOperation,
    data: Uint8Array,
  ): Buffer {
    const key = this.keys.ring.derive("captcha", version, [`site:${siteId}`, `scope:${scope}`], op);
    try {
      return hmacSha256(key, data);
    } finally {
      wipe(key);
    }
  }

  /** HMAC de la secreta del sitio (se guarda este valor, nunca la secreta). */
  secretHash(siteId: string, version: number, secret: string): string {
    return b64uEncode(this.mac(siteId, version, "secret", "validate", Buffer.from(secret, "utf8")));
  }

  secretMatches(siteId: string, version: number, secret: string, storedHash: string): boolean {
    const actual = Buffer.from(this.secretHash(siteId, version, secret));
    return ctEqual(actual, Buffer.from(storedHash));
  }

  /** Servicios de los desafíos. `issuing` exige una versión activa (emisión). */
  servicesFor(
    siteId: string,
    riddleVersion: number,
    blobVersion: number,
    issuing: boolean,
  ): KindServices {
    const op: VersionOperation = issuing ? "issue" : "validate";
    return {
      answerMac: (cid, answer) =>
        b64uEncode(
          this.mac(siteId, blobVersion, "answer", op, Buffer.from(`${cid}\n${answer}`, "utf8")),
        ),
      riddleMac: (riddleId, answer) =>
        b64uEncode(
          this.mac(
            siteId,
            riddleVersion,
            "riddle",
            "validate",
            Buffer.from(`${riddleId}\n${answer}`, "utf8"),
          ),
        ),
    };
  }

  seal(siteId: string, scope: SealScope, payload: Readonly<Record<string, unknown>>): string {
    const version = this.activeVersion();
    const body = b64uEncode(Buffer.from(JSON.stringify({ v: version, ...payload }), "utf8"));
    const tag = b64uEncode(this.mac(siteId, version, scope, "issue", Buffer.from(body, "ascii")));
    return `${SEAL_PREFIX[scope]}.${body}.${tag}`;
  }

  /** `undefined` ante cualquier defecto (formato, versión, MAC); nunca distingue la causa. */
  open(siteId: string, scope: SealScope, token: string): OpenedSeal | undefined {
    const parts = token.split(".");
    const [prefix, body, tag] = parts;
    if (
      parts.length !== 3 ||
      prefix !== SEAL_PREFIX[scope] ||
      body === undefined ||
      tag === undefined
    ) {
      return undefined;
    }
    try {
      const parsed: unknown = JSON.parse(Buffer.from(b64uDecode(body)).toString("utf8"));
      if (!isRecord(parsed) || typeof parsed.v !== "number" || !Number.isInteger(parsed.v)) {
        return undefined;
      }
      const expected = this.mac(siteId, parsed.v, scope, "validate", Buffer.from(body, "ascii"));
      if (!ctEqual(expected, b64uDecode(tag))) return undefined;
      return { version: parsed.v, payload: parsed };
    } catch {
      return undefined;
    }
  }
}
