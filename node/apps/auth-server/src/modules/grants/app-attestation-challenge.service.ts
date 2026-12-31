// Desafío del grant de atestación de app (`POST /v1/native/attestation/challenge`). Patrón: token sin
// estado con MAC. Formato: base64url de `exp(uint32) ‖ nonce(16) ‖ HMAC(32)`, donde el HMAC (el mismo
// mecanismo de claves que el desafío del login nativo) liga vencimiento y nonce al cliente. Solo usa el
// alfabeto base64url porque Play Integrity lo exige para su `nonce`. El único estado es el consumo de
// un solo uso (anti-replay), en el mismo almacén que el resto (`JtiService`).
import { randomBytes, timingSafeEqual } from "node:crypto";
import { Injectable } from "@nestjs/common";
import { sha256B64u } from "@josepanz/guardian-core";
import { ClockService } from "../../core/crypto/clock.service";
import { JtiService } from "../oauth/jti.service";
import { OpaqueTokenService } from "../oauth/opaque-token.service";

/** Vida del desafío: alcanza para pedir la prueba al sistema operativo y canjearla. */
export const APP_ATTESTATION_CHALLENGE_TTL_SECONDS = 120;

const EXP_BYTES = 4;
const NONCE_BYTES = 16;
const MAC_BYTES = 32;
const TOTAL_BYTES = EXP_BYTES + NONCE_BYTES + MAC_BYTES;
const FORMAT = /^[A-Za-z0-9_-]{70}$/;

export type ChallengeFailure = "CHALLENGE_INVALID" | "CHALLENGE_EXPIRED" | "CHALLENGE_REPLAY";

@Injectable()
export class AppAttestationChallengeService {
  constructor(
    private readonly opaque: OpaqueTokenService,
    private readonly jti: JtiService,
    private readonly clock: ClockService,
  ) {}

  private bound(clientRowId: string, exp: number, nonce: Buffer): string {
    return `${clientRowId}|${String(exp)}|${nonce.toString("base64url")}`;
  }

  issue(clientRowId: string): string {
    const exp = this.clock.nowSeconds() + APP_ATTESTATION_CHALLENGE_TTL_SECONDS;
    const head = Buffer.alloc(EXP_BYTES);
    head.writeUInt32BE(exp);
    const nonce = randomBytes(NONCE_BYTES);
    const mac = this.opaque.hashForStorage(
      "app-attestation-challenge",
      this.bound(clientRowId, exp, nonce),
    ).hash;
    return Buffer.concat([head, nonce, Buffer.from(mac, "base64url")]).toString("base64url");
  }

  /** Comprueba MAC (ligado al cliente) y vencimiento y lo consume. `undefined` = aceptado. */
  async redeem(clientRowId: string, challenge: string): Promise<ChallengeFailure | undefined> {
    if (!FORMAT.test(challenge)) return "CHALLENGE_INVALID";
    const raw = Buffer.from(challenge, "base64url");
    // Solo la codificación canónica: los bits sobrantes del último carácter darían "otro" texto.
    if (raw.length !== TOTAL_BYTES || raw.toString("base64url") !== challenge) {
      return "CHALLENGE_INVALID";
    }
    const exp = raw.readUInt32BE(0);
    const nonce = raw.subarray(EXP_BYTES, EXP_BYTES + NONCE_BYTES);
    const mac = raw.subarray(EXP_BYTES + NONCE_BYTES);
    const valid = this.opaque
      .candidates("app-attestation-challenge", this.bound(clientRowId, exp, nonce))
      .some((c) => timingSafeEqual(Buffer.from(c.hash, "base64url"), mac));
    if (!valid) return "CHALLENGE_INVALID";
    if (this.clock.nowSeconds() >= exp) return "CHALLENGE_EXPIRED";
    const fresh = await this.jti.consume(
      `attest-challenge:${clientRowId}`,
      sha256B64u(challenge),
      new Date(exp * 1000),
    );
    return fresh ? undefined : "CHALLENGE_REPLAY";
  }
}
