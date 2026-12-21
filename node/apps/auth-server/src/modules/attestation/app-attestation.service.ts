// Atestación de app del login nativo (oleada 20c): comprueba que las credenciales llegan de la app
// oficial, íntegra y en un dispositivo reconocido (Play Integrity en Android, App Attest en iOS).
// Es una capa MÁS sobre la contraseña/PKCE: sube el costo de un atacante que usa un cliente falso,
// pero no lo hace imposible (un dispositivo comprometido o un servicio de "farm" legítimo sigue
// pasando). Modos por cliente, igual que el captcha: `off` (nada), `shadow` (verifica y audita, no
// bloquea) y `enforce` (falta o falla = 403 `attestation_failed`; Google caído = 503 fail-closed).
// Desafío: derivado del flujo con HMAC (sin estado, rotación de master key incluida), válido solo
// para ese flujo. La prueba es de un solo uso: el token de Play Integrity se consume (anti-replay) y
// la aserción de App Attest exige un contador estrictamente creciente.
import { X509Certificate, createHash } from "node:crypto";
import { Injectable } from "@nestjs/common";
import { sha256B64u } from "@josepanz/guardian-core";
import { NativeLoginError } from "../../common/http/native-login.error";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import type { LoadedInteraction } from "../interaction/interaction.service";
import { JtiService, isUniqueViolation } from "../oauth/jti.service";
import { OpaqueTokenService } from "../oauth/opaque-token.service";
import { AttestError, verifyAssertion, verifyAttestation } from "./app-attest";
import { APPLE_APP_ATTEST_ROOT_PEM } from "./apple-root";
import {
  parseAttestation,
  type ClientAttestation,
  type IosAttestConfig,
} from "./attestation-config";
import { AttestUnavailable, PlayIntegrityService } from "./play-integrity.service";

/** Raíces de confianza de App Attest (los tests las reemplazan por una CA propia). */
@Injectable()
export class AppleRoots {
  private current: readonly X509Certificate[] = [new X509Certificate(APPLE_APP_ATTEST_ROOT_PEM)];
  get roots(): readonly X509Certificate[] {
    return this.current;
  }
  /** Solo para pruebas: nunca se llama en producción. */
  useForTest(roots: readonly X509Certificate[]): void {
    this.current = roots;
  }
}

export type AttestEvidence =
  | { readonly platform: "android"; readonly integrityToken: string }
  | {
      readonly platform: "ios";
      readonly keyId: string;
      readonly attestationObject?: string;
      readonly assertion?: string;
      readonly clientDataHash?: string;
    };

const B64 = /^[A-Za-z0-9+/_-]+={0,2}$/;
const TOKEN_MAX = 16_384;
const OBJECT_MAX = 16_384;
const ASSERTION_MAX = 4096;
const KEY_ID_MAX = 128;
const UINT32_MAX = 4_294_967_295;
/** Un token de Play Integrity vive 5 min; se recuerda un poco más para el anti-replay. */
const REPLAY_TTL_MS = 10 * 60 * 1000;

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

const b64 = (v: unknown, max: number): string | undefined =>
  typeof v === "string" && v.length > 0 && v.length <= max && B64.test(v) ? v : undefined;

/**
 * Prueba de la app: objeto del cuerpo o cabecera `Guardian-App-Attestation` (JSON, o JSON en base64url).
 * `undefined` = no vino; `null` = vino pero con forma inválida.
 */
export function parseEvidence(raw: unknown): AttestEvidence | undefined | null {
  let value = raw;
  if (value === undefined || value === "") return undefined;
  if (typeof value === "string") {
    if (value.length > TOKEN_MAX * 2) return null;
    try {
      const text = value.trimStart().startsWith("{")
        ? value
        : Buffer.from(value, "base64url").toString("utf8");
      value = JSON.parse(text);
    } catch {
      return null;
    }
  }
  if (!isRecord(value)) return null;
  if (value.platform === "android") {
    const token = typeof value.integrity_token === "string" ? value.integrity_token : "";
    return token.length > 0 && token.length <= TOKEN_MAX && /^[A-Za-z0-9._-]+$/.test(token)
      ? { platform: "android", integrityToken: token }
      : null;
  }
  if (value.platform === "ios") {
    const keyId = b64(value.key_id, KEY_ID_MAX);
    const object =
      value.attestation_object === undefined
        ? undefined
        : b64(value.attestation_object, OBJECT_MAX);
    const assertion =
      value.assertion === undefined ? undefined : b64(value.assertion, ASSERTION_MAX);
    const hash = value.client_data_hash === undefined ? undefined : b64(value.client_data_hash, 64);
    const bad =
      keyId === undefined ||
      (value.attestation_object !== undefined && object === undefined) ||
      (value.assertion !== undefined && assertion === undefined) ||
      (value.client_data_hash !== undefined && hash === undefined) ||
      (object === undefined) === (assertion === undefined); // exactamente una de las dos
    if (bad) return null;
    return {
      platform: "ios",
      keyId,
      ...(object === undefined ? {} : { attestationObject: object }),
      ...(assertion === undefined ? {} : { assertion }),
      ...(hash === undefined ? {} : { clientDataHash: hash }),
    };
  }
  return null;
}

export interface AttestationOffer {
  readonly required: boolean;
  readonly challenge?: string;
}

type Outcome =
  | { readonly ok: true; readonly how: string }
  | { readonly ok: false; readonly reason: string; readonly unavailable: boolean };

@Injectable()
export class AppAttestationService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly opaque: OpaqueTokenService,
    private readonly jti: JtiService,
    private readonly audit: AuditService,
    private readonly play: PlayIntegrityService,
    private readonly apple: AppleRoots,
  ) {}

  /** Desafío del flujo (HMAC con la versión activa de la master key). */
  challengeFor(flowId: string): string {
    return this.opaque.hashForStorage("native-attest-challenge", flowId).hash;
  }

  private challengeCandidates(flowId: string): readonly string[] {
    return this.opaque.candidates("native-attest-challenge", flowId).map((c) => c.hash);
  }

  /** Lo que `start` anuncia a la app: si hace falta prueba y con qué desafío. */
  offer(client: { readonly attestation: unknown }, flowId: string): AttestationOffer {
    const cfg = parseAttestation(client.attestation);
    if (cfg === undefined) return { required: false };
    return { required: cfg.mode === "enforce", challenge: this.challengeFor(flowId) };
  }

  /**
   * Verifica la prueba del paso de credenciales. En `off` no hace nada. En `shadow` audita y sigue. En
   * `enforce` lanza 403 `attestation_failed` (prueba ausente o mala) o 503 (no se pudo verificar).
   */
  async check(i: LoadedInteraction, raw: unknown): Promise<void> {
    const cfg = parseAttestation(i.client.attestation);
    if (cfg === undefined) return;
    const evidence = parseEvidence(raw);
    let outcome: Outcome;
    if (evidence === undefined)
      outcome = { ok: false, reason: "ATTEST_MISSING", unavailable: false };
    else if (evidence === null)
      outcome = { ok: false, reason: "ATTEST_MALFORMED", unavailable: false };
    else outcome = await this.verify(i, cfg, evidence);
    await this.audit.recordSafe({
      scope: `tenant:${i.tenant.publicId}`,
      tenantId: i.tenant.id,
      actor: "anonymous",
      action: "native.attestation",
      resource: `client:${i.client.clientId}`,
      outcome: outcome.ok ? "success" : "failure",
      reason: outcome.ok ? outcome.how : outcome.reason,
      origin: "native",
      code: outcome.ok ? "APP_ATTESTATION_VERIFIED" : "APP_ATTESTATION_FAILED",
      detail: {
        clientId: i.client.clientId,
        reason: outcome.ok ? outcome.how : outcome.reason,
        origin: "native",
        mode: cfg.mode,
      },
    });
    if (outcome.ok || cfg.mode !== "enforce") return;
    throw outcome.unavailable
      ? new NativeLoginError("temporarily_unavailable", 503, outcome.reason)
      : new NativeLoginError("attestation_failed", 403, outcome.reason);
  }

  private async verify(
    i: LoadedInteraction,
    cfg: ClientAttestation,
    evidence: AttestEvidence,
  ): Promise<Outcome> {
    try {
      const challenges = this.challengeCandidates(i.rawId);
      if (evidence.platform === "android")
        return await this.verifyAndroid(i, cfg, evidence.integrityToken, challenges);
      return await this.verifyIos(i, cfg, evidence, challenges);
    } catch (e) {
      if (e instanceof AttestUnavailable) return { ok: false, reason: e.code, unavailable: true };
      if (e instanceof AttestError) return { ok: false, reason: e.code, unavailable: false };
      throw e;
    }
  }

  private async verifyAndroid(
    i: LoadedInteraction,
    cfg: ClientAttestation,
    token: string,
    challenges: readonly string[],
  ): Promise<Outcome> {
    if (cfg.android === undefined) throw new AttestError("ANDROID_NOT_CONFIGURED");
    await this.play.verify(cfg.android, token, challenges);
    // Solo un token que ya pasó la verificación se consume (uno malo no "quema" el cupo del bueno).
    const fresh = await this.jti.consume(
      `attest-android:${i.client.id}`,
      sha256B64u(token),
      new Date(this.clock.nowDate().getTime() + REPLAY_TTL_MS),
    );
    if (!fresh) throw new AttestError("ANDROID_REPLAY");
    return { ok: true, how: "ANDROID" };
  }

  private async verifyIos(
    i: LoadedInteraction,
    cfg: ClientAttestation,
    evidence: Extract<AttestEvidence, { platform: "ios" }>,
    challenges: readonly string[],
  ): Promise<Outcome> {
    const ios = cfg.ios;
    if (ios === undefined) throw new AttestError("IOS_NOT_CONFIGURED");
    // El hash lo calcula el servidor; si la app manda uno, tiene que coincidir con el del flujo.
    const keyId = Buffer.from(evidence.keyId, "base64");
    const candidates = challenges.map((c) => createHash("sha256").update(c, "utf8").digest());
    if (evidence.clientDataHash !== undefined) {
      const sent = Buffer.from(evidence.clientDataHash, "base64");
      if (!candidates.some((c) => c.equals(sent))) throw new AttestError("IOS_CLIENT_DATA");
    }
    if (evidence.attestationObject !== undefined) {
      return this.registerKey(i, ios, evidence.attestationObject, keyId, candidates);
    }
    return this.assert(i, ios, evidence.assertion ?? "", keyId, candidates);
  }

  private async registerKey(
    i: LoadedInteraction,
    ios: IosAttestConfig,
    attestationObject: string,
    keyId: Buffer,
    hashes: readonly Buffer[],
  ): Promise<Outcome> {
    let attested: ReturnType<typeof verifyAttestation> | undefined;
    let last: AttestError | undefined;
    for (const clientDataHash of hashes) {
      try {
        attested = verifyAttestation({
          attestationObject: Buffer.from(attestationObject, "base64"),
          clientDataHash,
          keyId,
          teamId: ios.teamId,
          bundleId: ios.bundleId,
          environment: ios.environment,
          roots: this.apple.roots,
          now: this.clock.nowDate(),
        });
        break;
      } catch (e) {
        if (!(e instanceof AttestError)) throw e;
        last = e;
      }
    }
    if (attested === undefined) throw last ?? new AttestError("ATTEST_NONCE");
    try {
      await this.prisma.appAttestKey.create({
        data: {
          clientId: i.client.id,
          keyId: attested.keyId,
          publicKey: attested.publicKey,
          counter: 0n,
          environment: ios.environment,
        },
      });
    } catch (e) {
      if (isUniqueViolation(e)) throw new AttestError("IOS_KEY_EXISTS");
      throw e;
    }
    return { ok: true, how: "IOS_ATTESTATION" };
  }

  private async assert(
    i: LoadedInteraction,
    ios: IosAttestConfig,
    assertion: string,
    keyId: Buffer,
    hashes: readonly Buffer[],
  ): Promise<Outcome> {
    const stored = await this.prisma.appAttestKey.findFirst({
      where: { clientId: i.client.id, keyId: keyId.toString("base64url") },
    });
    if (stored === null) throw new AttestError("IOS_KEY_UNKNOWN");
    if (stored.environment !== ios.environment) throw new AttestError("IOS_ENVIRONMENT");
    let counter: number | undefined;
    let last: AttestError | undefined;
    for (const clientDataHash of hashes) {
      try {
        counter = verifyAssertion({
          assertion: Buffer.from(assertion, "base64"),
          clientDataHash,
          publicKey: stored.publicKey,
          teamId: ios.teamId,
          bundleId: ios.bundleId,
        });
        break;
      } catch (e) {
        if (!(e instanceof AttestError)) throw e;
        last = e;
      }
    }
    if (counter === undefined) throw last ?? new AttestError("ASSERT_SIGNATURE");
    if (counter > UINT32_MAX) throw new AttestError("ASSERT_COUNTER");
    // Atómico: solo avanza si el contador guardado es menor (dos aserciones iguales: gana una).
    const advanced = await this.prisma.appAttestKey.updateMany({
      where: { id: stored.id, counter: { lt: BigInt(counter) } },
      data: { counter: BigInt(counter), lastUsedAt: this.clock.nowDate() },
    });
    if (advanced.count === 0) throw new AttestError("ASSERT_COUNTER");
    return { ok: true, how: "IOS_ASSERTION" };
  }
}
