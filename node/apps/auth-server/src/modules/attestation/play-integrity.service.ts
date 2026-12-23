// Play Integrity (Android) del lado servidor. El servidor NO descifra el token por su cuenta: se lo
// entrega a la API de Google (`decodeIntegrityToken`) con una cuenta de servicio y valida el veredicto
// contra la configuración del cliente. Todas las llamadas salen por `OutboundService` (allowlist,
// https, timeout, sin redirecciones, circuit breaker): hay que permitir `oauth2.googleapis.com` y
// `playintegrity.googleapis.com` en `OUTBOUND_ALLOWED_HOSTS`. Sin cuenta de servicio o con Google
// caído NO se puede verificar: `AttestUnavailable` (el llamador decide fail-closed o seguir en shadow).
// Veredicto: paquete, nonce (= desafío del flujo), antigüedad (≤ 5 min), `PLAY_RECOGNIZED` si se
// exige, huella del certificado de firma e integridad del dispositivo al nivel pedido.
import { createSign } from "node:crypto";
import { readFileSync } from "node:fs";
import { Inject, Injectable, Logger } from "@nestjs/common";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { OutboundError, OutboundService } from "../outbound/outbound.service";
import type { AndroidAttestConfig, DeviceIntegrity } from "./attestation-config";
import { AttestError } from "./app-attest";

/** Google o la configuración local no permiten verificar ahora (no es culpa de la app). */
export class AttestUnavailable extends Error {
  constructor(readonly code: string) {
    super(code);
    this.name = "AttestUnavailable";
  }
}

export const GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token";
export const PLAY_INTEGRITY_BASE = "https://playintegrity.googleapis.com/v1";
const SCOPE = "https://www.googleapis.com/auth/playintegrity";
const MAX_TOKEN_AGE_MS = 5 * 60 * 1000;
const FUTURE_SKEW_MS = 60 * 1000;
const TOKEN_REFRESH_MARGIN_MS = 60 * 1000;

interface ServiceAccount {
  readonly clientEmail: string;
  readonly privateKey: string;
}

interface CachedAccessToken {
  readonly value: string;
  readonly expiresAtMs: number;
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

const strings = (v: unknown): string[] =>
  Array.isArray(v) ? (v as unknown[]).filter((x): x is string => typeof x === "string") : [];

const hexToB64u = (hex: string): string => Buffer.from(hex, "hex").toString("base64url");

/** Niveles que satisfacen cada exigencia (un nivel mayor cumple el menor). */
const ACCEPTED: Readonly<Record<DeviceIntegrity, readonly string[]>> = {
  basic: ["MEETS_BASIC_INTEGRITY", "MEETS_DEVICE_INTEGRITY", "MEETS_STRONG_INTEGRITY"],
  device: ["MEETS_DEVICE_INTEGRITY", "MEETS_STRONG_INTEGRITY"],
  strong: ["MEETS_STRONG_INTEGRITY"],
};

/** Valida el `tokenPayloadExternal` de Google contra la config; lanza `AttestError` con el motivo. */
export function checkIntegrityVerdict(
  payload: unknown,
  cfg: AndroidAttestConfig,
  challenges: readonly string[],
  nowMs: number,
): void {
  if (!isRecord(payload)) throw new AttestError("ANDROID_PAYLOAD");
  const request = isRecord(payload.requestDetails) ? payload.requestDetails : {};
  const app = isRecord(payload.appIntegrity) ? payload.appIntegrity : {};
  const device = isRecord(payload.deviceIntegrity) ? payload.deviceIntegrity : {};
  if (request.requestPackageName !== cfg.packageName) throw new AttestError("ANDROID_PACKAGE");
  const nonce = request.nonce;
  if (typeof nonce !== "string" || !challenges.includes(nonce)) {
    throw new AttestError("ANDROID_NONCE");
  }
  const ts = Number(request.timestampMillis);
  if (!Number.isFinite(ts) || nowMs - ts > MAX_TOKEN_AGE_MS || ts - nowMs > FUTURE_SKEW_MS) {
    throw new AttestError("ANDROID_STALE");
  }
  if (cfg.requirePlayRecognized && app.appRecognitionVerdict !== "PLAY_RECOGNIZED") {
    throw new AttestError("ANDROID_NOT_RECOGNIZED");
  }
  if (app.packageName !== undefined && app.packageName !== cfg.packageName) {
    throw new AttestError("ANDROID_PACKAGE");
  }
  const wanted = cfg.certSha256.map(hexToB64u);
  if (!strings(app.certificateSha256Digest).some((d) => wanted.includes(d))) {
    throw new AttestError("ANDROID_CERT");
  }
  const verdicts = strings(device.deviceRecognitionVerdict);
  if (!verdicts.some((v) => ACCEPTED[cfg.requireDeviceIntegrity].includes(v))) {
    throw new AttestError("ANDROID_DEVICE_INTEGRITY");
  }
}

@Injectable()
export class PlayIntegrityService {
  private readonly logger = new Logger(PlayIntegrityService.name);
  private account: ServiceAccount | null | undefined;
  private accessToken: CachedAccessToken | undefined;

  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly outbound: OutboundService,
    private readonly clock: ClockService,
  ) {}

  /** Cuenta de servicio de la config (archivo o JSON), leída una vez; `null` si falta o es inválida. */
  private loadAccount(): ServiceAccount | null {
    if (this.account !== undefined) return this.account;
    const { playServiceAccountFile: file, playServiceAccountJson: json } = this.config.attestation;
    let raw: string | undefined = json;
    if (file !== undefined) {
      try {
        raw = readFileSync(file, "utf8");
      } catch {
        raw = undefined;
      }
    }
    let parsed: unknown;
    try {
      parsed = raw === undefined ? undefined : JSON.parse(raw);
    } catch {
      parsed = undefined;
    }
    const email = isRecord(parsed) ? parsed.client_email : undefined;
    const key = isRecord(parsed) ? parsed.private_key : undefined;
    this.account =
      typeof email === "string" && typeof key === "string"
        ? { clientEmail: email, privateKey: key }
        : null;
    if (this.account === null)
      this.logger.warn("Cuenta de servicio de Play Integrity no disponible");
    return this.account;
  }

  private async bearer(): Promise<string> {
    const now = this.clock.nowDate().getTime();
    if (
      this.accessToken !== undefined &&
      this.accessToken.expiresAtMs - TOKEN_REFRESH_MARGIN_MS > now
    ) {
      return this.accessToken.value;
    }
    const account = this.loadAccount();
    if (account === null) throw new AttestUnavailable("ANDROID_NO_SERVICE_ACCOUNT");
    const iat = Math.floor(now / 1000);
    const enc = (o: unknown): string => Buffer.from(JSON.stringify(o)).toString("base64url");
    const unsigned = `${enc({ alg: "RS256", typ: "JWT" })}.${enc({
      iss: account.clientEmail,
      scope: SCOPE,
      aud: GOOGLE_TOKEN_URL,
      iat,
      exp: iat + 3600,
    })}`;
    let assertion: string;
    try {
      assertion = `${unsigned}.${createSign("RSA-SHA256").update(unsigned).sign(account.privateKey, "base64url")}`;
    } catch {
      throw new AttestUnavailable("ANDROID_SERVICE_ACCOUNT_KEY");
    }
    const res = await this.call(GOOGLE_TOKEN_URL, {
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
        assertion,
      }).toString(),
    });
    const body = this.json(res.body);
    const value = isRecord(body) ? body.access_token : undefined;
    const ttl = isRecord(body) && typeof body.expires_in === "number" ? body.expires_in : 0;
    if (res.status !== 200 || typeof value !== "string" || ttl <= 0) {
      throw new AttestUnavailable("ANDROID_GOOGLE_AUTH");
    }
    this.accessToken = { value, expiresAtMs: now + ttl * 1000 };
    return value;
  }

  private json(body: Uint8Array): unknown {
    try {
      return JSON.parse(Buffer.from(body).toString("utf8"));
    } catch {
      return undefined;
    }
  }

  private async call(
    url: string,
    req: { headers: Record<string, string>; body: string },
  ): Promise<{ status: number; body: Uint8Array }> {
    try {
      return await this.outbound.request(url, { method: "POST", purpose: "attestation", ...req });
    } catch (e) {
      throw new AttestUnavailable(e instanceof OutboundError ? `OUTBOUND_${e.code}` : "OUTBOUND");
    }
  }

  /** Verifica un token de integridad. `AttestError` = prueba mala; `AttestUnavailable` = no se pudo. */
  async verify(
    cfg: AndroidAttestConfig,
    integrityToken: string,
    challenges: readonly string[],
  ): Promise<void> {
    const token = await this.bearer();
    const res = await this.call(`${PLAY_INTEGRITY_BASE}/${cfg.packageName}:decodeIntegrityToken`, {
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({ integrity_token: integrityToken }),
    });
    if (res.status === 400) throw new AttestError("ANDROID_TOKEN");
    if (res.status === 401) this.accessToken = undefined;
    if (res.status !== 200) throw new AttestUnavailable(`ANDROID_GOOGLE_${String(res.status)}`);
    const body = this.json(res.body);
    checkIntegrityVerdict(
      isRecord(body) ? body.tokenPayloadExternal : undefined,
      cfg,
      challenges,
      this.clock.nowDate().getTime(),
    );
  }
}
