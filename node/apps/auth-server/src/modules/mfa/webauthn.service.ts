// WebAuthn y passkeys con `@simplewebauthn/server`. Patrón: adapter sobre la librería — la
// verificación de ceremonias (challenge, origen, rpId, firma, contador) es de la librería; acá se
// fija la política (verificación de usuario obligatoria, attestation `none`, credenciales
// descubribles preferidas para passkeys) y se persiste la credencial en `MfaFactor` (id, clave
// pública COSE, contador de firmas, transportes). El challenge lo guarda quien llama (interacción)
// y se consume una sola vez. Un contador que no avanza (clon) rechaza la autenticación.
import { Inject, Injectable } from "@nestjs/common";
import type { MfaFactor, User } from "@prisma/client";
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  type RegistrationResponseJSON,
} from "@simplewebauthn/server";
import { b64uDecode, b64uEncode } from "@josepanz/guardian-core";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

/** Forma mínima de una respuesta de ceremonia; el resto lo valida la librería. */
function hasCredentialShape(v: unknown): v is { id: string; response: Record<string, unknown> } {
  return isRecord(v) && typeof v.id === "string" && isRecord(v.response);
}

export interface CredentialView {
  readonly id: string;
  readonly label: string | null;
  readonly createdAt: Date;
}

@Injectable()
export class WebAuthnService {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
  ) {}

  private get rp() {
    return this.config.mfa.webauthn;
  }

  /** Credenciales activas del usuario (lista para la UI; nunca la clave pública). */
  async list(userId: string): Promise<CredentialView[]> {
    const rows = await this.prisma.mfaFactor.findMany({
      where: { userId, type: "webauthn", enabled: true },
      orderBy: { createdAt: "asc" },
    });
    return rows.map((r) => ({ id: r.publicId, label: r.label, createdAt: r.createdAt }));
  }

  async registrationOptions(user: User): Promise<PublicKeyCredentialCreationOptionsJSON> {
    const existing = await this.prisma.mfaFactor.findMany({
      where: { userId: user.id, type: "webauthn", enabled: true },
    });
    return generateRegistrationOptions({
      rpName: this.rp.rpName,
      rpID: this.rp.rpId,
      userName: user.email,
      userID: new TextEncoder().encode(user.publicId),
      attestationType: "none",
      excludeCredentials: existing.flatMap((f) =>
        f.credentialId === null ? [] : [{ id: f.credentialId, transports: f.transports }],
      ),
      authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
    });
  }

  /** Verifica la ceremonia de registro y guarda la credencial activa. `undefined` si no verifica. */
  async register(
    user: User,
    response: unknown,
    expectedChallenge: string,
    label: string | undefined,
  ): Promise<MfaFactor | undefined> {
    if (!hasCredentialShape(response)) return undefined;
    try {
      const result = await verifyRegistrationResponse({
        response: response as unknown as RegistrationResponseJSON, // forma verificada arriba; la librería valida el resto
        expectedChallenge,
        expectedOrigin: [...this.rp.origins],
        expectedRPID: this.rp.rpId,
        requireUserVerification: true,
      });
      if (!result.verified) return undefined;
      const { credential } = result.registrationInfo;
      return await this.prisma.mfaFactor.create({
        data: {
          tenantId: user.tenantId,
          userId: user.id,
          type: "webauthn",
          label: label ?? null,
          credentialId: credential.id,
          publicKey: b64uEncode(credential.publicKey),
          signCount: BigInt(credential.counter),
          transports: credential.transports ?? [],
          enabled: true,
          verifiedAt: this.clock.nowDate(),
        },
      });
    } catch {
      return undefined; // ceremonia inválida, credencial repetida (único) o respuesta malformada
    }
  }

  async authenticationOptions(userId: string): Promise<PublicKeyCredentialRequestOptionsJSON> {
    const creds = await this.prisma.mfaFactor.findMany({
      where: { userId, type: "webauthn", enabled: true },
    });
    return generateAuthenticationOptions({
      rpID: this.rp.rpId,
      userVerification: "required",
      allowCredentials: creds.flatMap((f) =>
        f.credentialId === null ? [] : [{ id: f.credentialId, transports: f.transports }],
      ),
    });
  }

  /** Opciones para passkey como primer factor: credenciales descubribles (sin `allowCredentials`). */
  discoverableOptions(): Promise<PublicKeyCredentialRequestOptionsJSON> {
    return generateAuthenticationOptions({ rpID: this.rp.rpId, userVerification: "required" });
  }

  /** Verifica la aserción contra una credencial del usuario; avanza el contador de forma atómica. */
  async authenticate(
    userId: string,
    response: unknown,
    expectedChallenge: string,
  ): Promise<boolean> {
    if (!hasCredentialShape(response)) return false;
    const factor = await this.prisma.mfaFactor.findFirst({
      where: { userId, type: "webauthn", enabled: true, credentialId: response.id },
    });
    return factor !== null && this.assertion(factor, response, expectedChallenge);
  }

  /**
   * Passkey como primer factor: la credencial identifica al usuario (credencial descubrible). Solo
   * se aceptan credenciales activas del tenant; devuelve el dueño o `undefined`.
   */
  async authenticateByCredential(
    tenantId: string,
    response: unknown,
    expectedChallenge: string,
  ): Promise<string | undefined> {
    if (!hasCredentialShape(response)) return undefined;
    const factor = await this.prisma.mfaFactor.findFirst({
      where: { tenantId, type: "webauthn", enabled: true, credentialId: response.id },
    });
    if (factor === null) return undefined;
    return (await this.assertion(factor, response, expectedChallenge)) ? factor.userId : undefined;
  }

  private async assertion(
    factor: MfaFactor,
    response: { id: string; response: Record<string, unknown> },
    expectedChallenge: string,
  ): Promise<boolean> {
    const credentialId = factor.credentialId;
    const publicKey = factor.publicKey;
    if (typeof credentialId !== "string" || typeof publicKey !== "string") return false;
    try {
      const result = await verifyAuthenticationResponse({
        response: response as unknown as AuthenticationResponseJSON, // forma verificada arriba; la librería valida el resto
        expectedChallenge,
        expectedOrigin: [...this.rp.origins],
        expectedRPID: this.rp.rpId,
        requireUserVerification: true,
        credential: {
          id: credentialId,
          publicKey: new Uint8Array(b64uDecode(publicKey)),
          counter: Number(factor.signCount ?? 0n),
          transports: factor.transports,
        },
      });
      if (!result.verified) return false;
      const counter = BigInt(result.authenticationInfo.newCounter);
      const claimed = await this.prisma.mfaFactor.updateMany({
        where: {
          id: factor.id,
          // El contador solo avanza; un autenticador sin contador (siempre 0) queda en 0.
          OR:
            counter === 0n
              ? [{ signCount: null }, { signCount: 0n }]
              : [{ signCount: null }, { signCount: { lt: counter } }],
        },
        data: { signCount: counter },
      });
      return claimed.count === 1;
    } catch {
      return false;
    }
  }
}
