// Autenticador WebAuthn virtual para tests (sin navegador ni hardware). Patrón: fake con la misma
// forma que el autenticador real — genera un par ES256, arma `attestationObject` (formato `none`)
// y aserciones firmadas con `authenticatorData` y `clientDataJSON`, exactamente lo que valida
// `@simplewebauthn/server`. Usa el mismo rpId y origen que el servidor espera.
import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from "node:crypto";

const b64u = (b: Uint8Array): string => Buffer.from(b).toString("base64url");

/** CBOR mínimo: enteros, bytes, texto y mapas (lo justo para `attestationObject` y la clave COSE). */
type Cbor = number | string | Uint8Array | readonly [Cbor, Cbor][];

function head(major: number, n: number): Buffer {
  if (n < 24) return Buffer.from([(major << 5) | n]);
  if (n < 256) return Buffer.from([(major << 5) | 24, n]);
  return Buffer.from([(major << 5) | 25, n >> 8, n & 255]);
}

function cbor(v: Cbor): Buffer {
  if (typeof v === "number") return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (typeof v === "string") {
    const text = Buffer.from(v, "utf8");
    return Buffer.concat([head(3, text.length), text]);
  }
  if (v instanceof Uint8Array) return Buffer.concat([head(2, v.length), v]);
  return Buffer.concat([head(5, v.length), ...v.flatMap(([k, x]) => [cbor(k), cbor(x)])]);
}

export interface RegistrationOptionsLike {
  readonly challenge: string;
}

export class VirtualAuthenticator {
  readonly credentialId = randomBytes(32);
  private counter = 0;
  private readonly privateKey: KeyObject;
  private readonly x: Buffer;
  private readonly y: Buffer;

  constructor(
    private readonly rpId: string,
    private readonly origin: string,
  ) {
    const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    this.privateKey = privateKey;
    const jwk = publicKey.export({ format: "jwk" });
    this.x = Buffer.from(jwk.x ?? "", "base64url");
    this.y = Buffer.from(jwk.y ?? "", "base64url");
  }

  private authData(flags: number, attested: boolean): Buffer {
    const counter = Buffer.alloc(4);
    counter.writeUInt32BE(this.counter);
    const parts: Buffer[] = [
      createHash("sha256").update(this.rpId).digest(),
      Buffer.from([flags]),
      counter,
    ];
    if (attested) {
      const len = Buffer.alloc(2);
      len.writeUInt16BE(this.credentialId.length);
      const cose = cbor([
        [1, 2], // kty EC2
        [3, -7], // alg ES256
        [-1, 1], // crv P-256
        [-2, this.x],
        [-3, this.y],
      ]);
      parts.push(Buffer.alloc(16), len, this.credentialId, cose); // aaguid en ceros
    }
    return Buffer.concat(parts);
  }

  private clientData(type: string, challenge: string): Buffer {
    return Buffer.from(
      JSON.stringify({ type, challenge, origin: this.origin, crossOrigin: false }),
      "utf8",
    );
  }

  /** Respuesta de `navigator.credentials.create` (UP + UV + AT). */
  register(options: RegistrationOptionsLike): Record<string, unknown> {
    const attestation = cbor([
      ["fmt", "none"],
      ["attStmt", []],
      ["authData", this.authData(0x45, true)],
    ]);
    return {
      id: b64u(this.credentialId),
      rawId: b64u(this.credentialId),
      type: "public-key",
      response: {
        clientDataJSON: b64u(this.clientData("webauthn.create", options.challenge)),
        attestationObject: b64u(attestation),
        transports: ["internal"],
      },
      clientExtensionResults: {},
    };
  }

  /** Respuesta de `navigator.credentials.get` (UP + UV), con el contador avanzado. */
  authenticate(options: RegistrationOptionsLike): Record<string, unknown> {
    this.counter += 1;
    const authData = this.authData(0x05, false);
    const clientData = this.clientData("webauthn.get", options.challenge);
    const signature = sign(
      "sha256",
      Buffer.concat([authData, createHash("sha256").update(clientData).digest()]),
      this.privateKey,
    );
    return {
      id: b64u(this.credentialId),
      rawId: b64u(this.credentialId),
      type: "public-key",
      response: {
        clientDataJSON: b64u(clientData),
        authenticatorData: b64u(authData),
        signature: b64u(signature),
      },
      clientExtensionResults: {},
    };
  }
}
