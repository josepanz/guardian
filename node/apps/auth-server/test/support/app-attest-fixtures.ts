// Dispositivo iOS simulado para probar App Attest SIN Apple: una CA de prueba (raíz + intermedio)
// firma un certificado hoja con la extensión de nonce, y el "Secure Enclave" es un par P-256 local.
// Los certificados X.509 se arman en DER a mano (node:crypto no los crea): lo justo para que
// `X509Certificate` los lea y verifique, sin dependencias nuevas.
import {
  X509Certificate,
  createHash,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
  type KeyObject,
} from "node:crypto";
import { isoCBOR } from "@simplewebauthn/server/helpers";

const len = (n: number): number[] =>
  n < 128 ? [n] : n < 256 ? [0x81, n] : [0x82, n >> 8, n & 255];
const tlv = (tag: number, ...parts: Buffer[]): Buffer => {
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from([tag, ...len(body.length)]), body]);
};

function oid(dotted: string): Buffer {
  const arcs = dotted.split(".").map(Number);
  const out: number[] = [40 * (arcs[0] ?? 0) + (arcs[1] ?? 0)];
  for (const arc of arcs.slice(2)) {
    const groups: number[] = [arc & 0x7f];
    for (let v = arc >> 7; v > 0; v >>= 7) groups.unshift((v & 0x7f) | 0x80);
    out.push(...groups);
  }
  return tlv(0x06, Buffer.from(out));
}

const name = (cn: string): Buffer =>
  tlv(0x30, tlv(0x31, tlv(0x30, oid("2.5.4.3"), tlv(0x0c, Buffer.from(cn)))));
const utc = (d: Date): Buffer =>
  tlv(0x17, Buffer.from(d.toISOString().replace(/[-:T]/g, "").slice(2, 14) + "Z"));
const ECDSA_SHA256 = tlv(0x30, oid("1.2.840.10045.4.3.2"));
const NONCE_OID = "1.2.840.113635.100.8.2";

interface CertOptions {
  readonly subject: string;
  readonly issuer: string;
  readonly publicKey: KeyObject;
  readonly signer: KeyObject;
  readonly ca: boolean;
  readonly nonce?: Buffer;
  readonly notBefore?: Date;
  readonly notAfter?: Date;
}

function certificate(o: CertOptions): X509Certificate {
  const extensions = [
    tlv(
      0x30,
      oid("2.5.29.19"),
      tlv(0x01, Buffer.from([0xff])),
      tlv(0x04, o.ca ? tlv(0x30, tlv(0x01, Buffer.from([0xff]))) : tlv(0x30)),
    ),
    ...(o.nonce === undefined
      ? []
      : [tlv(0x30, oid(NONCE_OID), tlv(0x04, tlv(0x30, tlv(0xa1, tlv(0x04, o.nonce)))))]),
  ];
  const tbs = tlv(
    0x30,
    tlv(0xa0, tlv(0x02, Buffer.from([2]))),
    tlv(0x02, Buffer.from([1 + Math.floor(Math.random() * 100)])),
    ECDSA_SHA256,
    name(o.issuer),
    tlv(
      0x30,
      utc(o.notBefore ?? new Date("2021-01-01T00:00:00Z")),
      utc(o.notAfter ?? new Date("2049-01-01T00:00:00Z")),
    ),
    name(o.subject),
    o.publicKey.export({ type: "spki", format: "der" }),
    tlv(0xa3, tlv(0x30, ...extensions)),
  );
  const signature = cryptoSign("sha256", tbs, o.signer);
  return new X509Certificate(
    tlv(0x30, tbs, ECDSA_SHA256, tlv(0x03, Buffer.concat([Buffer.from([0]), signature]))),
  );
}

const ec = () => generateKeyPairSync("ec", { namedCurve: "P-256" });
const sha256 = (...parts: Uint8Array[]): Buffer => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return h.digest();
};

export interface TestCa {
  readonly root: X509Certificate;
  readonly intermediate: X509Certificate;
  readonly intermediateKey: KeyObject;
}

export function makeCa(): TestCa {
  const root = ec();
  const mid = ec();
  const rootCert = certificate({
    subject: "Test App Attestation Root",
    issuer: "Test App Attestation Root",
    publicKey: root.publicKey,
    signer: root.privateKey,
    ca: true,
  });
  const intermediate = certificate({
    subject: "Test App Attestation CA 1",
    issuer: "Test App Attestation Root",
    publicKey: mid.publicKey,
    signer: root.privateKey,
    ca: true,
  });
  return { root: rootCert, intermediate, intermediateKey: mid.privateKey };
}

export interface TestDevice {
  readonly privateKey: KeyObject;
  /** `key_id` en base64 estándar (como lo entrega DCAppAttestService). */
  readonly keyId: string;
  readonly point: Buffer;
  readonly x: Buffer;
  readonly y: Buffer;
}

export function makeDevice(): TestDevice {
  const { publicKey, privateKey } = ec();
  const jwk = publicKey.export({ format: "jwk" });
  const x = Buffer.from(String(jwk.x), "base64url");
  const y = Buffer.from(String(jwk.y), "base64url");
  const point = Buffer.concat([Buffer.from([4]), x, y]);
  return { privateKey, keyId: sha256(point).toString("base64"), point, x, y };
}

export const clientDataHashOf = (challenge: string): Buffer =>
  sha256(Buffer.from(challenge, "utf8"));

export interface AttestationOptions {
  readonly ca: TestCa;
  readonly device: TestDevice;
  readonly teamId: string;
  readonly bundleId: string;
  readonly challenge: string;
  readonly environment?: "production" | "development";
  /** Rompe una sola propiedad para probar el rechazo. */
  readonly flaw?: "nonce" | "rp" | "counter" | "aaguid" | "fmt" | "certKey" | "expired";
}

/** `attestation_object` (base64) de una clave nueva. */
export function makeAttestation(o: AttestationOptions): string {
  const rpId = `${o.teamId}.${o.bundleId}`;
  const aaguid =
    (o.environment ?? "production") === "production"
      ? Buffer.concat([Buffer.from("appattest"), Buffer.alloc(7)])
      : Buffer.from("appattestdevelop");
  const cose = isoCBOR.encode(
    new Map<number, number | Uint8Array>([
      [1, 2],
      [3, -7],
      [-1, 1],
      [-2, new Uint8Array(o.device.x)],
      [-3, new Uint8Array(o.device.y)],
    ]),
  );
  const counter = Buffer.alloc(4);
  if (o.flaw === "counter") counter.writeUInt32BE(1);
  const credId = sha256(o.device.point);
  const idLen = Buffer.alloc(2);
  idLen.writeUInt16BE(32);
  const authData = Buffer.concat([
    sha256(Buffer.from(o.flaw === "rp" ? `${rpId}.x` : rpId)),
    Buffer.from([0x40]),
    counter,
    o.flaw === "aaguid" ? Buffer.from("appattestdevelop") : aaguid,
    idLen,
    credId,
    Buffer.from(cose),
  ]);
  const nonce = sha256(
    authData,
    clientDataHashOf(o.flaw === "nonce" ? `${o.challenge}x` : o.challenge),
  );
  const leafKey = o.flaw === "certKey" ? ec().publicKey : leafPublic(o.device);
  const leaf = certificate({
    subject: "Test Credential",
    issuer: "Test App Attestation CA 1",
    publicKey: leafKey,
    signer: o.ca.intermediateKey,
    ca: false,
    nonce,
    ...(o.flaw === "expired" ? { notAfter: new Date("2022-01-01T00:00:00Z") } : {}),
  });
  return Buffer.from(
    isoCBOR.encode(
      new Map<string, unknown>([
        ["fmt", o.flaw === "fmt" ? "packed" : "apple-appattest"],
        [
          "attStmt",
          new Map<string, unknown>([
            ["x5c", [new Uint8Array(leaf.raw), new Uint8Array(o.ca.intermediate.raw)]],
            ["receipt", new Uint8Array(8)],
          ]),
        ],
        ["authData", new Uint8Array(authData)],
      ]) as never,
    ),
  ).toString("base64");
}

function leafPublic(device: TestDevice): KeyObject {
  return createPublicKey({
    key: {
      kty: "EC",
      crv: "P-256",
      x: device.x.toString("base64url"),
      y: device.y.toString("base64url"),
    },
    format: "jwk",
  });
}

export interface AssertionOptions {
  readonly device: TestDevice;
  readonly teamId: string;
  readonly bundleId: string;
  readonly challenge: string;
  readonly counter: number;
  readonly flaw?: "signature" | "rp";
}

/** `assertion` (base64) de una clave ya registrada. */
export function makeAssertion(o: AssertionOptions): string {
  const counter = Buffer.alloc(4);
  counter.writeUInt32BE(o.counter);
  const rpId = `${o.teamId}.${o.bundleId}`;
  const authData = Buffer.concat([
    sha256(Buffer.from(o.flaw === "rp" ? `${rpId}.x` : rpId)),
    Buffer.from([0x01]),
    counter,
  ]);
  const nonce = sha256(
    authData,
    clientDataHashOf(o.flaw === "signature" ? `${o.challenge}x` : o.challenge),
  );
  const signature = cryptoSign("sha256", nonce, o.device.privateKey);
  return Buffer.from(
    isoCBOR.encode(
      new Map<string, Uint8Array>([
        ["signature", new Uint8Array(signature)],
        ["authenticatorData", new Uint8Array(authData)],
      ]) as never,
    ),
  ).toString("base64");
}
