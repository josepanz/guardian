// Verificación local de App Attest (iOS), sin servicios de terceros. Funciones puras: reciben la
// raíz de confianza y la hora por parámetro (los tests inyectan una CA propia; producción usa la raíz
// de Apple de `apple-root.ts`). Referencia: "Validating apps that connect to your server" (Apple).
// Attestation (primer uso de una clave):
//  1. objeto CBOR `{ fmt: "apple-appattest", attStmt: { x5c: [hoja, intermedio], receipt }, authData }`;
//  2. la cadena x5c llega a la raíz de Apple (firmas, vigencia, intermedios con CA);
//  3. nonce = SHA256(authData || SHA256(challenge)) debe estar en la extensión 1.2.840.113635.100.8.2
//     del certificado hoja;
//  4. SHA256(clave pública del certificado hoja) == credentialId == key_id;
//  5. rpIdHash == SHA256("<teamId>.<bundleId>"), contador 0, aaguid según el ambiente.
// Assertion (usos siguientes): firma ECDSA sobre SHA256(authenticatorData || SHA256(challenge)),
// rpIdHash y contador estrictamente creciente (la persistencia del contador es del llamador).
import {
  X509Certificate,
  createHash,
  createPublicKey,
  verify as cryptoVerify,
  type KeyObject,
} from "node:crypto";
import { isoCBOR } from "@simplewebauthn/server/helpers";

export class AttestError extends Error {
  constructor(readonly code: string) {
    super(code);
    this.name = "AttestError";
  }
}

const sha256 = (...parts: Uint8Array[]): Buffer => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return h.digest();
};

/** OID 1.2.840.113635.100.8.2 (nonce de App Attest) codificado en DER. */
const NONCE_OID = Buffer.from("06092a864886f763640802", "hex");
const AAGUID_PRODUCTION = Buffer.concat([Buffer.from("appattest"), Buffer.alloc(7)]);
const AAGUID_DEVELOPMENT = Buffer.from("appattestdevelop");
const MAX_CHAIN = 4;

export interface Tlv {
  readonly tag: number;
  readonly value: Buffer;
  readonly end: number;
}

/** Lee un elemento DER (longitudes cortas y largas de hasta 2 bytes). */
export function readTlv(buf: Buffer, offset: number): Tlv {
  const tag = buf[offset];
  const first = buf[offset + 1];
  if (tag === undefined || first === undefined) throw new AttestError("DER_TRUNCATED");
  let len = first;
  let start = offset + 2;
  if (first >= 0x80) {
    const n = first - 0x80;
    if (n < 1 || n > 2) throw new AttestError("DER_LENGTH");
    len = 0;
    for (let i = 0; i < n; i += 1) len = len * 256 + (buf[start + i] ?? 0);
    start += n;
  }
  if (start + len > buf.length) throw new AttestError("DER_TRUNCATED");
  return { tag, value: buf.subarray(start, start + len), end: start + len };
}

/** Nonce de 32 bytes de la extensión de App Attest del certificado hoja. */
export function nonceExtension(cert: X509Certificate): Buffer {
  const raw = cert.raw;
  const at = raw.indexOf(NONCE_OID);
  if (at < 0 || raw.indexOf(NONCE_OID, at + 1) >= 0) throw new AttestError("CERT_NONCE_EXT");
  let next = readTlv(raw, at + NONCE_OID.length);
  if (next.tag === 0x01) next = readTlv(raw, next.end); // `critical` opcional
  if (next.tag !== 0x04) throw new AttestError("CERT_NONCE_EXT");
  const seq = readTlv(next.value, 0);
  const tagged = readTlv(seq.value, 0);
  const octets = readTlv(tagged.value, 0);
  if (
    seq.tag !== 0x30 ||
    tagged.tag !== 0xa1 ||
    octets.tag !== 0x04 ||
    octets.value.length !== 32
  ) {
    throw new AttestError("CERT_NONCE_EXT");
  }
  return octets.value;
}

const asMap = (v: unknown, code: string): Map<unknown, unknown> => {
  if (!(v instanceof Map)) throw new AttestError(code);
  return v;
};

function decodeCbor(bytes: Buffer, code: string): Map<unknown, unknown> {
  try {
    return asMap(isoCBOR.decodeFirst<unknown>(new Uint8Array(bytes)), code);
  } catch {
    throw new AttestError(code);
  }
}

const asBytes = (v: unknown, code: string): Buffer => {
  if (!(v instanceof Uint8Array)) throw new AttestError(code);
  return Buffer.from(v);
};

export interface AuthData {
  readonly rpIdHash: Buffer;
  readonly flags: number;
  readonly counter: number;
  readonly aaguid?: Buffer;
  readonly credentialId?: Buffer;
  readonly credentialKey?: Buffer;
}

/** `authenticatorData`: 37 bytes y, con el bit AT (0x40), aaguid + credentialId + clave COSE. */
export function parseAuthData(data: Buffer): AuthData {
  if (data.length < 37) throw new AttestError("AUTHDATA_SHORT");
  const base = {
    rpIdHash: data.subarray(0, 32),
    flags: data[32] ?? 0,
    counter: data.readUInt32BE(33),
  };
  if ((base.flags & 0x40) === 0) return base;
  if (data.length < 55) throw new AttestError("AUTHDATA_SHORT");
  const idLen = data.readUInt16BE(53);
  if (idLen !== 32 || data.length < 55 + idLen) throw new AttestError("AUTHDATA_CREDENTIAL");
  return {
    ...base,
    aaguid: data.subarray(37, 53),
    credentialId: data.subarray(55, 55 + idLen),
    credentialKey: data.subarray(55 + idLen),
  };
}

/** Clave pública P-256 de una clave COSE `{1:2, 3:-7, -1:1, -2:x, -3:y}` y el punto sin comprimir. */
function coseKey(cose: Buffer): { readonly key: KeyObject; readonly point: Buffer } {
  const m = decodeCbor(cose, "COSE_KEY");
  const x = m.get(-2);
  const y = m.get(-3);
  if (
    m.get(1) !== 2 ||
    m.get(-1) !== 1 ||
    !(x instanceof Uint8Array) ||
    !(y instanceof Uint8Array)
  ) {
    throw new AttestError("COSE_KEY");
  }
  if (x.length !== 32 || y.length !== 32) throw new AttestError("COSE_KEY");
  const key = createPublicKey({
    key: {
      kty: "EC",
      crv: "P-256",
      x: Buffer.from(x).toString("base64url"),
      y: Buffer.from(y).toString("base64url"),
    },
    format: "jwk",
  });
  return { key, point: Buffer.concat([Buffer.from([0x04]), x, y]) };
}

const spkiOf = (key: KeyObject): Buffer => key.export({ type: "spki", format: "der" });

export interface AttestationInput {
  readonly attestationObject: Buffer;
  /** SHA-256 del desafío del servidor (lo calcula el servidor, no la app). */
  readonly clientDataHash: Buffer;
  /** `key_id` que dice la app (bytes, ya decodificado). */
  readonly keyId: Buffer;
  readonly teamId: string;
  readonly bundleId: string;
  readonly environment: "production" | "development";
  readonly roots: readonly X509Certificate[];
  readonly now: Date;
}

export interface AttestedKey {
  /** SHA-256 de la clave pública, base64url sin relleno. */
  readonly keyId: string;
  /** SPKI DER en base64. */
  readonly publicKey: string;
}

function validAt(cert: X509Certificate, now: Date): boolean {
  return (
    cert.validFromDate.getTime() <= now.getTime() && now.getTime() <= cert.validToDate.getTime()
  );
}

function checkChain(
  chain: readonly X509Certificate[],
  roots: readonly X509Certificate[],
  now: Date,
) {
  if (chain.length < 2 || chain.length > MAX_CHAIN || roots.length === 0) {
    throw new AttestError("CHAIN_SHAPE");
  }
  if (!chain.every((c) => validAt(c, now))) throw new AttestError("CHAIN_EXPIRED");
  for (let i = 0; i < chain.length - 1; i += 1) {
    const cert = chain[i];
    const issuer = chain[i + 1];
    if (cert === undefined || issuer === undefined) throw new AttestError("CHAIN_SHAPE");
    if (!issuer.ca || !cert.checkIssued(issuer) || !cert.verify(issuer.publicKey)) {
      throw new AttestError("CHAIN_SIGNATURE");
    }
  }
  const top = chain.at(-1);
  const anchored = roots.some(
    (r) =>
      top !== undefined &&
      validAt(r, now) &&
      (top.raw.equals(r.raw) || (top.checkIssued(r) && top.verify(r.publicKey))),
  );
  if (!anchored) throw new AttestError("CHAIN_ROOT");
}

/** Verifica la attestation de una clave nueva; devuelve la clave pública para guardarla. */
export function verifyAttestation(input: AttestationInput): AttestedKey {
  const obj = decodeCbor(input.attestationObject, "ATTEST_CBOR");
  if (obj.get("fmt") !== "apple-appattest") throw new AttestError("ATTEST_FMT");
  const stmt = asMap(obj.get("attStmt"), "ATTEST_STMT");
  const authBytes = asBytes(obj.get("authData"), "ATTEST_AUTHDATA");
  const x5c = stmt.get("x5c");
  if (!Array.isArray(x5c)) throw new AttestError("ATTEST_X5C");
  let chain: X509Certificate[];
  try {
    chain = (x5c as unknown[]).map((c) => new X509Certificate(asBytes(c, "ATTEST_X5C")));
  } catch {
    throw new AttestError("ATTEST_X5C");
  }
  checkChain(chain, input.roots, input.now);
  const leaf = chain[0];
  if (leaf === undefined) throw new AttestError("CHAIN_SHAPE");

  const nonce = sha256(authBytes, input.clientDataHash);
  if (!nonceExtension(leaf).equals(nonce)) throw new AttestError("ATTEST_NONCE");

  const auth = parseAuthData(authBytes);
  if (
    auth.credentialId === undefined ||
    auth.credentialKey === undefined ||
    auth.aaguid === undefined
  ) {
    throw new AttestError("AUTHDATA_CREDENTIAL");
  }
  const { key, point } = coseKey(auth.credentialKey);
  if (!spkiOf(key).equals(spkiOf(leaf.publicKey))) throw new AttestError("ATTEST_KEY_MISMATCH");
  const keyHash = sha256(point);
  if (!keyHash.equals(auth.credentialId) || !keyHash.equals(input.keyId)) {
    throw new AttestError("ATTEST_KEY_ID");
  }
  if (!auth.rpIdHash.equals(sha256(Buffer.from(`${input.teamId}.${input.bundleId}`, "utf8")))) {
    throw new AttestError("ATTEST_RPID");
  }
  if (auth.counter !== 0) throw new AttestError("ATTEST_COUNTER");
  const aaguid = input.environment === "production" ? AAGUID_PRODUCTION : AAGUID_DEVELOPMENT;
  if (!auth.aaguid.equals(aaguid)) throw new AttestError("ATTEST_AAGUID");
  return { keyId: keyHash.toString("base64url"), publicKey: spkiOf(key).toString("base64") };
}

export interface AssertionInput {
  readonly assertion: Buffer;
  readonly clientDataHash: Buffer;
  /** SPKI DER en base64 guardado en la attestation. */
  readonly publicKey: string;
  readonly teamId: string;
  readonly bundleId: string;
}

/** Verifica firma y rpIdHash de una aserción; devuelve el contador que declara (a comparar aparte). */
export function verifyAssertion(input: AssertionInput): number {
  const obj = decodeCbor(input.assertion, "ASSERT_CBOR");
  const signature = asBytes(obj.get("signature"), "ASSERT_SIGNATURE");
  const authBytes = asBytes(obj.get("authenticatorData"), "ASSERT_AUTHDATA");
  const auth = parseAuthData(authBytes);
  if (!auth.rpIdHash.equals(sha256(Buffer.from(`${input.teamId}.${input.bundleId}`, "utf8")))) {
    throw new AttestError("ASSERT_RPID");
  }
  const nonce = sha256(authBytes, input.clientDataHash);
  const key = createPublicKey({
    key: Buffer.from(input.publicKey, "base64"),
    format: "der",
    type: "spki",
  });
  let ok = false;
  try {
    ok = cryptoVerify("sha256", nonce, key, signature);
  } catch {
    ok = false;
  }
  if (!ok) throw new AttestError("ASSERT_SIGNATURE");
  return auth.counter;
}
