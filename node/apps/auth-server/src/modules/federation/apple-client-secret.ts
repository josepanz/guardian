// `client_secret` de Sign in with Apple: un JWT ES256 firmado con la clave privada `.p8` del
// desarrollador (https://developer.apple.com/documentation/sign_in_with_apple/generate_and_validate_tokens).
// Claims: `iss` = Team ID, `sub` = Services ID (client_id), `aud` = https://appleid.apple.com, `iat`,
// `exp` (Apple admite hasta 6 meses; acá se firma uno nuevo por canje y vive 10 minutos); header
// `kid` = Key ID. La clave nunca se loguea ni sale por la API.
import { createPrivateKey, sign, type KeyObject } from "node:crypto";
import { b64uEncode } from "@josepanz/guardian-core";
import { APPLE_ISSUER } from "./federation-provider";

export const APPLE_SECRET_TTL_SECONDS = 600;
const MAX_PEM_BYTES = 2048;

/** Clave EC P-256 (la de Apple) o `undefined` si el texto no es una clave privada válida. */
export function parseApplePrivateKey(pem: string): KeyObject | undefined {
  if (pem.length === 0 || pem.length > MAX_PEM_BYTES) return undefined;
  try {
    // Un `.p8` pegado en una variable de entorno suele traer los saltos como `\n` literales.
    const key = createPrivateKey(pem.includes("\\n") ? pem.replace(/\\n/g, "\n") : pem);
    return key.asymmetricKeyType === "ec" && key.asymmetricKeyDetails?.namedCurve === "prime256v1"
      ? key
      : undefined;
  } catch {
    return undefined;
  }
}

export interface AppleSecretInput {
  readonly teamId: string;
  readonly keyId: string;
  readonly clientId: string;
  readonly key: KeyObject;
  readonly nowSeconds: number;
  readonly ttlSeconds?: number;
}

export function buildAppleClientSecret(i: AppleSecretInput): string {
  const header = { alg: "ES256", kid: i.keyId, typ: "JWT" };
  const claims = {
    iss: i.teamId,
    sub: i.clientId,
    aud: APPLE_ISSUER,
    iat: i.nowSeconds,
    exp: i.nowSeconds + (i.ttlSeconds ?? APPLE_SECRET_TTL_SECONDS),
  };
  const enc = (o: object): string => b64uEncode(Buffer.from(JSON.stringify(o), "utf8"));
  const input = `${enc(header)}.${enc(claims)}`;
  const sig = sign("sha256", Buffer.from(input, "ascii"), {
    key: i.key,
    dsaEncoding: "ieee-p1363",
  });
  return `${input}.${b64uEncode(sig)}`;
}
