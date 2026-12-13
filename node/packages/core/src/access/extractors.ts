// Extractores de credencial (primer eslabón del pipeline). Patrón: strategy — cada uno reconoce UN
// tipo por la forma de la request y no valida nada. Una cabecera duplicada se trata como ausente:
// ante ambigüedad no se elige.
import type { CredentialExtractor, GuardianRequest } from "./pipeline.js";

export function singleHeader(req: GuardianRequest, name: string): string | undefined {
  const v = req.headers[name];
  return typeof v === "string" ? v : undefined;
}

// `DPoP` (RFC 9449) es el esquema de un token ligado; la prueba va aparte, en la cabecera `DPoP`.
const BEARER = /^(?:Bearer|DPoP) ([A-Za-z0-9._~+/=-]{20,16384})$/;

export const bearerExtractor: CredentialExtractor = {
  type: "bearer",
  extract: (req) => {
    const auth = singleHeader(req, "authorization");
    return auth === undefined ? undefined : BEARER.exec(auth)?.[1];
  },
};

/** `Authorization: Basic ...` (el contenido se valida en el verificador). */
export const basicExtractor: CredentialExtractor = {
  type: "basic",
  extract: (req) => {
    const auth = singleHeader(req, "authorization");
    return auth?.startsWith("Basic ") === true ? auth.slice(6) : undefined;
  },
};

export function apiKeyExtractor(header = "x-api-key"): CredentialExtractor {
  const name = header.toLowerCase();
  return { type: "api_key", extract: (req) => singleHeader(req, name) };
}

export const grs1Extractor: CredentialExtractor = {
  type: "grs1",
  extract: (req) => {
    const auth = singleHeader(req, "authorization");
    return auth?.startsWith("GRS1-") === true ? auth : undefined;
  },
};

export const CAPTCHA_HEADER = "x-captcha-token";

export function captchaTokenOf(req: GuardianRequest): string | undefined {
  return singleHeader(req, CAPTCHA_HEADER);
}
