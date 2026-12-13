import { generateKeyPairSync } from "node:crypto";
import {
  isValidIssuer,
  issuerProblems,
  mappingValid,
  requiredClaimsValid,
  sanitizeJwks,
} from "./trusted-issuer-rules";

const ec = (kid: string): Record<string, string> => ({
  ...(generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey.export({
    format: "jwk",
  }) as Record<string, string>),
  kid,
});
const ed = (kid: string): Record<string, string> => ({
  ...(generateKeyPairSync("ed25519").publicKey.export({ format: "jwk" }) as Record<string, string>),
  kid,
});
const rsa = (kid: string, bits: number): Record<string, string> => ({
  ...(generateKeyPairSync("rsa", { modulusLength: bits }).publicKey.export({
    format: "jwk",
  }) as Record<string, string>),
  kid,
});
const draft = (over: Record<string, unknown> = {}) => ({
  issuer: "https://idp.example.com",
  jwks: { keys: [ec("a")] },
  allowedAlgs: ["ES256"],
  allowedAudiences: ["https://api.example.com"],
  subjectClaim: "sub",
  requiredClaims: {},
  claimMapping: {},
  ...over,
});
const ctx = { isProduction: true };

describe("JWKS de un emisor de confianza", () => {
  it("acepta ES256, EdDSA y RSA >= 2048 bits y devuelve los algoritmos", () => {
    const out = sanitizeJwks({ keys: [ec("a"), ed("b"), rsa("c", 2048)] });
    expect([...(out?.algs ?? [])].sort()).toEqual(["ES256", "EdDSA", "RS256"]);
    expect(out?.keys).toHaveLength(3);
  });

  it("rechaza RSA chico, simétricas, partes privadas, kid repetido o ausente, vacío y demasiadas", () => {
    const priv = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey.export({
      format: "jwk",
    });
    for (const keys of [
      [rsa("c", 1024)],
      [{ kty: "oct", k: "AAAA", kid: "s" }],
      [{ ...priv, kid: "p" }],
      [ec("a"), ec("a")],
      [{ ...ec("x"), kid: undefined }],
      [],
      Array.from({ length: 11 }, (_, i) => ec(`k${String(i)}`)),
      ["no-es-objeto"],
    ]) {
      expect(sanitizeJwks({ keys })).toBeUndefined();
    }
    expect(sanitizeJwks("x")).toBeUndefined();
    expect(sanitizeJwks({})).toBeUndefined();
  });

  it("descarta lo que no es público de forma estricta: el resultado solo trae miembros de texto", () => {
    const out = sanitizeJwks({ keys: [{ ...ec("a"), extra: 5 }] });
    expect(out?.keys[0]).not.toHaveProperty("extra");
  });
});

describe("issuerProblems", () => {
  it("un emisor completo es válido", () => {
    expect(issuerProblems(draft(), ctx).problems).toEqual([]);
  });

  it("el emisor es https sin query ni fragmento (http a loopback solo fuera de producción)", () => {
    expect(isValidIssuer("https://idp.example.com", true)).toBe(true);
    expect(isValidIssuer("https://idp.example.com/tenant/x", true)).toBe(true);
    expect(isValidIssuer("http://idp.example.com", true)).toBe(false);
    expect(isValidIssuer("https://idp.example.com/?a=1", true)).toBe(false);
    expect(isValidIssuer("https://idp.example.com/#f", true)).toBe(false);
    expect(isValidIssuer("http://localhost:9000", false)).toBe(true);
    expect(isValidIssuer("http://localhost:9000", true)).toBe(false);
  });

  it("cada algoritmo permitido necesita una clave compatible; none y HS256 no existen", () => {
    expect(issuerProblems(draft({ allowedAlgs: ["RS256"] }), ctx).problems).toContain(
      "allowedAlgs",
    );
    expect(issuerProblems(draft({ allowedAlgs: ["HS256"] }), ctx).problems).toContain(
      "allowedAlgs",
    );
    expect(issuerProblems(draft({ allowedAlgs: ["none"] }), ctx).problems).toContain("allowedAlgs");
    expect(issuerProblems(draft({ allowedAlgs: [] }), ctx).problems).toContain("allowedAlgs");
    expect(issuerProblems(draft({ allowedAlgs: ["ES256", "ES256"] }), ctx).problems).toContain(
      "allowedAlgs",
    );
  });

  it("al menos una audiencia, sin comodines ni duplicados", () => {
    for (const allowedAudiences of [[], ["https://*.example.com"], ["a", "a"], ["con espacio"]]) {
      expect(issuerProblems(draft({ allowedAudiences }), ctx).problems).toContain(
        "allowedAudiences",
      );
    }
  });

  it("claims exigidos y mapeo con nombres seguros", () => {
    expect(requiredClaimsValid({ roles: ["a", "b"], tier: "gold" })).toBe(true);
    expect(requiredClaimsValid({ "mal nombre": "x" })).toBe(false);
    expect(requiredClaimsValid({ roles: [] })).toBe(false);
    expect(requiredClaimsValid({ roles: [1] })).toBe(false);
    expect(requiredClaimsValid([])).toBe(false);
    expect(mappingValid({ email: "mail", name: "nombre", emailVerified: "ev" })).toBe(true);
    expect(mappingValid({ role: "x" })).toBe(false);
    expect(mappingValid({ email: "no válido" })).toBe(false);
    expect(issuerProblems(draft({ subjectClaim: "1x" }), ctx).problems).toContain("subjectClaim");
  });
});
