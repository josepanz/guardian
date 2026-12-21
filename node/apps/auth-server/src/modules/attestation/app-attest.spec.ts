import { X509Certificate } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  clientDataHashOf,
  makeAssertion,
  makeAttestation,
  makeCa,
  makeDevice,
} from "../../../test/support/app-attest-fixtures";
import { AttestError, verifyAssertion, verifyAttestation } from "./app-attest";
import { APPLE_APP_ATTEST_ROOT_PEM, APPLE_APP_ATTEST_ROOT_SHA256 } from "./apple-root";
import { parseEvidence } from "./app-attestation.service";

const TEAM = "ABCDE12345";
const BUNDLE = "com.example.app";
const CHALLENGE = "desafio-del-flujo";
const NOW = new Date("2026-12-21T12:00:00Z");

const ca = makeCa();
const roots = [ca.root];

function attest(over: Partial<Parameters<typeof makeAttestation>[0]> = {}, env = "production") {
  const device = makeDevice();
  const object = makeAttestation({
    ca,
    device,
    teamId: TEAM,
    bundleId: BUNDLE,
    challenge: CHALLENGE,
    environment: env as "production",
    ...over,
  });
  return { device, object };
}

const run = (
  object: string,
  device = makeDevice(),
  over: Partial<Parameters<typeof verifyAttestation>[0]> = {},
) =>
  verifyAttestation({
    attestationObject: Buffer.from(object, "base64"),
    clientDataHash: clientDataHashOf(CHALLENGE),
    keyId: Buffer.from(device.keyId, "base64"),
    teamId: TEAM,
    bundleId: BUNDLE,
    environment: "production",
    roots,
    now: NOW,
    ...over,
  });

const codeOf = (fn: () => unknown): string => {
  try {
    fn();
  } catch (e) {
    return e instanceof AttestError ? e.code : `OTRO:${String(e)}`;
  }
  return "OK";
};

describe("raíz de Apple embebida", () => {
  it("se lee, es auto-firmada y conserva su huella", () => {
    const root = new X509Certificate(APPLE_APP_ATTEST_ROOT_PEM);
    expect(root.subject).toContain("Apple App Attestation Root CA");
    expect(root.verify(root.publicKey)).toBe(true);
    expect(root.fingerprint256).toBe(APPLE_APP_ATTEST_ROOT_SHA256);
    expect(root.validToDate.getUTCFullYear()).toBe(2045);
  });
});

describe("verifyAttestation", () => {
  it("acepta una attestation válida y devuelve la clave pública", () => {
    const { device, object } = attest();
    const key = run(object, device);
    expect(key.keyId).toBe(Buffer.from(device.keyId, "base64").toString("base64url"));
    expect(Buffer.from(key.publicKey, "base64").length).toBeGreaterThan(60);
  });

  it("acepta el ambiente de desarrollo con su aaguid", () => {
    const { device, object } = attest({}, "development");
    expect(run(object, device, { environment: "development" }).keyId.length).toBeGreaterThan(0);
    expect(codeOf(() => run(object, device))).toBe("ATTEST_AAGUID");
  });

  it.each([
    ["nonce", "ATTEST_NONCE"],
    ["rp", "ATTEST_RPID"],
    ["counter", "ATTEST_COUNTER"],
    ["aaguid", "ATTEST_AAGUID"],
    ["fmt", "ATTEST_FMT"],
    ["certKey", "ATTEST_KEY_MISMATCH"],
    ["expired", "CHAIN_EXPIRED"],
  ] as const)("defecto %s -> %s", (flaw, code) => {
    const { device, object } = attest({ flaw });
    expect(codeOf(() => run(object, device))).toBe(code);
  });

  it("desafío distinto, team/bundle ajeno y key_id ajeno", () => {
    const { device, object } = attest();
    expect(codeOf(() => run(object, device, { clientDataHash: clientDataHashOf("otro") }))).toBe(
      "ATTEST_NONCE",
    );
    expect(codeOf(() => run(object, device, { bundleId: "com.example.otra" }))).toBe("ATTEST_RPID");
    expect(codeOf(() => run(object, makeDevice()))).toBe("ATTEST_KEY_ID");
  });

  it("una cadena que no llega a la raíz confiable se rechaza", () => {
    const { device, object } = attest();
    expect(codeOf(() => run(object, device, { roots: [makeCa().root] }))).toBe("CHAIN_ROOT");
    expect(codeOf(() => run(object, device, { roots: [] }))).toBe("CHAIN_SHAPE");
  });

  it("basura y CBOR truncado no explotan", () => {
    expect(codeOf(() => run("AAAA"))).toBe("ATTEST_CBOR");
    const { device, object } = attest();
    expect(codeOf(() => run(object.slice(0, 40), device))).toMatch(/^(ATTEST_|DER_|CHAIN_)/);
  });
});

describe("verifyAssertion", () => {
  const device = makeDevice();
  const { object } = attest({ device });
  const publicKey = run(object, device).publicKey;
  const assertion = (over: Partial<Parameters<typeof makeAssertion>[0]> = {}) =>
    makeAssertion({
      device,
      teamId: TEAM,
      bundleId: BUNDLE,
      challenge: CHALLENGE,
      counter: 1,
      ...over,
    });
  const check = (b64: string, challenge = CHALLENGE) =>
    verifyAssertion({
      assertion: Buffer.from(b64, "base64"),
      clientDataHash: clientDataHashOf(challenge),
      publicKey,
      teamId: TEAM,
      bundleId: BUNDLE,
    });

  it("devuelve el contador de una aserción válida", () => {
    expect(check(assertion({ counter: 7 }))).toBe(7);
  });

  it("firma de otro desafío, de otra clave o con otro rpId se rechaza", () => {
    expect(codeOf(() => check(assertion({ flaw: "signature" })))).toBe("ASSERT_SIGNATURE");
    expect(codeOf(() => check(assertion(), "otro"))).toBe("ASSERT_SIGNATURE");
    expect(codeOf(() => check(assertion({ device: makeDevice() })))).toBe("ASSERT_SIGNATURE");
    expect(codeOf(() => check(assertion({ flaw: "rp" })))).toBe("ASSERT_RPID");
    expect(codeOf(() => check("AAAA"))).toBe("ASSERT_CBOR");
  });
});

describe("parseEvidence", () => {
  const ios = { platform: "ios", key_id: "AAAA", assertion: "BBBB" };
  it("sin prueba es undefined; con forma inválida, null", () => {
    expect(parseEvidence(undefined)).toBeUndefined();
    expect(parseEvidence("")).toBeUndefined();
    expect(parseEvidence({ platform: "windows" })).toBeNull();
    expect(parseEvidence({ platform: "android" })).toBeNull();
    expect(parseEvidence({ platform: "android", integrity_token: "no válido!" })).toBeNull();
    expect(parseEvidence({ ...ios, attestation_object: "CCCC" })).toBeNull();
    expect(parseEvidence({ platform: "ios", key_id: "AAAA" })).toBeNull();
    expect(parseEvidence("{no json")).toBeNull();
  });

  it("acepta objeto, JSON y JSON en base64url (cabecera)", () => {
    const expected = { platform: "ios", keyId: "AAAA", assertion: "BBBB" };
    expect(parseEvidence(ios)).toEqual(expected);
    expect(parseEvidence(JSON.stringify(ios))).toEqual(expected);
    expect(parseEvidence(Buffer.from(JSON.stringify(ios)).toString("base64url"))).toEqual(expected);
    expect(parseEvidence({ platform: "android", integrity_token: "a.b-c_d" })).toEqual({
      platform: "android",
      integrityToken: "a.b-c_d",
    });
  });
});
