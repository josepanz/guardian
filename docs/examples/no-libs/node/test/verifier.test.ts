import assert from "node:assert/strict";
import { test } from "node:test";
import { createLocalJWKSet, exportJWK, generateKeyPair, SignJWT, type JWK } from "jose";
import {
  AuthError,
  AUDIENCE,
  ISSUER,
  createVerifier,
  requireAcr,
  requirePermission,
} from "../src/verifier.js";

const es = await generateKeyPair("ES256");
const jwk: JWK = { ...(await exportJWK(es.publicKey)), kid: "k1", alg: "ES256", use: "sig" };
const verify = createVerifier({ keys: createLocalJWKSet({ keys: [jwk] }) });

function sign(
  claims: Record<string, unknown> = {},
  opts: { aud?: string; exp?: string | number } = {},
) {
  return new SignJWT({ permissions: ["orders:*"], ...claims })
    .setProtectedHeader({ alg: "ES256", kid: "k1", typ: "at+jwt" })
    .setIssuer(ISSUER)
    .setAudience(opts.aud ?? AUDIENCE)
    .setSubject("user-1")
    .setIssuedAt()
    .setExpirationTime(opts.exp ?? "5m")
    .sign(es.privateKey);
}

const rejects = (p: Promise<unknown>) =>
  assert.rejects(p, (e) => e instanceof AuthError && e.status === 401);

test("acepta un token válido", async () => {
  const claims = await verify(await sign());
  assert.equal(claims.sub, "user-1");
});

test("rechaza una audiencia ajena", async () => {
  await rejects(verify(await sign({}, { aud: "https://otra-api.example.com" })));
});

test("rechaza un token vencido (fuera de la tolerancia)", async () => {
  const past = Math.floor(Date.now() / 1000) - 600;
  await rejects(verify(await sign({}, { exp: past })));
});

test("rechaza un alg fuera de la lista (HS256 con un secreto cualquiera)", async () => {
  const hs = await new SignJWT({})
    .setProtectedHeader({ alg: "HS256", kid: "k1", typ: "at+jwt" })
    .setIssuer(ISSUER)
    .setAudience(AUDIENCE)
    .setSubject("u")
    .setIssuedAt()
    .setExpirationTime("5m")
    .sign(new TextEncoder().encode("0123456789abcdef0123456789abcdef"));
  await rejects(verify(hs));
});

test("rechaza alg none", async () => {
  const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const now = Math.floor(Date.now() / 1000);
  const none = `${b64({ alg: "none", typ: "at+jwt" })}.${b64({ iss: ISSUER, aud: AUDIENCE, sub: "u", iat: now, exp: now + 300 })}.`;
  await rejects(verify(none));
});

test("rechaza un typ distinto y un token atado (cnf)", async () => {
  const badTyp = await new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: "k1", typ: "JWT" })
    .setIssuer(ISSUER)
    .setAudience(AUDIENCE)
    .setSubject("u")
    .setIssuedAt()
    .setExpirationTime("5m")
    .sign(es.privateKey);
  await rejects(verify(badTyp));
  await rejects(verify(await sign({ cnf: { jkt: "x" } })));
});

test("permisos: 403 sin el permiso, y comodín por prefijo", async () => {
  const claims = await verify(await sign({ permissions: ["orders:*"] }));
  requirePermission(claims, "orders:read");
  assert.throws(
    () => requirePermission(claims, "invoices:read"),
    (e) => e instanceof AuthError && e.status === 403,
  );
});

test("acr: 401 con insufficient_user_authentication si no alcanza", async () => {
  const claims = await verify(await sign({ acr: "urn:guardian:acr:1" }));
  assert.throws(
    () => requireAcr(claims, "urn:guardian:acr:2"),
    (e) =>
      e instanceof AuthError &&
      e.status === 401 &&
      (e.wwwAuthenticate ?? "").includes("insufficient_user_authentication"),
  );
  const mfa = await verify(
    await sign({ acr: "urn:guardian:acr:2", auth_time: Math.floor(Date.now() / 1000) }),
  );
  requireAcr(mfa, "urn:guardian:acr:2", 300);
});
