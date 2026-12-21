// Fixtures y helpers de los e2e de OAuth (sin base ni Redis). Patrón: builders sobre `FakePrisma`
// + recorrido real del flujo HTTP (authorize -> interacción -> login -> consent -> resume), de modo
// que los tests ejercitan los mismos controladores y servicios que producción.
import { generateKeyPairSync, randomBytes, sign, type KeyObject } from "node:crypto";
import {
  b64uEncode,
  clientSecretHash,
  generateClientSecret,
  hashPassword,
  pkceS256Challenge,
  sha256B64u,
  signJwt,
  verifyAccessTokenStrict,
  type PublicJwk,
} from "@josepanz/guardian-core";
import request from "supertest";
import { KeyRingService } from "../../src/core/crypto/key-ring.service";
import type { TestApp } from "./app";
import { asObject, bodyOf, type JsonObject } from "./http";

export const LOGIN_UI_ORIGIN = "http://localhost:5174";
export const ISSUER = "http://localhost:3000";
export const APP_REDIRECT = "https://app.example.com/callback";
export const APP_ORIGIN = "https://app.example.com";
export const AUDIENCE = "https://api.example.com";
export const PASSWORD = "correct horse battery staple";
export const EMAIL = "ana@example.com";

export interface Seeded {
  readonly id: string;
  readonly publicId: string;
}

function ids(row: Record<string, unknown>): Seeded {
  return { id: String(row.id), publicId: String(row.publicId) };
}

export interface World {
  readonly tenant: Seeded & { readonly slug: string };
  readonly user: Seeded;
}

export async function seedWorld(t: TestApp, branding?: JsonObject): Promise<World> {
  const tenant = await t.prisma.tenant.create({
    data: {
      slug: "demo",
      name: "Demo",
      settings: branding === undefined ? null : { branding },
    },
  });
  await t.prisma.identitySource.create({
    data: { tenantId: tenant.id, kind: "internal", name: "internal", priority: 10 },
  });
  const user = await t.prisma.user.create({
    data: {
      tenantId: tenant.id,
      email: EMAIL,
      emailVerified: true,
      displayName: "Ana",
      externalId: "ext-ana",
    },
  });
  await t.prisma.userCredential.create({
    data: { userId: user.id, passwordHash: await hashPassword(PASSWORD) },
  });
  return { tenant: { ...ids(tenant), slug: "demo" }, user: ids(user) };
}

export interface ClientSeed {
  readonly id: string;
  readonly clientId: string;
  readonly secret?: string;
}

let counter = 0;

export async function seedClient(
  t: TestApp,
  world: World,
  over: Record<string, unknown> = {},
): Promise<ClientSeed> {
  counter += 1;
  const clientId = `client-${String(counter)}`;
  const row = await t.prisma.client.create({
    data: {
      tenantId: world.tenant.id,
      clientId,
      name: `Cliente ${String(counter)}`,
      type: "public",
      redirectUris: [APP_REDIRECT],
      allowedOrigins: [APP_ORIGIN],
      grantTypes: ["authorization_code", "refresh_token"],
      scopes: ["openid", "profile", "email", "reports:read"],
      audiences: [AUDIENCE],
      tokenEndpointAuthMethod: "none",
      ...over,
    },
  });
  return { id: String(row.id), clientId };
}

/** Cliente confidencial con secreto `gcs1_` (solo se guarda su HMAC con clave). */
export async function seedConfidential(
  t: TestApp,
  world: World,
  over: Record<string, unknown> = {},
): Promise<ClientSeed> {
  const client = await seedClient(t, world, {
    type: "confidential",
    redirectUris: [],
    grantTypes: ["client_credentials"],
    tokenEndpointAuthMethod: "client_secret_basic",
    ...over,
  });
  const secret = generateClientSecret();
  const ring = t.app.get(KeyRingService).ring;
  const version = ring.activeVersion();
  await t.prisma.clientSecret.create({
    data: {
      clientId: client.id,
      secretHash: clientSecretHash(ring, version, secret, "issue"),
      masterKeyVersion: version,
      hint: secret.slice(-4),
    },
  });
  return { ...client, secret };
}

export interface Pkce {
  readonly verifier: string;
  readonly challenge: string;
}

export function newPkce(): Pkce {
  const verifier = b64uEncode(randomBytes(32));
  return { verifier, challenge: pkceS256Challenge(verifier) };
}

export const basic = (id: string, secret: string): string =>
  `Basic ${Buffer.from(`${encodeURIComponent(id)}:${encodeURIComponent(secret)}`).toString("base64")}`;

export function decodeJwt(token: string): { header: JsonObject; payload: JsonObject } {
  const [h, p] = token.split(".");
  const parse = (s: string | undefined): JsonObject =>
    asObject(JSON.parse(Buffer.from(s ?? "", "base64url").toString("utf8")));
  return { header: parse(h), payload: parse(p) };
}

export interface FlowOptions {
  readonly client: ClientSeed;
  readonly pkce?: Pkce;
  readonly scope?: string;
  readonly state?: string;
  readonly nonce?: string;
  readonly extra?: Record<string, string>;
  readonly email?: string;
  readonly password?: string;
  readonly approveConsent?: boolean;
}

export function authorizeQuery(o: FlowOptions & { pkce: Pkce }): Record<string, string> {
  return {
    response_type: "code",
    client_id: o.client.clientId,
    redirect_uri: APP_REDIRECT,
    scope: o.scope ?? "openid profile email",
    state: o.state ?? "st-1",
    code_challenge: o.pkce.challenge,
    code_challenge_method: "S256",
    ...(o.nonce === undefined ? {} : { nonce: o.nonce }),
    ...o.extra,
  };
}

/** Navega a /authorize y devuelve el `interaction_id` opaco de la redirección a login-ui. */
export async function startInteraction(t: TestApp, query: Record<string, string>): Promise<string> {
  const res = await request(t.app.getHttpServer())
    .get("/oauth2/authorize")
    .query(query)
    .expect(302);
  const url = new URL(String(res.headers.location));
  expect(url.origin).toBe(LOGIN_UI_ORIGIN);
  expect(url.pathname).toBe("/login");
  const id = url.searchParams.get("interaction_id");
  if (id === null) throw new Error("sin interaction_id");
  return id;
}

export async function csrfFor(t: TestApp, interactionId: string): Promise<string> {
  const res = await request(t.app.getHttpServer())
    .get(`/v1/interactions/${interactionId}`)
    .expect(200);
  return String(bodyOf(res).csrfToken);
}

/** POST de una pantalla hospedada con CSRF válido y Origin de login-ui. */
export function postInteraction(
  t: TestApp,
  id: string,
  step: "login" | "consent",
  csrf: string,
  body: Record<string, unknown>,
): request.Test {
  return request(t.app.getHttpServer())
    .post(`/v1/interactions/${id}/${step}`)
    .set("Origin", LOGIN_UI_ORIGIN)
    .set("X-CSRF-Token", csrf)
    .send(body);
}

export interface FederationStart {
  /** URL del IdP a la que redirige `GET /v1/federation/start`. */
  readonly idpUrl: URL;
  /** `Set-Cookie` crudo de la cookie de binding. */
  readonly setCookie: string;
  /** `nombre=valor` listo para la cabecera `Cookie` del callback. */
  readonly cookie: string;
}

/**
 * Sigue la navegación de inicio de la federación (la que devuelve `POST /federate`): `start` fija la
 * cookie de binding y redirige (302) al IdP.
 */
export async function followFederationStart(
  t: TestApp,
  redirectUrl: string,
): Promise<FederationStart> {
  const start = new URL(redirectUrl);
  expect(start.origin).toBe(ISSUER);
  expect(start.pathname).toBe("/v1/federation/start");
  const res = await request(t.app.getHttpServer())
    .get(`${start.pathname}${start.search}`)
    .expect(302);
  const setCookie = String(res.headers["set-cookie"]);
  return {
    idpUrl: new URL(String(res.headers.location)),
    setCookie,
    cookie: setCookie.split(";")[0] ?? "",
  };
}

export interface CodeResult {
  readonly code: string;
  readonly state: string | null;
  readonly redirect: URL;
}

/** Recorre el flujo completo hasta obtener el código de autorización. */
export async function obtainCode(t: TestApp, o: FlowOptions): Promise<CodeResult & { pkce: Pkce }> {
  const pkce = o.pkce ?? newPkce();
  const id = await startInteraction(t, authorizeQuery({ ...o, pkce }));
  const csrf = await csrfFor(t, id);
  const login = await postInteraction(t, id, "login", csrf, {
    email: o.email ?? EMAIL,
    password: o.password ?? PASSWORD,
  }).expect(200);
  let next = bodyOf(login);
  if (next.next === "consent") {
    const consent = await postInteraction(t, id, "consent", csrf, {
      approve: o.approveConsent ?? true,
    }).expect(200);
    next = bodyOf(consent);
  }
  let redirect: URL;
  if (next.next === "redirect") {
    redirect = new URL(String(next.redirectUrl));
  } else {
    const resume = new URL(String(next.resumeUrl));
    const res = await request(t.app.getHttpServer())
      .get(resume.pathname + resume.search)
      .expect(302);
    redirect = new URL(String(res.headers.location));
  }
  return {
    code: redirect.searchParams.get("code") ?? "",
    state: redirect.searchParams.get("state"),
    redirect,
    pkce,
  };
}

export function tokenRequest(t: TestApp, body: Record<string, string>): request.Test {
  return request(t.app.getHttpServer()).post("/oauth2/token").type("form").send(body);
}

/** Canje del código de un cliente público. */
export function redeem(
  t: TestApp,
  client: ClientSeed,
  r: { code: string; pkce: Pkce },
  extra: Record<string, string> = {},
): request.Test {
  return tokenRequest(t, {
    grant_type: "authorization_code",
    client_id: client.clientId,
    code: r.code,
    redirect_uri: APP_REDIRECT,
    code_verifier: r.pkce.verifier,
    ...extra,
  });
}

export interface KeyPair {
  readonly privateKey: KeyObject;
  readonly jwk: Record<string, string>;
}

export function ecKeyPair(): KeyPair {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = publicKey.export({ format: "jwk" }) as Record<string, string>;
  return { privateKey, jwk };
}

/** Prueba DPoP (RFC 9449) firmada con ES256; `claims` permite forzar casos inválidos. */
export function dpopProof(
  key: KeyPair,
  o: { method: string; path: string; iat: number; jti?: string; accessToken?: string },
): string {
  const header = { typ: "dpop+jwt", alg: "ES256", jwk: key.jwk };
  const payload = {
    htm: o.method,
    htu: `${ISSUER}${o.path}`,
    iat: o.iat,
    jti: o.jti ?? b64uEncode(randomBytes(12)),
    ...(o.accessToken === undefined ? {} : { ath: sha256B64u(o.accessToken) }),
  };
  const h = b64uEncode(Buffer.from(JSON.stringify(header)));
  const p = b64uEncode(Buffer.from(JSON.stringify(payload)));
  const sig = sign("sha256", Buffer.from(`${h}.${p}`), {
    key: key.privateKey,
    dsaEncoding: "ieee-p1363",
  });
  return `${h}.${p}.${b64uEncode(sig)}`;
}

/** JWT firmado con ES256 por el core (client assertions, assertions de emisores externos). */
export function signedJwt(
  key: KeyPair,
  kid: string,
  claims: Record<string, unknown>,
  typ = "JWT",
): Promise<string> {
  return signJwt({ privateKey: key.privateKey, alg: "ES256", kid, typ, claims });
}

export function cookiesOf(res: { headers: Record<string, unknown> }): string[] {
  const raw = res.headers["set-cookie"];
  return Array.isArray(raw) ? raw.map(String) : [];
}

/** Verifica un access token con la JWKS publicada por el servidor (firma, iss, aud, tiempos). */
export async function verifyAccessToken(
  t: TestApp,
  token: string,
  audience: string,
): Promise<JsonObject> {
  const res = await request(t.app.getHttpServer()).get("/.well-known/jwks.json").expect(200);
  const keys = (bodyOf(res).keys as unknown[]).map(asObject) as unknown as PublicJwk[];
  return verifyAccessTokenStrict({
    token,
    jwks: keys,
    issuer: ISSUER,
    audience,
    now: t.clock.nowSeconds(),
  }).claims;
}

export async function seedClientJwk(
  t: TestApp,
  client: ClientSeed,
  kid = "k1",
): Promise<KeyPair & { readonly kid: string }> {
  const key = ecKeyPair();
  await t.prisma.clientJwk.create({
    data: {
      clientId: client.id,
      kid,
      alg: "ES256",
      publicJwk: { ...key.jwk, kid, alg: "ES256" },
    },
  });
  return { ...key, kid };
}

export function clientAssertion(
  key: KeyPair & { readonly kid: string },
  client: ClientSeed,
  t: TestApp,
  over: Record<string, unknown> = {},
): Promise<string> {
  const now = t.clock.nowSeconds();
  return signedJwt(key, key.kid, {
    iss: client.clientId,
    sub: client.clientId,
    aud: ISSUER,
    iat: now,
    exp: now + 60,
    jti: b64uEncode(randomBytes(12)),
    ...over,
  });
}

export const ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
