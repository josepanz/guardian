// Login nativo sin navegador (oleada 20b, e2e sin base): `POST /v1/native/login/*` sobre la misma
// interacción de `/authorize`. Termina SIEMPRE en un authorization code atado a PKCE que se canjea en
// `/oauth2/token` (no hay grant `password`). Cubre: solo clientes nativos de confianza, PKCE S256,
// contraseña, MFA, términos, captcha, flujos ajenos y el login con `id_token` de Google/Apple.
import { createHash, randomBytes } from "node:crypto";
import { hashPassword, totp } from "@josepanz/guardian-core";
import { SignJWT, exportJWK, generateKeyPair } from "jose";
import request from "supertest";
import { MfaService } from "../../src/modules/mfa/mfa.service";
import { base32Decode } from "../../src/modules/mfa/base32";
import { createTestApp, type TestApp } from "../support/app";
import { obtainToken, seedSite } from "../support/captcha-fixtures";
import { bodyOf, type JsonObject } from "../support/http";
import {
  EMAIL,
  PASSWORD,
  authorizeQuery,
  newPkce,
  seedClient,
  startInteraction,
  tokenRequest,
  type ClientSeed,
  type Pkce,
} from "../support/oauth-fixtures";

const SCHEME = "com.example.app:/oauth2redirect";
const GOOGLE_ISSUER = "https://accounts.google.com";
const APPLE_ISSUER = "https://appleid.apple.com";
const IOS_ID = "1234-ios.apps.example.com";
const BUNDLE_ID = "com.example.app";
const ALLOW_EXAMPLE = {
  effect: "allow",
  field: "domain",
  operator: "equals",
  pattern: "example.com",
};

let t: TestApp;
let seq = 0;
beforeAll(async () => {
  t = await createTestApp({
    THROTTLE_LIMIT: "100000",
    FORM_THROTTLE_LIMIT: "10000",
    TRUSTED_PROXIES: "127.0.0.1,::1,::ffff:127.0.0.1",
  });
});
afterAll(async () => {
  await t.app.close();
});

const server = () => t.app.getHttpServer();
const post = (path: string, body: JsonObject, headers: Record<string, string> = {}) =>
  request(server()).post(path).set(headers).send(body);

interface Tenant {
  readonly id: string;
  readonly publicId: string;
  readonly native: ClientSeed;
  readonly user: Record<string, unknown>;
}

/** Tenant con fuente interna, una persona con contraseña y un cliente nativo de confianza. */
async function seedTenant(
  over: { tenantId?: string; publicId?: string; client?: Record<string, unknown> } = {},
): Promise<Tenant> {
  seq += 1;
  let id = over.tenantId;
  let publicId = over.publicId;
  if (id === undefined || publicId === undefined) {
    const tenant = await t.prisma.tenant.create({
      data: { slug: `nat${String(seq)}`, name: `Nat ${String(seq)}` },
    });
    id = String(tenant.id);
    publicId = String(tenant.publicId);
  }
  await t.prisma.identitySource.create({
    data: { tenantId: id, kind: "internal", name: "internal", priority: 10 },
  });
  const user = await t.prisma.user.create({
    data: { tenantId: id, email: EMAIL, emailVerified: true, displayName: "Ana" },
  });
  await t.prisma.userCredential.create({
    data: { userId: user.id, passwordHash: await hashPassword(PASSWORD) },
  });
  const world = {
    tenant: { id, publicId, slug: `nat${String(seq)}` },
    user: { id: "", publicId: "" },
  };
  const native = await seedClient(t, world, {
    applicationType: "native",
    trustedFirstParty: true,
    redirectUris: [SCHEME],
    allowedOrigins: [],
    ...over.client,
  });
  return { id, publicId, native, user: user as unknown as Record<string, unknown> };
}

const startBody = (client: ClientSeed, pkce: Pkce, extra: JsonObject = {}): JsonObject => ({
  client_id: client.clientId,
  redirect_uri: SCHEME,
  scope: "openid profile email",
  code_challenge: pkce.challenge,
  code_challenge_method: "S256",
  state: "st-native",
  ...extra,
});

async function start(
  client: ClientSeed,
  pkce: Pkce = newPkce(),
  extra: JsonObject = {},
): Promise<JsonObject> {
  return bodyOf(await post("/v1/native/login/start", startBody(client, pkce, extra)).expect(200));
}

const flowPath = (flow: JsonObject, step: string): string =>
  `/v1/native/login/${String(flow.flow_id)}/${step}`;

const passwordStep = (
  client: ClientSeed,
  flow: JsonObject,
  password = PASSWORD,
  headers: Record<string, string> = {},
) =>
  post(
    flowPath(flow, "password"),
    { client_id: client.clientId, username: EMAIL, password },
    headers,
  );

/** Canjea el code en `/token` (grant authorization_code normal) y devuelve el cuerpo. */
async function redeemCode(client: ClientSeed, pkce: Pkce, done: JsonObject): Promise<JsonObject> {
  const res = await tokenRequest(t, {
    grant_type: "authorization_code",
    client_id: client.clientId,
    code: String(done.code),
    redirect_uri: SCHEME,
    code_verifier: pkce.verifier,
  }).expect(200);
  return bodyOf(res);
}

const auditReasons = (): string[] =>
  t.prisma.auditEvent.rows
    .map((r) => (typeof r.reason === "string" ? r.reason : ""))
    .filter((r) => r !== "");

describe("login nativo: quién puede usarlo y cómo arranca", () => {
  let ten: Tenant;
  beforeAll(async () => {
    ten = await seedTenant();
  });

  it("cliente web, nativo sin confianza e inexistente: 403 unauthorized_client y auditado", async () => {
    const world = {
      tenant: { id: ten.id, publicId: ten.publicId, slug: "x" },
      user: { id: "", publicId: "" },
    };
    const web = await seedClient(t, world, { redirectUris: [SCHEME] });
    const untrusted = await seedClient(t, world, {
      applicationType: "native",
      trustedFirstParty: false,
      redirectUris: [SCHEME],
      allowedOrigins: [],
    });
    for (const client of [web, untrusted]) {
      const res = await post("/v1/native/login/start", startBody(client, newPkce())).expect(403);
      expect(bodyOf(res).error).toBe("unauthorized_client");
      expect(typeof bodyOf(res).error_description).toBe("string");
    }
    const ghost = await post(
      "/v1/native/login/start",
      startBody({ id: "x", clientId: "no-existe" }, newPkce()),
    ).expect(403);
    expect(bodyOf(ghost).error).toBe("unauthorized_client");
    expect(auditReasons()).toEqual(
      expect.arrayContaining(["NATIVE_CLIENT_NOT_TRUSTED", "NATIVE_CLIENT_UNKNOWN"]),
    );
  });

  it("cliente nativo inactivo o con consentimiento obligatorio: 403", async () => {
    const inactive = await seedTenant({ client: { status: "disabled" } });
    await post("/v1/native/login/start", startBody(inactive.native, newPkce())).expect(403);
    const consent = await seedTenant({ client: { requireConsent: true } });
    await post("/v1/native/login/start", startBody(consent.native, newPkce())).expect(403);
    expect(auditReasons()).toContain("NATIVE_CONSENT_REQUIRED");
  });

  it("PKCE: sin challenge, con `plain` o inválido es 400 invalid_request", async () => {
    const noChallenge: JsonObject = startBody(ten.native, newPkce());
    delete noChallenge.code_challenge;
    for (const body of [
      noChallenge,
      startBody(ten.native, newPkce(), { code_challenge_method: "plain" }),
      startBody(ten.native, newPkce(), { code_challenge: "corto-e-invalido".repeat(3) }),
      startBody(ten.native, newPkce(), { redirect_uri: "https://evil.example.org/cb" }),
      startBody(ten.native, newPkce(), { prompt: "consent" }),
    ]) {
      const res = await post("/v1/native/login/start", body).expect(400);
      expect(bodyOf(res).error).toBe("invalid_request");
    }
  });

  it("prompt=none no tiene sesión de navegador: 400 login_required", async () => {
    const res = await post(
      "/v1/native/login/start",
      startBody(ten.native, newPkce(), { prompt: "none" }),
    ).expect(400);
    expect(bodyOf(res).error).toBe("login_required");
  });

  it("start devuelve flow_id opaco, expiración y los requisitos (captcha y federación vacíos)", async () => {
    const flow = await start(ten.native);
    expect(String(flow.flow_id)).toMatch(/^[A-Za-z0-9_-]{40,}$/);
    expect(flow.expires_in).toBe(t.config.oauth.interactionTtlSeconds);
    expect(flow.next).toBe("password");
    expect(flow.captcha).toEqual({ header: "X-Captcha-Token", actions: {} });
    expect(flow.federation).toEqual([]);
    expect(flow.federation_nonce).toBeUndefined();
    // la respuesta no se cachea y no hay cookies (no existe sesión de navegador)
    const res = await post("/v1/native/login/start", startBody(ten.native, newPkce())).expect(200);
    expect(res.headers["set-cookie"]).toBeUndefined();
  });
});

describe("login nativo: contraseña -> code -> /token", () => {
  let ten: Tenant;
  beforeAll(async () => {
    ten = await seedTenant();
  });

  it("sin MFA: devuelve el code y se canjea con code_verifier (refresh y claims normales)", async () => {
    const pkce = newPkce();
    const flow = await start(ten.native, pkce, { nonce: "n-1" });
    const res = await passwordStep(ten.native, flow).expect(200);
    const done = bodyOf(res);
    expect(done).toMatchObject({ next: "done", state: "st-native", iss: t.config.issuer });
    expect(String(done.code)).toMatch(/^[A-Za-z0-9_-]{40,}$/);
    expect(res.headers["set-cookie"]).toBeUndefined();
    // el code es de un solo uso y exige el verifier correcto
    const bad = await tokenRequest(t, {
      grant_type: "authorization_code",
      client_id: ten.native.clientId,
      code: String(done.code),
      redirect_uri: SCHEME,
      code_verifier: newPkce().verifier,
    }).expect(400);
    expect(bodyOf(bad).error).toBe("invalid_grant");
    const flow2 = await start(ten.native, pkce);
    const done2 = bodyOf(await passwordStep(ten.native, flow2).expect(200));
    const tokens = await redeemCode(ten.native, pkce, done2);
    expect(tokens.token_type).toBe("Bearer");
    expect(tokens.refresh_token).toEqual(expect.any(String));
    // el flow ya se cerró: no se puede reusar
    await passwordStep(ten.native, flow2).expect(404);
  });

  it("la auditoría del login lleva origin native", async () => {
    const flow = await start(ten.native);
    await passwordStep(ten.native, flow).expect(200);
    const ok = t.prisma.auditEvent.rows.filter(
      (r) => r.action === "login" && r.outcome === "success",
    );
    expect(ok.at(-1)?.detail).toMatchObject({ origin: "native" });
  });

  it("credenciales incorrectas: 401 invalid_grant idéntico exista o no la cuenta", async () => {
    const flow = await start(ten.native);
    const wrong = await passwordStep(ten.native, flow, "otra clave distinta 123").expect(401);
    const ghost = await post(flowPath(flow, "password"), {
      client_id: ten.native.clientId,
      username: "nadie@example.com",
      password: PASSWORD,
    }).expect(401);
    expect(wrong.body).toEqual(ghost.body);
    expect(bodyOf(wrong).error).toBe("invalid_grant");
    expect(wrong.headers["www-authenticate"]).toBeUndefined();
    expect(auditReasons()).toContain("LOGIN_FAILED");
    expect(t.prisma.auditEvent.rows.find((r) => r.reason === "LOGIN_FAILED")?.detail).toMatchObject(
      { origin: "native" },
    );
  });

  it("tras 5 intentos fallidos el flujo se cierra y hay que empezar de nuevo", async () => {
    const flow = await start(ten.native);
    for (let n = 0; n < 5; n++)
      await passwordStep(ten.native, flow, "mala clave larga 123").expect(401);
    await passwordStep(ten.native, flow).expect(404);
  });

  it("flow_id de otro cliente, de navegador o inventado: 404", async () => {
    const other = await seedTenant();
    const flow = await start(ten.native);
    await post(flowPath(flow, "password"), {
      client_id: other.native.clientId,
      username: EMAIL,
      password: PASSWORD,
    }).expect(404);
    const webId = await startInteraction(
      t,
      authorizeQuery({ client: ten.native, pkce: newPkce(), extra: { redirect_uri: SCHEME } }),
    );
    await post(`/v1/native/login/${webId}/password`, {
      client_id: ten.native.clientId,
      username: EMAIL,
      password: PASSWORD,
    }).expect(404);
    await post(`/v1/native/login/${randomBytes(32).toString("base64url")}/password`, {
      client_id: ten.native.clientId,
      username: EMAIL,
      password: PASSWORD,
    }).expect(404);
  });

  it("validación: contraseña de más de 128 caracteres y campos extra son 400", async () => {
    const flow = await start(ten.native);
    await passwordStep(ten.native, flow, "x".repeat(129)).expect(400);
    await post(flowPath(flow, "password"), {
      client_id: ten.native.clientId,
      username: EMAIL,
      password: PASSWORD,
      grant_type: "password",
    }).expect(400);
  });

  it("no existe el grant password (ROPC)", async () => {
    const res = await tokenRequest(t, {
      grant_type: "password",
      client_id: ten.native.clientId,
      username: EMAIL,
      password: PASSWORD,
    }).expect(400);
    expect(bodyOf(res).error).toBe("unsupported_grant_type");
  });

  it("un flow nativo no se cierra por /authorize/resume (y viceversa)", async () => {
    const flow = await start(ten.native);
    await passwordStep(ten.native, flow, "mala clave larga 123").expect(401);
    const res = await request(server())
      .get("/oauth2/authorize/resume")
      .query({ interaction_id: String(flow.flow_id) });
    expect(res.status).toBe(400);
  });
});

describe("login nativo: MFA", () => {
  let ten: Tenant;
  let secret: string;
  beforeAll(async () => {
    ten = await seedTenant();
    const mfa = t.app.get(MfaService);
    const user = ten.user as never;
    const enrollment = await mfa.enrollTotp(user);
    secret = enrollment.secretBase32;
    const code = totp(base32Decode(secret), t.clock.nowSeconds(), {
      digits: 6,
      algorithm: "SHA1",
    }).code;
    await mfa.confirmTotp(user, enrollment.factor.publicId, code);
    t.clock.advanceSeconds(30); // el código de alta no se reutiliza en el login (anti-replay de TOTP)
  });

  const currentCode = (): string =>
    totp(base32Decode(secret), t.clock.nowSeconds(), { digits: 6, algorithm: "SHA1" }).code;

  it("con un factor TOTP: next mfa (sin webauthn), código inválido 401 y válido emite el code", async () => {
    const pkce = newPkce();
    const flow = await start(ten.native, pkce);
    const step = bodyOf(await passwordStep(ten.native, flow).expect(200));
    expect(step.next).toBe("mfa");
    const mfa = step.mfa as { factors: JsonObject[] };
    expect(mfa.factors).toHaveLength(1);
    expect(mfa.factors[0]).toMatchObject({ type: "totp" });
    // sin code no se puede
    await post(flowPath(flow, "mfa"), { client_id: ten.native.clientId, action: "verify" }).expect(
      400,
    );
    const bad = await post(flowPath(flow, "mfa"), {
      client_id: ten.native.clientId,
      action: "verify",
      method: "totp",
      code: "000000",
    }).expect(401);
    expect(bodyOf(bad).error).toBe("invalid_grant");
    const done = bodyOf(
      await post(flowPath(flow, "mfa"), {
        client_id: ten.native.clientId,
        action: "verify",
        method: "totp",
        code: currentCode(),
      }).expect(200),
    );
    expect(done.next).toBe("done");
    const tokens = await redeemCode(ten.native, pkce, done);
    const claims = JSON.parse(
      Buffer.from(String(tokens.access_token).split(".")[1] ?? "", "base64url").toString("utf8"),
    ) as JsonObject;
    expect(claims.amr).toEqual(expect.arrayContaining(["pwd", "otp"]));
    expect(
      t.prisma.auditEvent.rows.find(
        (r) => r.action === "mfa.verify.totp" && r.outcome === "success",
      )?.detail,
    ).toMatchObject({ origin: "native" });
  });

  it("el paso mfa de otro cliente es 404 y send_otp exige factor_id", async () => {
    t.clock.advanceSeconds(30);
    const other = await seedTenant();
    const flow = await start(ten.native);
    await passwordStep(ten.native, flow).expect(200);
    await post(flowPath(flow, "mfa"), {
      client_id: other.native.clientId,
      action: "verify",
      method: "totp",
      code: currentCode(),
    }).expect(404);
    await post(flowPath(flow, "mfa"), {
      client_id: ten.native.clientId,
      action: "send_otp",
    }).expect(400);
  });

  it("cliente con mfa required y sin factor: 403 mfa_enrollment_required (se enrola en el navegador)", async () => {
    const strict = await seedTenant({
      client: { mfa: { mode: "required", allowedFactors: ["totp"] } },
    });
    const flow = await start(strict.native);
    const res = await passwordStep(strict.native, flow).expect(403);
    expect(bodyOf(res).error).toBe("mfa_enrollment_required");
  });
});

describe("login nativo: términos", () => {
  let ten: Tenant;
  beforeAll(async () => {
    ten = await seedTenant();
    await t.prisma.legalDocument.create({
      data: {
        tenantId: ten.id,
        type: "terms",
        version: 3,
        content: { es: { url: "https://example.com/terminos" } },
        required: true,
        effectiveFrom: t.clock.nowDate(),
      },
    });
  });

  it("devuelve los documentos, exige la versión vigente y emite el code al aceptar", async () => {
    const pkce = newPkce();
    const flow = await start(ten.native, pkce);
    const step = bodyOf(await passwordStep(ten.native, flow).expect(200));
    expect(step.next).toBe("terms");
    const docs = step.documents as JsonObject[];
    expect(docs).toHaveLength(1);
    expect(docs[0]).toMatchObject({ type: "terms", version: 3 });
    const id = String(docs[0]?.id);
    await post(flowPath(flow, "terms"), { client_id: ten.native.clientId, accept: [] }).expect(400);
    await post(flowPath(flow, "terms"), {
      client_id: ten.native.clientId,
      accept: [{ id, version: 2 }],
    }).expect(400);
    const done = bodyOf(
      await post(flowPath(flow, "terms"), {
        client_id: ten.native.clientId,
        accept: [{ id, version: 3 }],
      }).expect(200),
    );
    expect(done.next).toBe("done");
    expect(t.prisma.legalAcceptance.rows).toHaveLength(1);
    await redeemCode(ten.native, pkce, done);
  });

  it("rechazar los términos cancela el flujo con access_denied", async () => {
    t.prisma.legalAcceptance.rows.length = 0;
    const flow = await start(ten.native);
    await passwordStep(ten.native, flow).expect(200);
    const res = await post(flowPath(flow, "terms/decline"), {
      client_id: ten.native.clientId,
    }).expect(403);
    expect(bodyOf(res).error).toBe("access_denied");
    await post(flowPath(flow, "terms"), { client_id: ten.native.clientId, accept: [] }).expect(404);
  });
});

describe("login nativo: captcha", () => {
  it("con captcha exigido en login: start informa la sitekey y la contraseña pide el token", async () => {
    const s = await seedSite(t, "nat-captcha", {
      // `localhost`: host de la login-ui de los tests (resguardo del login propio).
      allowedHosts: ["app.example.org", "*.example.net", "localhost"],
      config: { enforcedActions: ["login"] },
    });
    const ten = await seedTenant({
      tenantId: s.world.tenant.id,
      publicId: s.world.tenant.publicId,
    });
    const flow = await start(ten.native);
    expect(flow.captcha).toEqual({
      header: "X-Captcha-Token",
      actions: { login: { site_key: s.siteKey } },
    });
    const missing = await passwordStep(ten.native, flow).expect(403);
    expect(bodyOf(missing).error).toBe("captcha_required");
    const token = await obtainToken(t, s.siteKey, { action: "login" });
    const done = bodyOf(
      await passwordStep(ten.native, flow, PASSWORD, { "X-Captcha-Token": token }).expect(200),
    );
    expect(done.next).toBe("done");
    // el token de captcha es de un solo uso
    const flow2 = await start(ten.native);
    await passwordStep(ten.native, flow2, PASSWORD, { "X-Captcha-Token": token }).expect(403);
  });
});

describe("login nativo: id_token de Google y Apple", () => {
  let ten: Tenant;
  let key: Awaited<ReturnType<typeof generateKeyPair>>;
  let other: Awaited<ReturnType<typeof generateKeyPair>>;
  let google: { publicId: string };
  let apple: { publicId: string };
  let plainSource: { publicId: string };
  let hdSource: { publicId: string };

  beforeAll(async () => {
    key = await generateKeyPair("ES256");
    other = await generateKeyPair("ES256");
    ten = await seedTenant();
    const jwk = { ...(await exportJWK(key.publicKey)), kid: "k1", alg: "ES256", use: "sig" };
    const base = (provider: string, issuer: string, extra: Record<string, unknown>) => ({
      provider,
      issuer,
      authorizationEndpoint: `${issuer}/authorize`,
      tokenEndpoint: `${issuer}/token`,
      jwks: { keys: [jwk] },
      clientId: "web-client",
      ...extra,
    });
    const make = async (name: string, config: Record<string, unknown>) => {
      const row = await t.prisma.identitySource.create({
        data: { tenantId: ten.id, kind: "oidc_federation", name, priority: 20, config },
      });
      await t.prisma.identitySourceRule.create({
        data: { tenantId: ten.id, identitySourceId: row.id, priority: 10, ...ALLOW_EXAMPLE },
      });
      return { publicId: String(row.publicId) };
    };
    google = await make("Google", base("google", GOOGLE_ISSUER, { nativeClientIds: [IOS_ID] }));
    apple = await make(
      "Apple",
      base("apple", APPLE_ISSUER, { nativeClientIds: [BUNDLE_ID], teamId: "T", keyId: "K" }),
    );
    hdSource = await make(
      "Workspace",
      base("google", GOOGLE_ISSUER, {
        nativeClientIds: [IOS_ID],
        allowedHostedDomains: ["example.com"],
      }),
    );
    plainSource = await make("Sin nativo", base("google", GOOGLE_ISSUER, {}));
  });

  async function idToken(
    claims: Record<string, unknown>,
    o: { iss?: string; aud?: string; exp?: number; signer?: typeof key; iat?: number } = {},
  ): Promise<string> {
    const now = t.clock.nowSeconds();
    return new SignJWT(claims)
      .setProtectedHeader({ alg: "ES256", kid: "k1", typ: "JWT" })
      .setIssuer(o.iss ?? GOOGLE_ISSUER)
      .setAudience(o.aud ?? IOS_ID)
      .setIssuedAt(o.iat ?? now)
      .setExpirationTime(o.exp ?? now + 300)
      .sign((o.signer ?? key).privateKey);
  }

  const fed = (client: ClientSeed, flow: JsonObject, body: JsonObject) =>
    post(flowPath(flow, "federated"), { client_id: client.clientId, ...body });
  const sha = (s: string): string => createHash("sha256").update(s).digest("hex");

  it("start publica las fuentes con client IDs nativos y el federation_nonce del flujo", async () => {
    const flow = await start(ten.native);
    const list = flow.federation as JsonObject[];
    expect(list.map((f) => f.kind).sort()).toEqual(["apple", "google", "google"]);
    expect(list.find((f) => f.kind === "google")).toMatchObject({
      source: google.publicId,
      native_client_ids: [IOS_ID],
    });
    expect(String(flow.federation_nonce)).toMatch(/^[A-Za-z0-9_-]{30,}$/);
    expect(flow.federation_nonce).not.toBe((await start(ten.native)).federation_nonce);
  });

  it("Google válido (usuario nuevo por JIT) emite el code y se canjea en /token", async () => {
    const pkce = newPkce();
    const flow = await start(ten.native, pkce);
    const token = await idToken({
      sub: "g-1",
      email: "nuevo@example.com",
      email_verified: true,
      name: "Nuevo",
      nonce: String(flow.federation_nonce),
    });
    const done = bodyOf(
      await fed(ten.native, flow, {
        source: google.publicId,
        id_token: token,
        nonce: String(flow.federation_nonce),
      }).expect(200),
    );
    expect(done).toMatchObject({ next: "done", state: "st-native" });
    expect(t.prisma.user.rows.find((u) => u.email === "nuevo@example.com")).toMatchObject({
      externalId: "g-1",
      emailVerified: true,
    });
    await redeemCode(ten.native, pkce, done);
    expect(t.prisma.auditEvent.rows.some((r) => r.action === "jit")).toBe(true);
    // segundo ingreso: el usuario ya está vinculado por `sub`, sin JIT
    const flow2 = await start(ten.native, pkce);
    const again = await idToken(
      { sub: "g-1", email_verified: true, nonce: String(flow2.federation_nonce) },
      { iss: "accounts.google.com" },
    );
    expect(
      bodyOf(await fed(ten.native, flow2, { source: google.publicId, id_token: again }).expect(200))
        .next,
    ).toBe("done");
  });

  it("rechaza aud incorrecta, nonce ajeno, sin nonce, vencido, otra clave, iss ajeno y hd (401)", async () => {
    type Make = (nonce: string) => Promise<string>;
    const body = (nonce: string) => ({
      sub: "g-2",
      email: "g2@example.com",
      email_verified: true,
      nonce,
    });
    const cases: [string, string, Make][] = [
      // el client web NO vale como audiencia del login nativo
      ["aud", google.publicId, (n) => idToken(body(n), { aud: "web-client" })],
      ["nonce", google.publicId, () => idToken(body("otro"))],
      ["sin nonce", google.publicId, () => idToken({ sub: "g-2", email_verified: true })],
      ["vencido", google.publicId, (n) => idToken(body(n), { exp: t.clock.nowSeconds() - 3600 })],
      ["firma", google.publicId, (n) => idToken(body(n), { signer: other })],
      ["iss", google.publicId, (n) => idToken(body(n), { iss: "https://evil.example.org" })],
      ["hd", hdSource.publicId, (n) => idToken(body(n))],
    ];
    for (const [label, source, make] of cases) {
      const flow = await start(ten.native);
      const token = await make(String(flow.federation_nonce));
      const res = await fed(ten.native, flow, { source, id_token: token });
      expect([label, res.status]).toEqual([label, 401]);
      expect(bodyOf(res).error).toBe("invalid_grant");
    }
    expect(t.prisma.user.rows.some((u) => u.externalId === "g-2")).toBe(false);
    expect(auditReasons()).toEqual(
      expect.arrayContaining([
        "FEDERATION_AUD",
        "FEDERATION_NONCE",
        "FEDERATION_EXP",
        "FEDERATION_ISS",
        "FEDERATION_HD",
      ]),
    );
    // con el `hd` correcto la misma fuente acepta
    const flow = await start(ten.native);
    const ok = await idToken({
      sub: "g-hd",
      email: "hd@example.com",
      email_verified: true,
      hd: "example.com",
      nonce: String(flow.federation_nonce),
    });
    expect(
      bodyOf(await fed(ten.native, flow, { source: hdSource.publicId, id_token: ok }).expect(200))
        .next,
    ).toBe("done");
  });

  it("nonce informado por la app distinto al del flujo es 401", async () => {
    const flow = await start(ten.native);
    const token = await idToken({
      sub: "g-3",
      email: "g3@example.com",
      email_verified: true,
      nonce: String(flow.federation_nonce),
    });
    await fed(ten.native, flow, { source: google.publicId, id_token: token, nonce: "otro" }).expect(
      401,
    );
  });

  it("replay: el mismo id_token no se acepta dos veces (almacén anti-replay)", async () => {
    const flow = await start(ten.native);
    // email no verificado y sin usuario previo: el JIT lo deniega, pero el token ya quedó consumido
    const token = await idToken({
      sub: "g-4",
      email: "g4@example.com",
      email_verified: false,
      nonce: String(flow.federation_nonce),
    });
    await fed(ten.native, flow, { source: google.publicId, id_token: token }).expect(401);
    await fed(ten.native, flow, { source: google.publicId, id_token: token }).expect(401);
    expect(auditReasons()).toEqual(
      expect.arrayContaining(["FEDERATION_NO_USER", "FEDERATION_REPLAY"]),
    );
    expect(t.prisma.user.rows.some((u) => u.externalId === "g-4")).toBe(false);
  });

  it("un token ya usado tampoco sirve en otro flujo (nonce distinto)", async () => {
    const flow = await start(ten.native);
    const token = await idToken({
      sub: "g-5",
      email: "g5@example.com",
      email_verified: true,
      nonce: String(flow.federation_nonce),
    });
    await fed(ten.native, flow, { source: google.publicId, id_token: token }).expect(200);
    const flow2 = await start(ten.native);
    await fed(ten.native, flow2, { source: google.publicId, id_token: token }).expect(401);
  });

  it("Apple: el nonce es el SHA-256 hexadecimal; el literal no vale; `user` completa el nombre", async () => {
    const flow = await start(ten.native);
    const nonce = String(flow.federation_nonce);
    const claims = { sub: "a-1", email: "a1@example.com", email_verified: "true" };
    const literal = await idToken({ ...claims, nonce }, { iss: APPLE_ISSUER, aud: BUNDLE_ID });
    await fed(ten.native, flow, { source: apple.publicId, id_token: literal }).expect(401);
    const flow2 = await start(ten.native);
    const good = await idToken(
      { ...claims, nonce: sha(String(flow2.federation_nonce)) },
      { iss: APPLE_ISSUER, aud: BUNDLE_ID },
    );
    const done = bodyOf(
      await fed(ten.native, flow2, {
        source: apple.publicId,
        id_token: good,
        user: { name: { firstName: "Ada", lastName: "Lovelace" } },
      }).expect(200),
    );
    expect(done.next).toBe("done");
    expect(t.prisma.user.rows.find((u) => u.externalId === "a-1")).toMatchObject({
      displayName: "Ada Lovelace",
    });
  });

  it("fuente sin nativeClientIds, inexistente o de otro cliente: no sirve", async () => {
    const flow = await start(ten.native);
    const token = await idToken({ sub: "g-6", nonce: String(flow.federation_nonce) });
    await fed(ten.native, flow, { source: plainSource.publicId, id_token: token }).expect(400);
    await fed(ten.native, flow, { source: "inexistente", id_token: token }).expect(400);
    const stranger = await seedTenant();
    await fed(stranger.native, flow, { source: google.publicId, id_token: token }).expect(404);
  });
});
