// Login con Google y con Apple (oleada 19c, e2e sin Docker): IdPs simulados en proceso sobre la
// federación OIDC genérica. Google: `hd` de Workspace, `email_verified`. Apple: `client_secret` JWT
// ES256 verificable, callback `form_post` por POST (con y sin `user`), `audiences`, `email_verified`
// como texto. Vinculación por email: apagada por defecto y auditada cuando se enciende.
import { generateKeyPairSync, randomBytes, randomUUID } from "node:crypto";
import request from "supertest";
import { SourceSecretService } from "../../src/modules/identity/source-secret.service";
import { createTestApp, type TestApp } from "../support/app";
import { startFakeIdp, type FakeIdp, type IdpCode } from "../support/fake-idp";
import { bodyOf } from "../support/http";
import {
  ISSUER,
  LOGIN_UI_ORIGIN,
  authorizeQuery,
  csrfFor,
  followFederationStart,
  newPkce,
  postInteraction,
  seedClient,
  seedWorld,
  startInteraction,
  type ClientSeed,
  type World,
} from "../support/oauth-fixtures";

const appleKey = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const APPLE_PEM = appleKey.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
const TEAM = "TEAM123456";
const KEY_ID = "KEY1234567";
const ALLOW_EXAMPLE = [
  { effect: "allow", field: "domain", operator: "equals", pattern: "example.com" },
];

interface Seeded {
  readonly id: string;
  readonly publicId: string;
}

describe("login con Google y Apple (IdPs simulados)", () => {
  let google: FakeIdp;
  let apple: FakeIdp;
  let t: TestApp;
  let world: World;
  let spa: ClientSeed;

  beforeAll(async () => {
    const clock = (): number => t.clock.nowSeconds();
    google = await startFakeIdp(clock);
    apple = await startFakeIdp(clock, {
      teamId: TEAM,
      keyId: KEY_ID,
      publicKey: appleKey.publicKey,
    });
    t = await createTestApp({
      THROTTLE_LIMIT: "5000",
      OUTBOUND_ALLOWED_HOSTS: [google.hostPort, apple.hostPort].join(","),
    });
    world = await seedWorld(t);
    spa = await seedClient(t, world);
  });
  afterAll(async () => {
    await t.app.close();
    await google.close();
    await apple.close();
  });

  async function seedSource(
    idp: FakeIdp,
    name: string,
    provider: "google" | "apple",
    extra: Record<string, unknown> = {},
    secret: string = provider === "apple" ? APPLE_PEM : idp.clientSecret,
  ): Promise<Seeded> {
    const id = randomUUID();
    const row = await t.prisma.identitySource.create({
      data: {
        id,
        tenantId: world.tenant.id,
        kind: "oidc_federation",
        name,
        priority: 20,
        config: {
          provider,
          issuer: idp.issuer,
          authorizationEndpoint: `${idp.issuer}/authorize`,
          tokenEndpoint: `${idp.issuer}/token`,
          jwksUri: `${idp.issuer}/jwks`,
          clientId: idp.clientId,
          ...(provider === "apple" ? { teamId: TEAM, keyId: KEY_ID, scope: undefined } : {}),
          ...extra,
        },
        secretCiphertext: t.app.get(SourceSecretService).seal(id, secret),
      },
    });
    for (const rule of ALLOW_EXAMPLE) {
      await t.prisma.identitySourceRule.create({
        data: { tenantId: world.tenant.id, identitySourceId: id, priority: 10, ...rule },
      });
    }
    return { id, publicId: String(row.publicId) };
  }

  /** Inicia el flujo y deja un código listo en el IdP; devuelve lo que vio el navegador. */
  async function flow(
    idp: FakeIdp,
    source: Seeded,
    spec: Omit<IdpCode, "nonce" | "challenge" | "redirectUri">,
  ) {
    const pkce = newPkce();
    const interactionId = await startInteraction(t, authorizeQuery({ client: spa, pkce }));
    const csrf = await csrfFor(t, interactionId);
    const res = await postInteraction(t, interactionId, "federate" as never, csrf, {
      sourceId: source.publicId,
    });
    expect(res.status).toBe(200);
    const start = await followFederationStart(t, String(bodyOf(res).redirectUrl));
    const url = start.idpUrl;
    expect(`${url.origin}${url.pathname}`).toBe(`${idp.issuer}/authorize`);
    cookies.set(url.searchParams.get("state") ?? "", start.cookie);
    const code = `code-${randomBytes(6).toString("hex")}`;
    idp.issueCode(code, {
      ...spec,
      nonce: url.searchParams.get("nonce") ?? "",
      challenge: url.searchParams.get("code_challenge") ?? "",
      redirectUri: url.searchParams.get("redirect_uri") ?? "",
    });
    return {
      interactionId,
      authorizeUrl: url,
      code,
      state: url.searchParams.get("state") ?? "",
      cookie: start.cookie,
      setCookie: start.setCookie,
    };
  }

  /** Cookie de binding del navegador que inició cada `state` (lo que enviaría ese navegador). */
  const cookies = new Map<string, string>();
  const withCookie = (req: request.Test, state: string | undefined, cookie?: string | null) => {
    const sent = cookie === undefined ? cookies.get(state ?? "") : (cookie ?? undefined);
    return sent === undefined ? req : req.set("Cookie", sent);
  };
  const get = (q: Record<string, string>, cookie?: string | null): request.Test =>
    withCookie(
      request(t.app.getHttpServer()).get("/v1/federation/callback").query(q),
      q.state,
      cookie,
    );
  const post = (body: Record<string, string>, cookie?: string | null): request.Test =>
    withCookie(
      request(t.app.getHttpServer()).post("/v1/federation/callback").type("form").send(body),
      body.state,
      cookie,
    );

  const expectLoggedIn = (res: request.Response, status = 302): void => {
    expect(res.status).toBe(status);
    const next = new URL(String(res.headers.location));
    // cierra el login: sigue a `resume`, o al aviso de nombre faltante / consentimiento de login-ui
    expect(
      `${next.origin}${next.pathname}` === `${ISSUER}/oauth2/authorize/resume` ||
        (next.origin === LOGIN_UI_ORIGIN && ["/notice", "/consent"].includes(next.pathname)),
    ).toBe(true);
    expect(String(res.headers["set-cookie"])).toContain("__Host-gdn_sso=");
  };
  const expectRejected = (res: request.Response, status = 302): void => {
    expect(res.status).toBe(status);
    expect(new URL(String(res.headers.location)).origin).toBe(LOGIN_UI_ORIGIN);
    // nunca fija la cookie SSO; solo puede borrar la cookie de binding
    const set = [res.headers["set-cookie"] ?? []].flat().map(String);
    expect(set.some((c) => c.startsWith("__Host-gdn_sso="))).toBe(false);
    expect(set.every((c) => /^__Secure-gd_fed_[\w-]+=; .*Max-Age=0/.test(c))).toBe(true);
  };
  const userBy = (sub: string) => t.prisma.user.rows.find((u) => u.externalId === sub);

  describe("Google", () => {
    let plain: Seeded;
    let workspace: Seeded;
    beforeAll(async () => {
      plain = await seedSource(google, "Google", "google");
      workspace = await seedSource(google, "Google Workspace", "google", {
        allowedHostedDomains: ["Example.com"],
      });
    });

    it("pide openid email profile con PKCE S256 y, con un solo dominio, la pista hd (el control es el claim)", async () => {
      const a = await flow(google, plain, {
        sub: "g-0",
        email: "g0@example.com",
        emailVerified: true,
      });
      expect(a.authorizeUrl.searchParams.get("scope")).toBe("openid email profile");
      expect(a.authorizeUrl.searchParams.get("code_challenge_method")).toBe("S256");
      expect(a.authorizeUrl.searchParams.get("response_mode")).toBeNull();
      expect(a.authorizeUrl.searchParams.get("hd")).toBeNull();
      const b = await flow(google, workspace, {
        sub: "g-0b",
        email: "g0b@example.com",
        emailVerified: true,
      });
      expect(b.authorizeUrl.searchParams.get("hd")).toBe("Example.com");
    });

    it("login estándar: email_verified habilita el JIT y la sesión lleva amr fed", async () => {
      const f = await flow(google, plain, {
        sub: "g-1",
        email: "g1@example.com",
        emailVerified: true,
        extraClaims: { hd: "example.com" },
      });
      expectLoggedIn(await get({ code: f.code, state: f.state }));
      expect(userBy("g-1")).toMatchObject({ email: "g1@example.com", identitySourceId: plain.id });
      // Google usa el secreto de cliente en el canje
      expect(google.tokenRequests.at(-1)?.get("client_secret")).toBe(google.clientSecret);
    });

    it("login CSRF por GET: sin cookie o con la de otra transacción falla y no crea usuario ni sesión", async () => {
      const a = await flow(google, plain, {
        sub: "g-csrf-a",
        email: "ga@example.com",
        emailVerified: true,
      });
      const b = await flow(google, plain, {
        sub: "g-csrf-b",
        email: "gb@example.com",
        emailVerified: true,
      });
      expectRejected(await get({ code: a.code, state: a.state }, null));
      expectRejected(await get({ code: b.code, state: b.state }, a.cookie));
      expect(userBy("g-csrf-a")).toBeUndefined();
      expect(userBy("g-csrf-b")).toBeUndefined();
    });

    it("email sin verificar: no hay JIT", async () => {
      const f = await flow(google, plain, {
        sub: "g-2",
        email: "g2@example.com",
        emailVerified: false,
      });
      expectRejected(await get({ code: f.code, state: f.state }));
      expect(userBy("g-2")).toBeUndefined();
    });

    it("allowedHostedDomains: acepta el hd permitido (sin mayúsculas) y rechaza otro dominio o la ausencia de hd", async () => {
      const ok = await flow(google, workspace, {
        sub: "g-hd-ok",
        email: "hd@example.com",
        emailVerified: true,
        extraClaims: { hd: "EXAMPLE.com" },
      });
      expectLoggedIn(await get({ code: ok.code, state: ok.state }));
      for (const [sub, extraClaims] of [
        ["g-hd-otro", { hd: "evil.example.net" }],
        ["g-hd-ausente", {}], // cuenta personal de gmail.com: sin claim hd
      ] as const) {
        const f = await flow(google, workspace, {
          sub,
          email: `${sub}@example.com`,
          emailVerified: true,
          extraClaims,
        });
        expectRejected(await get({ code: f.code, state: f.state }));
        expect(userBy(sub)).toBeUndefined();
      }
    });

    it("el callback GET no acepta el campo `user` (solo existe en el form_post de Apple)", async () => {
      const f = await flow(google, plain, {
        sub: "g-user",
        email: "guser@example.com",
        emailVerified: true,
        name: null,
      });
      expectLoggedIn(
        await get({ code: f.code, state: f.state, user: '{"name":{"firstName":"Mala"}}' }),
      );
      expect(userBy("g-user")?.displayName ?? null).toBeNull();
    });
  });

  describe("Apple (form_post)", () => {
    let src: Seeded;
    let withAud: Seeded;
    beforeAll(async () => {
      src = await seedSource(apple, "Apple", "apple");
      withAud = await seedSource(apple, "Apple con apps", "apple", {
        audiences: ["com.example.app"],
      });
    });

    it("pide `name email` con response_mode=form_post", async () => {
      const f = await flow(apple, src, {
        sub: "a-0",
        email: "a0@example.com",
        emailVerified: true,
      });
      expect(f.authorizeUrl.searchParams.get("scope")).toBe("name email");
      expect(f.authorizeUrl.searchParams.get("response_mode")).toBe("form_post");
      expect(f.authorizeUrl.searchParams.get("code_challenge_method")).toBe("S256");
      expect(f.authorizeUrl.searchParams.get("hd")).toBeNull();
    });

    it("canjea con un client_secret JWT ES256 (el IdP verifica firma, kid, iss, sub, aud y exp) y entra por POST", async () => {
      const f = await flow(apple, src, {
        sub: "a-1",
        email: "a1@example.com",
        emailVerified: true,
        emailVerifiedAsText: true, // Apple manda "true" como texto
        extraClaims: { is_private_email: "true" },
        name: null,
      });
      const res = await post({ code: f.code, state: f.state, id_token: "ignorado" });
      expectLoggedIn(res, 303);
      const sent = apple.tokenRequests.at(-1);
      expect(sent?.get("client_secret")?.split(".")).toHaveLength(3);
      expect(sent?.get("client_id")).toBe(apple.clientId);
      expect(userBy("a-1")).toMatchObject({ email: "a1@example.com", emailVerified: true });
      // la clave .p8 queda cifrada en reposo y nunca en la config
      const row = t.prisma.identitySource.rows.find((r) => r.id === src.id);
      expect(String(row?.secretCiphertext)).toMatch(/^gee1\./);
      expect(JSON.stringify(t.prisma.identitySource.rows)).not.toContain("BEGIN PRIVATE KEY");
      expect(JSON.stringify(t.prisma.identitySource.rows)).not.toContain(
        APPLE_PEM.split("\n")[1] ?? "no-hay-clave",
      );
    });

    it("primer login con `user`: completa el nombre (no verificado, saneado) cuando el id_token no trae uno", async () => {
      const f = await flow(apple, src, {
        sub: "a-2",
        email: "a2@example.com",
        emailVerified: true,
        name: null,
      });
      const user = JSON.stringify({
        name: { firstName: "Ada\u0000", lastName: "Lovelace" },
        email: "otro-email-que-se-ignora@example.org",
      });
      expectLoggedIn(await post({ code: f.code, state: f.state, user }), 303);
      expect(userBy("a-2")).toMatchObject({ displayName: "Ada Lovelace", email: "a2@example.com" });
    });

    it("`user` nunca define identidad ni pisa el nombre: ni el email, ni un nombre existente", async () => {
      const f = await flow(apple, src, {
        sub: "a-3",
        email: "a3@example.com",
        emailVerified: true,
        name: "Nombre del IdP",
      });
      expectLoggedIn(
        await post({ code: f.code, state: f.state, user: '{"name":{"firstName":"Impostor"}}' }),
        303,
      );
      expect(userBy("a-3")?.displayName).toBe("Nombre del IdP");
      // un usuario vinculado sin nombre lo recibe en un login posterior con `user`
      const row = userBy("a-3");
      if (row !== undefined) row.displayName = null;
      const again = await flow(apple, src, {
        sub: "a-3",
        email: "a3@example.com",
        emailVerified: true,
        name: null,
      });
      expectLoggedIn(
        await post({
          code: again.code,
          state: again.state,
          user: '{"name":{"firstName":"Grace","lastName":"Hopper"}}',
        }),
        303,
      );
      expect(userBy("a-3")?.displayName).toBe("Grace Hopper");
    });

    it("sin `user` (logins siguientes) funciona igual", async () => {
      const f = await flow(apple, src, {
        sub: "a-4",
        email: "a4@example.com",
        emailVerified: true,
      });
      expectLoggedIn(await post({ code: f.code, state: f.state }), 303);
    });

    it("`user` inválido (no JSON, enorme, HTML) se ignora sin romper el login", async () => {
      for (const [i, user] of ["{roto", "x".repeat(6000), "<script>alert(1)</script>"].entries()) {
        const sub = `a-bad-user-${String(i)}`;
        const f = await flow(apple, src, {
          sub,
          email: `${sub}@example.com`,
          emailVerified: true,
          name: null,
        });
        expectLoggedIn(await post({ code: f.code, state: f.state, user }), 303);
        expect(userBy(sub)?.displayName ?? null).toBeNull();
      }
    });

    it("state desconocido, ausente, repetido o error del IdP: vuelve a login-ui con 303 y sin cookie", async () => {
      expectRejected(await post({ code: "x", state: "estado-que-no-existe-0123456789" }), 303);
      expectRejected(await post({ code: "x" }), 303);
      expectRejected(await post({}), 303);
      const f = await flow(apple, src, {
        sub: "a-5",
        email: "a5@example.com",
        emailVerified: true,
      });
      expectLoggedIn(await post({ code: f.code, state: f.state }), 303);
      expectRejected(await post({ code: f.code, state: f.state }), 303); // un solo uso
      const denied = await flow(apple, src, {
        sub: "a-6",
        email: "a6@example.com",
        emailVerified: true,
      });
      const res = await post({ error: "user_cancelled_authorize", state: denied.state });
      expectRejected(res, 303);
      const loc = new URL(String(res.headers.location));
      expect(loc.searchParams.get("error")).toBe("federation_failed");
      expect(loc.searchParams.get("interaction_id")).toBe(denied.interactionId);
      expect(userBy("a-6")).toBeUndefined();
    });

    it("el POST cross-site de Apple lleva la cookie de binding (SameSite=None) y entra; sin ella no", async () => {
      const f = await flow(apple, src, {
        sub: "a-7",
        email: "a7@example.com",
        emailVerified: true,
      });
      expect(f.setCookie).toContain("; SameSite=None");
      expect(f.setCookie).toContain("; Secure");
      expect(f.setCookie).toContain("; HttpOnly");
      expect(f.setCookie).toContain("; Path=/v1/federation/callback");
      expect(f.setCookie).toContain("; Max-Age=600");
      const noCookie = await request(t.app.getHttpServer())
        .post("/v1/federation/callback")
        .set("Origin", "https://appleid.apple.com")
        .type("form")
        .send({ code: f.code, state: f.state });
      expectRejected(noCookie, 303);
      // la transacción se consumió con el intento sin cookie: se necesita un flujo nuevo
      const g = await flow(apple, src, {
        sub: "a-7b",
        email: "a7b@example.com",
        emailVerified: true,
      });
      const res = await request(t.app.getHttpServer())
        .post("/v1/federation/callback")
        .set("Origin", "https://appleid.apple.com")
        .set("Cookie", g.cookie)
        .type("form")
        .send({ code: g.code, state: g.state });
      expectLoggedIn(res, 303);
      expect(userBy("a-7")).toBeUndefined();
    });

    it.each([
      ["audiencia ajena", "aud"],
      ["nonce distinto", "nonce"],
      ["issuer ajeno", "iss"],
      ["token vencido", "expired"],
      ["firmado con otra clave", "other-key"],
      ["alg none", "none"],
    ] as const)("id_token inválido por POST: %s", async (_n, tamper) => {
      const sub = `a-bad-${tamper}`;
      const f = await flow(apple, src, {
        sub,
        email: `${sub}@example.com`,
        emailVerified: true,
        tamper,
      });
      expectRejected(await post({ code: f.code, state: f.state }), 303);
      expect(userBy(sub)).toBeUndefined();
    });

    it("audiences: un bundle id configurado se acepta; sin configurarlo se rechaza", async () => {
      const ok = await flow(apple, withAud, {
        sub: "a-aud-ok",
        email: "audok@example.com",
        emailVerified: true,
        aud: "com.example.app",
      });
      expectLoggedIn(await post({ code: ok.code, state: ok.state }), 303);
      const no = await flow(apple, src, {
        sub: "a-aud-no",
        email: "audno@example.com",
        emailVerified: true,
        aud: "com.example.app",
      });
      expectRejected(await post({ code: no.code, state: no.state }), 303);
      const otro = await flow(apple, withAud, {
        sub: "a-aud-otro",
        email: "audotro@example.com",
        emailVerified: true,
        aud: "com.example.otra",
      });
      expectRejected(await post({ code: otro.code, state: otro.state }), 303);
    });

    it("email_verified 'false' como texto no habilita el JIT", async () => {
      const f = await flow(apple, src, {
        sub: "a-unv",
        email: "unv@example.com",
        emailVerified: false,
        emailVerifiedAsText: true,
      });
      expectRejected(await post({ code: f.code, state: f.state }), 303);
      expect(userBy("a-unv")).toBeUndefined();
    });

    it("con una clave .p8 que el IdP no reconoce (otra Key ID) el canje falla cerrado", async () => {
      const wrong = await seedSource(apple, "Apple clave ajena", "apple", { keyId: "OTRAKEY999" });
      const f = await flow(apple, wrong, {
        sub: "a-wrongkey",
        email: "wk@example.com",
        emailVerified: true,
      });
      expectRejected(await post({ code: f.code, state: f.state }), 303);
      expect(userBy("a-wrongkey")).toBeUndefined();
    });

    it("sin clave .p8 legible (secreto que no es una EC P-256) no se llama al IdP", async () => {
      const broken = await seedSource(apple, "Apple sin clave", "apple", {}, "no-es-una-clave");
      const before = apple.tokenRequests.length;
      const f = await flow(apple, broken, {
        sub: "a-nokey",
        email: "nk@example.com",
        emailVerified: true,
      });
      expectRejected(await post({ code: f.code, state: f.state }), 303);
      expect(apple.tokenRequests.length).toBe(before);
    });
  });

  describe("vinculación de cuentas por email", () => {
    let off: Seeded;
    let on: Seeded;
    const makeLocal = async (email: string, over: Record<string, unknown> = {}) => {
      const internal = t.prisma.identitySource.rows.find(
        (r) => r.kind === "internal" && r.tenantId === world.tenant.id,
      );
      const user = await t.prisma.user.create({
        data: {
          tenantId: world.tenant.id,
          identitySourceId: internal?.id ?? null,
          email,
          emailVerified: true,
          displayName: "Local",
          externalId: null,
          deletedAt: null,
          ...over,
        },
      });
      await t.prisma.tenantMembership.create({
        data: { tenantId: world.tenant.id, userId: user.id },
      });
      return user;
    };
    beforeAll(async () => {
      off = await seedSource(google, "Google sin vínculo", "google");
      on = await seedSource(google, "Google con vínculo", "google", { linkByVerifiedEmail: true });
    });

    it("por defecto NO vincula: una cuenta local con el mismo email verificado queda intacta", async () => {
      const local = await makeLocal("nolink@example.com");
      const f = await flow(google, off, {
        sub: "l-off",
        email: "nolink@example.com",
        emailVerified: true,
      });
      expectRejected(await get({ code: f.code, state: f.state }));
      const row = t.prisma.user.rows.find((u) => u.id === local.id);
      expect(row?.externalId ?? null).toBeNull();
      expect(userBy("l-off")).toBeUndefined();
      expect(
        t.prisma.auditEvent.rows.some(
          (e) => e.action === "jit" && e.reason === "JIT_EMAIL_CONFLICT",
        ),
      ).toBe(true);
    });

    it("linkByVerifiedEmail: vincula una cuenta local activa y verificada y lo deja auditado", async () => {
      const local = await makeLocal("link@example.com");
      const f = await flow(google, on, {
        sub: "l-on",
        email: "Link@Example.com",
        emailVerified: true,
      });
      expectLoggedIn(await get({ code: f.code, state: f.state }));
      const row = t.prisma.user.rows.find((u) => u.id === local.id);
      expect(row).toMatchObject({ externalId: "l-on", identitySourceId: on.id });
      expect(t.prisma.user.rows.filter((u) => u.email === "link@example.com")).toHaveLength(1);
      const event = t.prisma.auditEvent.rows.find((e) => e.action === "jit.link");
      expect(event).toMatchObject({
        outcome: "success",
        reason: "JIT_LINKED_BY_EMAIL",
        resource: `identity-source:${on.publicId}`,
      });
      // el siguiente login ya entra por el vínculo (externalId), sin tocar el email
      const again = await flow(google, on, {
        sub: "l-on",
        email: "otro@example.com",
        emailVerified: true,
      });
      expectLoggedIn(await get({ code: again.code, state: again.state }));
      expect(t.prisma.user.rows.find((u) => u.id === local.id)?.email).toBe("link@example.com");
    });

    it("nunca vincula si el IdP no verificó el email (ni con trustUnverifiedEmail), ni si la cuenta local no está verificada, inactiva o ya federada", async () => {
      const trusting = await seedSource(google, "Google confiado", "google", {
        linkByVerifiedEmail: true,
        trustUnverifiedEmail: true,
      });
      const cases: [string, Seeded, Record<string, unknown>, boolean][] = [
        ["unv@example.com", trusting, {}, false], // IdP sin email_verified
        ["localunv@example.com", on, { emailVerified: false }, true],
        ["suspended@example.com", on, { status: "suspended" }, true],
        ["federated@example.com", on, { externalId: "ya-federado" }, true],
      ];
      for (const [email, source, over, verified] of cases) {
        const local = await makeLocal(email, over);
        const sub = `l-${email}`;
        const f = await flow(google, source, { sub, email, emailVerified: verified });
        expectRejected(await get({ code: f.code, state: f.state }));
        const row = t.prisma.user.rows.find((u) => u.id === local.id);
        expect(row?.externalId ?? null).toBe(over.externalId ?? null);
        expect(userBy(sub)).toBeUndefined();
      }
    });

    it("no vincula cuentas de otra fuente (p. ej. LDAP)", async () => {
      const ldap = await t.prisma.identitySource.create({
        data: { tenantId: world.tenant.id, kind: "ldap", name: "ldap", config: {} },
      });
      const local = await makeLocal("fromldap@example.com", { identitySourceId: ldap.id });
      const f = await flow(google, on, {
        sub: "l-ldap",
        email: "fromldap@example.com",
        emailVerified: true,
      });
      expectRejected(await get({ code: f.code, state: f.state }));
      expect(t.prisma.user.rows.find((u) => u.id === local.id)?.externalId ?? null).toBeNull();
    });
  });

  describe("pantalla de login", () => {
    it("lista Google y Apple con su proveedor (solo id, nombre y proveedor) y las genéricas sin él", async () => {
      const id = await startInteraction(t, authorizeQuery({ client: spa, pkce: newPkce() }));
      const view = bodyOf(
        await request(t.app.getHttpServer()).get(`/v1/interactions/${id}`).expect(200),
      );
      const list = view.federation as { id: string; name: string; provider?: string }[];
      expect(list.find((s) => s.name === "Google")).toMatchObject({ provider: "google" });
      expect(list.find((s) => s.name === "Apple")).toMatchObject({ provider: "apple" });
      expect(JSON.stringify(view)).not.toMatch(
        /clientId|teamId|keyId|tokenEndpoint|secret|PRIVATE/,
      );
    });
  });
});
