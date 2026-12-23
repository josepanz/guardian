// Fuentes de identidad externas (e2e, sin servicios reales): LDAP (servidor ldapjs en proceso),
// oidc-federation (IdP falso con jose), remote-verifier (HTTP local efímero con GRS-1 de ida y
// vuelta) y trusted-issuer (token exchange con JIT y restricción de claims). Prisma es FakePrisma.
import { randomBytes, randomUUID } from "node:crypto";
import { b64uEncode } from "@josepanz/guardian-core";
import request from "supertest";
import { LdapIdentitySource } from "../../src/modules/identity/sources/ldap-identity.source";
import { SourceSecretService } from "../../src/modules/identity/source-secret.service";
import { createTestApp, type TestApp } from "../support/app";
import {
  BASE_DN,
  SERVICE_DN,
  SERVICE_PASSWORD,
  startFakeLdap,
  type FakeLdap,
} from "../support/fake-ldap";
import { startFakeIdp, type FakeIdp, type IdpCode } from "../support/fake-idp";
import { startFakeVerifier, type FakeVerifier } from "../support/fake-verifier";
import { bodyOf } from "../support/http";
import {
  EMAIL,
  ISSUER,
  LOGIN_UI_ORIGIN,
  authorizeQuery,
  basic,
  csrfFor,
  decodeJwt,
  ecKeyPair,
  followFederationStart,
  newPkce,
  postInteraction,
  redeem,
  seedClient,
  seedConfidential,
  seedWorld,
  signedJwt,
  startInteraction,
  type ClientSeed,
  type World,
} from "../support/oauth-fixtures";

interface Env {
  t: TestApp;
  world: World;
  spa: ClientSeed;
}

async function bootstrap(hosts: string[], extra: Record<string, string> = {}): Promise<Env> {
  const t = await createTestApp({
    THROTTLE_LIMIT: "5000",
    OUTBOUND_ALLOWED_HOSTS: hosts.join(","),
    ...extra,
  });
  const world = await seedWorld(t);
  const spa = await seedClient(t, world);
  return { t, world, spa };
}

async function seedSource(
  t: TestApp,
  world: World,
  kind: string,
  name: string,
  config: Record<string, unknown>,
  secret?: string,
  rules: readonly { effect: string; field: string; operator: string; pattern: string }[] = [],
) {
  const id = randomUUID();
  const row = await t.prisma.identitySource.create({
    data: {
      id,
      tenantId: world.tenant.id,
      kind,
      name,
      priority: 20,
      config,
      secretCiphertext:
        secret === undefined ? null : t.app.get(SourceSecretService).seal(id, secret),
    },
  });
  for (const rule of rules) {
    await t.prisma.identitySourceRule.create({
      data: { tenantId: world.tenant.id, identitySourceId: id, priority: 10, ...rule },
    });
  }
  return { id, publicId: String(row.publicId) };
}

const allowExampleCom = [
  { effect: "allow", field: "domain", operator: "equals", pattern: "example.com" },
];

async function login(env: Env, email: string, password: string): Promise<request.Response> {
  const id = await startInteraction(env.t, authorizeQuery({ client: env.spa, pkce: newPkce() }));
  const csrf = await csrfFor(env.t, id);
  return postInteraction(env.t, id, "login", csrf, { email, password });
}

describe("ldap (servidor ldapjs en proceso)", () => {
  let ldap: FakeLdap;
  let env: Env;
  let source: { id: string; publicId: string };

  beforeAll(async () => {
    ldap = await startFakeLdap([
      {
        dn: `cn=luz,${BASE_DN}`,
        mail: "luz@example.com",
        cn: "Luz Pérez",
        entryUUID: "uuid-luz",
        password: "clave de luz 2026!",
      },
      {
        dn: `cn=eva1,${BASE_DN}`,
        mail: "dup@example.com",
        cn: "Eva",
        entryUUID: "uuid-e1",
        password: "clave de eva 2026!",
      },
      {
        dn: `cn=eva2,${BASE_DN}`,
        mail: "dup@example.com",
        cn: "Eva",
        entryUUID: "uuid-e2",
        password: "clave de eva 2026!",
      },
      {
        dn: `cn=ext,${BASE_DN}`,
        mail: "ext@example.org",
        cn: "Ext",
        entryUUID: "uuid-ext",
        password: "clave de ext 2026!",
      },
    ]);
    env = await bootstrap([ldap.hostPort], { OUTBOUND_BREAKER_FAILURES: "2" });
    source = await seedSource(
      env.t,
      env.world,
      "ldap",
      "directorio",
      { url: ldap.url, baseDn: BASE_DN, bindDn: SERVICE_DN, subjectAttribute: "uid" },
      SERVICE_PASSWORD,
      allowExampleCom,
    );
  });
  afterAll(async () => {
    await env.t.app.close();
    await ldap.close();
  });

  it("autentica contra el directorio, aprovisiona el usuario por JIT y emite tokens propios", async () => {
    const pkce = newPkce();
    const id = await startInteraction(env.t, authorizeQuery({ client: env.spa, pkce }));
    const csrf = await csrfFor(env.t, id);
    const res = await postInteraction(env.t, id, "login", csrf, {
      email: "luz@example.com",
      password: "clave de luz 2026!",
    }).expect(200);
    const resume = new URL(String(bodyOf(res).resumeUrl));
    const done = await request(env.t.app.getHttpServer())
      .get(resume.pathname + resume.search)
      .expect(302);
    const code = new URL(String(done.headers.location)).searchParams.get("code") ?? "";
    const tokens = bodyOf(await redeem(env.t, env.spa, { code, pkce }).expect(200));
    const user = env.t.prisma.user.rows.find((u) => u.email === "luz@example.com");
    expect(user).toMatchObject({
      externalId: "uuid-luz",
      identitySourceId: source.id,
      displayName: "Luz Pérez",
      status: "active",
    });
    expect(env.t.prisma.tenantMembership.rows.some((m) => m.userId === user?.id)).toBe(true);
    expect(decodeJwt(String(tokens.id_token)).payload.sub).toBe(user?.publicId);
    // el segundo login reusa el usuario vinculado (no duplica)
    expect((await login(env, "luz@example.com", "clave de luz 2026!")).status).toBe(200);
    expect(env.t.prisma.user.rows.filter((u) => u.email === "luz@example.com")).toHaveLength(1);
    // el secreto del bind nunca quedó en claro
    expect(JSON.stringify(env.t.prisma.identitySource.rows)).not.toContain(SERVICE_PASSWORD);
  });

  it("contraseña incorrecta o usuario inexistente: 401 genérico idéntico", async () => {
    const wrong = await login(env, "luz@example.com", "clave equivocada 123");
    const unknown = await login(env, "nadie@example.com", "clave equivocada 123");
    expect(wrong.status).toBe(401);
    expect(unknown.status).toBe(401);
    expect({ ...bodyOf(wrong), traceId: 0 }).toEqual({ ...bodyOf(unknown), traceId: 0 });
  });

  it("JIT: un usuario del directorio fuera del ruleset no se aprovisiona (deny por defecto)", async () => {
    expect((await login(env, "ext@example.org", "clave de ext 2026!")).status).toBe(401);
    expect(env.t.prisma.user.rows.some((u) => u.email === "ext@example.org")).toBe(false);
  });

  it("una búsqueda ambigua (dos entradas) se rechaza", async () => {
    expect((await login(env, "dup@example.com", "clave de eva 2026!")).status).toBe(401);
  });

  it("contraseña vacía NO llega al servidor (un bind vacío sería anónimo)", async () => {
    const before = ldap.binds.length;
    const result = await env.t.app
      .get(LdapIdentitySource)
      .authenticate(
        { tenantId: env.world.tenant.id, email: "luz@example.com", password: "" },
        env.t.prisma.identitySource.rows.find((r) => r.id === source.id) as never,
      );
    expect(result).toEqual({ ok: false });
    expect(ldap.binds.length).toBe(before);
  });

  it("el valor del filtro se escapa: no hay inyección LDAP", async () => {
    const row = env.t.prisma.identitySource.rows.find((r) => r.id === source.id);
    const attack = "*)(mail=*";
    const result = await env.t.app
      .get(LdapIdentitySource)
      .authenticate(
        { tenantId: env.world.tenant.id, email: attack, password: "clave de luz 2026!" },
        row as never,
      );
    expect(result).toEqual({ ok: false });
    expect(ldap.searches.at(-1)).toContain("\\2a\\29\\28mail=\\2a"); // * ) ( escapados
    expect(ldap.searches.at(-1)).not.toContain("(mail=*)");
  });

  it("host fuera de la allowlist: ni se conecta; servidor caído: falla y el circuit breaker se abre", async () => {
    const ldapSource = env.t.app.get(LdapIdentitySource);
    const sourceRow = (config: Record<string, unknown>) =>
      ({ ...env.t.prisma.identitySource.rows.find((r) => r.id === source.id), config }) as never;
    const creds = {
      tenantId: env.world.tenant.id,
      email: "luz@example.com",
      password: "clave de luz 2026!",
    };
    const before = ldap.binds.length;
    expect(
      await ldapSource.authenticate(
        creds,
        sourceRow({ url: "ldap://127.0.0.1:1", baseDn: BASE_DN }),
      ),
    ).toEqual({ ok: false });
    expect(
      await ldapSource.authenticate(
        creds,
        sourceRow({ url: ldap.url.replace("127.0.0.1", "localhost"), baseDn: BASE_DN }),
      ),
    ).toEqual({ ok: false });
    expect(ldap.binds.length).toBe(before);

    // servidor caído (puerto permitido pero sin escucha): dos fallos abren el circuito
    const down = await startFakeLdap([]);
    const downHost = down.hostPort;
    await down.close();
    const t2 = await createTestApp({
      OUTBOUND_ALLOWED_HOSTS: downHost,
      OUTBOUND_BREAKER_FAILURES: "2",
      OUTBOUND_BREAKER_COOLDOWN_SECONDS: "30",
    });
    try {
      const w2 = await seedWorld(t2);
      const s2 = await seedSource(
        t2,
        w2,
        "ldap",
        "caido",
        { url: `ldap://${downHost}`, baseDn: BASE_DN },
        undefined,
        allowExampleCom,
      );
      const row2 = t2.prisma.identitySource.rows.find((r) => r.id === s2.id) as never;
      const src = t2.app.get(LdapIdentitySource);
      const c2 = { tenantId: w2.tenant.id, email: "luz@example.com", password: "x".repeat(12) };
      expect(await src.authenticate(c2, row2)).toEqual({ ok: false });
      expect(await src.authenticate(c2, row2)).toEqual({ ok: false });
      const { OutboundService } = await import("../../src/modules/outbound/outbound.service");
      const ldapScope = { tenant: w2.tenant.id, purpose: "ldap" } as const;
      const probe = new URL(`ldap://${downHost}`);
      const dest = OutboundService.destinationOf(probe);
      await expect(
        t2.app.get(OutboundService).guarded(ldapScope, dest, () => Promise.resolve(1)),
      ).rejects.toMatchObject({ code: "CIRCUIT_OPEN" });
      t2.clock.advanceSeconds(31); // vence el enfriamiento: deja pasar una prueba
      await expect(
        t2.app.get(OutboundService).guarded(ldapScope, dest, () => Promise.resolve(1)),
      ).resolves.toBe(1);
    } finally {
      await t2.app.close();
    }
  });
});

describe("oidc-federation (IdP falso con jose)", () => {
  let idp: FakeIdp;
  let env: Env;
  let source: { id: string; publicId: string };
  const rawDeps: { t?: TestApp } = {};

  beforeAll(async () => {
    idp = await startFakeIdp(() => rawDeps.t?.clock.nowSeconds() ?? Math.floor(Date.now() / 1000));
    env = await bootstrap([idp.hostPort]);
    rawDeps.t = env.t;
    source = await seedSource(
      env.t,
      env.world,
      "oidc_federation",
      "idp-externo",
      {
        issuer: idp.issuer,
        authorizationEndpoint: `${idp.issuer}/authorize`,
        tokenEndpoint: `${idp.issuer}/token`,
        jwksUri: `${idp.issuer}/jwks`,
        clientId: idp.clientId,
      },
      idp.clientSecret,
      allowExampleCom,
    );
  });
  afterAll(async () => {
    await env.t.app.close();
    await idp.close();
  });

  /** Empieza el flujo: interacción + POST federate; devuelve lo que el IdP vería. */
  async function begin(sourceId = source.publicId) {
    const pkce = newPkce();
    const interactionId = await startInteraction(env.t, authorizeQuery({ client: env.spa, pkce }));
    const csrf = await csrfFor(env.t, interactionId);
    const res = await postInteraction(env.t, interactionId, "federate" as never, csrf, {
      sourceId,
    });
    return { pkce, interactionId, res, csrf };
  }

  async function authorizeAtIdp(
    spec: Omit<IdpCode, "nonce" | "challenge" | "redirectUri">,
    tamper?: IdpCode["tamper"],
  ) {
    const started = await begin();
    expect(started.res.status).toBe(200);
    const start = await followFederationStart(env.t, String(bodyOf(started.res).redirectUrl));
    const url = start.idpUrl;
    expect(`${url.origin}${url.pathname}`).toBe(`${idp.issuer}/authorize`);
    const q = url.searchParams;
    cookies.set(q.get("state") ?? "", start.cookie);
    expect(q.get("response_type")).toBe("code");
    expect(q.get("code_challenge_method")).toBe("S256");
    expect(q.get("redirect_uri")).toBe(`${ISSUER}/v1/federation/callback`);
    const code = `code-${randomBytes(6).toString("hex")}`;
    idp.issueCode(code, {
      ...spec,
      nonce: q.get("nonce") ?? "",
      challenge: q.get("code_challenge") ?? "",
      redirectUri: q.get("redirect_uri") ?? "",
      ...(tamper === undefined ? {} : { tamper }),
    });
    return { ...started, code, state: q.get("state") ?? "", cookie: start.cookie };
  }

  /** Cookie de binding del navegador que inició cada `state` (lo que enviaría ese navegador). */
  const cookies = new Map<string, string>();
  const callback = (query: Record<string, string>, cookie?: string | null): request.Test => {
    const req = request(env.t.app.getHttpServer()).get("/v1/federation/callback").query(query);
    const sent = cookie === undefined ? cookies.get(query.state ?? "") : (cookie ?? undefined);
    return sent === undefined ? req : req.set("Cookie", sent);
  };

  const expectFailure = (res: request.Response, interactionId?: string): void => {
    expect(res.status).toBe(302);
    const loc = new URL(String(res.headers.location));
    expect(loc.origin).toBe(LOGIN_UI_ORIGIN);
    if (interactionId !== undefined) {
      expect(loc.pathname).toBe("/login");
      expect(loc.searchParams.get("error")).toBe("federation_failed");
      expect(loc.searchParams.get("interaction_id")).toBe(interactionId);
    } else {
      expect(loc.pathname).toBe("/error");
    }
    // nunca fija la cookie SSO; solo puede borrar la cookie de binding
    const set = [res.headers["set-cookie"] ?? []].flat().map(String);
    expect(set.some((c) => c.startsWith("__Host-gdn_sso="))).toBe(false);
    expect(set.every((c) => /^__Secure-gd_fed_[\w-]+=; .*Max-Age=0/.test(c))).toBe(true);
  };

  it("la pantalla lista las fuentes de federación (solo id público y nombre)", async () => {
    const id = await startInteraction(env.t, authorizeQuery({ client: env.spa, pkce: newPkce() }));
    const view = bodyOf(
      await request(env.t.app.getHttpServer()).get(`/v1/interactions/${id}`).expect(200),
    );
    expect(view.federation).toEqual([{ id: source.publicId, name: "idp-externo" }]);
    expect(JSON.stringify(view)).not.toMatch(/clientId|tokenEndpoint|secret/);
    // Sin `settings.registration.enabled` el tenant no ofrece "Crear una cuenta".
    expect(view.registrationEnabled).toBe(false);
  });

  it("flujo completo: PKCE + state + nonce, JIT, sesión SSO y código para el cliente", async () => {
    const flow = await authorizeAtIdp({
      sub: "idp-sub-1",
      email: "fed@example.com",
      emailVerified: true,
    });
    const cb = await callback({ code: flow.code, state: flow.state }).expect(302);
    const resume = new URL(String(cb.headers.location));
    expect(`${resume.origin}${resume.pathname}`).toBe(`${ISSUER}/oauth2/authorize/resume`);
    expect(String(cb.headers["set-cookie"])).toContain("__Host-gdn_sso=");
    // el IdP recibió el verificador PKCE (nunca el challenge) y el secreto del cliente
    const sent = idp.tokenRequests.at(-1);
    expect(sent?.get("code_verifier")?.length).toBeGreaterThanOrEqual(43);
    expect(sent?.get("client_secret")).toBe(idp.clientSecret);

    const done = await request(env.t.app.getHttpServer())
      .get(resume.pathname + resume.search)
      .expect(302);
    const code = new URL(String(done.headers.location)).searchParams.get("code") ?? "";
    const tokens = bodyOf(await redeem(env.t, env.spa, { code, pkce: flow.pkce }).expect(200));
    const user = env.t.prisma.user.rows.find((u) => u.email === "fed@example.com");
    expect(user).toMatchObject({
      externalId: "idp-sub-1",
      identitySourceId: source.id,
      emailVerified: true,
    });
    expect(decodeJwt(String(tokens.id_token)).payload.sub).toBe(user?.publicId);
    expect(
      env.t.prisma.session.rows.some(
        (s) => s.userId === user?.id && (s.amr as string[]).includes("fed"),
      ),
    ).toBe(true);
    // el secreto del cliente del IdP está cifrado en reposo
    expect(JSON.stringify(env.t.prisma.identitySource.rows)).not.toContain(idp.clientSecret);
    // state y verificador solo existen como HMAC / ciphertext
    const tx = env.t.prisma.federationTransaction.rows.at(-1);
    expect(JSON.stringify(tx)).not.toContain(flow.state);
    expect(String(tx?.secretCiphertext)).toMatch(/^gee1\./);
  });

  it("JIT sin nombre: tras autenticar redirige al aviso no bloqueante y 'continue' sigue el flujo", async () => {
    const flow = await authorizeAtIdp({
      sub: "idp-sin-nombre",
      email: "sinnombre@example.com",
      emailVerified: true,
      name: null,
    });
    const cb = await callback({ code: flow.code, state: flow.state }).expect(302);
    const next = new URL(String(cb.headers.location));
    expect(next.origin).toBe(LOGIN_UI_ORIGIN);
    expect(next.pathname).toBe("/notice");
    const id = next.searchParams.get("interaction_id") ?? "";
    expect(String(cb.headers["set-cookie"])).toContain("__Host-gdn_sso=");
    const notices = bodyOf(
      await request(env.t.app.getHttpServer()).get(`/v1/interactions/${id}/notices`).expect(200),
    );
    expect(notices).toMatchObject({ missingName: true, passwordExpiryWarning: false });
    expect(notices).not.toHaveProperty("passwordExpiresAt"); // sin contraseña local: no aplica
    expect(["consent", "resume"]).toContain((notices.continue as { next: string }).next);
    expect(
      env.t.prisma.user.rows.find((u) => u.email === "sinnombre@example.com")?.displayName,
    ).toBeNull();
  });

  it("segundo login del mismo sujeto reutiliza el usuario; el state es de un solo uso", async () => {
    const flow = await authorizeAtIdp({
      sub: "idp-sub-1",
      email: "fed@example.com",
      emailVerified: true,
    });
    await callback({ code: flow.code, state: flow.state }).expect(302);
    expect(env.t.prisma.user.rows.filter((u) => u.externalId === "idp-sub-1")).toHaveLength(1);
    expectFailure(await callback({ code: flow.code, state: flow.state }));
  });

  describe("binding del state al navegador (login CSRF)", () => {
    const spec = (sub: string) => ({ sub, email: `${sub}@example.com`, emailVerified: true });
    const ssoSet = (res: request.Response): boolean =>
      [res.headers["set-cookie"] ?? []]
        .flat()
        .map(String)
        .some((c) => c.startsWith("__Host-gdn_sso="));

    it("start fija la cookie de binding con HttpOnly, Secure, SameSite=None, Path acotado y Max-Age de la transacción", async () => {
      const started = await begin();
      const url = new URL(String(bodyOf(started.res).redirectUrl));
      expect(`${url.origin}${url.pathname}`).toBe(`${ISSUER}/v1/federation/start`); // origen del issuer
      const start = await followFederationStart(env.t, url.toString());
      expect(start.setCookie).toMatch(/^__Secure-gd_fed_[\w-]{12}=[\w-]{43}; /);
      expect(start.setCookie).toContain("; Path=/v1/federation/callback");
      expect(start.setCookie).toContain("; Max-Age=600");
      expect(start.setCookie).toContain("; Secure");
      expect(start.setCookie).toContain("; HttpOnly");
      expect(start.setCookie).toContain("; SameSite=None");
      expect(start.setCookie).not.toContain("Domain=");
    });

    it("callback sin la cookie (víctima de un enlace del atacante): falla y no fija la sesión SSO", async () => {
      const flow = await authorizeAtIdp(spec("cs-1"));
      const res = await callback({ code: flow.code, state: flow.state }, null);
      expectFailure(res); // genérico: ni siquiera revela la interacción
      expect(ssoSet(res)).toBe(false);
      expect(env.t.prisma.user.rows.some((u) => u.externalId === "cs-1")).toBe(false);
      expect(idp.tokenRequests.every((r) => r.get("code") !== flow.code)).toBe(true); // no se canjeó el code
      // el desajuste queda auditado, con la fuente y la interacción pero sin cookie, hash ni state
      const events = env.t.prisma.auditEvent.rows.filter(
        (e) => e.action === "federation.binding-mismatch",
      );
      expect(events).toHaveLength(1);
      expect(events[0]).toMatchObject({
        code: "FEDERATION_BINDING_MISMATCH",
        outcome: "denied",
        actor: "anonymous",
      });
      const detail = events[0]?.detail as Record<string, unknown>;
      expect(Object.keys(detail).sort()).toEqual(["interaction", "source"]);
      const dump = JSON.stringify(events[0]);
      expect(dump).not.toContain(flow.state);
      expect(dump).not.toContain(flow.cookie.split("=")[1] ?? "x");
      // la transacción NO se consumió ni se borró la cookie: quien conoce el `state` no puede
      // invalidar el login del dueño, que sigue pudiendo completarlo con su cookie
      expect([res.headers["set-cookie"] ?? []].flat()).toHaveLength(0);
      const owner = await callback({ code: flow.code, state: flow.state }, flow.cookie).expect(302);
      expect(ssoSet(owner)).toBe(true);
      expect(env.t.prisma.user.rows.some((u) => u.externalId === "cs-1")).toBe(true);
      // y ya consumida con éxito: un segundo uso falla
      expectFailure(await callback({ code: flow.code, state: flow.state }, flow.cookie));
    });

    it("cookie de otra transacción o con valor ajeno: falla", async () => {
      const a = await authorizeAtIdp(spec("cs-2a"));
      const b = await authorizeAtIdp(spec("cs-2b"));
      expectFailure(await callback({ code: a.code, state: a.state }, b.cookie));
      const forged = `${a.cookie.split("=")[0] ?? ""}=${"A".repeat(43)}`;
      expectFailure(await callback({ code: b.code, state: b.state }, forged));
      expect(env.t.prisma.user.rows.some((u) => String(u.externalId).startsWith("cs-2"))).toBe(
        false,
      );
      // los intentos con cookie ajena o falsa no consumieron las transacciones: sus dueños entran
      expect(ssoSet(await callback({ code: a.code, state: a.state }, a.cookie).expect(302))).toBe(
        true,
      );
      expect(ssoSet(await callback({ code: b.code, state: b.state }, b.cookie).expect(302))).toBe(
        true,
      );
    });

    it("varias transacciones en paralelo (pestañas): cada una con su cookie; con todas juntas también", async () => {
      const a = await authorizeAtIdp(spec("cs-3a"));
      const b = await authorizeAtIdp(spec("cs-3b"));
      const jar = `${a.cookie}; ${b.cookie}`;
      const rb = await callback({ code: b.code, state: b.state }, jar).expect(302);
      expect(ssoSet(rb)).toBe(true);
      expect(env.t.prisma.user.rows.some((u) => u.externalId === "cs-3b")).toBe(true);
      const ra = await callback({ code: a.code, state: a.state }, jar).expect(302);
      expect(ssoSet(ra)).toBe(true);
    });

    it("con la cookie correcta entra y el callback la borra (Max-Age=0)", async () => {
      const flow = await authorizeAtIdp(spec("cs-4"));
      const res = await callback({ code: flow.code, state: flow.state }).expect(302);
      const set = [res.headers["set-cookie"] ?? []].flat().map(String);
      expect(set.some((c) => c.startsWith("__Host-gdn_sso="))).toBe(true);
      const name = flow.cookie.split("=")[0] ?? "";
      expect(set).toContain(
        `${name}=; Path=/v1/federation/callback; Max-Age=0; Secure; HttpOnly; SameSite=None`,
      );
    });
  });

  it.each([
    ["nonce distinto", "nonce"],
    ["audiencia ajena", "aud"],
    ["issuer ajeno", "iss"],
    ["token vencido", "expired"],
    ["firmado con otra clave", "other-key"],
    ["alg none", "none"],
    ["sin id_token", "no-id-token"],
    ["secreto de cliente incorrecto", "bad-secret"],
  ] as const)("rechaza un id_token inválido: %s", async (_name, tamper) => {
    const flow = await authorizeAtIdp(
      { sub: `bad-${tamper}`, email: `${tamper}@example.com`, emailVerified: true },
      tamper,
    );
    expectFailure(await callback({ code: flow.code, state: flow.state }), flow.interactionId);
    expect(env.t.prisma.user.rows.some((u) => u.externalId === `bad-${tamper}`)).toBe(false);
  });

  it("state desconocido, ausente o error del IdP: vuelve a login-ui sin cookie", async () => {
    expectFailure(await callback({ code: "x", state: "estado-que-no-existe-0123456789" }));
    expectFailure(await callback({ code: "x" }));
    const flow = await authorizeAtIdp({
      sub: "idp-denied",
      email: "d@example.com",
      emailVerified: true,
    });
    expectFailure(
      await callback({ error: "access_denied", state: flow.state }),
      flow.interactionId,
    );
  });

  it("JIT: dominio fuera del ruleset, email sin verificar o email ya usado por otra cuenta -> no entra", async () => {
    for (const [sub, email, verified] of [
      ["jit-1", "x@example.org", true],
      ["jit-2", "sinverificar@example.com", false],
      ["jit-3", EMAIL, true], // email de una cuenta interna existente: nunca se vincula por email
    ] as const) {
      const flow = await authorizeAtIdp({ sub, email, emailVerified: verified });
      expectFailure(await callback({ code: flow.code, state: flow.state }), flow.interactionId);
      expect(env.t.prisma.user.rows.some((u) => u.externalId === sub)).toBe(false);
    }
    expect(env.t.prisma.user.rows.filter((u) => u.email === EMAIL)).toHaveLength(1);
  });

  it("el state vence con la transacción", async () => {
    const flow = await authorizeAtIdp({
      sub: "idp-late",
      email: "late@example.com",
      emailVerified: true,
    });
    env.t.clock.advanceSeconds(601);
    expectFailure(await callback({ code: flow.code, state: flow.state }));
  });

  it("fuente inexistente, ajena o deshabilitada: 404 al iniciar", async () => {
    expect((await begin("no-existe")).res.status).toBe(404);
    const row = env.t.prisma.identitySource.rows.find((r) => r.id === source.id);
    if (row !== undefined) row.enabled = false;
    expect((await begin()).res.status).toBe(404);
    if (row !== undefined) row.enabled = true;
  });

  describe("política de MFA del login federado (federatedMfaPolicy)", () => {
    const setPolicy = (policy: "trust_idp_amr" | "require_local_mfa"): void => {
      const row = env.t.prisma.identitySource.rows.find((r) => r.id === source.id);
      if (row !== undefined) row.federatedMfaPolicy = policy;
    };
    const setTenantMfa = (mode: "off" | "optional" | "required"): void => {
      const row = env.t.prisma.tenant.rows.find((r) => r.id === env.world.tenant.id);
      if (row !== undefined) row.settings = { mfa: { mode } };
    };
    afterEach(() => {
      setPolicy("require_local_mfa");
      setTenantMfa("optional");
    });

    const stepOf = async (interactionId: string): Promise<string> =>
      String(
        bodyOf(
          await request(env.t.app.getHttpServer())
            .get(`/v1/interactions/${interactionId}`)
            .expect(200),
        ).step,
      );

    const sessionOf = (email: string) => {
      const user = env.t.prisma.user.rows.find((u) => u.email === email);
      return env.t.prisma.session.rows.findLast((s) => s.userId === user?.id);
    };

    it("el default es require_local_mfa y la fuente lo expone la fila (nunca confía sin pedirlo)", () => {
      const row = env.t.prisma.identitySource.rows.find((r) => r.id === source.id);
      expect(row?.federatedMfaPolicy ?? "require_local_mfa").toBe("require_local_mfa");
    });

    it("require_local_mfa: aunque el IdP diga `mfa`, con MFA requerido se pide el factor local (sin cookie SSO)", async () => {
      setTenantMfa("required");
      const flow = await authorizeAtIdp({
        sub: "mfa-local-1",
        email: "local1@example.com",
        emailVerified: true,
        amr: ["mfa", "hwk"],
      });
      const cb = await callback({ code: flow.code, state: flow.state }).expect(302);
      const loc = new URL(String(cb.headers.location));
      expect(`${loc.origin}${loc.pathname}`).toBe(`${LOGIN_UI_ORIGIN}/login`);
      expect(loc.searchParams.get("interaction_id")).toBe(flow.interactionId);
      expect(String(cb.headers["set-cookie"])).not.toContain("__Host-gdn_sso=");
      expect(await stepOf(flow.interactionId)).toBe("enroll");
      expect(sessionOf("local1@example.com")).toBeUndefined();
    });

    it("require_local_mfa con MFA opcional y sin factores: entra, pero el `amr` del IdP no se copia", async () => {
      const flow = await authorizeAtIdp({
        sub: "mfa-local-2",
        email: "local2@example.com",
        emailVerified: true,
        amr: ["mfa", "hwk"],
      });
      const cb = await callback({ code: flow.code, state: flow.state }).expect(302);
      expect(String(cb.headers.location)).toContain("/oauth2/authorize/resume");
      expect(sessionOf("local2@example.com")?.amr).toEqual(["fed"]);
    });

    it("trust_idp_amr con `amr` fuerte del IdP: no pide factor local y la sesión lleva fed + amr + mfa (acr 2)", async () => {
      setPolicy("trust_idp_amr");
      setTenantMfa("required");
      const flow = await authorizeAtIdp({
        sub: "mfa-trust-1",
        email: "trust1@example.com",
        emailVerified: true,
        amr: ["pwd", "otp", "javascript:alert(1)"],
      });
      const cb = await callback({ code: flow.code, state: flow.state }).expect(302);
      const resume = new URL(String(cb.headers.location));
      expect(`${resume.origin}${resume.pathname}`).toBe(`${ISSUER}/oauth2/authorize/resume`);
      expect(sessionOf("trust1@example.com")?.amr).toEqual(["fed", "otp", "mfa"]);
      const done = await request(env.t.app.getHttpServer())
        .get(resume.pathname + resume.search)
        .expect(302);
      const code = new URL(String(done.headers.location)).searchParams.get("code") ?? "";
      const tokens = bodyOf(await redeem(env.t, env.spa, { code, pkce: flow.pkce }).expect(200));
      expect(decodeJwt(String(tokens.id_token)).payload.acr).toBe("urn:guardian:acr:2");
    });

    it("trust_idp_amr pero el IdP no declara un segundo factor (ausente o solo pwd): rige la política local", async () => {
      setPolicy("trust_idp_amr");
      setTenantMfa("required");
      for (const [sub, amr] of [
        ["mfa-trust-2", undefined],
        ["mfa-trust-3", ["pwd"]],
        ["mfa-trust-4", "mfa"], // no es una lista: se ignora
      ] as const) {
        const flow = await authorizeAtIdp({
          sub,
          email: `${sub}@example.com`,
          emailVerified: true,
          ...(amr === undefined ? {} : { amr: amr as never }),
        });
        const cb = await callback({ code: flow.code, state: flow.state }).expect(302);
        expect(new URL(String(cb.headers.location)).pathname).toBe("/login");
        expect(await stepOf(flow.interactionId)).toBe("enroll");
      }
    });

    it("con un factor local activo: reta el factor y la sesión lleva fed + otp + mfa recién al verificarlo", async () => {
      const { MfaService } = await import("../../src/modules/mfa/mfa.service");
      const { totp } = await import("@josepanz/guardian-core");
      const { base32Decode } = await import("../../src/modules/mfa/base32");
      // El usuario federado ya existe (JIT) y enrola un TOTP.
      const first = await authorizeAtIdp({
        sub: "mfa-chal-1",
        email: "chal1@example.com",
        emailVerified: true,
      });
      await callback({ code: first.code, state: first.state }).expect(302);
      const user = env.t.prisma.user.rows.find((u) => u.email === "chal1@example.com");
      const mfa = env.t.app.get(MfaService);
      const enrollment = await mfa.enrollTotp(user as never);
      const secret = base32Decode(enrollment.secretBase32);
      const clock = () => env.t.clock.nowSeconds();
      expect(
        await mfa.confirmTotp(
          user as never,
          enrollment.factor.publicId,
          totp(secret, clock(), { digits: 6, algorithm: "SHA1" }).code,
        ),
      ).not.toBeNull();

      const flow = await authorizeAtIdp({
        sub: "mfa-chal-1",
        email: "chal1@example.com",
        emailVerified: true,
      });
      const cb = await callback({ code: flow.code, state: flow.state }).expect(302);
      expect(new URL(String(cb.headers.location)).pathname).toBe("/login");
      expect(await stepOf(flow.interactionId)).toBe("mfa");
      const before = env.t.prisma.session.rows.filter((s) => s.userId === user?.id).length;
      env.t.clock.advanceSeconds(31); // otro paso de TOTP (el anterior ya se usó)
      const verify = await request(env.t.app.getHttpServer())
        .post(`/v1/interactions/${flow.interactionId}/mfa/verify`)
        .set("Origin", LOGIN_UI_ORIGIN)
        .set("X-CSRF-Token", flow.csrf)
        .send({
          method: "totp",
          code: totp(secret, clock(), { digits: 6, algorithm: "SHA1" }).code,
        })
        .expect(200);
      expect(bodyOf(verify).next).toBe("resume");
      expect(env.t.prisma.session.rows.filter((s) => s.userId === user?.id)).toHaveLength(
        before + 1,
      );
      expect(sessionOf("chal1@example.com")?.amr).toEqual(["fed", "otp", "mfa"]);
    });
  });
});

describe("remote-verifier (GRS-1 firmado de ida y vuelta)", () => {
  let verifier: FakeVerifier;
  let env: Env;
  const shared = randomBytes(32);

  beforeAll(async () => {
    const rawDeps: { t?: TestApp } = {};
    verifier = await startFakeVerifier(
      shared,
      {
        "rem@example.com": {
          password: "clave remota 2026!!",
          subject: "rem-1",
          claims: { email: "rem@example.com", name: "Rem", email_verified: true },
        },
        "otro@example.org": {
          password: "clave remota 2026!!",
          subject: "rem-2",
          claims: { email: "otro@example.org" },
        },
      },
      () => rawDeps.t?.clock.nowSeconds() ?? Math.floor(Date.now() / 1000),
    );
    env = await bootstrap([verifier.hostPort], {
      OUTBOUND_TIMEOUT_MS: "500",
      OUTBOUND_BREAKER_FAILURES: "3",
      OUTBOUND_BREAKER_COOLDOWN_SECONDS: "30",
    });
    rawDeps.t = env.t;
    await seedSource(
      env.t,
      env.world,
      "remote_verifier",
      "integrador",
      { url: verifier.url },
      b64uEncode(shared),
      allowExampleCom,
    );
  });
  afterAll(async () => {
    await env.t.app.close();
    await verifier.close();
  });

  it("credenciales válidas: pedido firmado, respuesta firmada, JIT y tokens propios", async () => {
    verifier.mode = "ok";
    expect((await login(env, "rem@example.com", "clave remota 2026!!")).status).toBe(200);
    const seen = verifier.seen.at(-1);
    expect(seen?.verified).toBe(true);
    expect(seen?.body).toMatchObject({ tenant: "demo", email: "rem@example.com" });
    expect(env.t.prisma.user.rows.find((u) => u.email === "rem@example.com")).toMatchObject({
      externalId: "rem-1",
      displayName: "Rem",
      emailVerified: true,
    });
  });

  it("rechazo del integrador (401), credencial mala o JIT denegado: 401 genérico", async () => {
    verifier.mode = "ok";
    expect((await login(env, "rem@example.com", "clave equivocada 1234")).status).toBe(401);
    expect((await login(env, "otro@example.org", "clave remota 2026!!")).status).toBe(401); // fuera del ruleset
    verifier.mode = "reject";
    expect((await login(env, "rem@example.com", "clave remota 2026!!")).status).toBe(401);
    verifier.mode = "ok";
  });

  it.each([
    ["cuerpo de la respuesta alterado", "tamper-body"],
    ["nonce que no corresponde al pedido (respuesta reutilizada)", "wrong-nonce"],
    ["respuesta fuera de la ventana de skew", "stale"],
    ["respuesta sin firma", "no-signature"],
    ["respuesta firmada con la clave de ida (otra dirección)", "request-key-as-response"],
  ] as const)("rechaza: %s", async (_name, mode) => {
    verifier.mode = mode;
    expect((await login(env, "rem@example.com", "clave remota 2026!!")).status).toBe(401);
    verifier.mode = "ok";
    expect(env.t.prisma.user.rows.filter((u) => u.externalId === "rem-2")).toHaveLength(0);
  });

  it("timeout y fallos 5xx: fallo cerrado, y el circuit breaker evita seguir llamando", async () => {
    verifier.mode = "slow";
    expect((await login(env, "rem@example.com", "clave remota 2026!!")).status).toBe(401); // timeout 500 ms
    verifier.mode = "error500";
    expect((await login(env, "rem@example.com", "clave remota 2026!!")).status).toBe(401);
    expect((await login(env, "rem@example.com", "clave remota 2026!!")).status).toBe(401); // 3er fallo: abre
    verifier.mode = "ok";
    const calls = verifier.seen.length;
    expect((await login(env, "rem@example.com", "clave remota 2026!!")).status).toBe(401); // circuito abierto: ni llama
    expect(verifier.seen.length).toBe(calls);
    env.t.clock.advanceSeconds(31);
    expect((await login(env, "rem@example.com", "clave remota 2026!!")).status).toBe(200); // la prueba sale bien: cierra
  });
});

describe("trusted-issuer: JIT, claims restringidos y act", () => {
  let env: Env;
  let svc: ClientSeed;
  let key: ReturnType<typeof ecKeyPair>;
  const EXT_ISS = "https://idp-confianza.example.com";
  const EXT_AUD = "https://exchange.example.com";
  const EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
  const JWT_TYPE = "urn:ietf:params:oauth:token-type:jwt";

  beforeAll(async () => {
    env = await bootstrap([]);
    svc = await seedConfidential(env.t, env.world, {
      grantTypes: ["client_credentials", EXCHANGE],
      scopes: ["openid", "reports:read"],
    });
    const source = await seedSource(
      env.t,
      env.world,
      "trusted_issuer",
      "confianza",
      {},
      undefined,
      allowExampleCom,
    );
    key = ecKeyPair();
    await env.t.prisma.trustedIssuer.create({
      data: {
        tenantId: env.world.tenant.id,
        issuer: EXT_ISS,
        jwks: { keys: [{ ...key.jwk, kid: "ti-1", alg: "ES256" }] },
        allowedAlgs: ["ES256"],
        allowedAudiences: [EXT_AUD],
        allowedClientIds: [svc.clientId],
        requiredClaims: { tier: ["gold", "silver"] },
        claimMapping: { email: "mail", emailVerified: "mail_ok" },
        identitySourceId: source.id,
      },
    });
  });
  afterAll(async () => {
    await env.t.app.close();
  });

  const exchange = async (claims: Record<string, unknown>): Promise<request.Response> => {
    const now = env.t.clock.nowSeconds();
    const jwt = await signedJwt(key, "ti-1", {
      iss: EXT_ISS,
      aud: EXT_AUD,
      iat: now,
      exp: now + 120,
      jti: randomUUID(),
      tier: "gold",
      ...claims,
    });
    return request(env.t.app.getHttpServer())
      .post("/oauth2/token")
      .set("Authorization", basic(svc.clientId, svc.secret ?? ""))
      .type("form")
      .send({
        grant_type: EXCHANGE,
        subject_token: jwt,
        subject_token_type: JWT_TYPE,
        audience: "https://api.example.com",
        scope: "reports:read",
      });
  };

  it("aprovisiona por JIT al sujeto desconocido y emite un token propio con act", async () => {
    const res = await exchange({ sub: "ti-user-1", mail: "ti@example.com", mail_ok: true });
    expect(res.status).toBe(200);
    const claims = decodeJwt(String(bodyOf(res).access_token)).payload;
    const user = env.t.prisma.user.rows.find((u) => u.externalId === "ti-user-1");
    expect(user).toMatchObject({ email: "ti@example.com", status: "active" });
    expect(claims).toMatchObject({
      sub: user?.publicId,
      act: { sub: svc.clientId },
      client_id: svc.clientId,
    });
    expect(claims.iss).toBe(ISSUER);
  });

  it("claims exigidos: valor distinto o ausente -> invalid_grant", async () => {
    const bronze = await exchange({
      sub: "ti-user-2",
      mail: "t2@example.com",
      mail_ok: true,
      tier: "bronze",
    });
    expect(bronze.status).toBe(400);
    const noTier = await exchange({
      sub: "ti-user-3",
      mail: "t3@example.com",
      mail_ok: true,
      tier: undefined,
    });
    expect(noTier.status).toBe(400);
    expect(bodyOf(noTier)).toMatchObject({ error: "invalid_grant" });
    expect(env.t.prisma.user.rows.some((u) => u.externalId === "ti-user-2")).toBe(false);
  });

  it("JIT fuera del ruleset o sin email, y aud ajena: invalid_grant sin aprovisionar", async () => {
    const outside = await exchange({ sub: "ti-user-4", mail: "x@example.org", mail_ok: true });
    const noEmail = await exchange({ sub: "ti-user-5" });
    const foreignAud = await exchange({
      sub: "ti-user-6",
      mail: "t6@example.com",
      mail_ok: true,
      aud: "https://otra.example.com",
    });
    expect([outside.status, noEmail.status, foreignAud.status]).toEqual([400, 400, 400]);
    const names = ["ti-user-4", "ti-user-5", "ti-user-6"];
    expect(env.t.prisma.user.rows.filter((u) => names.includes(String(u.externalId)))).toHaveLength(
      0,
    );
  });
});
