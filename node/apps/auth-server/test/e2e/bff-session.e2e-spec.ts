// Sesión BFF de las UIs propias (e2e, sin base): `/v1/bff/login` + `/v1/bff/callback` con PKCE y
// `state` ligados a una cookie HttpOnly, tokens SOLO en cookies (cero tokens en el cuerpo), y el uso
// de esas cookies contra `/v1/me` con CSRF y Origin de admin-console. También el CSRF con el access
// token vencido (necesario para renovarlo) y los rechazos (state, cliente, host, return_to).
import request from "supertest";
import { createTestApp, type TestApp } from "../support/app";
import { bodyOf } from "../support/http";
import {
  EMAIL,
  PASSWORD,
  csrfFor,
  decodeJwt,
  postInteraction,
  seedWorld,
  type World,
} from "../support/oauth-fixtures";

const CONSOLE = "http://localhost:5175";
const CALLBACK = `${CONSOLE}/v1/bff/callback`;

const setCookies = (res: { headers: Record<string, unknown> }): string[] =>
  res.headers["set-cookie"] as string[];

describe("sesión BFF (e2e, sin base)", () => {
  let t: TestApp;
  let world: World;
  let clientId: string;
  const server = () => t.app.getHttpServer();

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "5000", FORM_THROTTLE_LIMIT: "1000" });
    world = await seedWorld(t);
    clientId = "guardian-console-test";
    await t.prisma.client.create({
      data: {
        tenantId: world.tenant.id,
        clientId,
        name: "Consola",
        type: "public",
        cookieSession: true,
        redirectUris: [CALLBACK],
        allowedOrigins: [CONSOLE],
        grantTypes: ["authorization_code", "refresh_token"],
        scopes: ["console"],
        audiences: [t.config.adminApi.audience, t.config.selfApi.audience],
        tokenEndpointAuthMethod: "none",
      },
    });
  });
  afterAll(async () => {
    await t.app.close();
  });

  const cookiePair = (setCookie: unknown, name: string): string | undefined =>
    (setCookie as string[] | undefined)?.find((c) => c.startsWith(`${name}=`))?.split(";")[0];

  /** login (GET) en el host de la consola: devuelve la URL de authorize y la cookie de PKCE. */
  function begin(query: Record<string, string> = {}, host = "localhost:5175"): request.Test {
    return request(server())
      .get("/v1/bff/login")
      .set("Host", host)
      .query({ client_id: clientId, ...query });
  }

  /** Recorre authorize + login + resume y devuelve el redirect final (callback con code y state). */
  async function authenticate(authorizeUrl: string): Promise<URL> {
    const url = new URL(authorizeUrl);
    const authorize = await request(server())
      .get(url.pathname + url.search)
      .expect(302);
    const id = new URL(String(authorize.headers.location)).searchParams.get("interaction_id") ?? "";
    const csrf = await csrfFor(t, id);
    const login = await postInteraction(t, id, "login", csrf, {
      email: EMAIL,
      password: PASSWORD,
    }).expect(200);
    let next = bodyOf(login);
    if (next.next === "consent") {
      next = bodyOf(await postInteraction(t, id, "consent", csrf, { approve: true }).expect(200));
    }
    const resume = new URL(String(next.resumeUrl));
    const done = await request(server())
      .get(resume.pathname + resume.search)
      .expect(302);
    return new URL(String(done.headers.location));
  }

  it("login: redirige a authorize con PKCE S256 y state, y guarda el verificador solo en una cookie HttpOnly", async () => {
    const res = await begin({ return_to: "/tenants" }).expect(302);
    const to = new URL(String(res.headers.location));
    expect(`${to.origin}${to.pathname}`).toBe("http://localhost:3000/oauth2/authorize");
    expect(to.searchParams.get("code_challenge_method")).toBe("S256");
    expect(to.searchParams.get("redirect_uri")).toBe(CALLBACK);
    expect(to.searchParams.get("scope")).toBe("console");
    expect(to.searchParams.get("code_verifier")).toBeNull();
    const cookie = String(setCookies(res)[0]);
    expect(cookie).toMatch(
      /^__Host-gdn_bff=[A-Za-z0-9_-]+; Path=\/; Max-Age=600; Secure; HttpOnly; SameSite=Lax$/,
    );
    // El verificador no viaja en la URL: solo el challenge.
    const value = cookie.split(";")[0]?.split("=")[1] ?? "";
    const pending = JSON.parse(Buffer.from(value, "base64url").toString("utf8")) as { v: string };
    expect(to.toString()).not.toContain(pending.v);
  });

  it("flujo completo: tokens solo en cookies HttpOnly, el cuerpo y la URL no llevan nada", async () => {
    const start = await begin({ return_to: "/tenants" }).expect(302);
    const pending = cookiePair(start.headers["set-cookie"], "__Host-gdn_bff") ?? "";
    const back = await authenticate(String(start.headers.location));
    expect(`${back.origin}${back.pathname}`).toBe(CALLBACK);

    const cb = await request(server())
      .get(back.pathname + back.search)
      .set("Host", "localhost:5175")
      .set("Cookie", pending)
      .expect(302);
    expect(cb.headers.location).toBe("/tenants");
    expect(cb.text).not.toMatch(/eyJ|gcs1_|grt1_/);
    const cookies = setCookies(cb);
    const at = cookies.find((c) => c.startsWith("__Host-gdn_at="));
    const rt = cookies.find((c) => c.startsWith("__Secure-gdn_rt="));
    expect(at).toMatch(/Path=\/; .*Secure; HttpOnly; SameSite=Strict/);
    expect(rt).toMatch(/Path=\/oauth2\/token; .*Secure; HttpOnly; SameSite=Strict/);
    expect(cookies.some((c) => c.startsWith("__Host-gdn_bff=; Path=/; Max-Age=0"))).toBe(true);
    expect(cb.headers.location).not.toContain("code=");

    // El access token de la cookie sirve en /v1/me (audiencia propia) y en la de administración.
    const access = (at ?? "").split(";")[0]?.split("=")[1] ?? "";
    const claims = decodeJwt(access).payload;
    expect(claims.aud).toEqual([t.config.adminApi.audience, t.config.selfApi.audience]);
    const cookie = `__Host-gdn_at=${access}`;
    const me = bodyOf(await request(server()).get("/v1/me").set("Cookie", cookie).expect(200));
    expect(me.subject).toBe(world.user.publicId);

    // CSRF firmado + Origin de la consola para lo que cambia estado.
    const csrf = String(
      bodyOf(await request(server()).get("/v1/session/csrf").set("Cookie", cookie).expect(200))
        .csrfToken,
    );
    const mutate = (headers: Record<string, string>) =>
      request(server())
        .post("/v1/me/sessions/revoke-others")
        .set("Cookie", cookie)
        .set(headers)
        .send({});
    await mutate({ Origin: CONSOLE }).expect(403); // sin CSRF
    await mutate({ Origin: "https://evil.example.org", "X-CSRF-Token": csrf }).expect(403);
    await mutate({ Origin: CONSOLE, "X-CSRF-Token": csrf }).expect(200);
  });

  it("con el access token vencido el SPA igual puede pedir el CSRF (lo necesita para renovar)", async () => {
    const start = await begin().expect(302);
    const pending = cookiePair(start.headers["set-cookie"], "__Host-gdn_bff") ?? "";
    const back = await authenticate(String(start.headers.location));
    const cb = await request(server())
      .get(back.pathname + back.search)
      .set("Host", "localhost:5175")
      .set("Cookie", pending)
      .expect(302);
    const at = setCookies(cb).find((c) => c.startsWith("__Host-gdn_at="));
    const cookie = (at ?? "").split(";")[0] ?? "";
    t.clock.advanceSeconds(t.config.signing.accessTokenMaxTtlSeconds + 60);
    await request(server()).get("/v1/me").set("Cookie", cookie).expect(401);
    const csrf = bodyOf(
      await request(server()).get("/v1/session/csrf").set("Cookie", cookie).expect(200),
    );
    expect(String(csrf.csrfToken)).toMatch(/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
    // Una cookie con basura no obtiene CSRF.
    await request(server())
      .get("/v1/session/csrf")
      .set("Cookie", "__Host-gdn_at=eyJhbGciOiJFUzI1NiJ9.e30.x")
      .expect(401);
  });

  it("callback: state que no coincide, sin cookie, con error del servidor o con código reusado -> /?login=failed", async () => {
    const start = await begin().expect(302);
    const pending = cookiePair(start.headers["set-cookie"], "__Host-gdn_bff") ?? "";
    const back = await authenticate(String(start.headers.location));
    const code = back.searchParams.get("code") ?? "";
    const failed = (res: request.Response): void => {
      expect(res.status).toBe(302);
      expect(res.headers.location).toBe("/?login=failed");
      expect(JSON.stringify(res.headers["set-cookie"] ?? [])).not.toContain("__Host-gdn_at=ey");
    };
    failed(
      await request(server())
        .get("/v1/bff/callback")
        .set("Cookie", pending)
        .query({ code, state: "otro-state" }),
    );
    failed(
      await request(server())
        .get("/v1/bff/callback")
        .query({ code, state: back.searchParams.get("state") ?? "" }),
    );
    failed(
      await request(server())
        .get("/v1/bff/callback")
        .set("Cookie", pending)
        .query({ error: "access_denied", state: back.searchParams.get("state") ?? "" }),
    );
    // El primer canje válido funciona; repetirlo con el mismo código falla (un solo uso).
    await request(server())
      .get(back.pathname + back.search)
      .set("Cookie", pending)
      .expect(302)
      .expect((r) => {
        expect(r.headers.location).toBe("/");
      });
    failed(
      await request(server())
        .get(back.pathname + back.search)
        .set("Cookie", pending),
    );
  });

  it("login rechaza clientes no BFF, host no registrado y return_to no relativo", async () => {
    await begin({ client_id: "no-existe" }).expect(401);
    await begin({}, "evil.example.org").expect(400);
    for (const bad of ["//evil.example.org", "https://evil.example.org", "/\\evil", "x"]) {
      await begin({ return_to: bad }).expect(400);
    }
    await begin({ acr_values: "a<b" }).expect(400);
    await begin({ max_age: "-1" }).expect(400);
    // Un cliente sin cookieSession o confidencial no puede usar el BFF.
    const cases: [string, Record<string, unknown>][] = [
      ["no-bff", { cookieSession: false }],
      ["conf", { type: "confidential" }],
    ];
    for (const [id, over] of cases) {
      const data: Record<string, unknown> = {
        tenantId: world.tenant.id,
        clientId: id,
        name: id,
        type: "public",
        cookieSession: true,
        redirectUris: [CALLBACK],
        grantTypes: ["authorization_code"],
        scopes: ["console"],
        audiences: [],
        ...over,
      };
      await t.prisma.client.create({ data });
      await begin({ client_id: id }).expect(401);
    }
  });

  it("pasa acr_values y max_age a authorize (step-up desde el SPA)", async () => {
    const res = await begin({ acr_values: "urn:guardian:acr:2", max_age: "0" }).expect(302);
    const to = new URL(String(res.headers.location));
    expect(to.searchParams.get("acr_values")).toBe("urn:guardian:acr:2");
    expect(to.searchParams.get("max_age")).toBe("0");
  });
});
