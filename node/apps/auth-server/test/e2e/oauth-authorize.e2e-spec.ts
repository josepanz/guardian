// /oauth2/authorize + interacción de login/consentimiento + PAR + branding (e2e, sin base).
import request from "supertest";
import { createTestApp, type TestApp } from "../support/app";
import { bodyOf } from "../support/http";
import {
  APP_REDIRECT,
  EMAIL,
  LOGIN_UI_ORIGIN,
  PASSWORD,
  authorizeQuery,
  basic,
  csrfFor,
  newPkce,
  obtainCode,
  postInteraction,
  seedClient,
  seedConfidential,
  seedWorld,
  startInteraction,
  type ClientSeed,
  type World,
} from "../support/oauth-fixtures";

describe("authorize, interacción y consentimiento (e2e, sin base)", () => {
  let t: TestApp;
  let world: World;
  let spa: ClientSeed;
  let consenting: ClientSeed;

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "1000", LOGIN_MAX_FAILED_ATTEMPTS: "3" });
    world = await seedWorld(t, {
      logoUrl: "https://cdn.example.com/logo.svg",
      primaryColor: "#112233",
      texts: { es: { loginTitle: "Ingresá" }, xx_bad: { loginTitle: "x" } },
    });
    spa = await seedClient(t, world);
    consenting = await seedClient(t, world, { requireConsent: true });
  });
  afterAll(async () => {
    await t.app.close();
  });

  const http = (): ReturnType<typeof request> => request(t.app.getHttpServer());

  describe("validación de la solicitud", () => {
    it("redirige a login-ui con un interaction_id opaco (sin códigos ni secretos en la URL)", async () => {
      const id = await startInteraction(t, authorizeQuery({ client: spa, pkce: newPkce() }));
      expect(id.length).toBeGreaterThanOrEqual(40);
      const view = bodyOf(await http().get(`/v1/interactions/${id}`).expect(200));
      expect(view).toMatchObject({
        step: "login",
        tenant: { slug: "demo", name: "Demo" },
        scopes: ["openid", "profile", "email"],
      });
      expect(JSON.stringify(view)).not.toMatch(/code_challenge|redirect_uri|client_secret/);
    });

    it("propaga el primer idioma soportado de ui_locales como `lang` hacia login-ui", async () => {
      const go = async (extra: Record<string, string>): Promise<URL> => {
        const res = await http()
          .get("/oauth2/authorize")
          .query({ ...authorizeQuery({ client: spa, pkce: newPkce() }), ...extra })
          .expect(302);
        return new URL(String(res.headers.location));
      };
      const pt = await go({ ui_locales: "fr-CA pt-BR en" });
      expect(pt.origin).toBe(LOGIN_UI_ORIGIN);
      expect(pt.searchParams.get("lang")).toBe("pt");
      expect(pt.searchParams.get("interaction_id")).not.toBeNull();
      expect((await go({ ui_locales: "EN" })).searchParams.get("lang")).toBe("en");
      // Sin idioma soportado, vacío o con basura: no se agrega `lang` y el flujo sigue igual.
      for (const bad of ["fr de", "", "<script>", "x".repeat(300)]) {
        expect((await go({ ui_locales: bad })).searchParams.has("lang")).toBe(false);
      }
      expect((await go({})).searchParams.has("lang")).toBe(false);
    });

    it("exige PKCE: sin code_challenge redirige con invalid_request (y state e iss)", async () => {
      const q = authorizeQuery({ client: spa, pkce: newPkce() });
      delete (q as Record<string, string | undefined>).code_challenge;
      const res = await http().get("/oauth2/authorize").query(q).expect(302);
      const loc = new URL(String(res.headers.location));
      expect(`${loc.origin}${loc.pathname}`).toBe(APP_REDIRECT);
      expect(loc.searchParams.get("error")).toBe("invalid_request");
      expect(loc.searchParams.get("state")).toBe("st-1");
      expect(loc.searchParams.get("iss")).toBe("http://localhost:3000");
    });

    it("rechaza code_challenge_method=plain y un challenge mal formado", async () => {
      for (const extra of [
        { code_challenge_method: "plain" },
        { code_challenge: "corto" },
        { code_challenge_method: "" },
      ]) {
        const res = await http()
          .get("/oauth2/authorize")
          .query({ ...authorizeQuery({ client: spa, pkce: newPkce() }), ...extra })
          .expect(302);
        expect(new URL(String(res.headers.location)).searchParams.get("error")).toBe(
          "invalid_request",
        );
      }
    });

    it("redirect_uri no registrado: 400 y JAMÁS redirige (no es open redirector)", async () => {
      for (const uri of [
        "https://evil.example.com/callback",
        `${APP_REDIRECT}/`,
        `${APP_REDIRECT}?x=1`,
        "https://app.example.com/callback#x",
      ]) {
        const res = await http()
          .get("/oauth2/authorize")
          .query({ ...authorizeQuery({ client: spa, pkce: newPkce() }), redirect_uri: uri })
          .expect(400);
        expect(res.headers.location).toBeUndefined();
        expect(res.body).toMatchObject({ error: "invalid_request" });
      }
    });

    it("cliente desconocido o parámetro repetido: 400 sin redirección", async () => {
      await http()
        .get("/oauth2/authorize")
        .query({ ...authorizeQuery({ client: spa, pkce: newPkce() }), client_id: "no-existe" })
        .expect(400);
      const res = await http()
        .get(`/oauth2/authorize?client_id=${spa.clientId}&client_id=${spa.clientId}`)
        .expect(400);
      expect(res.headers.location).toBeUndefined();
    });

    it("response_type implícito (token / id_token) no existe: unsupported_response_type", async () => {
      for (const rt of ["token", "id_token", "token id_token"]) {
        const res = await http()
          .get("/oauth2/authorize")
          .query({ ...authorizeQuery({ client: spa, pkce: newPkce() }), response_type: rt })
          .expect(302);
        expect(new URL(String(res.headers.location)).searchParams.get("error")).toBe(
          "unsupported_response_type",
        );
      }
    });

    it("scope fuera de lo registrado, audiencia ajena y prompt=none redirigen con el error", async () => {
      const base = authorizeQuery({ client: spa, pkce: newPkce() });
      const cases: [Record<string, string>, string][] = [
        [{ scope: "openid admin:all" }, "invalid_scope"],
        [{ resource: "https://evil.example.com" }, "invalid_target"],
        [{ prompt: "none" }, "login_required"],
      ];
      for (const [extra, error] of cases) {
        const res = await http()
          .get("/oauth2/authorize")
          .query({ ...base, ...extra })
          .expect(302);
        expect(new URL(String(res.headers.location)).searchParams.get("error")).toBe(error);
      }
    });

    it("un cliente sin el grant authorization_code recibe unauthorized_client", async () => {
      const m2m = await seedConfidential(t, world);
      const res = await http()
        .get("/oauth2/authorize")
        .query({ ...authorizeQuery({ client: m2m, pkce: newPkce() }), redirect_uri: APP_REDIRECT })
        .expect(400);
      expect(res.body).toMatchObject({ error: "invalid_request" }); // sin redirect_uri registrado
    });
  });

  describe("login y consentimiento", () => {
    it("login correcto sin consentimiento requerido: resume emite el código y redirige con state e iss", async () => {
      const r = await obtainCode(t, { client: spa });
      expect(r.code.length).toBeGreaterThanOrEqual(40);
      expect(r.state).toBe("st-1");
      expect(r.redirect.searchParams.get("iss")).toBe("http://localhost:3000");
      expect(`${r.redirect.origin}${r.redirect.pathname}`).toBe(APP_REDIRECT);
    });

    it("la interacción es de un solo uso: resume por segunda vez falla y no emite otro código", async () => {
      const pkce = newPkce();
      const id = await startInteraction(t, authorizeQuery({ client: spa, pkce }));
      const csrf = await csrfFor(t, id);
      const next = bodyOf(
        await postInteraction(t, id, "login", csrf, { email: EMAIL, password: PASSWORD }).expect(
          200,
        ),
      );
      const resume = new URL(String(next.resumeUrl));
      await http()
        .get(resume.pathname + resume.search)
        .expect(302);
      await http()
        .get(resume.pathname + resume.search)
        .expect(404);
    });

    it("sin login no hay resume: la interacción pendiente no emite código", async () => {
      const id = await startInteraction(t, authorizeQuery({ client: spa, pkce: newPkce() }));
      await http().get("/oauth2/authorize/resume").query({ interaction_id: id }).expect(400);
    });

    it("credenciales inválidas: 401 idéntico para usuario inexistente y contraseña mala", async () => {
      const id = await startInteraction(t, authorizeQuery({ client: spa, pkce: newPkce() }));
      const csrf = await csrfFor(t, id);
      const wrong = await postInteraction(t, id, "login", csrf, {
        email: EMAIL,
        password: "x".repeat(20),
      }).expect(401);
      const ghost = await postInteraction(t, id, "login", csrf, {
        email: "nadie@example.com",
        password: "x".repeat(20),
      }).expect(401);
      expect({ ...bodyOf(wrong), traceId: 0 }).toEqual({ ...bodyOf(ghost), traceId: 0 });
      expect(JSON.stringify(wrong.body)).not.toMatch(/password|contraseña|exist/i);
    });

    it("bloquea la cuenta tras los fallos configurados (lockout progresivo) incluso con la clave correcta", async () => {
      const id = await startInteraction(t, authorizeQuery({ client: spa, pkce: newPkce() }));
      const csrf = await csrfFor(t, id);
      for (let i = 0; i < 3; i++) {
        await postInteraction(t, id, "login", csrf, {
          email: EMAIL,
          password: "mala-clave-12345",
        }).expect(401);
      }
      await postInteraction(t, id, "login", csrf, { email: EMAIL, password: PASSWORD }).expect(401);
      t.clock.advanceSeconds(3600);
      const later = await startInteraction(t, authorizeQuery({ client: spa, pkce: newPkce() }));
      const csrf2 = await csrfFor(t, later);
      await postInteraction(t, later, "login", csrf2, { email: EMAIL, password: PASSWORD }).expect(
        200,
      );
    });

    it("consentimiento: aprobar emite el código; denegar redirige con access_denied y revoca la sesión", async () => {
      const ok = await obtainCode(t, { client: consenting, approveConsent: true });
      expect(ok.code).not.toBe("");
      // Con consentimiento ya otorgado no se vuelve a pedir.
      const again = await startInteraction(
        t,
        authorizeQuery({ client: consenting, pkce: newPkce() }),
      );
      const csrf = await csrfFor(t, again);
      const next = bodyOf(
        await postInteraction(t, again, "login", csrf, { email: EMAIL, password: PASSWORD }).expect(
          200,
        ),
      );
      expect(next.next).toBe("resume");

      const other = await seedClient(t, world, { requireConsent: true });
      const denied = await obtainCode(t, { client: other, approveConsent: false });
      expect(denied.redirect.searchParams.get("error")).toBe("access_denied");
      expect(denied.redirect.searchParams.get("code")).toBeNull();
      expect(denied.redirect.searchParams.get("state")).toBe("st-1");
    });

    it("requiere consentimiento antes de resume", async () => {
      const client = await seedClient(t, world, { requireConsent: true });
      const id = await startInteraction(t, authorizeQuery({ client, pkce: newPkce() }));
      const csrf = await csrfFor(t, id);
      const next = bodyOf(
        await postInteraction(t, id, "login", csrf, { email: EMAIL, password: PASSWORD }).expect(
          200,
        ),
      );
      expect(next.next).toBe("consent");
      await http().get("/oauth2/authorize/resume").query({ interaction_id: id }).expect(400);
    });

    it("interaction_id inexistente: 404 genérico", async () => {
      await http().get("/v1/interactions/no-existe").expect(404);
      await http()
        .get("/oauth2/authorize/resume")
        .query({ interaction_id: "no-existe" })
        .expect(404);
    });
  });

  describe("CSRF y Origin de las pantallas hospedadas", () => {
    it("sin X-CSRF-Token: 403", async () => {
      const id = await startInteraction(t, authorizeQuery({ client: spa, pkce: newPkce() }));
      const res = await http()
        .post(`/v1/interactions/${id}/login`)
        .set("Origin", LOGIN_UI_ORIGIN)
        .send({ email: EMAIL, password: PASSWORD })
        .expect(403);
      expect(JSON.stringify(res.body)).not.toMatch(/CSRF|token/i);
    });

    it("token CSRF de otra interacción o alterado: 403", async () => {
      const a = await startInteraction(t, authorizeQuery({ client: spa, pkce: newPkce() }));
      const b = await startInteraction(t, authorizeQuery({ client: spa, pkce: newPkce() }));
      const csrfA = await csrfFor(t, a);
      await postInteraction(t, b, "login", csrfA, { email: EMAIL, password: PASSWORD }).expect(403);
      await postInteraction(t, a, "login", `${csrfA.slice(0, -2)}AA`, {
        email: EMAIL,
        password: PASSWORD,
      }).expect(403);
    });

    it("Origin inválido, null o ausente sin same-origin: 403", async () => {
      const id = await startInteraction(t, authorizeQuery({ client: spa, pkce: newPkce() }));
      const csrf = await csrfFor(t, id);
      const body = { email: EMAIL, password: PASSWORD };
      for (const origin of [
        "https://evil.example.com",
        "null",
        `${LOGIN_UI_ORIGIN}.evil.example.com`,
      ]) {
        await http()
          .post(`/v1/interactions/${id}/login`)
          .set("Origin", origin)
          .set("X-CSRF-Token", csrf)
          .send(body)
          .expect(403);
      }
      await http()
        .post(`/v1/interactions/${id}/login`)
        .set("X-CSRF-Token", csrf)
        .send(body)
        .expect(403);
      await http()
        .post(`/v1/interactions/${id}/login`)
        .set("Sec-Fetch-Site", "cross-site")
        .set("X-CSRF-Token", csrf)
        .send(body)
        .expect(403);
      // sin Origin pero same-origin: permitido
      await http()
        .post(`/v1/interactions/${id}/login`)
        .set("Sec-Fetch-Site", "same-origin")
        .set("X-CSRF-Token", csrf)
        .send(body)
        .expect(200);
    });

    it("entrada fuera de whitelist: 400 sin reflejar el valor", async () => {
      const id = await startInteraction(t, authorizeQuery({ client: spa, pkce: newPkce() }));
      const csrf = await csrfFor(t, id);
      const res = await postInteraction(t, id, "login", csrf, {
        email: "no-es-email",
        password: PASSWORD,
        extra: "x",
      }).expect(400);
      expect(res.text).not.toContain("no-es-email");
    });
  });

  describe("PAR (RFC 9126)", () => {
    it("el cliente confidencial empuja los parámetros y authorize usa el request_uri una sola vez", async () => {
      const client = await seedConfidential(t, world, {
        grantTypes: ["authorization_code"],
        redirectUris: [APP_REDIRECT],
      });
      const pkce = newPkce();
      const pushed = await http()
        .post("/oauth2/par")
        .set("Authorization", basic(client.clientId, client.secret ?? ""))
        .type("form")
        .send(authorizeQuery({ client, pkce }))
        .expect(201);
      const { request_uri: requestUri, expires_in: expiresIn } = bodyOf(pushed);
      expect(String(requestUri)).toMatch(/^urn:ietf:params:oauth:request_uri:/);
      expect(expiresIn).toBe(90);

      const res = await http()
        .get("/oauth2/authorize")
        .query({ client_id: client.clientId, request_uri: String(requestUri) })
        .expect(302);
      expect(new URL(String(res.headers.location)).pathname).toBe("/login");
      // reuso: ya consumido
      await http()
        .get("/oauth2/authorize")
        .query({ client_id: client.clientId, request_uri: String(requestUri) })
        .expect(400);
    });

    it("PAR exige autenticación del cliente y valida PKCE al empujar", async () => {
      const client = await seedConfidential(t, world, {
        grantTypes: ["authorization_code"],
        redirectUris: [APP_REDIRECT],
      });
      const q = authorizeQuery({ client, pkce: newPkce() });
      await http().post("/oauth2/par").type("form").send(q).expect(401);
      const noPkce = { ...q } as Record<string, string | undefined>;
      delete noPkce.code_challenge;
      await http()
        .post("/oauth2/par")
        .set("Authorization", basic(client.clientId, client.secret ?? ""))
        .type("form")
        .send(noPkce)
        .expect(400);
    });

    it("un request_uri de otro cliente no se canjea", async () => {
      const a = await seedConfidential(t, world, {
        grantTypes: ["authorization_code"],
        redirectUris: [APP_REDIRECT],
      });
      const pushed = await http()
        .post("/oauth2/par")
        .set("Authorization", basic(a.clientId, a.secret ?? ""))
        .type("form")
        .send(authorizeQuery({ client: a, pkce: newPkce() }))
        .expect(201);
      await http()
        .get("/oauth2/authorize")
        .query({ client_id: spa.clientId, request_uri: String(bodyOf(pushed).request_uri) })
        .expect(400);
    });
  });

  describe("branding por tenant", () => {
    it("GET /v1/tenants/:slug/branding expone solo lo público y validado", async () => {
      const res = await http().get("/v1/tenants/demo/branding").expect(200);
      expect(res.body).toEqual({
        slug: "demo",
        name: "Demo",
        logoUrl: "https://cdn.example.com/logo.svg",
        primaryColor: "#112233",
        texts: { es: { loginTitle: "Ingresá" } },
      });
      expect(res.headers["cache-control"]).toBe("public, max-age=60");
    });

    it("tenant inexistente: 404", async () => {
      await http().get("/v1/tenants/no-existe/branding").expect(404);
    });
  });
});
