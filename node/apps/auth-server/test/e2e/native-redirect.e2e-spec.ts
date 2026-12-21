// Clientes nativos (RFC 8252): esquema propio y loopback con puerto variable en /oauth2/authorize y
// en el canje del código (e2e, sin base). Los clientes web conservan la coincidencia exacta.
import request from "supertest";
import { createTestApp, type TestApp } from "../support/app";
import { bodyOf } from "../support/http";
import {
  EMAIL,
  PASSWORD,
  authorizeQuery,
  csrfFor,
  newPkce,
  obtainCode,
  postInteraction,
  redeem,
  seedClient,
  seedWorld,
  startInteraction,
  type ClientSeed,
  type World,
} from "../support/oauth-fixtures";

const SCHEME = "com.example.app:/oauth2redirect";

describe("clientes nativos: redirect con esquema propio y loopback (e2e, sin base)", () => {
  let t: TestApp;
  let world: World;
  let native: ClientSeed;
  let web: ClientSeed;

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "1000" });
    world = await seedWorld(t);
    native = await seedClient(t, world, {
      applicationType: "native",
      requireConsent: true,
      redirectUris: [SCHEME, "http://127.0.0.1/callback", "http://[::1]/callback"],
      allowedOrigins: [],
    });
    web = await seedClient(t, world, {
      redirectUris: ["https://app.example.com/callback", "http://127.0.0.1/callback"],
    });
  });
  afterAll(async () => {
    await t.app.close();
  });

  const http = (): ReturnType<typeof request> => request(t.app.getHttpServer());
  const authorize = (client: ClientSeed, redirectUri: string): request.Test =>
    http()
      .get("/oauth2/authorize")
      .query(authorizeQuery({ client, pkce: newPkce(), extra: { redirect_uri: redirectUri } }));

  it("esquema propio: pide consentimiento, devuelve el código por el esquema y se canjea", async () => {
    const r = await obtainCode(t, {
      client: native,
      extra: { redirect_uri: SCHEME },
      approveConsent: true,
    });
    expect(r.redirect.protocol).toBe("com.example.app:");
    expect(r.redirect.pathname).toBe("/oauth2redirect");
    expect(r.code).not.toBe("");
    expect(r.state).toBe("st-1");
    expect(r.redirect.searchParams.get("iss")).toBe("http://localhost:3000");
    const res = await redeem(t, native, r, { redirect_uri: SCHEME }).expect(200);
    expect(bodyOf(res).access_token).toEqual(expect.any(String));
  });

  it("el consentimiento explícito es el paso previo a emitir el código", async () => {
    // Cliente nuevo: sin consentimiento previo, es el primer uso.
    const fresh = await seedClient(t, world, {
      applicationType: "native",
      requireConsent: true,
      redirectUris: [SCHEME],
      allowedOrigins: [],
    });
    const id2 = await startInteraction(
      t,
      authorizeQuery({ client: fresh, pkce: newPkce(), extra: { redirect_uri: SCHEME } }),
    );
    const csrf2 = await csrfFor(t, id2);
    const step = bodyOf(
      await postInteraction(t, id2, "login", csrf2, { email: EMAIL, password: PASSWORD }).expect(
        200,
      ),
    );
    expect(step.next).toBe("consent");
  });

  it.each(["http://127.0.0.1:53211/callback", "http://127.0.0.1:8080/callback"])(
    "loopback IPv4 con puerto distinto al registrado (%s): emite y canjea con ese mismo redirect_uri",
    async (uri) => {
      const r = await obtainCode(t, { client: native, extra: { redirect_uri: uri } });
      expect(`${r.redirect.origin}${r.redirect.pathname}`).toBe(uri);
      expect(r.code).not.toBe("");
      await redeem(t, native, r, { redirect_uri: uri }).expect(200);
    },
  );

  it("loopback IPv6 con puerto variable", async () => {
    const uri = "http://[::1]:49152/callback";
    const r = await obtainCode(t, { client: native, extra: { redirect_uri: uri } });
    expect(r.redirect.hostname).toBe("[::1]");
    await redeem(t, native, r, { redirect_uri: uri }).expect(200);
  });

  it("el canje exige el MISMO redirect_uri con el que se pidió el código (puerto incluido)", async () => {
    const r = await obtainCode(t, {
      client: native,
      extra: { redirect_uri: "http://127.0.0.1:53211/callback" },
    });
    const res = await redeem(t, native, r, {
      redirect_uri: "http://127.0.0.1:53212/callback",
    }).expect(400);
    expect(bodyOf(res).error).toBe("invalid_grant");
  });

  it.each([
    "http://localhost:5000/callback",
    "http://127.0.0.1:5000/otra",
    "http://[::1]:5000/otra",
    "http://127.0.0.1:0/callback",
    "http://127.0.0.1:70000/callback",
    "http://user@127.0.0.1:5000/callback",
    "com.example.app:/otra",
    "com.example.app:/oauth2redirect/",
    "COM.EXAMPLE.APP:/oauth2redirect",
    "com.attacker.app:/oauth2redirect",
    "javascript:alert(1)",
  ])("rechaza sin redirigir (400) un redirect no registrado: %s", async (uri) => {
    const res = await authorize(native, uri).expect(400);
    expect(res.headers.location).toBeUndefined();
  });

  it("un cliente web NO ignora el puerto del loopback ni acepta esquemas propios", async () => {
    await authorize(web, "http://127.0.0.1:5000/callback").expect(400);
    await authorize(web, SCHEME).expect(400);
    // La coincidencia exacta sigue valiendo.
    await authorize(web, "http://127.0.0.1/callback").expect(302);
  });

  it("PKCE S256 sigue siendo obligatorio: el error vuelve al esquema propio con state e iss", async () => {
    const q = authorizeQuery({ client: native, pkce: newPkce(), extra: { redirect_uri: SCHEME } });
    delete (q as Record<string, string | undefined>).code_challenge;
    const res = await http().get("/oauth2/authorize").query(q).expect(302);
    const loc = new URL(String(res.headers.location));
    expect(loc.protocol).toBe("com.example.app:");
    expect(loc.searchParams.get("error")).toBe("invalid_request");
    expect(loc.searchParams.get("state")).toBe("st-1");
    expect(loc.searchParams.get("iss")).toBe("http://localhost:3000");
    const plain = await http()
      .get("/oauth2/authorize")
      .query({
        ...authorizeQuery({ client: native, pkce: newPkce(), extra: { redirect_uri: SCHEME } }),
        code_challenge_method: "plain",
      })
      .expect(302);
    expect(new URL(String(plain.headers.location)).searchParams.get("error")).toBe(
      "invalid_request",
    );
  });
});
