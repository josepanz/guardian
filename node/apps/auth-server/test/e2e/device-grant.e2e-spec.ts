// Device authorization grant, RFC 8628 (e2e, sin base): `/oauth2/device_authorization`, verificación del
// `user_code` desde login-ui (que reusa login, MFA y consentimiento), polling con `authorization_pending`,
// `slow_down`, `expired_token` y `access_denied`, un solo canje, `user_code` de un solo ingreso y límite
// de intentos por IP. Habilitable por cliente (`grantTypes`).
import request from "supertest";
import { createTestApp, type TestApp } from "../support/app";
import { bodyOf } from "../support/http";
import {
  EMAIL,
  LOGIN_UI_ORIGIN,
  PASSWORD,
  basic,
  csrfFor,
  decodeJwt,
  postInteraction,
  seedClient,
  seedConfidential,
  seedWorld,
  tokenRequest,
  type ClientSeed,
  type World,
} from "../support/oauth-fixtures";

const DEVICE = "urn:ietf:params:oauth:grant-type:device_code";
const USER_CODE = /^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$/;

describe("device authorization grant (e2e, sin base)", () => {
  let t: TestApp;
  let world: World;
  let tv: ClientSeed;
  const http = (): ReturnType<typeof request> => request(t.app.getHttpServer());

  beforeAll(async () => {
    t = await createTestApp({
      THROTTLE_LIMIT: "5000",
      FORM_THROTTLE_LIMIT: "5000",
      LOGIN_IP_MAX_FAILED_ATTEMPTS: "5",
    });
    world = await seedWorld(t);
    tv = await seedClient(t, world, {
      name: "Televisor",
      grantTypes: [DEVICE, "refresh_token"],
      redirectUris: [],
      scopes: ["openid", "reports:read"],
    });
  });
  afterAll(async () => {
    await t.app.close();
  });

  const start = (c: ClientSeed = tv, extra: Record<string, string> = {}): request.Test =>
    http()
      .post("/oauth2/device_authorization")
      .type("form")
      .send({ client_id: c.clientId, ...extra });
  const poll = (deviceCode: string, c: ClientSeed = tv): request.Test =>
    tokenRequest(t, { grant_type: DEVICE, client_id: c.clientId, device_code: deviceCode });
  const verify = (userCode: string): request.Test =>
    http().post("/v1/device/verify").set("Origin", LOGIN_UI_ORIGIN).send({ userCode });

  async function authorize(
    approve: boolean,
  ): Promise<{ deviceCode: string; userCode: string; redirect: URL | undefined }> {
    const started = bodyOf(await start().expect(200));
    const deviceCode = String(started.device_code);
    const userCode = String(started.user_code);
    const interactionId = String(bodyOf(await verify(userCode).expect(200)).interactionId);
    const csrf = await csrfFor(t, interactionId);
    const login = bodyOf(
      await postInteraction(t, interactionId, "login", csrf, {
        email: EMAIL,
        password: PASSWORD,
      }).expect(200),
    );
    // el consentimiento es SIEMPRE obligatorio en un dispositivo, aunque el cliente no lo pida
    expect(login.next).toBe("consent");
    const consent = bodyOf(
      await postInteraction(t, interactionId, "consent", csrf, { approve }).expect(200),
    );
    if (!approve) {
      expect(consent.next).toBe("redirect");
      return { deviceCode, userCode, redirect: new URL(String(consent.redirectUrl)) };
    }
    const resume = new URL(String(consent.resumeUrl));
    const res = await http()
      .get(resume.pathname + resume.search)
      .expect(302);
    return { deviceCode, userCode, redirect: new URL(String(res.headers.location)) };
  }

  it("el dispositivo recibe un user_code legible, un device_code opaco y las URIs de login-ui", async () => {
    const res = await start(tv, { scope: "openid" }).expect(200);
    expect(res.headers["cache-control"]).toBe("no-store");
    const body = bodyOf(res);
    expect(body.user_code).toMatch(USER_CODE);
    expect(String(body.device_code)).toHaveLength(43);
    expect(body.verification_uri).toBe(`${LOGIN_UI_ORIGIN}/device`);
    expect(body.verification_uri_complete).toBe(
      `${LOGIN_UI_ORIGIN}/device?user_code=${String(body.user_code)}`,
    );
    expect(body).toMatchObject({ expires_in: 900, interval: 5 });
    // en la base solo hay HMAC: ni el device_code ni el user_code
    const dump = JSON.stringify(t.prisma.deviceAuthorization.rows);
    expect(dump).not.toContain(String(body.device_code));
    expect(dump).not.toContain(String(body.user_code).replace("-", ""));
  });

  it("flujo completo: pending, slow_down (el intervalo sube 5 s), aprobación y UN solo canje con tokens", async () => {
    const started = bodyOf(await start(tv, { scope: "openid reports:read" }).expect(200));
    const deviceCode = String(started.device_code);
    expect(bodyOf(await poll(deviceCode).expect(400)).error).toBe("authorization_pending");
    // sin esperar el intervalo: slow_down, y el intervalo sube 5 segundos
    expect(bodyOf(await poll(deviceCode).expect(400)).error).toBe("slow_down");
    expect(t.prisma.deviceAuthorization.rows.at(-1)?.intervalSeconds).toBe(10);
    t.clock.advanceSeconds(11);
    expect(bodyOf(await poll(deviceCode).expect(400)).error).toBe("authorization_pending");

    // la persona ingresa el código (minúsculas y sin guion: se normaliza)
    const typed = String(started.user_code).replace("-", " ").toLowerCase();
    const interactionId = String(bodyOf(await verify(typed).expect(200)).interactionId);
    // el user_code se consume al ingresarlo: nadie más puede usarlo
    await verify(String(started.user_code)).expect(404);
    const csrf = await csrfFor(t, interactionId);
    const view = bodyOf(await http().get(`/v1/interactions/${interactionId}`).expect(200));
    expect(view).toMatchObject({ step: "login", device: true, client: { name: "Televisor" } });
    await postInteraction(t, interactionId, "login", csrf, {
      email: EMAIL,
      password: PASSWORD,
    }).expect(200);
    expect(bodyOf(await http().get(`/v1/interactions/${interactionId}`)).step).toBe("consent");
    t.clock.advanceSeconds(11);
    // todavía sin aprobar: sigue pendiente
    expect(bodyOf(await poll(deviceCode).expect(400)).error).toBe("authorization_pending");
    const consent = bodyOf(
      await postInteraction(t, interactionId, "consent", csrf, { approve: true }).expect(200),
    );
    const done = await http()
      .get(new URL(String(consent.resumeUrl)).pathname + new URL(String(consent.resumeUrl)).search)
      .expect(302);
    const back = new URL(String(done.headers.location));
    expect(`${back.origin}${back.pathname}`).toBe(`${LOGIN_UI_ORIGIN}/device`);
    expect(back.searchParams.get("result")).toBe("approved");

    t.clock.advanceSeconds(11);
    const tokens = bodyOf(await poll(deviceCode).expect(200));
    expect(tokens).toMatchObject({ token_type: "Bearer", scope: "openid reports:read" });
    expect(typeof tokens.access_token).toBe("string");
    expect(typeof tokens.refresh_token).toBe("string");
    expect(decodeJwt(String(tokens.id_token)).payload.sub).toBe(world.user.publicId);
    // un device_code se canjea UNA vez
    expect(bodyOf(await poll(deviceCode).expect(400)).error).toBe("invalid_grant");
    // y los tokens sirven: userinfo con el access token emitido
    await http()
      .get("/userinfo")
      .set("Authorization", `Bearer ${String(tokens.access_token)}`)
      .expect(200);
  });

  it("el usuario rechaza en el consentimiento: access_denied (400) al dispositivo y vuelta a login-ui", async () => {
    const { deviceCode, redirect } = await authorize(false);
    expect(redirect?.searchParams.get("error")).toBe("access_denied");
    t.clock.advanceSeconds(11);
    const denied = await poll(deviceCode).expect(400);
    expect(bodyOf(denied).error).toBe("access_denied");
  });

  it("vencido: expired_token al dispositivo y el user_code ya no se acepta", async () => {
    const started = bodyOf(await start().expect(200));
    t.clock.advanceSeconds(901);
    expect(bodyOf(await poll(String(started.device_code)).expect(400)).error).toBe("expired_token");
    await verify(String(started.user_code)).expect(404);
  });

  it("habilitable por cliente: sin el grant no hay device_authorization ni canje", async () => {
    const plain = await seedClient(t, world);
    expect(bodyOf(await start(plain).expect(400)).error).toBe("unauthorized_client");
    expect(
      bodyOf(
        await tokenRequest(t, {
          grant_type: DEVICE,
          client_id: plain.clientId,
          device_code: "x".repeat(43),
        }).expect(400),
      ).error,
    ).toBe("unauthorized_client");
  });

  it("un cliente confidencial se autentica; el device_code de otro cliente no vale", async () => {
    const svc = await seedConfidential(t, world, {
      grantTypes: [DEVICE],
      scopes: ["reports:read"],
    });
    await http().post("/oauth2/device_authorization").type("form").send({}).expect(401);
    await http()
      .post("/oauth2/device_authorization")
      .type("form")
      .send({ client_id: svc.clientId })
      .expect(401);
    const started = bodyOf(
      await http()
        .post("/oauth2/device_authorization")
        .set("Authorization", basic(svc.clientId, svc.secret ?? ""))
        .type("form")
        .send({})
        .expect(200),
    );
    // el device_code es del confidencial: el cliente público no lo canjea
    expect(bodyOf(await poll(String(started.device_code)).expect(400)).error).toBe("invalid_grant");
  });

  it("scope fuera de lo registrado: invalid_scope", async () => {
    expect(bodyOf(await start(tv, { scope: "admin:all" }).expect(400)).error).toBe("invalid_scope");
  });

  it("verify exige el origen de login-ui y un código con formato válido; los fallos bloquean la IP", async () => {
    // los fallos de los tests anteriores ya sumaron: se espera a que la ventana por IP los olvide
    t.clock.advanceSeconds(2000);
    await http().post("/v1/device/verify").send({ userCode: "BCDF-GHJK" }).expect(403);
    await http()
      .post("/v1/device/verify")
      .set("Origin", "https://evil.example.com")
      .send({ userCode: "BCDF-GHJK" })
      .expect(403);
    const started = bodyOf(await start().expect(200));
    // 5 intentos erróneos (límite configurado) y la IP queda bloqueada, incluso con el código bueno
    for (const bad of ["AAAA-AAAA", "BCDF-GHJK", "12345678", "BCDF", "ZZZZ-ZZZZ"]) {
      await verify(bad).expect(404);
    }
    const blocked = await verify(String(started.user_code)).expect(429);
    expect(Number(blocked.headers["retry-after"])).toBeGreaterThan(0);
    const actions = t.prisma.auditEvent.rows.map((r) => r.action);
    expect(actions).toContain("device.lock");
    expect(actions).toContain("device.start");
    expect(actions).toContain("device.approve");
    expect(actions).toContain("device.deny");
  });
});
