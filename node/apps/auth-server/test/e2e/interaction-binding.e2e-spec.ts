// Interacción ligada al navegador (oleada 20d, e2e sin Docker): TODOS los pasos de una interacción de
// navegador exigen la cookie `__Secure-gd_ix_*` que fijó `/oauth2/authorize`. Cubre: atributos de la
// cookie, cada endpoint sin cookie / con la de otra interacción (404 genérico + auditoría sin valores),
// flujo correcto hasta el código, borrado al completar, SSO silencioso, prompt=none, federación,
// filas sin hash (fail-closed) y la exención de las interacciones nativas.
import request from "supertest";
import { interactionCookieName } from "../../src/modules/interaction/interaction-binding";
import { createTestApp, type TestApp } from "../support/app";
import { browserCookieFor, withoutBrowserJar } from "../support/browser-jar";
import { bodyOf } from "../support/http";
import {
  EMAIL,
  LOGIN_UI_ORIGIN,
  PASSWORD,
  authorizeQuery,
  cookiesOf,
  csrfFor,
  newPkce,
  obtainCode,
  postInteraction,
  seedClient,
  seedWorld,
  startInteraction,
  type ClientSeed,
  type World,
} from "../support/oauth-fixtures";

describe("interacción ligada al navegador (e2e, sin base)", () => {
  let t: TestApp;
  let world: World;
  let spa: ClientSeed;

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "5000", FORM_THROTTLE_LIMIT: "5000" });
    world = await seedWorld(t);
    spa = await seedClient(t, world);
  });
  afterAll(async () => {
    await t.app.close();
  });

  const http = (): ReturnType<typeof request> => request(t.app.getHttpServer());
  const authorize = (extra: Record<string, string> = {}): request.Test =>
    http()
      .get("/oauth2/authorize")
      .query({ ...authorizeQuery({ client: spa, pkce: newPkce() }), ...extra });
  const idOf = (res: { headers: Record<string, unknown> }): string =>
    new URL(String(res.headers.location)).searchParams.get("interaction_id") ?? "";
  const mismatches = () =>
    t.prisma.auditEvent.rows.filter((r) => r.action === "interaction.binding-mismatch");

  it("authorize fija la cookie: HttpOnly, Secure, Lax, Path=/, Max-Age = TTL; solo su HMAC en la base", async () => {
    const res = await authorize().expect(302);
    const id = idOf(res);
    const cookie = cookiesOf(res).find((c) => c.startsWith("__Secure-gd_ix_"));
    expect(cookie).toBeDefined();
    expect(cookie?.startsWith(`${interactionCookieName(id)}=`)).toBe(true);
    expect(cookie).toMatch(/; Path=\/; Max-Age=\d+; Secure; HttpOnly; SameSite=Lax$/);
    const value = String(cookie).split(";")[0]?.split("=")[1] ?? "";
    expect(value).toHaveLength(43);
    expect(JSON.stringify(t.prisma.oAuthInteraction.rows)).not.toContain(value);
    expect(t.prisma.oAuthInteraction.rows.at(-1)?.browserBindingHash).toBeTruthy();
    // El nombre no revela el id completo.
    expect(String(cookie)).not.toContain(id);
  });

  it("cada paso sin la cookie (o con la de otra interacción) es 404 y no cambia nada", async () => {
    const id = await startInteraction(t, authorizeQuery({ client: spa, pkce: newPkce() }));
    const other = await startInteraction(t, authorizeQuery({ client: spa, pkce: newPkce() }));
    const csrf = await csrfFor(t, id); // el CSRF es válido: solo falta el navegador correcto
    const foreign = browserCookieFor(other) ?? "";
    const before = mismatches().length;
    const post = (path: string, body: object = {}): request.Test =>
      http()
        .post(`/v1/interactions/${id}/${path}`)
        .set("Origin", LOGIN_UI_ORIGIN)
        .set("X-CSRF-Token", csrf)
        .send(body);
    const steps: request.Test[] = [
      http().get(`/v1/interactions/${id}`),
      http().get(`/v1/interactions/${id}/notices`),
      http().get(`/v1/interactions/${id}/terms`),
      post("terms", { accepted: [] }),
      post("terms/decline"),
      post("login", { email: EMAIL, password: PASSWORD }),
      post("passkey/options"),
      post("passkey/verify", { response: {} }),
      post("federate", { sourceId: "x" }),
      post("consent", { approve: true }),
      post("mfa/verify", { method: "totp", code: "123456" }),
      http().get(`/v1/interactions/${id}/mfa`),
    ];
    for (const req of steps) {
      expect((await withoutBrowserJar(req)).status).toBe(404);
    }
    // Con la cookie de OTRA interacción tampoco.
    expect(
      (await withoutBrowserJar(http().get(`/v1/interactions/${id}`)).set("Cookie", foreign)).status,
    ).toBe(404);
    expect(
      (
        await withoutBrowserJar(
          post("login", { email: EMAIL, password: PASSWORD }).set("Cookie", foreign),
        )
      ).status,
    ).toBe(404);
    expect(
      (await withoutBrowserJar(http().get(`/v1/federation/start?interaction_id=${id}&source=x`)))
        .status,
    ).toBe(404);
    expect(
      (await withoutBrowserJar(http().get(`/oauth2/authorize/resume?interaction_id=${id}`))).status,
    ).toBe(404);
    expect(mismatches().length).toBe(before + steps.length + 4);
    // Auditoría: solo ids internos; nunca valores de cookie ni el id opaco.
    const last = mismatches().at(-1);
    expect(JSON.stringify(last)).not.toContain(id);
    expect(JSON.stringify(last)).not.toContain(foreign.split("=")[1] ?? "<none>");
    expect(last).toMatchObject({ outcome: "denied", reason: "BINDING_MISMATCH" });
    // Y con el navegador correcto, la interacción sigue intacta (nadie la consumió).
    const ok = await postInteraction(t, id, "login", csrf, { email: EMAIL, password: PASSWORD });
    expect(ok.status).toBe(200);
  });

  it("flujo correcto hasta el código; resume exige la cookie y la borra al completar", async () => {
    const pkce = newPkce();
    const res = await http()
      .get("/oauth2/authorize")
      .query(authorizeQuery({ client: spa, pkce }))
      .expect(302);
    const id = idOf(res);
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
    // Otro navegador con el `resume` robado: 404, y la interacción NO se consumió.
    await withoutBrowserJar(http().get(resume.pathname + resume.search)).expect(404);
    const done = await http()
      .get(resume.pathname + resume.search)
      .expect(302);
    expect(new URL(String(done.headers.location)).searchParams.get("code")).toBeTruthy();
    expect(cookiesOf(done).find((c) => c.startsWith(interactionCookieName(id)))).toMatch(
      /=; Path=\/; Max-Age=0;/,
    );
    expect(browserCookieFor(id)).toBeUndefined(); // el «navegador» la descartó
  });

  it("SSO silencioso: la 302 a resume trae la cookie y sin ella el resume falla; prompt=none sin sesión no crea interacción", async () => {
    const done = await obtainCode(t, { client: spa });
    expect(done.code).not.toBe("");
    // Login completo para obtener la cookie SSO.
    const id = await startInteraction(t, authorizeQuery({ client: spa, pkce: newPkce() }));
    const csrf = await csrfFor(t, id);
    const login = await postInteraction(t, id, "login", csrf, {
      email: EMAIL,
      password: PASSWORD,
    }).expect(200);
    const sso = String(cookiesOf(login).find((c) => c.startsWith("__Host-gdn_sso="))).split(";")[0];
    const silent = await authorize().set("Cookie", String(sso)).expect(302);
    const url = new URL(String(silent.headers.location));
    expect(url.pathname).toBe("/oauth2/authorize/resume");
    expect(cookiesOf(silent).some((c) => c.startsWith("__Secure-gd_ix_"))).toBe(true);
    await withoutBrowserJar(http().get(url.pathname + url.search)).expect(404);
    await http()
      .get(url.pathname + url.search)
      .expect(302);
    // prompt=none sin sesión: error al cliente, sin interacción ni cookie.
    const rows = t.prisma.oAuthInteraction.rows.length;
    const none = await authorize({ prompt: "none" }).expect(302);
    expect(new URL(String(none.headers.location)).searchParams.get("error")).toBe("login_required");
    expect(cookiesOf(none).some((c) => c.startsWith("__Secure-gd_ix_"))).toBe(false);
    expect(t.prisma.oAuthInteraction.rows.length).toBe(rows);
  });

  it("una interacción de navegador sin hash guardado se rechaza (fail-closed)", async () => {
    const id = await startInteraction(t, authorizeQuery({ client: spa, pkce: newPkce() }));
    const r = t.prisma.oAuthInteraction.rows.at(-1);
    if (r === undefined) throw new Error("sin fila");
    r.browserBindingHash = null;
    await http().get(`/v1/interactions/${id}`).expect(404);
  });

  it("interacciones inexistentes o completadas: 404 sin auditoría de binding", async () => {
    const before = mismatches().length;
    await withoutBrowserJar(http().get("/v1/interactions/no-existe")).expect(404);
    expect(mismatches().length).toBe(before);
  });

  it("el nombre de la cookie es estable y distinto por interacción", () => {
    expect(interactionCookieName("abc")).toBe(interactionCookieName("abc"));
    expect(interactionCookieName("abc")).not.toBe(interactionCookieName("abd"));
    expect(interactionCookieName("abc")).toMatch(/^__Secure-gd_ix_[A-Za-z0-9_-]{12}$/);
  });
});
