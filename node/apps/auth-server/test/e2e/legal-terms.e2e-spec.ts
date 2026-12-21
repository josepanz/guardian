// Aceptación de términos dentro del login (oleada 19d, e2e sin base): paso `terms` tras autenticar y
// antes del consentimiento, aceptar registra y emite `consent.accepted` en el outbox, rechazar cancela
// con `access_denied`, `prompt=none` nunca acepta implícitamente (`consent_required`), una versión nueva
// obliga a reaceptar, el alta pide las casillas, el login federado pasa por el mismo paso y "Mi cuenta"
// muestra lo aceptado.
import { randomBytes, randomUUID } from "node:crypto";
import request from "supertest";
import { SourceSecretService } from "../../src/modules/identity/source-secret.service";
import { api, tokenFor, type Row } from "../support/admin-fixtures";
import { createTestApp, type TestApp } from "../support/app";
import { startFakeIdp, type FakeIdp } from "../support/fake-idp";
import { bodyOf } from "../support/http";
import {
  APP_REDIRECT,
  EMAIL,
  LOGIN_UI_ORIGIN,
  PASSWORD,
  authorizeQuery,
  cookiesOf,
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

const TERMS_URL = "https://example.com/terminos";
const PRIVACY_URL = "https://example.com/privacidad";

describe("aceptación de términos en el login (e2e, sin base)", () => {
  let t: TestApp;
  let world: World;
  let spa: ClientSeed;
  let idp: FakeIdp;

  beforeAll(async () => {
    idp = await startFakeIdp(() => t.clock.nowSeconds());
    t = await createTestApp({
      THROTTLE_LIMIT: "100000",
      FORM_THROTTLE_LIMIT: "10000",
      OUTBOUND_ALLOWED_HOSTS: idp.hostPort,
    });
    world = await seedWorld(t);
    spa = await seedClient(t, world);
    const tenantRow = t.prisma.tenant.rows[0];
    if (tenantRow === undefined) throw new Error("sin tenant");
    tenantRow.settings = { registration: { enabled: true } };
    await t.prisma.webhookEndpoint.create({
      data: {
        tenantId: world.tenant.id,
        endpointId: "wh_legal",
        name: "Legal",
        url: "https://hooks.example.com/in",
        events: ["consent.accepted"],
      },
    });
  });
  afterAll(async () => {
    await t.app.close();
    await idp.close();
  });

  const publish = (type: string, version: number, over: Record<string, unknown> = {}) =>
    t.prisma.legalDocument.create({
      data: {
        tenantId: world.tenant.id,
        type,
        version,
        content: { es: { url: type === "terms" ? TERMS_URL : PRIVACY_URL } },
        required: true,
        effectiveFrom: t.clock.nowDate(),
        ...over,
      },
    });
  const clearDocs = (): void => {
    t.prisma.legalDocument.rows.length = 0;
    t.prisma.legalAcceptance.rows.length = 0;
    t.prisma.webhookEvent.rows.length = 0;
  };
  const consentEvents = () =>
    t.prisma.webhookEvent.rows.filter((e) => e.type === "consent.accepted");

  async function login(): Promise<{
    id: string;
    csrf: string;
    next: Record<string, unknown>;
    cookie: string;
  }> {
    const id = await startInteraction(t, authorizeQuery({ client: spa, pkce: newPkce() }));
    const csrf = await csrfFor(t, id);
    const res = await postInteraction(t, id, "login", csrf, {
      email: EMAIL,
      password: PASSWORD,
    }).expect(200);
    const sso = cookiesOf(res).find((c) => c.startsWith("__Host-gdn_sso="));
    return { id, csrf, next: bodyOf(res), cookie: String(sso).split(";")[0] ?? "" };
  }
  const terms = (id: string): request.Test =>
    request(t.app.getHttpServer()).get(`/v1/interactions/${id}/terms`);
  const postTerms = (
    id: string,
    csrf: string,
    path: "terms" | "terms/decline",
    body: Record<string, unknown> = {},
  ) =>
    request(t.app.getHttpServer())
      .post(`/v1/interactions/${id}/${path}`)
      .set("Origin", LOGIN_UI_ORIGIN)
      .set("X-CSRF-Token", csrf)
      .send(body);
  const resume = (url: string): request.Test => {
    const u = new URL(url, "http://localhost:3000");
    return request(t.app.getHttpServer()).get(u.pathname + u.search);
  };

  describe("login con contraseña", () => {
    beforeEach(clearDocs);

    it("sin documentos bloqueantes el login sigue igual (sin paso terms)", async () => {
      await publish("privacy", 1, { required: false });
      const { next } = await login();
      expect(["consent", "resume"]).toContain(next.next);
    });

    it("términos + aviso no bloqueante: tras aceptar sale el aviso (una sola vez) y recién después sigue", async () => {
      await publish("terms", 1);
      await t.prisma.user.update({ where: { id: world.user.id }, data: { displayName: null } });
      try {
        const { id, csrf, next } = await login();
        expect(next.next).toBe("terms"); // los avisos se difieren hasta aceptar
        const docs = bodyOf(await terms(id).expect(200)).documents as { id: string }[];
        const accepted = await postTerms(id, csrf, "terms", {
          accepted: docs.map((d) => d.id),
        }).expect(200);
        expect(bodyOf(accepted).next).toBe("notice");
        const notices = bodyOf(
          await request(t.app.getHttpServer()).get(`/v1/interactions/${id}/notices`).expect(200),
        );
        expect(notices).toMatchObject({ missingName: true });
        expect(["consent", "resume"]).toContain((notices.continue as { next: string }).next);
      } finally {
        await t.prisma.user.update({ where: { id: world.user.id }, data: { displayName: "Ana" } });
      }
    });

    it("sin avisos, tras aceptar los términos sigue directo (sin paso notice)", async () => {
      await publish("terms", 1);
      const { id, csrf } = await login();
      const docs = bodyOf(await terms(id).expect(200)).documents as { id: string }[];
      const accepted = await postTerms(id, csrf, "terms", {
        accepted: docs.map((d) => d.id),
      }).expect(200);
      expect(["consent", "resume"]).toContain(bodyOf(accepted).next);
    });

    it("con un documento obligatorio: tras autenticar pide términos; nada se ve antes de autenticar", async () => {
      await publish("terms", 1);
      const id = await startInteraction(t, authorizeQuery({ client: spa, pkce: newPkce() }));
      const csrf = await csrfFor(t, id);
      await terms(id).expect(404);
      await postTerms(id, csrf, "terms", { accepted: [] }).expect(404);
      const bad = await postInteraction(t, id, "login", csrf, {
        email: EMAIL,
        password: "mala mala mala 1",
      });
      expect(bad.status).toBe(401);
      expect(JSON.stringify(bad.body)).not.toMatch(/terms|legal|document/i);

      const ok = await postInteraction(t, id, "login", csrf, {
        email: EMAIL,
        password: PASSWORD,
      }).expect(200);
      expect(bodyOf(ok)).toEqual({ next: "terms" });
      const view = bodyOf(
        await request(t.app.getHttpServer()).get(`/v1/interactions/${id}`).expect(200),
      );
      expect(view.step).toBe("terms");
      const pending = bodyOf(await terms(id).expect(200));
      expect(pending.documents).toEqual([
        expect.objectContaining({
          type: "terms",
          version: 1,
          required: true,
          content: { es: { url: TERMS_URL } },
        }),
      ]);
    });

    it("sin aceptar no hay código aunque se salte la pantalla (fail-closed en resume)", async () => {
      await publish("terms", 1);
      const { id } = await login();
      const res = await resume(`/oauth2/authorize/resume?interaction_id=${id}`);
      expect(res.headers.location ?? "").not.toContain("code=");
      expect(res.status).toBeGreaterThanOrEqual(300);
      expect(t.prisma.authorizationCode.rows).toHaveLength(0);
    });

    it("aceptar: exige cubrir todo lo pendiente (422), registra, emite consent.accepted y continúa", async () => {
      const doc = await publish("terms", 1);
      await publish("privacy", 1);
      const { id, csrf } = await login();
      // faltó una casilla: 422 sin registrar nada
      const partial = await postTerms(id, csrf, "terms", { accepted: [String(doc.publicId)] });
      expect(partial.status).toBe(422);
      expect(partial.body).toMatchObject({ reasons: ["documents"] });
      expect(t.prisma.legalAcceptance.rows).toHaveLength(0);
      expect(consentEvents()).toHaveLength(0);

      const all = t.prisma.legalDocument.rows.map((d) => String(d.publicId));
      const done = bodyOf(await postTerms(id, csrf, "terms", { accepted: all }).expect(200));
      expect(["consent", "resume"]).toContain(done.next);
      expect(t.prisma.legalAcceptance.rows).toHaveLength(2);
      expect(t.prisma.legalAcceptance.rows[0]).toMatchObject({
        userId: world.user.id,
        via: "login",
        docVersion: 1,
      });
      // el outbox lleva datos mínimos: ids públicos, tipo, versión y fecha (sin correo ni nombre)
      const events = consentEvents();
      expect(events).toHaveLength(2);
      expect(events[0]).toMatchObject({ subject: world.user.publicId, version: 1 });
      const payload = events[0]?.payload as Record<string, unknown>;
      expect(Object.keys(payload).sort()).toEqual(
        ["acceptedAt", "documentId", "documentType", "id", "version"].sort(),
      );
      expect(payload).toMatchObject({ id: world.user.publicId, version: 1 });
      expect(["terms", "privacy"]).toContain(payload.documentType);
      expect(new Date(String(payload.acceptedAt)).toISOString()).toBe(payload.acceptedAt);
      // reintentar no duplica (ya no falta nada)
      await postTerms(id, csrf, "terms", { accepted: all }).expect(200);
      expect(t.prisma.legalAcceptance.rows).toHaveLength(2);
      // y el código se emite
      if (done.next === "resume") {
        const res = await resume(String(done.resumeUrl)).expect(302);
        expect(new URL(String(res.headers.location)).searchParams.get("code")).not.toBeNull();
      }
      // un segundo login ya no pide términos
      expect(["consent", "resume"]).toContain((await login()).next.next);
    });

    it("rechazar: cancela la interacción con access_denied al cliente y no registra nada", async () => {
      await publish("terms", 1);
      const { id, csrf } = await login();
      const res = bodyOf(await postTerms(id, csrf, "terms/decline").expect(200));
      expect(res.next).toBe("redirect");
      const url = new URL(String(res.redirectUrl));
      expect(`${url.origin}${url.pathname}`).toBe(APP_REDIRECT);
      expect(url.searchParams.get("error")).toBe("access_denied");
      expect(url.searchParams.get("state")).toBe("st-1");
      expect(t.prisma.legalAcceptance.rows).toHaveLength(0);
      expect(consentEvents()).toHaveLength(0);
      // la interacción quedó cerrada
      await terms(id).expect(404);
    });

    it("una versión nueva obliga a reaceptar; prompt=none nunca acepta implícitamente (consent_required)", async () => {
      const v1 = await publish("terms", 1);
      const first = await login();
      await postTerms(first.id, first.csrf, "terms", { accepted: [String(v1.publicId)] }).expect(
        200,
      );
      const sso = first.cookie;
      const authorize = (extra: Record<string, string> = {}) =>
        request(t.app.getHttpServer())
          .get("/oauth2/authorize")
          .query({ ...authorizeQuery({ client: spa, pkce: newPkce() }), ...extra })
          .set("Cookie", sso);
      // aceptado: prompt=none con SSO emite el código directo
      const ok = await authorize({ prompt: "none" }).expect(302);
      expect(new URL(String(ok.headers.location)).pathname).toBe("/oauth2/authorize/resume");

      // se publica la versión 2: ya no alcanza con la aceptación de la 1
      t.clock.advanceSeconds(60);
      const v2 = await publish("terms", 2);
      const none = await authorize({ prompt: "none" }).expect(302);
      const err = new URL(String(none.headers.location));
      expect(`${err.origin}${err.pathname}`).toBe(APP_REDIRECT);
      expect(err.searchParams.get("error")).toBe("consent_required");
      expect(err.searchParams.get("state")).toBe("st-1");
      expect(t.prisma.legalAcceptance.rows).toHaveLength(1); // nada se aceptó solo

      // sin prompt=none: el SSO lleva directo a los términos y, al aceptar, sigue
      const ui = await authorize().expect(302);
      const target = new URL(String(ui.headers.location));
      expect(target.origin).toBe(LOGIN_UI_ORIGIN);
      expect(target.pathname).toBe("/terms");
      const id = target.searchParams.get("interaction_id") ?? "";
      const csrf = await csrfFor(t, id);
      const pending = bodyOf(await terms(id).expect(200));
      expect(pending.documents).toEqual([expect.objectContaining({ version: 2 })]);
      const done = bodyOf(
        await postTerms(id, csrf, "terms", { accepted: [String(v2.publicId)] }).expect(200),
      );
      expect(["consent", "resume"]).toContain(done.next);
      expect(t.prisma.legalAcceptance.rows.map((r) => r.docVersion)).toEqual([1, 2]);
      const again = await authorize({ prompt: "none" }).expect(302);
      expect(new URL(String(again.headers.location)).pathname).toBe("/oauth2/authorize/resume");
    });

    it("una versión futura, informativa o borrada no bloquea", async () => {
      await publish("terms", 1, {
        effectiveFrom: new Date(t.clock.nowDate().getTime() + 86_400_000),
      });
      await publish("privacy", 1, { required: false });
      await publish("privacy", 2, { deletedAt: t.clock.nowDate() });
      expect(["consent", "resume"]).toContain((await login()).next.next);
    });
  });

  describe("alta autoservicio (register)", () => {
    beforeEach(clearDocs);
    const post = (path: string, body: Record<string, unknown>): request.Test =>
      request(t.app.getHttpServer()).post(path).set("Origin", LOGIN_UI_ORIGIN).send(body);
    const NEW = { email: "nueva@example.com", password: "una frase larga y distinta 2026" };

    it("publica los documentos vigentes del registro y exige las casillas obligatorias", async () => {
      const terms1 = await publish("terms", 1);
      const info = await publish("privacy", 1, { required: false });
      const shown = bodyOf(
        await request(t.app.getHttpServer()).get("/v1/tenants/demo/legal").expect(200),
      );
      expect(shown.documents).toHaveLength(2);

      for (const accepted of [undefined, [], [String(info.publicId)], ["otro-id"]]) {
        const res = await post("/v1/tenants/demo/register", {
          ...NEW,
          ...(accepted === undefined ? {} : { acceptedDocuments: accepted }),
        });
        expect(res.status).toBe(422);
        expect(res.body).toMatchObject({ reasons: ["documents"] });
      }
      expect(t.prisma.user.rows.find((u) => u.email === NEW.email)).toBeUndefined();

      await post("/v1/tenants/demo/register", {
        ...NEW,
        acceptedDocuments: [String(terms1.publicId)],
      }).expect(202);
      const created = t.prisma.user.rows.find((u) => u.email === NEW.email);
      expect(created).toBeDefined();
      expect(t.prisma.legalAcceptance.rows).toEqual([
        expect.objectContaining({
          userId: created?.id,
          via: "register",
          docType: "terms",
          docVersion: 1,
        }),
      ]);
      expect(consentEvents()).toHaveLength(1);
    });

    it("sin documentos obligatorios el alta no cambia, y con registro apagado no se publica nada", async () => {
      await post("/v1/tenants/demo/register", { ...NEW, email: "sin@example.com" }).expect(202);
      const row = t.prisma.tenant.rows[0];
      if (row === undefined) throw new Error("sin tenant");
      row.settings = { registration: { enabled: false } };
      await request(t.app.getHttpServer()).get("/v1/tenants/demo/legal").expect(404);
      row.settings = { registration: { enabled: true } };
    });
  });

  describe("Mi cuenta", () => {
    beforeEach(clearDocs);

    it("muestra qué versiones aceptó y cuándo, y lo que falta", async () => {
      const v1 = await publish("terms", 1);
      const login1 = await login();
      await postTerms(login1.id, login1.csrf, "terms", { accepted: [String(v1.publicId)] }).expect(
        200,
      );
      t.clock.advanceSeconds(3600);
      await publish("terms", 2);
      const user = t.prisma.user.rows.find((u) => u.id === world.user.id) as unknown as Row;
      const tenant = t.prisma.tenant.rows[0] as unknown as Row;
      const me = api(t, await tokenFor(t, user, tenant, { audience: t.config.selfApi.audience }));
      const body = bodyOf(await me.get("/v1/me/legal").expect(200));
      expect(body.accepted).toEqual([
        expect.objectContaining({
          documentId: v1.publicId,
          type: "terms",
          version: 1,
          current: false,
        }),
      ]);
      expect(typeof (body.accepted as { acceptedAt: string }[])[0]?.acceptedAt).toBe("string");
      expect(body.pending).toEqual([expect.objectContaining({ type: "terms", version: 2 })]);
      await api(t, undefined).get("/v1/me/legal").expect(401);
    });
  });

  describe("login federado", () => {
    beforeEach(clearDocs);

    it("después del login con el IdP externo también pasa por los términos", async () => {
      await publish("terms", 1);
      const sourceId = randomUUID();
      const row = await t.prisma.identitySource.create({
        data: {
          id: sourceId,
          tenantId: world.tenant.id,
          kind: "oidc_federation",
          name: "Google",
          priority: 20,
          config: {
            provider: "google",
            issuer: idp.issuer,
            authorizationEndpoint: `${idp.issuer}/authorize`,
            tokenEndpoint: `${idp.issuer}/token`,
            jwksUri: `${idp.issuer}/jwks`,
            clientId: idp.clientId,
          },
          secretCiphertext: t.app.get(SourceSecretService).seal(sourceId, idp.clientSecret),
        },
      });
      await t.prisma.identitySourceRule.create({
        data: {
          tenantId: world.tenant.id,
          identitySourceId: sourceId,
          priority: 10,
          effect: "allow",
          field: "domain",
          operator: "equals",
          pattern: "example.com",
        },
      });
      const id = await startInteraction(t, authorizeQuery({ client: spa, pkce: newPkce() }));
      const csrf = await csrfFor(t, id);
      const fed = await postInteraction(t, id, "federate" as never, csrf, {
        sourceId: String(row.publicId),
      }).expect(200);
      const start = await followFederationStart(t, String(bodyOf(fed).redirectUrl));
      const authorizeUrl = start.idpUrl;
      const code = `code-${randomBytes(6).toString("hex")}`;
      idp.issueCode(code, {
        sub: "g-legal",
        email: "fed@example.com",
        emailVerified: true,
        nonce: authorizeUrl.searchParams.get("nonce") ?? "",
        challenge: authorizeUrl.searchParams.get("code_challenge") ?? "",
        redirectUri: authorizeUrl.searchParams.get("redirect_uri") ?? "",
      });
      const cb = await request(t.app.getHttpServer())
        .get("/v1/federation/callback")
        .query({ code, state: authorizeUrl.searchParams.get("state") ?? "" })
        .set("Cookie", start.cookie)
        .expect(302);
      const next = new URL(String(cb.headers.location));
      expect(next.origin).toBe(LOGIN_UI_ORIGIN);
      expect(next.pathname).toBe("/terms");
      const federated = t.prisma.user.rows.find((u) => u.externalId === "g-legal");
      expect(federated).toBeDefined();
      const iid = next.searchParams.get("interaction_id") ?? "";
      const csrf2 = await csrfFor(t, iid);
      const doc = String(t.prisma.legalDocument.rows[0]?.publicId);
      const done = bodyOf(await postTerms(iid, csrf2, "terms", { accepted: [doc] }).expect(200));
      expect(["consent", "resume"]).toContain(done.next);
      expect(t.prisma.legalAcceptance.rows).toEqual([
        expect.objectContaining({ userId: federated?.id, via: "login" }),
      ]);
    });
  });
});
