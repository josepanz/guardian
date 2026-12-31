// Resguardo del login propio: un sitio de captcha con `login`, `register` o `reset` en
// `enforcedActions` debe admitir el host de la
// login-ui de guardian (LOGIN_UI_URL; en los tests `localhost`) y no dibujar el proveedor en la
// página host. La API lo rechaza al guardar (422 con razones) y, para datos ya guardados, el runtime
// ignora el sitio: la política no lo publica y el login no exige captcha (nadie queda afuera).
import request from "supertest";
import { createTestApp, type TestApp } from "../support/app";
import { seedSite } from "../support/captcha-fixtures";
import { bodyOf } from "../support/http";
import {
  PASSWORD,
  authorizeQuery,
  csrfFor,
  newPkce,
  postInteraction,
  seedClient,
  seedWorld,
  startInteraction,
} from "../support/oauth-fixtures";

const OPEN = { THROTTLE_LIMIT: "100000", FORM_THROTTLE_LIMIT: "10000" };
const FOREIGN_HOSTS = ["shop.example.org"];

describe("captcha: resguardo del login propio", () => {
  let t: TestApp;
  beforeAll(async () => {
    t = await createTestApp({ ...OPEN });
  });
  afterAll(async () => {
    await t.app.close();
  });

  it("POST rechaza enforcedActions sin el host de la login-ui o con providerRender host (422 con razones)", async () => {
    const s = await seedSite(t, "guard-post", {
      allowedHosts: ["app.example.org", "localhost"],
    });
    const res = await s.admin
      .post(s.basePath, {
        name: "ajeno",
        allowedHosts: FOREIGN_HOSTS,
        config: {
          enforcedActions: ["login", "register", "reset", "email"],
          widget: { providerRender: "host" },
        },
      })
      .expect(422);
    expect(bodyOf(res)).toMatchObject({
      code: "CAPTCHA_CONFIG_INVALID",
      reasons: ["enforcedActions.loginUiHostNotAllowed", "enforcedActions.providerRenderHost"],
    });
    // Sin acciones propias el mismo sitio es válido (sirve a otro producto vía siteverify).
    await s.admin
      .post(s.basePath, {
        name: "ajeno",
        allowedHosts: FOREIGN_HOSTS,
        config: { enforcedActions: ["contact"], widget: { providerRender: "host" } },
      })
      .expect(201);
    // Con el host de la login-ui y providerRender frame también.
    await s.admin
      .post(s.basePath, {
        name: "login",
        allowedHosts: ["localhost"],
        config: { enforcedActions: ["login"] },
      })
      .expect(201);
  });

  it("PATCH valida el resultado (config u hostnames) y deja renombrar o suspender un sitio mal guardado", async () => {
    const s = await seedSite(t, "guard-patch", {
      allowedHosts: ["app.example.org", "localhost"],
      config: { enforcedActions: ["login"] },
    });
    const path = `${s.basePath}/${s.siteId}`;
    const hosts = await s.admin.patch(path, { allowedHosts: FOREIGN_HOSTS }).expect(422);
    expect(bodyOf(hosts)).toMatchObject({
      code: "CAPTCHA_CONFIG_INVALID",
      reasons: ["enforcedActions.loginUiHostNotAllowed"],
    });
    const render = await s.admin
      .patch(path, { config: { widget: { providerRender: "host" } } })
      .expect(422);
    expect(bodyOf(render)).toMatchObject({ reasons: ["enforcedActions.providerRenderHost"] });
    // dryRun también valida
    await s.admin.patch(`${path}?dryRun=true`, { allowedHosts: FOREIGN_HOSTS }).expect(422);

    // Un sitio guardado antes de la regla: se puede renombrar y suspender, no reactivar sin corregir.
    const row = t.prisma.captchaSite.rows.find((r) => r.publicId === s.siteId);
    if (row === undefined) throw new Error("sin sitio");
    row.allowedHosts = [...FOREIGN_HOSTS];
    await s.admin.patch(path, { name: "renombrado" }).expect(200);
    await s.admin.patch(path, { status: "suspended" }).expect(200);
    await s.admin.patch(path, { status: "active" }).expect(422);
    await s.admin
      .patch(path, { status: "active", allowedHosts: [...FOREIGN_HOSTS, "localhost"] })
      .expect(200);
  });

  it("runtime: un sitio mal guardado se ignora; la política no lo publica y el login no exige captcha", async () => {
    const world = await seedWorld(t);
    await t.prisma.captchaSite.create({
      data: {
        tenantId: world.tenant.id,
        name: "otro-producto",
        siteKey: "gck_foreign_test",
        secretHash: "x",
        masterKeyVersion: 1,
        allowedHosts: [...FOREIGN_HOSTS],
        config: {
          enforcedActions: ["login", "register", "reset", "email"],
          widget: { mode: "managed", providerRender: "host" },
        },
      },
    });
    const slug = world.tenant.slug;
    const policy = bodyOf(
      await request(t.app.getHttpServer()).get(`/v1/tenants/${slug}/captcha`).expect(200),
    );
    expect(policy).toEqual({ actions: {} });

    const spa = await seedClient(t, world);
    const id = await startInteraction(t, authorizeQuery({ client: spa, pkce: newPkce() }));
    const csrf = await csrfFor(t, id);
    await postInteraction(t, id, "login", csrf, {
      email: "ana@example.com",
      password: PASSWORD,
    }).expect(200);
  });
});
