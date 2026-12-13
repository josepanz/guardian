// Branding por API (e2e, sin base): PUT/GET del tenant y de la plataforma, lectura pública,
// validación (contraste AA, allowlist de fuentes, https, rangos) con 422 y razones cerradas,
// overrides por pantalla, permisos y aislamiento, y los textos de notificación escapados de punta
// a punta (el mensaje que recibe el proveedor).
import { createTestApp, type TestApp } from "../support/app";
import {
  api,
  assign,
  makeRole,
  makeUser,
  seedAdminTenant,
  tokenFor,
  type AdminTenant,
} from "../support/admin-fixtures";
import { bodyOf } from "../support/http";
import { PLATFORM_PERMISSIONS } from "../../src/modules/authz/permission-catalog";
import { NotificationService } from "../../src/modules/notifications/notification.service";
import request from "supertest";

const sendMail = vi.fn<(arg: unknown) => Promise<unknown>>();
vi.mock("nodemailer", () => ({ createTransport: vi.fn(() => ({ sendMail })) }));

const LIGHT = {
  primary: "#1d4ed8",
  accent: "#0f766e",
  bg: "#ffffff",
  surface: "#f3f4f6",
  text: "#111827",
  muted: "#4b5563",
  danger: "#b91c1c",
};
const DARK = { ...LIGHT, bg: "#0b1220", surface: "#111a2e", text: "#f9fafb" };

describe("branding por API (e2e, sin base)", () => {
  let t: TestApp;
  let a: AdminTenant;
  let b: AdminTenant;
  let admin: ReturnType<typeof api>;
  let adminB: ReturnType<typeof api>;
  let operator: ReturnType<typeof api>;
  const own = (x: AdminTenant): string => `/v1/admin/tenants/${x.tenant.publicId}/branding`;
  const publicGet = (path: string): request.Test => request(t.app.getHttpServer()).get(path);

  beforeAll(async () => {
    t = await createTestApp({
      THROTTLE_LIMIT: "100000",
      GUARDIAN_BRANDING_FONT_ORIGINS: "https://fonts.example.com",
    });
    a = await seedAdminTenant(t, "alfa");
    b = await seedAdminTenant(t, "beta");
    admin = api(t, await tokenFor(t, a.admin, a.tenant));
    adminB = api(t, await tokenFor(t, b.admin, b.tenant));
    const ops = await makeRole(t, a.tenant.id, "operador", PLATFORM_PERMISSIONS);
    const op = await makeUser(t, a.tenant.id, "operador@alfa.example.com");
    await assign(t, a.tenant.id, op.id, ops.id);
    operator = api(t, await tokenFor(t, op, a.tenant));
  });
  afterAll(async () => {
    await t.app.close();
  });

  const doc = {
    logoUrl: "https://cdn.example.com/logo.svg",
    palette: { light: LIGHT, dark: DARK },
    colorScheme: "auto",
    radius: 12,
    fontFamily: "Inter, sans-serif",
    fontCssUrl: "https://fonts.example.com/css?family=Inter",
    spacing: 1.1,
    shadow: "sm",
    buttonStyle: "outline",
    logoPosition: "left",
    texts: { es: { loginTitle: "Bienvenida", footer: "Pie global" } },
    screens: { login: { radius: 0, texts: { es: { loginTitle: "Entrá" } } } },
    notificationTexts: {
      es: {
        emailSubject: "Acme: <código>",
        emailHeader: "Hola <b>",
        emailFooter: "—",
        smsPrefix: "[Acme]",
      },
    },
  };

  it("PUT del tenant: 200, GET de administración y lectura pública (sin notificationTexts)", async () => {
    const put = await admin.put(own(a), doc).expect(200);
    expect(bodyOf(put)).toMatchObject({ radius: 12, colorScheme: "auto" });
    const stored = bodyOf(await admin.get(own(a)).expect(200));
    expect(stored.notificationTexts).toBeDefined();
    const pub = bodyOf(
      await publicGet(`/v1/tenants/${String(a.tenant.slug)}/branding`).expect(200),
    );
    expect(pub).toMatchObject({
      slug: a.tenant.slug,
      logoUrl: "https://cdn.example.com/logo.svg",
      fontCssUrl: "https://fonts.example.com/css?family=Inter",
      radius: 12,
      shadow: "sm",
      buttonStyle: "outline",
      logoPosition: "left",
    });
    expect(pub.notificationTexts).toBeUndefined();
    expect(pub.resolved).toBeUndefined();
  });

  it("?screen= devuelve los tokens de esa pantalla mezclados sobre el global", async () => {
    const login = bodyOf(
      await publicGet(`/v1/tenants/${String(a.tenant.slug)}/branding?screen=login`).expect(200),
    );
    expect(login.screen).toBe("login");
    expect(login.resolved).toMatchObject({
      radius: 0,
      shadow: "sm",
      texts: { es: { loginTitle: "Entrá", footer: "Pie global" } },
    });
    const mfa = bodyOf(
      await publicGet(`/v1/tenants/${String(a.tenant.slug)}/branding?screen=mfa`).expect(200),
    );
    expect(mfa.resolved).toMatchObject({ radius: 12 });
    await publicGet(`/v1/tenants/${String(a.tenant.slug)}/branding?screen=inventada`).expect(400);
  });

  it("422 con razones cerradas: contraste, fuente fuera de la allowlist, http, rango y pantalla desconocida", async () => {
    const res = await admin
      .put(own(a), {
        palette: { light: { ...LIGHT, text: "#aaaaaa" } },
        fontCssUrl: "https://evil.example.org/x.css",
        logoUrl: "http://cdn.example.com/l.png",
        radius: 40,
        screens: { inventada: { radius: 1 } },
      })
      .expect(422);
    expect(bodyOf(res)).toMatchObject({ code: "BRANDING_INVALID" });
    expect(bodyOf(res).reasons).toEqual(
      expect.arrayContaining([
        "CONTRAST:text-on-bg:palette.light",
        "CONTRAST:text-on-surface:palette.light",
        "FONT_ORIGIN_NOT_ALLOWED",
        "URL_INVALID:logoUrl",
        "OUT_OF_RANGE:radius",
        "UNKNOWN_SCREEN:inventada",
      ]),
    );
    expect(JSON.stringify(res.body)).not.toContain("evil.example.org");
    // un clave de primer nivel desconocida la rechaza el pipe (400)
    await admin.put(own(a), { css: "body{}" }).expect(400);
    // lo guardado no cambió
    expect(bodyOf(await admin.get(own(a)).expect(200)).radius).toBe(12);
  });

  it("aislamiento: un tenant no lee ni escribe el branding de otro (404) y la lectura pública no cruza tenants", async () => {
    await admin.get(own(b)).expect(404);
    await admin.put(own(b), { radius: 1 }).expect(404);
    await adminB.put(own(b), { primaryColor: "#112233" }).expect(200);
    const pubA = bodyOf(
      await publicGet(`/v1/tenants/${String(a.tenant.slug)}/branding`).expect(200),
    );
    const pubB = bodyOf(
      await publicGet(`/v1/tenants/${String(b.tenant.slug)}/branding`).expect(200),
    );
    expect(pubA.primaryColor).toBeUndefined();
    expect(pubB.primaryColor).toBe("#112233");
    await publicGet("/v1/tenants/no-existe/branding").expect(404);
  });

  it("PUT reemplaza el documento (no mezcla con el anterior) y no pisa otras secciones de settings", async () => {
    const row = t.prisma.tenant.rows.find((r) => r.id === a.tenant.id);
    if (row === undefined) throw new Error("tenant");
    row.settings = { ...(row.settings as object), mfa: { mode: "required" } };
    await admin.put(own(a), { radius: 3 }).expect(200);
    expect(bodyOf(await admin.get(own(a)).expect(200))).toEqual({ radius: 3 });
    expect((row.settings as Record<string, unknown>).mfa).toEqual({ mode: "required" });
    await admin.put(own(a), doc).expect(200);
  });

  it("branding de plataforma: PUT con permiso de plataforma; GET público sin autenticación", async () => {
    expect(bodyOf(await publicGet("/v1/platform/branding").expect(200))).toEqual({});
    await admin.put("/v1/admin/platform/branding", { radius: 4 }).expect(403);
    await operator
      .put("/v1/admin/platform/branding", { palette: { light: { ...LIGHT, text: "#bbbbbb" } } })
      .expect(422);
    await operator
      .put("/v1/admin/platform/branding", {
        logoUrl: "https://cdn.example.com/admin.svg",
        palette: { light: LIGHT },
        screens: { "admin-audit": { radius: 2 } },
      })
      .expect(200);
    const res = await publicGet("/v1/platform/branding").expect(200);
    expect(res.headers["cache-control"]).toContain("max-age=60");
    expect(bodyOf(res)).toMatchObject({
      logoUrl: "https://cdn.example.com/admin.svg",
      screens: { "admin-audit": { radius: 2 } },
    });
    const screen = bodyOf(await publicGet("/v1/platform/branding?screen=admin-audit").expect(200));
    expect(screen.resolved).toMatchObject({ radius: 2 });
  });

  it("los textos de notificación llegan escapados al proveedor; el tenant no inyecta variables", async () => {
    sendMail.mockReset().mockResolvedValue({});
    await admin
      .put(own(a), {
        notificationTexts: {
          es: {
            emailSubject: "Acme <b>",
            emailHeader: "Hola <img src=x onerror=1> {{code}}",
            emailFooter: "Pie & más",
            smsPrefix: "[Acme]",
          },
        },
      })
      .expect(200);
    await operator
      .post("/v1/admin/notification-providers", {
        channel: "email",
        type: "smtp",
        name: "correo",
        settings: { host: "smtp.example.com", from: "no-reply@example.com" },
      })
      .expect(201);
    const ok = await t.app.get(NotificationService).deliver({
      channel: "email",
      to: "ana@example.com",
      template: "otp",
      tenantSlug: String(a.tenant.slug),
      vars: { code: "654321", minutes: "5" },
      locale: "es",
    });
    expect(ok).toBe(true);
    const sent = sendMail.mock.calls[0]?.[0] as { subject: string; text: string };
    expect(sent.subject).toBe("Acme &lt;b&gt;");
    expect(sent.text).toBe(
      "Hola &lt;img src=x onerror=1&gt; {{code}}\n\nTu código de verificación es 654321. Vence en 5 minutos. No lo compartas con nadie.\n\nPie &amp; más",
    );
  });
});
