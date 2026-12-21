// Documentos legales versionados (oleada 19d, e2e sin base): API de administración con permisos
// `legal:*`, step-up para publicar y borrar, versiones inmutables y vigencia que solo avanza, conteos
// agregados (la lista de personas y el CSV tienen permisos propios y el CSV queda auditado), borrado
// lógico con restore y aislamiento entre tenants.
import { ACR_SINGLE } from "@josepanz/guardian-core";
import {
  api,
  assign,
  makeRole,
  makeUser,
  seedAdminTenant,
  tokenFor,
  type AdminTenant,
  type Row,
} from "../support/admin-fixtures";
import { createTestApp, type TestApp } from "../support/app";
import { bodyOf } from "../support/http";

const BASE = (t: AdminTenant): string => `/v1/admin/tenants/${t.tenant.publicId}/legal/documents`;
const CONTENT = { es: { url: "https://example.com/terminos" }, en: { text: "Short terms." } };

describe("documentos legales: API de administración (e2e, sin base)", () => {
  let t: TestApp;
  let a: AdminTenant;
  let b: AdminTenant;
  let admin: ReturnType<typeof api>;
  let weak: ReturnType<typeof api>;
  let other: ReturnType<typeof api>;
  let nobody: ReturnType<typeof api>;
  let reader: ReturnType<typeof api>;
  let lister: ReturnType<typeof api>;
  let exporter: ReturnType<typeof api>;
  let person: Row;
  let users: Record<"nb" | "rd" | "li" | "ex", Row>;

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "100000", FORM_THROTTLE_LIMIT: "10000" });
    a = await seedAdminTenant(t, "alfa");
    b = await seedAdminTenant(t, "beta");
    const make = async (email: string, perms: string[]): Promise<Row> => {
      const user = await makeUser(t, a.tenant.id, email);
      if (perms.length > 0) {
        await assign(t, a.tenant.id, user.id, (await makeRole(t, a.tenant.id, email, perms)).id);
      }
      return user;
    };
    const nb = await make("nadie@alfa.example.com", []);
    const rd = await make("lector@alfa.example.com", ["legal:read"]);
    const li = await make("lista@alfa.example.com", ["legal:read", "legal:users"]);
    const ex = await make("export@alfa.example.com", ["legal:read", "legal:export"]);
    person = await makeUser(t, a.tenant.id, "=persona@alfa.example.com", { displayName: "P" });
    users = { nb, rd, li, ex };
  });
  // Los tokens duran minutos y los tests avanzan el reloj: se emiten de nuevo en cada test.
  beforeEach(async () => {
    admin = api(t, await tokenFor(t, a.admin, a.tenant));
    weak = api(t, await tokenFor(t, a.admin, a.tenant, { acr: ACR_SINGLE }));
    other = api(t, await tokenFor(t, b.admin, b.tenant));
    nobody = api(t, await tokenFor(t, users.nb, a.tenant));
    reader = api(t, await tokenFor(t, users.rd, a.tenant));
    lister = api(t, await tokenFor(t, users.li, a.tenant));
    exporter = api(t, await tokenFor(t, users.ex, a.tenant));
  });
  afterAll(async () => {
    await t.app.close();
  });

  let v1 = "";
  let v2 = "";

  it("sin permiso: 403 en todo; sin sesión: 401", async () => {
    await nobody.get(BASE(a)).expect(403);
    await nobody.post(BASE(a), { type: "terms", content: CONTENT }).expect(403);
    await nobody.get(`${BASE(a)}/x/acceptances`).expect(403);
    await api(t, undefined).get(BASE(a)).expect(401);
    // `legal:read` solo lee: no publica, no ve personas ni exporta
    await reader.get(BASE(a)).expect(200);
    await reader.post(BASE(a), { type: "terms", content: CONTENT }).expect(403);
    await reader.get(`${BASE(a)}/x/acceptances`).expect(403);
    await reader.get(`${BASE(a)}/x/acceptances/export`).expect(403);
  });

  it("publicar exige step-up (acr MFA): con autenticación simple, 401", async () => {
    await weak.post(BASE(a), { type: "terms", content: CONTENT }).expect(401);
    expect(t.prisma.legalDocument.rows).toHaveLength(0);
  });

  it("publica la versión 1 (obligatoria, vigente ya) y luego la 2: la 1 queda como reemplazada", async () => {
    const first = bodyOf(
      await admin.post(BASE(a), { type: "terms", content: CONTENT }).expect(201),
    );
    expect(first).toMatchObject({
      type: "terms",
      version: 1,
      required: true,
      state: "current",
      acceptedCount: 0,
      content: CONTENT,
    });
    v1 = String(first.id);
    const second = bodyOf(
      await admin.post(BASE(a), { type: "terms", required: false, content: CONTENT }).expect(201),
    );
    expect(second).toMatchObject({ version: 2, required: false, state: "current" });
    v2 = String(second.id);
    expect(bodyOf(await admin.get(`${BASE(a)}/${v1}`).expect(200)).state).toBe("superseded");
    const list = bodyOf(await admin.get(BASE(a)).expect(200));
    expect((list.items as { version: number }[]).map((d) => d.version).sort()).toEqual([1, 2]);
    // publicar no borró nada: las dos versiones siguen en la base
    expect(t.prisma.legalDocument.rows).toHaveLength(2);
    // otro tipo tiene su propia numeración
    expect(
      bodyOf(await admin.post(BASE(a), { type: "privacy", content: CONTENT }).expect(201)).version,
    ).toBe(1);
    expect(t.prisma.auditEvent.rows.filter((e) => e.action === "admin.legal.create")).toHaveLength(
      3,
    );
  });

  it("validación: tipo, contenido (https, largo, idiomas) y vigencia con razones cerradas", async () => {
    const bad = async (body: Record<string, unknown>): Promise<unknown> =>
      bodyOf(await admin.post(BASE(a), body).expect(422)).reasons;
    expect(await bad({ type: "terms", content: {} })).toContain("content.empty");
    expect(await bad({ type: "terms", content: { es: { url: "http://example.com" } } })).toContain(
      "content.url",
    );
    expect(await bad({ type: "terms", content: { es: { text: "x".repeat(2001) } } })).toContain(
      "content.text",
    );
    expect(await bad({ type: "terms", content: { fr: { text: "x" } } })).toContain("content.lang");
    // la vigencia no retrocede respecto de la última versión viva del tipo
    t.clock.advanceSeconds(3600);
    admin = api(t, await tokenFor(t, a.admin, a.tenant)); // el token anterior quedó viejo para el step-up
    expect(
      await bad({ type: "terms", content: CONTENT, effectiveFrom: new Date(0).toISOString() }),
    ).toContain("effectiveFrom");
    expect(
      await bad({
        type: "terms",
        content: CONTENT,
        effectiveFrom: new Date(t.clock.nowDate().getTime() + 400 * 86_400_000).toISOString(),
      }),
    ).toContain("effectiveFrom");
    // tipo fuera del catálogo y campos no declarados: 400 sin reflejar el valor
    await admin.post(BASE(a), { type: "cookies", content: CONTENT }).expect(400);
    await admin.post(BASE(a), { type: "terms", content: CONTENT, extra: "zzz" }).expect(400);
  });

  it("una versión programada queda `scheduled` y la vigente sigue siendo la anterior", async () => {
    const at = new Date(t.clock.nowDate().getTime() + 7 * 86_400_000).toISOString();
    const res = bodyOf(
      await admin
        .post(BASE(a), { type: "privacy", content: CONTENT, effectiveFrom: at })
        .expect(201),
    );
    expect(res).toMatchObject({ version: 2, state: "scheduled", effectiveFrom: at });
    const first = t.prisma.legalDocument.rows.find((d) => d.type === "privacy" && d.version === 1);
    expect(bodyOf(await admin.get(`${BASE(a)}/${String(first?.publicId)}`).expect(200)).state).toBe(
      "current",
    );
  });

  describe("aceptaciones: conteos, personas y CSV", () => {
    beforeAll(async () => {
      const doc = t.prisma.legalDocument.rows.find((d) => d.publicId === v1);
      await t.prisma.legalAcceptance.create({
        data: {
          tenantId: a.tenant.id,
          userId: person.id,
          documentId: doc?.id,
          docType: "terms",
          docVersion: 1,
          via: "login",
          acceptedAt: new Date("2027-01-02T03:04:05.000Z"),
        },
      });
    });

    it("el listado trae solo el conteo agregado, sin identidades", async () => {
      const got = bodyOf(await reader.get(`${BASE(a)}/${v1}`).expect(200));
      expect(got.acceptedCount).toBe(1);
      expect(JSON.stringify(got)).not.toContain("persona@");
    });

    it("la lista de personas exige legal:users", async () => {
      const page = bodyOf(await lister.get(`${BASE(a)}/${v1}/acceptances`).expect(200));
      expect(page.items).toEqual([
        {
          userId: person.publicId,
          email: "=persona@alfa.example.com",
          acceptedAt: "2027-01-02T03:04:05.000Z",
          via: "login",
        },
      ]);
      expect(bodyOf(await lister.get(`${BASE(a)}/${v2}/acceptances`).expect(200)).items).toEqual(
        [],
      );
      await exporter.get(`${BASE(a)}/${v1}/acceptances`).expect(403);
    });

    it("el CSV exige legal:export, neutraliza fórmulas y queda auditado", async () => {
      await lister.get(`${BASE(a)}/${v1}/acceptances/export`).expect(403);
      const res = await exporter.get(`${BASE(a)}/${v1}/acceptances/export`).expect(200);
      expect(res.headers["content-type"]).toContain("text/csv");
      expect(res.headers["content-disposition"]).toContain("legal-terms-v1-acceptances.csv");
      const lines = res.text.trim().split("\r\n");
      expect(lines[0]).toBe("documentType,version,userId,email,acceptedAt,via");
      expect(lines[1]).toBe(
        `terms,1,${person.publicId},'=persona@alfa.example.com,2027-01-02T03:04:05.000Z,login`,
      );
      const audit = t.prisma.auditEvent.rows.filter((e) => e.action === "admin.legal.export");
      expect(audit).toHaveLength(1);
      expect(audit[0]).toMatchObject({ resource: `legal:${v1}`, outcome: "success" });
    });
  });

  it("borrado lógico con step-up, restore y aislamiento entre tenants", async () => {
    await other.get(`${BASE(a)}/${v2}`).expect(404); // otro tenant: ni la ruta lo expone
    await other.get(`${BASE(b)}/${v2}`).expect(404); // id ajeno = no existe
    await other.delete(`${BASE(b)}/${v2}`).expect(404);
    await weak.delete(`${BASE(a)}/${v2}`).expect(401);
    await admin.delete(`${BASE(a)}/${v2}`).expect(204);
    await admin.get(`${BASE(a)}/${v2}`).expect(200); // el detalle por id lo muestra como borrado
    expect(bodyOf(await admin.get(`${BASE(a)}/${v2}`)).state).toBe("deleted");
    // el borrado devuelve la vigencia a la versión 1; la 2 ya no cuenta
    expect(bodyOf(await admin.get(`${BASE(a)}/${v1}`)).state).toBe("current");
    const live = bodyOf(await admin.get(BASE(a)).expect(200)).items as { id: string }[];
    expect(live.some((d) => d.id === v2)).toBe(false);
    const restored = bodyOf(await admin.post(`${BASE(a)}/${v2}/restore`).expect(200));
    expect(restored).toMatchObject({ version: 2, state: "current", deletedAt: null });
    // la versión siguiente no reutiliza el número aunque se hubiera borrado
    await admin.delete(`${BASE(a)}/${v2}`).expect(204);
    expect(
      bodyOf(await admin.post(BASE(a), { type: "terms", content: CONTENT }).expect(201)).version,
    ).toBe(3);
  });
});
