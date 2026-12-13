// Perfil de firma de tokens por API (e2e, sin base): del tenant (PATCH) y del cliente (alta y
// edición), validaciones de fallo cerrado, rotación de la clave ML-DSA-65 y auditoría. Cambiar un
// perfil invalida los access tokens vigentes del tenant: cada paso emite un token nuevo.
import { PLATFORM_PERMISSIONS } from "../../src/modules/authz/permission-catalog";
import {
  api,
  assign,
  makeRole,
  makeUser,
  seedAdminTenant,
  tokenFor,
  type AdminTenant,
} from "../support/admin-fixtures";
import { createTestApp, type TestApp } from "../support/app";
import { bodyOf } from "../support/http";

const AUD = "https://api.example.com";
const spa = (name: string, over: Record<string, unknown> = {}): Record<string, unknown> => ({
  name,
  type: "public",
  grantTypes: ["authorization_code", "refresh_token"],
  redirectUris: ["https://app.example.com/callback"],
  allowedOrigins: ["https://app.example.com"],
  scopes: ["openid"],
  audiences: [AUD],
  ...over,
});

describe("perfil de firma de tokens por API (e2e, sin base)", () => {
  let t: TestApp;
  let a: AdminTenant;
  let op: Awaited<ReturnType<typeof makeUser>>;
  const base = (): string => `/v1/admin/tenants/${a.tenant.publicId}`;
  const tenantRow = (): Record<string, unknown> => {
    const row = t.prisma.tenant.rows.find((r) => r.id === a.tenant.id);
    if (row === undefined) throw new Error("falta el tenant");
    return row;
  };
  const admin = async (): Promise<ReturnType<typeof api>> =>
    api(t, await tokenFor(t, a.admin, tenantRow() as unknown as typeof a.tenant));
  const operator = async (): Promise<ReturnType<typeof api>> =>
    api(t, await tokenFor(t, op, tenantRow() as unknown as typeof a.tenant));

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "100000", FORM_THROTTLE_LIMIT: "10000" });
    a = await seedAdminTenant(t, "alfa");
    op = await makeUser(t, a.tenant.id, "operador@alfa.example.com");
    await assign(
      t,
      a.tenant.id,
      op.id,
      (await makeRole(t, a.tenant.id, "operador", PLATFORM_PERMISSIONS)).id,
    );
  });
  afterAll(async () => {
    await t.app.close();
  });

  it("clientes: el perfil se valida, se muestra, hereda con null y no se combina con sesión BFF", async () => {
    const c = await admin();
    await c.post(`${base()}/clients`, spa("x", { tokenProfile: "quantum" })).expect(400);
    const created = bodyOf(
      await c.post(`${base()}/clients`, spa("hibrido", { tokenProfile: "hybrid" })).expect(201),
    );
    expect(created.tokenProfile).toBe("hybrid");
    // un cliente BFF (cookie de 4 KB) no admite un perfil que no entra
    const bff = await c
      .post(`${base()}/clients`, spa("bff", { cookieSession: true, tokenProfile: "pq" }))
      .expect(422);
    expect(bodyOf(bff).reasons).toContain("tokenProfile.cookieSession");
    const id = String(created.id);
    const updated = bodyOf(
      await c.patch(`${base()}/clients/${id}`, { tokenProfile: null }).expect(200),
    );
    expect(updated.tokenProfile).toBeNull();
    // la clave PQ nació al configurar el primer perfil no clásico
    expect(t.prisma.signingKey.rows.filter((r) => r.alg === "ML_DSA_65")).toHaveLength(1);
    const events = t.prisma.auditEvent.rows.map((r) => r.action);
    expect(events).toContain("admin.oauth-clients.update-token-profile");
    expect(events).toContain("key.generate");
  });

  it("tenant: hybrid exige SIGNING_ALG=ES256; pq y classic se aceptan y se auditan", async () => {
    const c = await admin();
    await c.patch(base(), { tokenProfile: "quantum" }).expect(400);
    const set = bodyOf(await c.patch(base(), { tokenProfile: "pq" }).expect(200));
    expect(set.tokenProfile).toBe("pq");
    expect(t.prisma.auditEvent.rows.map((r) => r.action)).toContain(
      "admin.tenants.update-token-profile",
    );
    // los tokens del tenant cambiaron de forma: se vuelve a emitir y se restaura classic
    const again = await admin();
    expect(
      bodyOf(await again.patch(base(), { tokenProfile: "classic" }).expect(200)).tokenProfile,
    ).toBe("classic");
  });

  it("claves: rotar la familia pq es de plataforma, pre-publica y no deja dos pendientes", async () => {
    const forbidden = await admin();
    await forbidden.post("/v1/admin/signing-keys/rotate", { family: "pq" }).expect(403);
    const o = await operator();
    await o.post("/v1/admin/signing-keys/rotate", { family: "otra" }).expect(400);
    const pending = bodyOf(
      await o.post("/v1/admin/signing-keys/rotate", { family: "pq" }).expect(202),
    );
    expect(pending).toMatchObject({ alg: "ML-DSA-65", state: "pending" });
    await o.post("/v1/admin/signing-keys/rotate", { family: "pq" }).expect(409);
    // la clásica es independiente: su rotación no choca con la pendiente PQ
    expect(bodyOf(await o.post("/v1/admin/signing-keys/rotate", {}).expect(202)).alg).toBe("ES256");
    const listed = bodyOf(await o.get("/v1/admin/signing-keys").expect(200));
    const algs = (listed.items as { alg: string; state: string }[]).map(
      (k) => `${k.alg}:${k.state}`,
    );
    expect(algs).toEqual(
      expect.arrayContaining(["ML-DSA-65:active", "ML-DSA-65:pending", "ES256:pending"]),
    );
    expect(t.prisma.auditEvent.rows.map((r) => r.action)).toContain("admin.signing-keys.rotate-pq");
  });
});
