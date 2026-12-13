// Emisores de confianza y reglas `map` por API (e2e, sin base): se registra el emisor y el cliente por
// la API, se hace un jwt-bearer real con aprovisionamiento JIT y se comprueba que los roles y claims
// mapeados se asignan, se resincronizan en cada login, respetan la allowlist y los reservados y
// nunca tocan roles privilegiados ni lo asignado a mano. También valida la JWKS del emisor.
import { generateKeyPairSync } from "node:crypto";
import {
  api,
  assign,
  makeRole,
  seedAdminTenant,
  tokenFor,
  type AdminTenant,
} from "../support/admin-fixtures";
import { createTestApp, type TestApp } from "../support/app";
import { bodyOf, type JsonObject } from "../support/http";
import {
  ISSUER,
  basic,
  decodeJwt,
  ecKeyPair,
  signedJwt,
  tokenRequest,
  type KeyPair,
} from "../support/oauth-fixtures";

const JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const EXT = "https://idp.example.com";

describe("emisores de confianza y mapeo de atributos por API (e2e, sin base)", () => {
  let t: TestApp;
  let a: AdminTenant;
  let b: AdminTenant;
  let admin: ReturnType<typeof api>;
  let other: ReturnType<typeof api>;
  let key: KeyPair;
  let clientId: string;
  let secret: string;
  let sourceId: string;
  let issuerId: string;
  let readerRoleId: string;
  const tenantPath = (x: AdminTenant): string => `/v1/admin/tenants/${x.tenant.publicId}`;

  beforeAll(async () => {
    t = await createTestApp({
      THROTTLE_LIMIT: "100000",
      FORM_THROTTLE_LIMIT: "10000",
      GUARDIAN_MAPPED_CLAIMS_ALLOWED: "dept,groups_ok",
    });
    a = await seedAdminTenant(t, "alfa");
    b = await seedAdminTenant(t, "beta");
    admin = api(t, await tokenFor(t, a.admin, a.tenant));
    other = api(t, await tokenFor(t, b.admin, b.tenant));
    key = ecKeyPair();
    // cliente de jwt-bearer, fuente trusted_issuer y regla JIT: todo por la API de administración
    const client = bodyOf(
      await admin
        .post(`${tenantPath(a)}/clients`, {
          name: "Puente",
          type: "confidential",
          grantTypes: [JWT_BEARER],
          scopes: ["reports:read"],
          audiences: ["https://api.example.com"],
        })
        .expect(201),
    );
    clientId = String(client.clientId);
    secret = String(client.secret);
    const source = bodyOf(
      await admin
        .post(`${tenantPath(a)}/identity-sources`, { kind: "trusted_issuer", name: "externo" })
        .expect(201),
    );
    sourceId = String(source.id);
    await admin
      .post(`${tenantPath(a)}/identity-sources/${sourceId}/rules`, {
        effect: "allow",
        field: "domain",
        operator: "equals",
        pattern: "example.com",
      })
      .expect(201);
    readerRoleId = String(
      bodyOf(await admin.post(`${tenantPath(a)}/roles`, { name: "lector" }).expect(201)).id,
    );
  });
  afterAll(async () => {
    await t.app.close();
  });

  const jwk = (k: KeyPair, kid: string): Record<string, string> => ({
    ...k.jwk,
    kid,
    alg: "ES256",
  });
  const issuerBody = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
    issuer: EXT,
    jwks: { keys: [jwk(key, "k1")] },
    allowedAlgs: ["ES256"],
    allowedAudiences: [ISSUER],
    allowedClientIds: [clientId],
    identitySourceId: sourceId,
    ...over,
  });
  const assertion = (groups: string[], over: Record<string, unknown> = {}): Promise<string> => {
    const now = t.clock.nowSeconds();
    return signedJwt(key, "k1", {
      iss: EXT,
      sub: "ext-1",
      aud: ISSUER,
      iat: now,
      exp: now + 120,
      jti: `j-${String(Math.random())}`,
      email: "ana@example.com",
      email_verified: true,
      groups,
      ...over,
    });
  };
  const exchange = (jwt: string) =>
    tokenRequest(t, { grant_type: JWT_BEARER, assertion: jwt }).set(
      "Authorization",
      basic(clientId, secret),
    );

  describe("emisores de confianza", () => {
    it("validación: JWKS con parte privada, sin claves, algoritmo sin clave, audiencias vacías y emisor inseguro dan 422", async () => {
      const priv = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey.export({
        format: "jwk",
      });
      const cases: [Record<string, unknown>, string][] = [
        [{ jwks: { keys: [{ ...priv, kid: "p" }] } }, "jwks"],
        [{ jwks: { keys: [] } }, "jwks"],
        [{ jwks: { keys: [{ kty: "oct", k: "AAAA", kid: "s" }] } }, "jwks"],
        [{ allowedAlgs: ["RS256"] }, "allowedAlgs"],
        [{ allowedAlgs: ["none"] }, "allowedAlgs"],
        [{ allowedAudiences: [] }, "allowedAudiences"],
        [{ issuer: "http://idp.example.com" }, "issuer"],
        [{ issuer: "https://idp.example.com/?x=1" }, "issuer"],
        [{ subjectClaim: "1 mal" }, "subjectClaim"],
        [{ requiredClaims: { "a b": "x" } }, "requiredClaims"],
        [{ claimMapping: { role: "r" } }, "claimMapping"],
      ];
      for (const [over, reason] of cases) {
        const res = await admin
          .post(`${tenantPath(a)}/trusted-issuers`, issuerBody(over))
          .expect(422);
        expect(bodyOf(res).reasons).toContain(reason);
        expect(JSON.stringify(res.body)).not.toContain(String((priv as JsonObject).d));
      }
    });

    it("las referencias son del MISMO tenant: client_id ajeno o inexistente, fuente de otro tipo o de otro tenant dan 422", async () => {
      const foreign = bodyOf(
        await other
          .post(`${tenantPath(b)}/clients`, {
            name: "Ajeno",
            type: "confidential",
            grantTypes: ["client_credentials"],
          })
          .expect(201),
      );
      const res = await admin
        .post(
          `${tenantPath(a)}/trusted-issuers`,
          issuerBody({ allowedClientIds: [String(foreign.clientId)] }),
        )
        .expect(422);
      expect(bodyOf(res).reasons).toContain("allowedClientIds");
      const wrongKind = await admin
        .post(`${tenantPath(a)}/trusted-issuers`, issuerBody({ identitySourceId: "no-existe" }))
        .expect(422);
      expect(bodyOf(wrongKind).reasons).toContain("identitySourceId");
    });

    it("alta, lectura sin material privado, duplicado 409, estado, borrado lógico y restore", async () => {
      const created = bodyOf(
        await admin.post(`${tenantPath(a)}/trusted-issuers`, issuerBody()).expect(201),
      );
      issuerId = String(created.id);
      expect(created).toMatchObject({ issuer: EXT, status: "active", identitySourceId: sourceId });
      expect(JSON.stringify(created)).not.toMatch(/"d":/);
      await admin.post(`${tenantPath(a)}/trusted-issuers`, issuerBody()).expect(409);
      await other.get(`${tenantPath(b)}/trusted-issuers/${issuerId}`).expect(404);
      await admin
        .patch(`${tenantPath(a)}/trusted-issuers/${issuerId}/status`, { status: "suspended" })
        .expect(200);
      await exchange(await assertion(["x"])).expect(400);
      await admin
        .patch(`${tenantPath(a)}/trusted-issuers/${issuerId}/status`, { status: "active" })
        .expect(200);
      await admin.delete(`${tenantPath(a)}/trusted-issuers/${issuerId}`).expect(204);
      await admin.get(`${tenantPath(a)}/trusted-issuers/${issuerId}`).expect(404);
      await exchange(await assertion(["x"])).expect(400);
      // el único es parcial: el emisor se puede registrar de nuevo mientras el viejo sigue borrado
      const again = bodyOf(
        await admin.post(`${tenantPath(a)}/trusted-issuers`, issuerBody()).expect(201),
      );
      await admin.delete(`${tenantPath(a)}/trusted-issuers/${String(again.id)}`).expect(204);
      const back = bodyOf(
        await admin.post(`${tenantPath(a)}/trusted-issuers/${issuerId}/restore`).expect(200),
      );
      expect(back).toMatchObject({ status: "suspended", deletedAt: null });
      await admin
        .patch(`${tenantPath(a)}/trusted-issuers/${issuerId}/status`, { status: "active" })
        .expect(200);
    });

    it("rotar la JWKS (PATCH) deja de aceptar la clave vieja", async () => {
      const next = ecKeyPair();
      await admin
        .patch(`${tenantPath(a)}/trusted-issuers/${issuerId}`, {
          jwks: { keys: [jwk(next, "k2")] },
        })
        .expect(200);
      await exchange(await assertion(["x"])).expect(400); // firmada con k1
      const now = t.clock.nowSeconds();
      const ok = await signedJwt(next, "k2", {
        iss: EXT,
        sub: "ext-1",
        aud: ISSUER,
        iat: now,
        exp: now + 120,
        jti: "rot-1",
        email: "ana@example.com",
        email_verified: true,
      });
      await exchange(ok).expect(200);
      await admin
        .patch(`${tenantPath(a)}/trusted-issuers/${issuerId}`, { jwks: { keys: [jwk(key, "k1")] } })
        .expect(200);
    });
  });

  describe("reglas map", () => {
    const rules = (): string => `${tenantPath(a)}/identity-sources/${sourceId}/map-rules`;

    it("validación: claims reservados, fuera de allowlist, rol privilegiado/ajeno/inexistente, regex no RE2 y fuente internal", async () => {
      const claim = (target: string) => ({
        attribute: "groups",
        operator: "equals",
        pattern: "x",
        action: "add_claim",
        target,
        claimValue: "v",
      });
      for (const reserved of [
        "sub",
        "iss",
        "aud",
        "exp",
        "iat",
        "nbf",
        "jti",
        "scope",
        "cnf",
        "tenant",
        "SUB",
      ]) {
        const res = await admin.post(rules(), claim(reserved)).expect(422);
        expect(bodyOf(res).reasons).toContain("target.reserved");
      }
      expect(bodyOf(await admin.post(rules(), claim("team")).expect(422)).reasons).toContain(
        "target.notAllowed",
      );
      const role = (target: string) => ({
        attribute: "groups",
        operator: "equals",
        pattern: "x",
        action: "assign_role",
        target,
      });
      expect(
        bodyOf(await admin.post(rules(), role(a.adminRole.publicId)).expect(422)).reasons,
      ).toContain("target.role");
      const priv = await makeRole(t, a.tenant.id, "privilegiado", [], { privileged: true });
      expect(bodyOf(await admin.post(rules(), role(priv.publicId)).expect(422)).reasons).toContain(
        "target.role",
      );
      expect(bodyOf(await admin.post(rules(), role("no-existe")).expect(422)).reasons).toContain(
        "target.role",
      );
      const foreignRole = bodyOf(
        await other.post(`${tenantPath(b)}/roles`, { name: "ajeno" }).expect(201),
      );
      expect(
        bodyOf(await admin.post(rules(), role(String(foreignRole.id))).expect(422)).reasons,
      ).toContain("target.role");
      const bad = await admin
        .post(rules(), { ...role(readerRoleId), operator: "regex", pattern: "(?=x)a" })
        .expect(422);
      expect(bodyOf(bad).reasons).toContain("pattern");
      await admin.post(rules(), { ...role(readerRoleId), claimValue: "x" }).expect(422); // assign_role sin valor
      const internal = await t.prisma.identitySource.create({
        data: { tenantId: a.tenant.id, kind: "internal", name: "internal", priority: 10 },
      });
      await admin
        .post(
          `${tenantPath(a)}/identity-sources/${String(internal.publicId)}/map-rules`,
          role(readerRoleId),
        )
        .expect(422);
      await other.get(`${tenantPath(b)}/identity-sources/${sourceId}/map-rules`).expect(404);
    });

    it("JIT + login: asigna rol y claim; se resincroniza en cada login; lo manual y lo privilegiado no se tocan", async () => {
      await admin
        .post(rules(), {
          attribute: "groups",
          operator: "equals",
          pattern: "lectores",
          action: "assign_role",
          target: readerRoleId,
        })
        .expect(201);
      await admin
        .post(rules(), {
          attribute: "Groups",
          operator: "suffix",
          pattern: "-ops",
          action: "add_claim",
          target: "dept",
          claimValue: "operaciones",
        })
        .expect(201);
      const first = await exchange(await assertion(["lectores", "db-ops"])).expect(200);
      const claims = decodeJwt(String(bodyOf(first).access_token)).payload;
      expect(claims.dept).toBe("operaciones");
      // los claims reservados siguen siendo los del servidor
      expect(claims.sub).not.toBe("ext-1");
      expect(claims.iss).toBe(t.config.issuer);
      const user = await t.prisma.user.findFirst({
        where: { tenantId: a.tenant.id, externalId: "ext-1" },
      });
      const held = await t.prisma.userRole.findMany({ where: { userId: user?.id } });
      expect(held).toHaveLength(1);
      const reader = await t.prisma.role.findFirst({ where: { publicId: readerRoleId } });
      expect(held[0]).toMatchObject({ roleId: reader?.id, assignedBy: `map:${sourceId}` });
      // una asignación manual de otro rol sobrevive a la resincronización
      const manual = await makeRole(t, a.tenant.id, "manual", []);
      await assign(t, a.tenant.id, String(user?.id), manual.id);
      // el IdP deja de afirmar el grupo: se quita el rol y el claim
      const second = await exchange(await assertion(["otros"])).expect(200);
      expect(decodeJwt(String(bodyOf(second).access_token)).payload).not.toHaveProperty("dept");
      const after = await t.prisma.userRole.findMany({ where: { userId: user?.id } });
      expect(after.map((r) => r.roleId)).toEqual([manual.id]);
      // la auditoría registra la resincronización con conteos, sin atributos
      const audited = t.prisma.auditEvent.rows.filter((r) => r.action === "identity.mapping.sync");
      expect(audited.length).toBeGreaterThanOrEqual(2);
      expect(JSON.stringify(audited)).not.toContain("lectores");
    });

    it("un rol privilegiado ya mapeado se ignora al evaluar, y revalida la allowlist al emitir", async () => {
      const user = await t.prisma.user.findFirst({
        where: { tenantId: a.tenant.id, externalId: "ext-1" },
      });
      // regla insertada directo (saltando la API) apuntando a un rol privilegiado
      await t.prisma.identitySourceMapRule.create({
        data: {
          tenantId: a.tenant.id,
          identitySourceId: (
            await t.prisma.identitySource.findFirst({ where: { publicId: sourceId } })
          )?.id,
          attribute: "groups",
          operator: "equals",
          pattern: "admins",
          action: "assign_role",
          target: a.adminRole.publicId,
        },
      });
      await exchange(await assertion(["admins"])).expect(200);
      const roles = await t.prisma.userRole.findMany({ where: { userId: user?.id } });
      expect(roles.map((r) => r.roleId)).not.toContain(a.adminRole.id);
      // un claim guardado con un nombre ya no permitido no sale en el token
      await t.prisma.user.update({
        where: { id: String(user?.id) },
        data: { mappedClaims: { dept: "x", sub: "pisado", scope: "admin", otro: "y" } },
      });
      const res = await exchange(await assertion(["z"])).expect(200);
      const claims = decodeJwt(String(bodyOf(res).access_token)).payload;
      expect(claims).not.toHaveProperty("otro");
      expect(claims.sub).not.toBe("pisado");
    });

    it("regla borrada deja de aplicar, restore la deja inhabilitada y todo queda auditado", async () => {
      const list = bodyOf(await admin.get(rules()).expect(200)).items as JsonObject[];
      const claimRule = list.find((r) => r.action === "add_claim");
      const id = `${rules()}/${String(claimRule?.id)}`;
      await admin.delete(id).expect(204);
      const res = await exchange(await assertion(["db-ops"])).expect(200);
      expect(decodeJwt(String(bodyOf(res).access_token)).payload).not.toHaveProperty("dept");
      const back = bodyOf(await admin.post(`${id}/restore`).expect(200));
      expect(back).toMatchObject({ enabled: false, status: "disabled" });
      await admin.post(`${id}/restore`).expect(409);
      const upd = bodyOf(
        await admin.patch(id, { status: "active", claimValue: "ops" }).expect(200),
      );
      expect(upd).toMatchObject({ enabled: true, claimValue: "ops" });
      const actions = t.prisma.auditEvent.rows.map((r) => String(r.action));
      for (const verb of ["create", "update", "delete", "restore"]) {
        expect(actions).toContain(`admin.identity-sources.map-rules.${verb}`);
      }
    });
  });
});
