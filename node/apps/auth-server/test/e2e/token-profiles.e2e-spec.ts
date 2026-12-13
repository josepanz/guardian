// Perfiles de firma de tokens classic / hybrid / pq (spec/PQ-PROFILES §2, e2e sin base): el servidor
// emite access e ID token según el perfil del cliente (o del tenant), publica las claves AKP en la
// JWKS, la introspección verifica con la política del cliente y un token con menos firmas de las
// que exige el perfil se rechaza. Con GUARDIAN_WRITE_CROSS=1 escribe el fixture que verifican el
// core Node y el core Java (spec/vectors/pq/cross/auth-server.json).
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import request from "supertest";
import {
  signAccessToken,
  verifyAccessTokenStrict,
  verifyTokenProfile,
  type GuardianError,
  type ProfileJwk,
  type PqProfile,
} from "@josepanz/guardian-core";
import { SigningKeysService } from "../../src/modules/signing-keys/signing-keys.service";
import { createTestApp, type TestApp } from "../support/app";
import { asObject, bodyOf, jwksKeysOf } from "../support/http";
import {
  AUDIENCE,
  ISSUER,
  basic,
  decodeJwt,
  obtainCode,
  redeem,
  seedClient,
  seedConfidential,
  seedWorld,
  type ClientSeed,
  type World,
} from "../support/oauth-fixtures";

const CROSS = resolve(__dirname, "../../../../../spec/vectors/pq/cross/auth-server.json");

describe("perfiles de firma de tokens (e2e, sin base)", () => {
  let t: TestApp;
  let world: World;
  let classic: ClientSeed;
  let hybrid: ClientSeed;
  let pq: ClientSeed;
  let introspector: ClientSeed;
  const http = (): ReturnType<typeof request> => request(t.app.getHttpServer());

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "5000" });
    world = await seedWorld(t);
    classic = await seedClient(t, world);
    hybrid = await seedClient(t, world, { tokenProfile: "hybrid" });
    pq = await seedClient(t, world, { tokenProfile: "pq" });
    introspector = await seedConfidential(t, world);
  });
  afterAll(async () => {
    await t.app.close();
  });

  async function tokensOf(client: ClientSeed): Promise<Record<string, unknown>> {
    const flow = await obtainCode(t, { client, scope: "openid reports:read" });
    return bodyOf(await redeem(t, client, flow).expect(200));
  }
  const jwks = async (): Promise<ProfileJwk[]> =>
    jwksKeysOf(await http().get("/.well-known/jwks.json").expect(200));
  const introspect = async (token: string): Promise<Record<string, unknown>> =>
    bodyOf(
      await http()
        .post("/oauth2/introspect")
        .set("Authorization", basic(introspector.clientId, introspector.secret ?? ""))
        .type("form")
        .send({ token })
        .expect(200),
    );
  const verify = async (token: string, profile: PqProfile): Promise<readonly string[]> =>
    verifyTokenProfile({
      token,
      profile,
      jwks: await jwks(),
      issuer: ISSUER,
      audience: AUDIENCE,
      now: t.clock.nowSeconds(),
    }).algorithms;

  it("classic (por defecto): JWS compacto ES256 y la JWKS no publica claves AKP", async () => {
    const tokens = await tokensOf(classic);
    expect(decodeJwt(String(tokens.access_token)).header).toMatchObject({ alg: "ES256" });
    expect((await jwks()).some((k) => k.kty === "AKP")).toBe(false);
  });

  it("hybrid: ES256 con la firma ML-DSA-65 en `pqs`; clásico y PQ lo verifican, y la JWKS publica AKP", async () => {
    const tokens = await tokensOf(hybrid);
    const at = String(tokens.access_token);
    const { header, payload } = decodeJwt(at);
    expect(header).toMatchObject({ alg: "ES256", typ: "at+jwt" });
    expect(typeof header.pqs).toBe("string");
    expect(typeof header.pqk).toBe("string");
    expect(payload).toMatchObject({ client_id: hybrid.clientId });
    expect(payload.aud).toContain(AUDIENCE);
    expect(await verify(at, "hybrid")).toEqual(["ES256", "ML-DSA-65"]);
    // un verificador que solo conoce lo clásico lo acepta (la firma PQ se ignora por diseño)
    expect(await verify(at, "classic")).toEqual(["ES256"]);
    expect(
      verifyAccessTokenStrict({
        token: at,
        jwks: (await jwks()) as never,
        issuer: ISSUER,
        audience: AUDIENCE,
        now: t.clock.nowSeconds(),
      }).sub,
    ).toBe(world.user.publicId);
    const akp = (await jwks()).filter((k) => k.kty === "AKP");
    expect(akp).toHaveLength(1);
    expect(akp[0]).toMatchObject({ alg: "ML-DSA-65", use: "sig", kid: header.pqk });
    // el ID token sigue el mismo perfil
    const id = String(tokens.id_token);
    expect(decodeJwt(id).header).toMatchObject({ alg: "ES256", typ: "JWT" });
    expect(typeof decodeJwt(id).header.pqs).toBe("string");
  });

  it("pq: JWS compacto ML-DSA-65; un verificador clásico lo rechaza y el pq lo acepta", async () => {
    const tokens = await tokensOf(pq);
    const at = String(tokens.access_token);
    expect(decodeJwt(at).header).toMatchObject({ alg: "ML-DSA-65", typ: "at+jwt" });
    expect(await verify(at, "pq")).toEqual(["ML-DSA-65"]);
    expect(() =>
      verifyAccessTokenStrict({
        token: at,
        jwks: [] as never,
        issuer: ISSUER,
        audience: AUDIENCE,
        now: t.clock.nowSeconds(),
      }),
    ).toThrow();
    expect(decodeJwt(String(tokens.id_token)).header).toMatchObject({ alg: "ML-DSA-65" });
  });

  it("la introspección verifica con la política del cliente y userinfo acepta los tres", async () => {
    for (const c of [classic, hybrid, pq]) {
      const tokens = await tokensOf(c);
      const at = String(tokens.access_token);
      expect(await introspect(at)).toMatchObject({ active: true, client_id: c.clientId });
      await http().get("/userinfo").set("Authorization", `Bearer ${at}`).expect(200);
    }
  });

  it("fallo cerrado: un ES256 pelado contra un cliente hybrid o pq no es un token activo", async () => {
    const keys = t.app.get(SigningKeysService);
    const now = t.clock.nowSeconds();
    const forged = (clientId: string): Promise<string> =>
      keys.withActiveKey((k) =>
        signAccessToken({
          privateKey: k.privateKey,
          kid: k.kid,
          alg: k.alg,
          issuer: ISSUER,
          audience: AUDIENCE,
          subject: world.user.publicId,
          tenantId: world.tenant.publicId,
          clientId,
          ttlSeconds: 600,
          now,
        }),
      );
    for (const c of [hybrid, pq]) {
      expect(await introspect(await forged(c.clientId))).toEqual({ active: false });
    }
    // quitarle la firma PQ a un token hybrid tampoco sirve: ES256 queda inválido y la PQ falta
    const published = await jwks();
    const hybridTokens = await tokensOf(hybrid);
    const parts = String(hybridTokens.access_token).split(".");
    expect(() =>
      verifyTokenProfile({
        token: withoutPqs(parts),
        profile: "hybrid",
        jwks: published,
        issuer: ISSUER,
        audience: AUDIENCE,
        now,
      }),
    ).toThrow(expect.objectContaining({ code: "INVALID_SIGNATURE" }) as GuardianError);
  });

  it("el perfil del tenant lo heredan los clientes sin perfil propio; las sesiones BFF quedan en classic", async () => {
    const row = t.prisma.tenant.rows.find((r) => r.id === world.tenant.id);
    if (row === undefined) throw new Error("falta el tenant");
    row.tokenProfile = "pq";
    try {
      const inherited = await tokensOf(classic);
      expect(decodeJwt(String(inherited.access_token)).header).toMatchObject({
        alg: "ML-DSA-65",
      });
      const bff = await seedClient(t, world, { cookieSession: true });
      const flow = await obtainCode(t, { client: bff, scope: "openid reports:read" });
      const res = await redeem(t, bff, flow).expect(200);
      const cookie = String(
        ([] as string[]).concat(res.headers["set-cookie"] ?? []).find((c) => c.includes("gdn_at")),
      );
      const value = /gdn_at=([^;]+)/.exec(cookie)?.[1] ?? "";
      expect(decodeJwt(value).header).toMatchObject({ alg: "ES256" });
    } finally {
      row.tokenProfile = "classic";
    }
  });

  it("emite el fixture de interoperabilidad para el core Node y el core Java", async () => {
    const entries: Record<string, unknown>[] = [];
    for (const [profile, client] of [
      ["classic", classic],
      ["hybrid", hybrid],
      ["pq", pq],
    ] as const) {
      const tokens = await tokensOf(client);
      entries.push({
        profile,
        client_id: client.clientId,
        access_token: tokens.access_token,
        id_token: tokens.id_token,
      });
    }
    const now = t.clock.nowSeconds();
    const keys = await jwks();
    // se verifica acá mismo con el core, igual que lo harán Node y Java sobre el archivo
    for (const e of entries) {
      const profile = String(e.profile) as PqProfile;
      verifyTokenProfile({
        token: String(e.access_token),
        profile: profile === "pq" ? "pq" : profile,
        jwks: keys,
        issuer: ISSUER,
        audience: AUDIENCE,
        now,
      });
    }
    const fixture = {
      generator: "auth-server",
      note: "tokens emitidos por el servidor con claves efímeras de prueba (spec/PQ-PROFILES §13)",
      issuer: ISSUER,
      audience: AUDIENCE,
      now,
      jwks: { keys },
      tokens: entries,
    };
    if (process.env.GUARDIAN_WRITE_CROSS === "1") {
      mkdirSync(dirname(CROSS), { recursive: true });
      writeFileSync(CROSS, `${JSON.stringify(fixture, null, 2)}\n`);
    }
    expect(existsSync(CROSS) || process.env.GUARDIAN_WRITE_CROSS === "1").toBe(true);
    if (existsSync(CROSS)) {
      const committed = asObject(JSON.parse(readFileSync(CROSS, "utf8")));
      expect(committed.generator).toBe("auth-server");
    }
  });
});

/** Quita la firma PQ del header de un token hybrid (la firma ES256 queda inválida, y falta la PQ). */
function withoutPqs(parts: string[]): string {
  const header = asObject(JSON.parse(Buffer.from(parts[0] ?? "", "base64url").toString()));
  const rest = { ...header };
  delete rest.pqs;
  const h = Buffer.from(JSON.stringify(rest)).toString("base64url");
  return `${h}.${parts[1] ?? ""}.${parts[2] ?? ""}`;
}
