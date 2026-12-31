// Grant `urn:guardian:grant-type:app-attestation` (e2e sin base): desafío sin estado y de un solo uso,
// canje Android (Play Integrity simulado) e iOS (App Attest con CA de prueba), modos enforce, shadow y
// off, claims y TTL, scopes, DPoP, rate limit por IP, tope duro por cliente y freno por fallos.
import request from "supertest";
import { vi } from "vitest";
import { AttestError } from "../../src/modules/attestation/app-attest";
import { AppleRoots } from "../../src/modules/attestation/app-attestation.service";
import {
  AttestUnavailable,
  PlayIntegrityService,
} from "../../src/modules/attestation/play-integrity.service";
import { APP_ATTESTATION_CHALLENGE_TTL_SECONDS } from "../../src/modules/grants/app-attestation-challenge.service";
import { createTestApp, type TestApp } from "../support/app";
import {
  makeAssertion,
  makeAttestation,
  makeCa,
  makeDevice,
  type TestDevice,
} from "../support/app-attest-fixtures";
import { bodyOf, type JsonObject } from "../support/http";
import {
  AUDIENCE,
  basic,
  decodeJwt,
  dpopProof,
  ecKeyPair,
  seedClient,
  seedConfidential,
  seedWorld,
  tokenRequest,
  verifyAccessToken,
  type ClientSeed,
  type World,
} from "../support/oauth-fixtures";

const GRANT = "urn:guardian:grant-type:app-attestation";
const TEAM = "ABCDE12345";
const BUNDLE = "com.example.app";
const IOS = { teamId: TEAM, bundleId: BUNDLE, environment: "production" };
const ANDROID = {
  packageName: "com.example.app",
  certSha256: ["ab".repeat(32)],
  requireDeviceIntegrity: "device",
  requirePlayRecognized: true,
};

const ca = makeCa();
let t: TestApp;
let world: World;

async function boot(overrides: Record<string, string> = {}): Promise<void> {
  t = await createTestApp({
    THROTTLE_LIMIT: "100000",
    APP_ATTESTATION_IP_RATE_LIMIT: "100000",
    APP_ATTESTATION_CLIENT_RATE_LIMIT: "0",
    APP_ATTESTATION_CLIENT_FAILURE_LIMIT: "100000",
    ...overrides,
  });
  t.app.get(AppleRoots).useForTest([ca.root]);
  world = await seedWorld(t);
}

const app = (mode: string | null, over: Record<string, unknown> = {}): Promise<ClientSeed> =>
  seedClient(t, world, {
    applicationType: "native",
    redirectUris: [],
    allowedOrigins: [],
    grantTypes: [GRANT],
    scopes: ["catalog:read", "catalog:write"],
    attestation: mode === null ? null : { mode, android: ANDROID, ios: IOS },
    ...over,
  });

const askChallenge = (clientId: string) =>
  request(t.app.getHttpServer())
    .post("/v1/native/attestation/challenge")
    .send({ client_id: clientId });

async function challengeFor(client: ClientSeed): Promise<string> {
  const res = await askChallenge(client.clientId).expect(200);
  return String(bodyOf(res).challenge);
}

const exchange = (client: ClientSeed, body: Record<string, string>) =>
  tokenRequest(t, { grant_type: GRANT, client_id: client.clientId, ...body });

const android = (client: ClientSeed, challenge: string, token = "token.de.integridad") =>
  exchange(client, { challenge, platform: "android", integrity_token: token });

const playOk = () =>
  vi.spyOn(t.app.get(PlayIntegrityService), "verify").mockResolvedValue(undefined);
const playFails = (e: Error) =>
  vi.spyOn(t.app.get(PlayIntegrityService), "verify").mockRejectedValue(e);

const claimsOf = (res: { body: unknown }): JsonObject =>
  decodeJwt(String((res.body as JsonObject).access_token)).payload;

const attestAudits = (): { code: string; reason: string }[] =>
  t.prisma.auditEvent.rows
    .filter((r) => r.action === "native.attestation")
    .map((r) => ({ code: String(r.code), reason: String(r.reason) }));

afterEach(async () => {
  vi.restoreAllMocks();
  await t.app.close();
});

describe("desafío", () => {
  beforeEach(() => boot());

  it("emite un desafío base64url, ligado al cliente, con su vencimiento", async () => {
    const client = await app("enforce");
    const res = await askChallenge(client.clientId).expect(200);
    expect(bodyOf(res)).toEqual({
      challenge: expect.stringMatching(/^[A-Za-z0-9_-]{70}$/) as unknown,
      expires_in: APP_ATTESTATION_CHALLENGE_TTL_SECONDS,
    });
    expect(await challengeFor(client)).not.toBe(bodyOf(res).challenge);
  });

  it("cliente inexistente, sin el grant, web o con la atestación apagada: la misma respuesta", async () => {
    const denied = [
      { clientId: "no-existe" },
      await app("enforce", { grantTypes: ["authorization_code"] }),
      await app("enforce", { applicationType: "web" }),
      await app("enforce", { status: "inactive" }),
      await app("off"),
      await app(null),
    ];
    for (const client of denied) {
      const res = await askChallenge(client.clientId).expect(403);
      expect(bodyOf(res)).toEqual({
        error: "unauthorized_client",
        error_description: "El cliente no está autorizado para el login nativo.",
      });
    }
  });
});

describe("canje Android", () => {
  beforeEach(() => boot());

  it("emite un token de cliente con amr, att, att_verdict, TTL 600 y sin refresh", async () => {
    const spy = playOk();
    const client = await app("enforce");
    const challenge = await challengeFor(client);
    const res = await android(client, challenge).expect(200);
    expect(spy).toHaveBeenCalledWith(
      expect.objectContaining({ packageName: "com.example.app" }),
      "token.de.integridad",
      [challenge],
    );
    const body = bodyOf(res);
    expect(body).toMatchObject({
      token_type: "Bearer",
      expires_in: 600,
      scope: "catalog:read catalog:write",
    });
    expect(body.refresh_token).toBeUndefined();
    expect(body.id_token).toBeUndefined();
    const claims = await verifyAccessToken(t, String(body.access_token), AUDIENCE);
    expect(claims).toMatchObject({
      sub: client.clientId,
      client_id: client.clientId,
      amr: ["attest"],
      att: "android",
      att_verdict: "pass",
    });
    expect(Number(claims.exp) - Number(claims.iat)).toBe(600);
    expect(attestAudits()).toContainEqual({
      code: "APP_ATTESTATION_VERIFIED",
      reason: "ANDROID",
    });
  });

  it("scope: solo un subconjunto del cliente; un pedido inválido no quema el desafío", async () => {
    playOk();
    const client = await app("enforce");
    const challenge = await challengeFor(client);
    const base = { challenge, platform: "android", integrity_token: "a.b.c" };
    const bad = await exchange(client, { ...base, scope: "admin" }).expect(400);
    expect(bodyOf(bad).error).toBe("invalid_scope");
    const res = await exchange(client, { ...base, scope: "catalog:read" }).expect(200);
    expect(bodyOf(res).scope).toBe("catalog:read");
  });

  it("desafío reusado, vencido, de otro cliente o alterado: invalid_grant", async () => {
    playOk();
    const client = await app("enforce");
    const other = await app("enforce");
    const used = await challengeFor(client);
    await android(client, used, "uno.a.b").expect(200);
    const foreign = await challengeFor(other);
    const expired = await challengeFor(client);
    // Misma secuencia de bytes con otra codificación del último carácter: no puede "renovar" el uso.
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const twin = used.slice(0, -1) + (alphabet[alphabet.indexOf(used.slice(-1)) ^ 1] ?? "");
    for (const challenge of [used, foreign, twin, "x".repeat(70)]) {
      const res = await android(client, challenge, "dos.a.b").expect(400);
      expect(bodyOf(res).error).toBe("invalid_grant");
    }
    t.clock.advanceSeconds(APP_ATTESTATION_CHALLENGE_TTL_SECONDS);
    const res = await android(client, expired, "tres.a.b").expect(400);
    expect(bodyOf(res).error).toBe("invalid_grant");
    expect(attestAudits().map((a) => a.reason)).toEqual(
      expect.arrayContaining(["CHALLENGE_REPLAY", "CHALLENGE_INVALID", "CHALLENGE_EXPIRED"]),
    );
  });

  it("enforce: prueba mala, ausente o repetida es invalid_grant; Google caído es 503", async () => {
    const client = await app("enforce");
    const spy = playFails(new AttestError("ANDROID_NONCE"));
    const bad = await android(client, await challengeFor(client)).expect(400);
    expect(bodyOf(bad).error).toBe("invalid_grant");
    const missing = await exchange(client, {
      challenge: await challengeFor(client),
      platform: "android",
    }).expect(400);
    expect(bodyOf(missing).error).toBe("invalid_grant");
    spy.mockResolvedValue(undefined);
    await android(client, await challengeFor(client)).expect(200);
    await android(client, await challengeFor(client)).expect(400);
    spy.mockRejectedValue(new AttestUnavailable("OUTBOUND_NETWORK"));
    const down = await android(client, await challengeFor(client), "otro.a.b").expect(503);
    expect(bodyOf(down).error).toBe("temporarily_unavailable");
    expect(attestAudits().map((a) => a.reason)).toEqual(
      expect.arrayContaining([
        "ANDROID_NONCE",
        "ATTEST_MISSING",
        "ANDROID_REPLAY",
        "OUTBOUND_NETWORK",
      ]),
    );
  });

  it("shadow: emite con att_verdict fail (prueba mala, ausente o proveedor caído)", async () => {
    const client = await app("shadow");
    const spy = playFails(new AttestError("ANDROID_CERT"));
    const bad = await android(client, await challengeFor(client)).expect(200);
    expect(claimsOf(bad)).toMatchObject({ att: "android", att_verdict: "fail" });
    spy.mockRejectedValue(new AttestUnavailable("OUTBOUND_NETWORK"));
    expect(claimsOf(await android(client, await challengeFor(client)).expect(200))).toMatchObject({
      att_verdict: "fail",
    });
    const none = await exchange(client, {
      challenge: await challengeFor(client),
      platform: "ios",
    }).expect(200);
    expect(claimsOf(none)).toMatchObject({ att: "ios", att_verdict: "fail" });
  });

  it("off: el grant se rechaza; sin el grant, web o sin parámetros, también", async () => {
    playOk();
    const on = await app("enforce");
    const challenge = await challengeFor(on);
    for (const client of [
      await app("off"),
      await app(null),
      await app("enforce", { applicationType: "web" }),
      await app("enforce", { grantTypes: ["authorization_code"] }),
    ]) {
      const res = await android(client, challenge).expect(400);
      expect(bodyOf(res).error).toBe("unauthorized_client");
    }
    const noPlatform = await exchange(on, { challenge }).expect(400);
    expect(bodyOf(noPlatform).error).toBe("invalid_request");
    const noChallenge = await exchange(on, { platform: "android" }).expect(400);
    expect(bodyOf(noChallenge).error).toBe("invalid_request");
  });
});

describe("token-exchange", () => {
  beforeEach(() => boot());

  it("un token por atestación no sirve como subject_token ni como actor_token", async () => {
    playOk();
    const client = await app("enforce");
    const res = await android(client, await challengeFor(client)).expect(200);
    const attToken = String(bodyOf(res).access_token);
    const svc = await seedConfidential(t, world, {
      grantTypes: ["client_credentials", "urn:ietf:params:oauth:grant-type:token-exchange"],
      scopes: ["catalog:read"],
    });
    const AT = "urn:ietf:params:oauth:token-type:access_token";
    const send = (body: Record<string, string>) =>
      request(t.app.getHttpServer())
        .post("/oauth2/token")
        .set("Authorization", basic(svc.clientId, svc.secret ?? ""))
        .type("form")
        .send({
          grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
          subject_token_type: AT,
          ...body,
        });
    const asSubject = await send({ subject_token: attToken }).expect(400);
    expect(bodyOf(asSubject).error).toBe("invalid_grant");
    const own = await tokenRequest(t, { grant_type: "client_credentials" })
      .set("Authorization", basic(svc.clientId, svc.secret ?? ""))
      .expect(200);
    const asActor = await send({
      subject_token: String(bodyOf(own).access_token),
      actor_token: attToken,
      actor_token_type: AT,
    }).expect(400);
    expect(bodyOf(asActor).error).toBe("invalid_grant");
  });
});

describe("canje iOS", () => {
  beforeEach(() => boot());

  const attest = (client: ClientSeed, device: TestDevice, challenge: string) =>
    exchange(client, {
      challenge,
      platform: "ios",
      key_id: device.keyId,
      attestation_object: makeAttestation({
        ca,
        device,
        teamId: TEAM,
        bundleId: BUNDLE,
        challenge,
      }),
    });
  const assert = (client: ClientSeed, device: TestDevice, challenge: string, counter: number) =>
    exchange(client, {
      challenge,
      platform: "ios",
      key_id: device.keyId,
      assertion: makeAssertion({ device, teamId: TEAM, bundleId: BUNDLE, challenge, counter }),
    });

  it("attestation_object la primera vez y assertion después, con contador creciente", async () => {
    const client = await app("enforce");
    const device = makeDevice();
    const first = await attest(client, device, await challengeFor(client)).expect(200);
    expect(claimsOf(first)).toMatchObject({ att: "ios", att_verdict: "pass", amr: ["attest"] });
    await assert(client, device, await challengeFor(client), 1).expect(200);
    const stale = await assert(client, device, await challengeFor(client), 1).expect(400);
    expect(bodyOf(stale).error).toBe("invalid_grant");
    expect(attestAudits().map((a) => a.reason)).toEqual(
      expect.arrayContaining(["IOS_ATTESTATION", "IOS_ASSERTION", "ASSERT_COUNTER"]),
    );
  });

  it("attestation_object y assertion a la vez son una prueba mal formada", async () => {
    const client = await app("enforce");
    const res = await exchange(client, {
      challenge: await challengeFor(client),
      platform: "ios",
      key_id: "aWQ=",
      attestation_object: "YQ==",
      assertion: "YQ==",
    }).expect(400);
    expect(bodyOf(res).error).toBe("invalid_grant");
    expect(attestAudits().map((a) => a.reason)).toContain("ATTEST_MALFORMED");
  });
});

describe("TTL y rate limit", () => {
  it("el TTL sale de APP_ATTESTATION_TOKEN_TTL_SECONDS", async () => {
    await boot({ APP_ATTESTATION_TOKEN_TTL_SECONDS: "60" });
    playOk();
    const client = await app("enforce", { accessTokenTtlSeconds: 900 });
    const res = await android(client, await challengeFor(client)).expect(200);
    expect(bodyOf(res).expires_in).toBe(60);
    const claims = claimsOf(res);
    expect(Number(claims.exp) - Number(claims.iat)).toBe(60);
  });

  it("límite por IP en el desafío y en el canje, con Retry-After", async () => {
    await boot({ APP_ATTESTATION_IP_RATE_LIMIT: "2" });
    playOk();
    const client = await app("enforce");
    const first = await challengeFor(client);
    const second = await challengeFor(client);
    const limited = await askChallenge(client.clientId).expect(429);
    expect(Number(limited.headers["retry-after"])).toBeGreaterThan(0);
    await android(client, first, "a.a.a").expect(200);
    await android(client, second, "b.b.b").expect(200);
    const res = await android(client, second, "c.c.c").expect(429);
    expect(bodyOf(res).error).toBe("temporarily_unavailable");
    expect(Number(res.headers["retry-after"])).toBeGreaterThan(0);
  });

  it("tope duro por cliente (APP_ATTESTATION_CLIENT_RATE_LIMIT > 0), independiente entre clientes", async () => {
    await boot({ APP_ATTESTATION_CLIENT_RATE_LIMIT: "1" });
    playOk();
    const a = await app("enforce");
    const b = await app("enforce");
    const challenge = await challengeFor(a);
    await askChallenge(a.clientId).expect(429);
    await askChallenge(b.clientId).expect(200);
    await android(a, challenge).expect(200);
    await android(a, challenge).expect(429);
  });
});

describe("freno por fallos del cliente", () => {
  const BAD = "x".repeat(70);
  const from = (ip: string) => ({ "X-Forwarded-For": ip });
  const challengeFrom = (client: ClientSeed, ip: string) =>
    askChallenge(client.clientId).set(from(ip));
  const androidFrom = (client: ClientSeed, ip: string, challenge: string, token = "t.o.k") =>
    android(client, challenge, token).set(from(ip));

  it("muchas IPs con pruebas malas agotan el cupo de fallos y un dispositivo de IP limpia igual obtiene token", async () => {
    await boot({ APP_ATTESTATION_CLIENT_FAILURE_LIMIT: "3", TRUSTED_PROXIES: "127.0.0.1" });
    const play = playOk();
    const client = await app("enforce");
    const other = await app("enforce");
    // ataque: desafío alterado y prueba rechazada desde IPs distintas
    for (const ip of ["198.51.100.1", "198.51.100.2"]) {
      await androidFrom(client, ip, BAD).expect(400);
    }
    play.mockRejectedValue(new AttestError("ANDROID_NONCE"));
    const c3 = String(bodyOf(await challengeFrom(client, "198.51.100.3").expect(200)).challenge);
    await androidFrom(client, "198.51.100.3", c3).expect(400);
    // cupo agotado: las IPs con fallos quedan frenadas en el canje y en el desafío, con Retry-After
    const blocked = await androidFrom(client, "198.51.100.1", BAD).expect(429);
    expect(Number(blocked.headers["retry-after"])).toBeGreaterThan(0);
    await challengeFrom(client, "198.51.100.3").expect(429);
    // una IP nueva del atacante gasta un intento y queda frenada
    await androidFrom(client, "198.51.100.4", BAD).expect(400);
    await androidFrom(client, "198.51.100.4", BAD).expect(429);
    // el dispositivo legítimo, desde una IP limpia, sigue verificando
    play.mockResolvedValue(undefined);
    const good = String(bodyOf(await challengeFrom(client, "203.0.113.7").expect(200)).challenge);
    const res = await androidFrom(client, "203.0.113.7", good).expect(200);
    expect(claimsOf(res)).toMatchObject({ att_verdict: "pass" });
    // el freno es por cliente: otro cliente no se entera
    const otherChallenge = await challengeFrom(other, "198.51.100.1").expect(200);
    await androidFrom(other, "198.51.100.1", String(bodyOf(otherChallenge).challenge)).expect(200);
  });

  it("los canjes exitosos, en shadow o con el proveedor caído no cuentan como fallos", async () => {
    await boot({ APP_ATTESTATION_CLIENT_FAILURE_LIMIT: "1", TRUSTED_PROXIES: "127.0.0.1" });
    const play = playOk();
    const enforce = await app("enforce");
    const shadow = await app("shadow");
    for (let i = 0; i < 3; i++) {
      const ch = String(bodyOf(await challengeFrom(enforce, "198.51.100.9").expect(200)).challenge);
      await androidFrom(enforce, "198.51.100.9", ch, `ok.${String(i)}.a`).expect(200);
    }
    play.mockRejectedValue(new AttestUnavailable("OUTBOUND_NETWORK"));
    const down = String(bodyOf(await challengeFrom(enforce, "198.51.100.9").expect(200)).challenge);
    await androidFrom(enforce, "198.51.100.9", down).expect(503);
    play.mockRejectedValue(new AttestError("ANDROID_CERT"));
    for (let i = 0; i < 2; i++) {
      const ch = String(bodyOf(await challengeFrom(shadow, "198.51.100.9").expect(200)).challenge);
      await androidFrom(shadow, "198.51.100.9", ch, `sh.${String(i)}.a`).expect(200);
    }
    // ninguno contó: la misma IP sigue pidiendo desafíos en los dos clientes
    await challengeFrom(enforce, "198.51.100.9").expect(200);
    await challengeFrom(shadow, "198.51.100.9").expect(200);
  });
});

describe("DPoP", () => {
  beforeEach(() => boot());

  it("con prueba DPoP el token sale ligado (cnf.jkt) y token_type DPoP; sin prueba, Bearer", async () => {
    playOk();
    const client = await app("enforce");
    const key = ecKeyPair();
    const proof = dpopProof(key, {
      method: "POST",
      path: "/oauth2/token",
      iat: t.clock.nowSeconds(),
    });
    const res = await android(client, await challengeFor(client))
      .set("DPoP", proof)
      .expect(200);
    expect(bodyOf(res).token_type).toBe("DPoP");
    expect(claimsOf(res)).toMatchObject({ cnf: { jkt: expect.any(String) as unknown } });
    const plain = await android(client, await challengeFor(client), "otro.a.b").expect(200);
    expect(bodyOf(plain).token_type).toBe("Bearer");
    expect(claimsOf(plain).cnf).toBeUndefined();
  });

  it("con dpopRequired, sin prueba no hay token", async () => {
    playOk();
    const client = await app("enforce", { dpopRequired: true });
    const res = await android(client, await challengeFor(client)).expect(400);
    expect(bodyOf(res).error).toBe("invalid_dpop_proof");
  });
});
