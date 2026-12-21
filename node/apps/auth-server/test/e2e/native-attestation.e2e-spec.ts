// Atestación de app en el login nativo (oleada 20c, e2e sin base): modos off/shadow/enforce, App
// Attest de iOS con una CA de prueba (attestation y aserciones con contador) y Play Integrity con
// Google simulado. Verifica que en `enforce` el rechazo es genérico (403 `attestation_failed`) y que el
// motivo detallado queda solo en la auditoría.
import { hashPassword } from "@josepanz/guardian-core";
import request from "supertest";
import { vi } from "vitest";
import { AppleRoots } from "../../src/modules/attestation/app-attestation.service";
import {
  AttestUnavailable,
  PlayIntegrityService,
} from "../../src/modules/attestation/play-integrity.service";
import { AttestError } from "../../src/modules/attestation/app-attest";
import { createTestApp, type TestApp } from "../support/app";
import {
  makeAssertion,
  makeAttestation,
  makeCa,
  makeDevice,
  type TestDevice,
} from "../support/app-attest-fixtures";
import { bodyOf, type JsonObject } from "../support/http";
import { EMAIL, PASSWORD, newPkce, seedClient, type ClientSeed } from "../support/oauth-fixtures";

const SCHEME = "com.example.app:/oauth2redirect";
const TEAM = "ABCDE12345";
const BUNDLE = "com.example.app";
const IOS = { teamId: TEAM, bundleId: BUNDLE, environment: "production" };
const ANDROID = {
  packageName: "com.example.app",
  certSha256: ["ab".repeat(32)],
  requireDeviceIntegrity: "device",
  requirePlayRecognized: true,
};

let t: TestApp;
let seq = 0;
const ca = makeCa();
beforeAll(async () => {
  t = await createTestApp({
    THROTTLE_LIMIT: "100000",
    FORM_THROTTLE_LIMIT: "10000",
    TRUSTED_PROXIES: "127.0.0.1,::1,::ffff:127.0.0.1",
  });
  t.app.get(AppleRoots).useForTest([ca.root]);
});
afterAll(async () => {
  vi.restoreAllMocks();
  await t.app.close();
});

const post = (path: string, body: JsonObject, headers: Record<string, string> = {}) =>
  request(t.app.getHttpServer()).post(path).set(headers).send(body);

/** Tenant con una persona y un cliente nativo de confianza con la atestación indicada. */
async function seedNative(attestation: Record<string, unknown> | null): Promise<ClientSeed> {
  seq += 1;
  const tenant = await t.prisma.tenant.create({
    data: { slug: `att${String(seq)}`, name: `Att ${String(seq)}` },
  });
  const id = String(tenant.id);
  await t.prisma.identitySource.create({
    data: { tenantId: id, kind: "internal", name: "internal", priority: 10 },
  });
  const user = await t.prisma.user.create({
    data: { tenantId: id, email: EMAIL, emailVerified: true, displayName: "Ana" },
  });
  await t.prisma.userCredential.create({
    data: { userId: user.id, passwordHash: await hashPassword(PASSWORD) },
  });
  return seedClient(
    t,
    {
      tenant: { id, publicId: String(tenant.publicId), slug: `att${String(seq)}` },
      user: { id: "", publicId: "" },
    },
    {
      applicationType: "native",
      trustedFirstParty: true,
      redirectUris: [SCHEME],
      allowedOrigins: [],
      attestation,
    },
  );
}

async function start(client: ClientSeed): Promise<JsonObject> {
  const pkce = newPkce();
  const res = await post("/v1/native/login/start", {
    client_id: client.clientId,
    redirect_uri: SCHEME,
    scope: "openid profile email",
    code_challenge: pkce.challenge,
    code_challenge_method: "S256",
  }).expect(200);
  return bodyOf(res);
}

const challengeOf = (flow: JsonObject): string =>
  String((flow.attestation as JsonObject).challenge);

const login = (
  client: ClientSeed,
  flow: JsonObject,
  attestation?: JsonObject,
  headers: Record<string, string> = {},
) =>
  post(
    `/v1/native/login/${String(flow.flow_id)}/password`,
    {
      client_id: client.clientId,
      username: EMAIL,
      password: PASSWORD,
      ...(attestation === undefined ? {} : { attestation }),
    },
    headers,
  );

const attestAudits = (): { outcome: string; reason: string }[] =>
  t.prisma.auditEvent.rows
    .filter((r) => r.action === "native.attestation")
    .map((r) => ({ outcome: String(r.outcome), reason: String(r.reason) }));

function iosAttestation(device: TestDevice, flow: JsonObject): JsonObject {
  return {
    platform: "ios",
    key_id: device.keyId,
    attestation_object: makeAttestation({
      ca,
      device,
      teamId: TEAM,
      bundleId: BUNDLE,
      challenge: challengeOf(flow),
    }),
  };
}

function iosAssertion(
  device: TestDevice,
  flow: JsonObject,
  counter: number,
  challenge = challengeOf(flow),
): JsonObject {
  return {
    platform: "ios",
    key_id: device.keyId,
    assertion: makeAssertion({ device, teamId: TEAM, bundleId: BUNDLE, challenge, counter }),
  };
}

describe("atestación: off, shadow y enforce sin prueba", () => {
  it("off (sin config): no se anuncia ni se exige nada", async () => {
    const client = await seedNative(null);
    const flow = await start(client);
    expect(flow.attestation).toEqual({ required: false });
    const res = await login(client, flow).expect(200);
    expect(bodyOf(res).next).toBe("done");
    expect(attestAudits()).toEqual([]);
  });

  it("off explícito con plataformas cargadas tampoco exige", async () => {
    const client = await seedNative({ mode: "off", ios: IOS });
    const flow = await start(client);
    expect(flow.attestation).toEqual({ required: false });
    await login(client, flow).expect(200);
  });

  it("enforce sin prueba: 403 genérico y motivo solo en la auditoría", async () => {
    const client = await seedNative({ mode: "enforce", ios: IOS });
    const flow = await start(client);
    expect(flow.attestation).toMatchObject({ required: true });
    expect(challengeOf(flow).length).toBeGreaterThan(20);
    const res = await login(client, flow).expect(403);
    expect(bodyOf(res)).toEqual({
      error: "attestation_failed",
      error_description: "No se pudo verificar la integridad de la aplicación.",
    });
    expect(attestAudits()).toContainEqual({ outcome: "failure", reason: "ATTEST_MISSING" });
    // Nunca se llegó a verificar la contraseña: el flujo sigue vivo y acepta una prueba buena.
  });

  it("enforce con prueba mal formada: mismo 403", async () => {
    const client = await seedNative({ mode: "enforce", ios: IOS });
    const flow = await start(client);
    await login(client, flow, { platform: "windows" }).expect(403);
    await login(client, flow, undefined, { "Guardian-App-Attestation": "{no-json" }).expect(403);
    expect(attestAudits().filter((a) => a.reason === "ATTEST_MALFORMED")).toHaveLength(2);
  });

  it("shadow sin prueba: sigue y deja el rastro auditado", async () => {
    const client = await seedNative({ mode: "shadow", ios: IOS });
    const flow = await start(client);
    expect(flow.attestation).toMatchObject({ required: false });
    expect(typeof challengeOf(flow)).toBe("string");
    const res = await login(client, flow).expect(200);
    expect(bodyOf(res).next).toBe("done");
    expect(attestAudits()).toContainEqual({ outcome: "failure", reason: "ATTEST_MISSING" });
    const row = t.prisma.auditEvent.rows.find((r) => r.reason === "ATTEST_MISSING");
    expect(row?.code).toBe("APP_ATTESTATION_FAILED");
  });
});

describe("atestación iOS (App Attest)", () => {
  it("attestation de la clave y luego aserciones con contador creciente", async () => {
    const client = await seedNative({ mode: "enforce", ios: IOS });
    const device = makeDevice();

    // Primer uso: attestation_object (la clave queda registrada, contador 0).
    const flow1 = await start(client);
    const first = await login(client, flow1, iosAttestation(device, flow1)).expect(200);
    expect(bodyOf(first).next).toBe("done");
    expect(t.prisma.appAttestKey.rows).toHaveLength(1);
    expect(t.prisma.appAttestKey.rows[0]).toMatchObject({ counter: 0n, environment: "production" });
    expect(attestAudits()).toContainEqual({ outcome: "success", reason: "IOS_ATTESTATION" });

    // Aserción con contador 1 en otro flujo.
    const flow2 = await start(client);
    await login(client, flow2, iosAssertion(device, flow2, 1)).expect(200);
    expect(t.prisma.appAttestKey.rows[0]?.counter).toBe(1n);

    // Contador repetido (aunque la firma sea del flujo actual): rechazado.
    const flow3 = await start(client);
    await login(client, flow3, iosAssertion(device, flow3, 1)).expect(403);
    expect(attestAudits()).toContainEqual({ outcome: "failure", reason: "ASSERT_COUNTER" });
    // Contador menor: también.
    await login(client, flow3, iosAssertion(device, flow3, 0)).expect(403);
    // Contador mayor: pasa y el guardado avanza al nuevo valor.
    await login(client, flow3, iosAssertion(device, flow3, 5)).expect(200);
    expect(t.prisma.appAttestKey.rows[0]?.counter).toBe(5n);
  });

  it("acepta contadores uint32 mayores a int32 (BIGINT) y rechaza más de 2^32-1", async () => {
    const client = await seedNative({ mode: "enforce", ios: IOS });
    const device = makeDevice();
    const f0 = await start(client);
    await login(client, f0, iosAttestation(device, f0)).expect(200);
    const f1 = await start(client);
    await login(client, f1, iosAssertion(device, f1, 4_294_967_295)).expect(200);
    expect(t.prisma.appAttestKey.rows.find((r) => r.clientId === client.id)?.counter).toBe(
      4_294_967_295n,
    );
    const f2 = await start(client);
    await login(client, f2, iosAssertion(device, f2, 4_294_967_295)).expect(403);
  });

  it("una aserción firmada para otro flujo no sirve (desafío ligado al flujo)", async () => {
    const client = await seedNative({ mode: "enforce", ios: IOS });
    const device = makeDevice();
    const f0 = await start(client);
    await login(client, f0, iosAttestation(device, f0)).expect(200);
    const mine = await start(client);
    const other = await start(client);
    expect(challengeOf(mine)).not.toBe(challengeOf(other));
    await login(client, mine, iosAssertion(device, mine, 1, challengeOf(other))).expect(403);
    expect(attestAudits()).toContainEqual({ outcome: "failure", reason: "ASSERT_SIGNATURE" });
  });

  it("la misma attestation no se reutiliza en otro flujo ni la clave se duplica", async () => {
    const client = await seedNative({ mode: "enforce", ios: IOS });
    const device = makeDevice();
    const f1 = await start(client);
    const proof = iosAttestation(device, f1);
    await login(client, f1, proof).expect(200);
    const f2 = await start(client);
    await login(client, f2, proof).expect(403); // el desafío del flujo 2 es otro
    // Aun con el desafío correcto, esa clave ya está registrada.
    await login(client, f2, iosAttestation(device, f2)).expect(403);
    expect(attestAudits()).toContainEqual({ outcome: "failure", reason: "IOS_KEY_EXISTS" });
    expect(t.prisma.appAttestKey.rows.filter((r) => r.clientId === client.id)).toHaveLength(1);
  });

  it("clave desconocida, otro ambiente y attestation de una CA no confiable se rechazan", async () => {
    const client = await seedNative({ mode: "enforce", ios: IOS });
    const flow = await start(client);
    await login(client, flow, iosAssertion(makeDevice(), flow, 1)).expect(403);
    expect(attestAudits()).toContainEqual({ outcome: "failure", reason: "IOS_KEY_UNKNOWN" });
    const evil = makeCa();
    const device = makeDevice();
    const forged = makeAttestation({
      ca: evil,
      device,
      teamId: TEAM,
      bundleId: BUNDLE,
      challenge: challengeOf(flow),
    });
    await login(client, flow, {
      platform: "ios",
      key_id: device.keyId,
      attestation_object: forged,
    }).expect(403);
    expect(attestAudits()).toContainEqual({ outcome: "failure", reason: "CHAIN_ROOT" });
  });

  it("la prueba también puede ir en la cabecera Guardian-App-Attestation", async () => {
    const client = await seedNative({ mode: "enforce", ios: IOS });
    const device = makeDevice();
    const flow = await start(client);
    const header = Buffer.from(JSON.stringify(iosAttestation(device, flow))).toString("base64url");
    await login(client, flow, undefined, { "Guardian-App-Attestation": header }).expect(200);
  });

  it("enforce con solo Android configurado: una prueba de iOS no vale", async () => {
    const client = await seedNative({ mode: "enforce", android: ANDROID });
    const flow = await start(client);
    await login(client, flow, iosAttestation(makeDevice(), flow)).expect(403);
    expect(attestAudits()).toContainEqual({ outcome: "failure", reason: "IOS_NOT_CONFIGURED" });
  });
});

describe("atestación Android (Play Integrity simulado)", () => {
  const TOKEN = { platform: "android", integrity_token: "token.de.integridad" };

  it("veredicto bueno pasa y el mismo token no se reutiliza", async () => {
    const play = t.app.get(PlayIntegrityService);
    const spy = vi.spyOn(play, "verify").mockResolvedValue(undefined);
    const client = await seedNative({ mode: "enforce", android: ANDROID });
    const f1 = await start(client);
    await login(client, f1, TOKEN).expect(200);
    expect(spy).toHaveBeenCalledWith(
      expect.objectContaining({ packageName: "com.example.app" }),
      "token.de.integridad",
      expect.any(Array),
    );
    // El desafío del flujo llega al verificador como candidato.
    const candidates = spy.mock.calls[0]?.[2] ?? [];
    expect(candidates).toContain(challengeOf(f1));
    const f2 = await start(client);
    await login(client, f2, TOKEN).expect(403);
    expect(attestAudits()).toContainEqual({ outcome: "failure", reason: "ANDROID_REPLAY" });
    spy.mockRestore();
  });

  it("veredicto malo: 403 genérico con el motivo en la auditoría", async () => {
    const spy = vi
      .spyOn(t.app.get(PlayIntegrityService), "verify")
      .mockRejectedValue(new AttestError("ANDROID_NONCE"));
    const client = await seedNative({ mode: "enforce", android: ANDROID });
    const flow = await start(client);
    const res = await login(client, flow, TOKEN).expect(403);
    expect(bodyOf(res).error).toBe("attestation_failed");
    expect(attestAudits()).toContainEqual({ outcome: "failure", reason: "ANDROID_NONCE" });
    spy.mockRestore();
  });

  it("Google caído: enforce falla cerrado (503) y shadow sigue", async () => {
    const spy = vi
      .spyOn(t.app.get(PlayIntegrityService), "verify")
      .mockRejectedValue(new AttestUnavailable("OUTBOUND_NETWORK"));
    const enforced = await seedNative({ mode: "enforce", android: ANDROID });
    const f1 = await start(enforced);
    const res = await login(enforced, f1, TOKEN).expect(503);
    expect(bodyOf(res).error).toBe("temporarily_unavailable");
    expect(attestAudits()).toContainEqual({ outcome: "failure", reason: "OUTBOUND_NETWORK" });
    const shadow = await seedNative({ mode: "shadow", android: ANDROID });
    const f2 = await start(shadow);
    expect(bodyOf(await login(shadow, f2, TOKEN).expect(200)).next).toBe("done");
    spy.mockRestore();
  });

  it("sin cuenta de servicio configurada no se puede verificar: 503 en enforce", async () => {
    const client = await seedNative({ mode: "enforce", android: ANDROID });
    const flow = await start(client);
    await login(client, flow, TOKEN).expect(503);
    expect(attestAudits()).toContainEqual({
      outcome: "failure",
      reason: "ANDROID_NO_SERVICE_ACCOUNT",
    });
  });
});
