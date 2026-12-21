import { generateKeyPairSync, createVerify } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import type { AppConfig } from "../../core/config";
import { OutboundError, type OutboundService } from "../outbound/outbound.service";
import type { AndroidAttestConfig } from "./attestation-config";
import { AttestError } from "./app-attest";
import {
  AttestUnavailable,
  GOOGLE_TOKEN_URL,
  PLAY_INTEGRITY_BASE,
  PlayIntegrityService,
  checkIntegrityVerdict,
} from "./play-integrity.service";

const NOW = new Date("2026-12-21T12:00:00Z").getTime();
const CERT_HEX = "ab".repeat(32);
const CHALLENGE = "desafio-abc";
const CFG: AndroidAttestConfig = {
  packageName: "com.example.app",
  certSha256: [CERT_HEX],
  requireDeviceIntegrity: "device",
  requirePlayRecognized: true,
};

const payload = (over: Record<string, unknown> = {}) => ({
  requestDetails: {
    requestPackageName: "com.example.app",
    nonce: CHALLENGE,
    timestampMillis: String(NOW - 10_000),
  },
  appIntegrity: {
    appRecognitionVerdict: "PLAY_RECOGNIZED",
    packageName: "com.example.app",
    certificateSha256Digest: [Buffer.from(CERT_HEX, "hex").toString("base64url")],
  },
  deviceIntegrity: { deviceRecognitionVerdict: ["MEETS_DEVICE_INTEGRITY"] },
  ...over,
});

const reason = (fn: () => void): string => {
  try {
    fn();
  } catch (e) {
    return e instanceof AttestError ? e.code : `OTRO:${String(e)}`;
  }
  return "OK";
};

describe("checkIntegrityVerdict", () => {
  const check =
    (p: unknown, cfg = CFG) =>
    () => {
      checkIntegrityVerdict(p, cfg, [CHALLENGE], NOW);
    };

  it("veredicto correcto", () => {
    expect(reason(check(payload()))).toBe("OK");
  });

  it("paquete distinto (de la petición o de la app)", () => {
    const p = payload();
    expect(
      reason(
        check({
          ...p,
          requestDetails: { ...p.requestDetails, requestPackageName: "com.otra.app" },
        }),
      ),
    ).toBe("ANDROID_PACKAGE");
    expect(
      reason(check({ ...p, appIntegrity: { ...p.appIntegrity, packageName: "com.otra.app" } })),
    ).toBe("ANDROID_PACKAGE");
  });

  it("nonce distinto o ausente", () => {
    const p = payload();
    expect(reason(check({ ...p, requestDetails: { ...p.requestDetails, nonce: "otro" } }))).toBe(
      "ANDROID_NONCE",
    );
    expect(reason(check({ ...p, requestDetails: { ...p.requestDetails, nonce: undefined } }))).toBe(
      "ANDROID_NONCE",
    );
  });

  it("token viejo o del futuro", () => {
    const p = payload();
    const at = (ms: number) => ({
      ...p,
      requestDetails: { ...p.requestDetails, timestampMillis: String(ms) },
    });
    expect(reason(check(at(NOW - 5 * 60_000 - 1)))).toBe("ANDROID_STALE");
    expect(reason(check(at(NOW + 120_000)))).toBe("ANDROID_STALE");
    expect(reason(check(at(NaN)))).toBe("ANDROID_STALE");
    expect(reason(check(at(NOW - 4 * 60_000)))).toBe("OK");
  });

  it("app no reconocida solo importa si se exige", () => {
    const p = payload();
    const unrecognized = {
      ...p,
      appIntegrity: { ...p.appIntegrity, appRecognitionVerdict: "UNRECOGNIZED_VERSION" },
    };
    expect(reason(check(unrecognized))).toBe("ANDROID_NOT_RECOGNIZED");
    expect(reason(check(unrecognized, { ...CFG, requirePlayRecognized: false }))).toBe("OK");
  });

  it("certificado de firma distinto o ausente", () => {
    const p = payload();
    const other = Buffer.from("cd".repeat(32), "hex").toString("base64url");
    expect(
      reason(
        check({ ...p, appIntegrity: { ...p.appIntegrity, certificateSha256Digest: [other] } }),
      ),
    ).toBe("ANDROID_CERT");
    expect(
      reason(
        check({ ...p, appIntegrity: { ...p.appIntegrity, certificateSha256Digest: undefined } }),
      ),
    ).toBe("ANDROID_CERT");
  });

  it("integridad del dispositivo insuficiente según el nivel exigido", () => {
    const verdict = (...v: string[]) => ({
      ...payload(),
      deviceIntegrity: { deviceRecognitionVerdict: v },
    });
    expect(reason(check(verdict("MEETS_BASIC_INTEGRITY")))).toBe("ANDROID_DEVICE_INTEGRITY");
    expect(reason(check(verdict()))).toBe("ANDROID_DEVICE_INTEGRITY");
    expect(reason(check(verdict("MEETS_STRONG_INTEGRITY")))).toBe("OK");
    const strong = { ...CFG, requireDeviceIntegrity: "strong" as const };
    expect(reason(check(verdict("MEETS_DEVICE_INTEGRITY"), strong))).toBe(
      "ANDROID_DEVICE_INTEGRITY",
    );
    expect(reason(check(verdict("MEETS_STRONG_INTEGRITY"), strong))).toBe("OK");
    const basic = { ...CFG, requireDeviceIntegrity: "basic" as const };
    expect(reason(check(verdict("MEETS_BASIC_INTEGRITY"), basic))).toBe("OK");
  });

  it("payload que no es un objeto", () => {
    expect(reason(check(undefined))).toBe("ANDROID_PAYLOAD");
    expect(reason(check("x"))).toBe("ANDROID_PAYLOAD");
  });
});

// --- con Google simulado

const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const SERVICE_ACCOUNT = JSON.stringify({
  client_email: "robot@example-project.iam.gserviceaccount.com",
  private_key: privateKey.export({ type: "pkcs8", format: "pem" }),
});

interface Call {
  readonly url: string;
  readonly body: string;
  readonly headers: Record<string, string>;
}

function build(
  respond: (call: Call) => { status: number; json?: unknown } | Error,
  account: string | null = SERVICE_ACCOUNT,
) {
  const calls: Call[] = [];
  const outbound = {
    request: vi.fn((url: string, req: { body: string; headers: Record<string, string> }) => {
      const call = { url, body: req.body, headers: req.headers };
      calls.push(call);
      const r = respond(call);
      if (r instanceof Error) return Promise.reject(r);
      return Promise.resolve({
        status: r.status,
        headers: new Headers(),
        body: Buffer.from(JSON.stringify(r.json ?? {})),
      });
    }),
  } as unknown as OutboundService;
  const config = {
    attestation: {
      playServiceAccountFile: undefined,
      playServiceAccountJson: account ?? undefined,
    },
  } as unknown as AppConfig;
  const clock = { nowDate: () => new Date(NOW) } as never;
  return { svc: new PlayIntegrityService(config, outbound, clock), calls };
}

const google =
  (decoded: unknown = payload()) =>
  (call: Call) =>
    call.url === GOOGLE_TOKEN_URL
      ? { status: 200, json: { access_token: "tok-1", expires_in: 3600 } }
      : { status: 200, json: { tokenPayloadExternal: decoded } };

describe("PlayIntegrityService", () => {
  it("firma el JWT RS256 de la cuenta de servicio, decodifica y valida", async () => {
    const { svc, calls } = build(google());
    await svc.verify(CFG, "integrity.token", [CHALLENGE]);
    const [auth, decode] = calls;
    expect(auth?.url).toBe(GOOGLE_TOKEN_URL);
    const params = new URLSearchParams(auth?.body);
    expect(params.get("grant_type")).toBe("urn:ietf:params:oauth:grant-type:jwt-bearer");
    const jwt = params.get("assertion") ?? "";
    const [h = "", p = "", s = ""] = jwt.split(".");
    const decodeJson = (part: string): Record<string, unknown> =>
      JSON.parse(Buffer.from(part, "base64url").toString()) as Record<string, unknown>;
    expect(decodeJson(h).alg).toBe("RS256");
    const claims = decodeJson(p);
    expect(claims.scope).toBe("https://www.googleapis.com/auth/playintegrity");
    expect(claims.aud).toBe(GOOGLE_TOKEN_URL);
    expect(createVerify("RSA-SHA256").update(`${h}.${p}`).verify(publicKey, s, "base64url")).toBe(
      true,
    );
    expect(decode?.url).toBe(`${PLAY_INTEGRITY_BASE}/com.example.app:decodeIntegrityToken`);
    expect(decode?.headers.Authorization).toBe("Bearer tok-1");
    expect(JSON.parse(decode?.body ?? "{}")).toEqual({ integrity_token: "integrity.token" });
  });

  it("cachea el access token hasta que vence", async () => {
    const { svc, calls } = build(google());
    await svc.verify(CFG, "t1", [CHALLENGE]);
    await svc.verify(CFG, "t2", [CHALLENGE]);
    expect(calls.filter((c) => c.url === GOOGLE_TOKEN_URL)).toHaveLength(1);
    expect(calls.filter((c) => c.url !== GOOGLE_TOKEN_URL)).toHaveLength(2);
  });

  it.each([
    [
      "paquete distinto",
      payload({ requestDetails: { ...payload().requestDetails, requestPackageName: "x.y" } }),
      "ANDROID_PACKAGE",
    ],
    [
      "nonce distinto",
      payload({ requestDetails: { ...payload().requestDetails, nonce: "otro" } }),
      "ANDROID_NONCE",
    ],
    [
      "token viejo",
      payload({
        requestDetails: { ...payload().requestDetails, timestampMillis: String(NOW - 3_600_000) },
      }),
      "ANDROID_STALE",
    ],
    [
      "certificado distinto",
      payload({ appIntegrity: { ...payload().appIntegrity, certificateSha256Digest: ["zzz"] } }),
      "ANDROID_CERT",
    ],
    [
      "integridad insuficiente",
      payload({ deviceIntegrity: { deviceRecognitionVerdict: [] } }),
      "ANDROID_DEVICE_INTEGRITY",
    ],
  ])("veredicto con %s", async (_n, decoded, code) => {
    const { svc } = build(google(decoded));
    await expect(svc.verify(CFG, "t", [CHALLENGE])).rejects.toMatchObject({ code });
  });

  it("Google responde 400: el token es inválido (culpa de la app)", async () => {
    const { svc } = build((c) => (c.url === GOOGLE_TOKEN_URL ? google()(c) : { status: 400 }));
    await expect(svc.verify(CFG, "t", [CHALLENGE])).rejects.toMatchObject({
      code: "ANDROID_TOKEN",
    });
  });

  it("red caída, 403/429 o sin cuenta de servicio: no se pudo verificar", async () => {
    const down = build(() => new OutboundError("NETWORK"));
    await expect(down.svc.verify(CFG, "t", [CHALLENGE])).rejects.toBeInstanceOf(AttestUnavailable);
    await expect(down.svc.verify(CFG, "t", [CHALLENGE])).rejects.toMatchObject({
      code: "OUTBOUND_NETWORK",
    });
    for (const status of [403, 429]) {
      const { svc } = build((c) => (c.url === GOOGLE_TOKEN_URL ? google()(c) : { status }));
      await expect(svc.verify(CFG, "t", [CHALLENGE])).rejects.toMatchObject({
        code: `ANDROID_GOOGLE_${String(status)}`,
      });
    }
    const none = build(google(), null);
    await expect(none.svc.verify(CFG, "t", [CHALLENGE])).rejects.toMatchObject({
      code: "ANDROID_NO_SERVICE_ACCOUNT",
    });
    const broken = build(google(), "{no es json");
    await expect(broken.svc.verify(CFG, "t", [CHALLENGE])).rejects.toBeInstanceOf(
      AttestUnavailable,
    );
    const authFails = build(() => ({ status: 401 }));
    await expect(authFails.svc.verify(CFG, "t", [CHALLENGE])).rejects.toMatchObject({
      code: "ANDROID_GOOGLE_AUTH",
    });
  });
});
