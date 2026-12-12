// Prueba de posesión `cnf` (CREDENTIAL-VERIFY §9): DPoP (RFC 9449) y mTLS (RFC 8705) sobre el
// pipeline con `jwtCredential`/`introspectionCredential`. Casos negativos: sin prueba, clave ajena,
// ath, htu, replay de jti, sin store, sin proveedor mTLS, thumbprint distinto, cnf desconocido.
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  GuardianPipeline,
  MemoryNonceStore,
  assertConfirmation,
  b64uEncode,
  introspectionCredential,
  jwkThumbprint,
  sha256B64u,
  type FetchLike,
  type GuardianRequest,
  type NonceStore,
} from "../src/index.js";

const NOW = 1_700_000_000;
const TOKEN = "t".repeat(40);
const pair = (): { privateKey: KeyObject; jwk: Record<string, string> } => {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  return { privateKey, jwk: publicKey.export({ format: "jwk" }) as Record<string, string> };
};
const holder = pair();
const JKT = jwkThumbprint(holder.jwk).thumbprint;

function proof(over: Record<string, unknown> = {}, who = holder): string {
  const h = b64uEncode(
    Buffer.from(JSON.stringify({ typ: "dpop+jwt", alg: "ES256", jwk: who.jwk })),
  );
  const p = b64uEncode(
    Buffer.from(
      JSON.stringify({
        htm: "GET",
        htu: "https://api.example.com/v1/items",
        iat: NOW,
        jti: `j-${String(Math.random())}`,
        ath: sha256B64u(TOKEN),
        ...over,
      }),
    ),
  );
  const sig = sign("sha256", Buffer.from(`${h}.${p}`), {
    key: who.privateKey,
    dsaEncoding: "ieee-p1363",
  });
  return `${h}.${p}.${b64uEncode(sig)}`;
}

const request = (headers: Record<string, string>): GuardianRequest => ({
  method: "GET",
  target: "/v1/items?x=1",
  headers: { host: "api.example.com", ...headers },
  body: new Uint8Array(0),
});
const ctx = (r: GuardianRequest) => ({ request: r, now: NOW });
const dpop = (store: NonceStore = new MemoryNonceStore(() => NOW)) => ({ dpop: { store } });

describe("assertConfirmation: sin cnf", () => {
  it("no exige nada", async () => {
    await expect(
      assertConfirmation({}, TOKEN, ctx(request({})), undefined),
    ).resolves.toBeUndefined();
  });
});

describe("DPoP (cnf.jkt)", () => {
  const claims = { cnf: { jkt: JKT } };
  it("acepta una prueba válida y rechaza su reuso (jti de un solo uso)", async () => {
    const store = new MemoryNonceStore(() => NOW);
    const r = request({ dpop: proof({ jti: "uno" }) });
    await assertConfirmation(claims, TOKEN, ctx(r), dpop(store));
    await expect(assertConfirmation(claims, TOKEN, ctx(r), dpop(store))).rejects.toMatchObject({
      code: "DPOP_REPLAYED",
    });
  });
  it("rechaza: sin prueba, clave ajena, ath, htu, htm, iat viejo y cabecera duplicada", async () => {
    const other = pair();
    const cases: [GuardianRequest, string][] = [
      [request({}), "DPOP_MISSING"],
      [request({ dpop: proof({}, other) }), "DPOP_KEY_MISMATCH"],
      [request({ dpop: proof({ ath: sha256B64u("otro") }) }), "DPOP_BAD_ATH"],
      [request({ dpop: proof({ htu: "https://evil.example.com/v1/items" }) }), "DPOP_BAD_HTU"],
      [request({ dpop: proof({ htm: "POST" }) }), "DPOP_BAD_HTM"],
      [request({ dpop: proof({ iat: NOW - 600 }) }), "DPOP_STALE"],
      [{ ...request({ dpop: proof() }), rawHeaders: ["DPoP", "a", "dpop", "b"] }, "DPOP_MISSING"],
    ];
    for (const [r, code] of cases) {
      await expect(assertConfirmation(claims, TOKEN, ctx(r), dpop())).rejects.toMatchObject({
        code,
      });
    }
  });
  it("sin configuración DPoP un token ligado se rechaza (fallo cerrado)", async () => {
    await expect(
      assertConfirmation(claims, TOKEN, ctx(request({ dpop: proof() })), undefined),
    ).rejects.toMatchObject({ code: "TOKEN_BOUND_UNSUPPORTED" });
  });
  it("sin store disponible es 503", async () => {
    const down: NonceStore = { consume: () => Promise.reject(new Error("caído")) };
    await expect(
      assertConfirmation(claims, TOKEN, ctx(request({ dpop: proof() })), dpop(down)),
    ).rejects.toMatchObject({ status: 503 });
  });
  it("htu sale de publicUrl cuando hay un proxy delante", async () => {
    const r = { ...request({ dpop: proof({ htu: "https://public.example.com/v1/items" }) }) };
    await assertConfirmation(claims, TOKEN, ctx(r), {
      dpop: {
        store: new MemoryNonceStore(() => NOW),
        publicUrl: () => "https://public.example.com/v1/items",
      },
    });
  });
  it("sin host y sin publicUrl se rechaza", async () => {
    const r: GuardianRequest = {
      method: "GET",
      target: "/x",
      headers: { dpop: proof() },
      body: new Uint8Array(0),
    };
    await expect(assertConfirmation(claims, TOKEN, ctx(r), dpop())).rejects.toMatchObject({
      status: 401,
    });
  });
});

describe("mTLS (cnf[x5t#S256])", () => {
  const thumb = sha256B64u("der-del-certificado");
  const claims = { cnf: { "x5t#S256": thumb } };
  it("acepta el thumbprint igual, también asíncrono", async () => {
    await assertConfirmation(claims, TOKEN, ctx(request({})), { mtlsThumbprint: () => thumb });
    await assertConfirmation(claims, TOKEN, ctx(request({})), {
      mtlsThumbprint: () => Promise.resolve(thumb),
    });
  });
  it("rechaza: sin proveedor, sin certificado y thumbprint distinto", async () => {
    await expect(
      assertConfirmation(claims, TOKEN, ctx(request({})), undefined),
    ).rejects.toMatchObject({
      code: "TOKEN_BOUND_UNSUPPORTED",
    });
    await expect(
      assertConfirmation(claims, TOKEN, ctx(request({})), { mtlsThumbprint: () => undefined }),
    ).rejects.toMatchObject({ code: "MTLS_NO_CERTIFICATE" });
    await expect(
      assertConfirmation(claims, TOKEN, ctx(request({})), {
        mtlsThumbprint: () => sha256B64u("otro"),
      }),
    ).rejects.toMatchObject({ code: "MTLS_KEY_MISMATCH" });
  });
  it("con ambos miembros exige las dos pruebas", async () => {
    const both = { cnf: { jkt: JKT, "x5t#S256": thumb } };
    const opts = { ...dpop(), mtlsThumbprint: () => sha256B64u("otro") };
    await expect(
      assertConfirmation(both, TOKEN, ctx(request({ dpop: proof() })), opts),
    ).rejects.toMatchObject({ code: "MTLS_KEY_MISMATCH" });
    await assertConfirmation(both, TOKEN, ctx(request({ dpop: proof() })), {
      ...dpop(),
      mtlsThumbprint: () => thumb,
    });
  });
});

describe("cnf desconocido o mal formado", () => {
  it("se rechaza", async () => {
    for (const cnf of [{ kid: "x" }, "texto", 5, null, []]) {
      await expect(
        assertConfirmation({ cnf }, TOKEN, ctx(request({})), {
          ...dpop(),
          mtlsThumbprint: () => "x",
        }),
      ).rejects.toMatchObject({ code: "TOKEN_BOUND_UNSUPPORTED" });
    }
  });
});

describe("integración con introspectionCredential", () => {
  it("el DPoP se verifica en cada request aunque la introspección esté cacheada", async () => {
    let calls = 0;
    const fetch: FetchLike = () => {
      calls += 1;
      return Promise.resolve(
        new Response(
          JSON.stringify({ active: true, sub: "u1", exp: NOW + 600, cnf: { jkt: JKT } }),
        ),
      );
    };
    const cred = introspectionCredential({
      introspectionUrl: "https://auth.example.com/oauth2/introspect",
      clientAuth: {},
      fetch,
      now: () => NOW,
      confirmation: dpop(),
    });
    const p = new GuardianPipeline({ credentials: [cred], now: () => NOW });
    const auth = (): GuardianRequest => request({ authorization: `DPoP ${TOKEN}`, dpop: proof() });
    await p.authenticate(auth());
    await p.authenticate(auth()); // introspección cacheada, prueba nueva
    expect(calls).toBe(1);
    await expect(
      p.authenticate(request({ authorization: `Bearer ${TOKEN}`, dpop: "basura" })),
    ).rejects.toMatchObject({ status: 401 });
    await expect(
      p.authenticate(request({ authorization: `Bearer ${TOKEN}` })),
    ).rejects.toMatchObject({
      status: 401,
    });
  });
});
