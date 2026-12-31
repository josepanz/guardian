// Grant de atestación de app desde el cliente: desafío, prueba, canje, caché y errores.
import { describe, expect, it, vi } from "vitest";
import { verifyDpopProof } from "@josepanz/guardian-core";
import {
  appAttestation,
  createClient,
  createDpopSigner,
  requestAppAttestationToken,
  type AppAttestationOptions,
  type FetchFn,
} from "./index.js";

const base = "https://auth.example.com";

function server(tokenStatus = 200) {
  const seen: { url: string; body: string }[] = [];
  const respond = (url: string): Response => {
    if (url.endsWith("/challenge")) {
      return Response.json({ challenge: "DESAFIO", expires_in: 120 });
    }
    if (url.endsWith("/oauth2/token")) {
      return Response.json(
        { access_token: "tok", token_type: "Bearer", expires_in: 600, scope: "a" },
        { status: tokenStatus },
      );
    }
    return new Response("ok");
  };
  const fetch: FetchFn = (url, init) => {
    seen.push({ url, body: typeof init?.body === "string" ? init.body : "" });
    return Promise.resolve(respond(url));
  };
  return { fetch, seen };
}

const options = (
  fetch: FetchFn,
  prove: AppAttestationOptions["prove"] = () =>
    Promise.resolve({ platform: "android", integrityToken: "it" }),
): AppAttestationOptions => ({ baseUrl: `${base}/`, clientId: "app", prove, fetch });

describe("app attestation", () => {
  it("pide el desafío, se lo pasa a la app y canjea los parámetros de cada plataforma", async () => {
    const { fetch, seen } = server();
    const prove = vi.fn(() =>
      Promise.resolve({ platform: "ios", keyId: "kid", assertion: "as" } as const),
    );
    const token = await requestAppAttestationToken({ ...options(fetch, prove), scope: "a" });
    expect(token).toEqual({ accessToken: "tok", expiresIn: 600, scope: "a", tokenType: "Bearer" });
    expect(prove).toHaveBeenCalledWith("DESAFIO");
    expect(seen.map((s) => s.url)).toEqual([
      `${base}/v1/native/attestation/challenge`,
      `${base}/oauth2/token`,
    ]);
    expect(Object.fromEntries(new URLSearchParams(seen[1]?.body))).toEqual({
      grant_type: "urn:guardian:grant-type:app-attestation",
      client_id: "app",
      challenge: "DESAFIO",
      platform: "ios",
      key_id: "kid",
      assertion: "as",
      scope: "a",
    });
  });

  it("la estrategia cachea el token, lo comparte y lo renueva tras invalidar", async () => {
    const { fetch, seen } = server();
    const auth = appAttestation(options(fetch));
    const client = createClient({ baseUrl: "https://api.example.com", auth, fetch });
    await Promise.all([client.request("/a"), client.request("/b")]);
    await client.request("/c");
    expect(seen.filter((s) => s.url.endsWith("/oauth2/token"))).toHaveLength(1);
    auth.invalidate?.();
    await client.request("/d");
    expect(seen.filter((s) => s.url.endsWith("/oauth2/token"))).toHaveLength(2);
  });

  it("falla sin https y con una respuesta de error", async () => {
    const { fetch } = server(400);
    await expect(requestAppAttestationToken(options(fetch))).rejects.toThrow(
      "TOKEN_REQUEST_FAILED",
    );
    await expect(
      requestAppAttestationToken({ ...options(fetch), baseUrl: "http://auth.example.com" }),
    ).rejects.toThrow("INSECURE_TOKEN_URL");
  });

  it("manda client_data_hash cuando la app lo aporta", async () => {
    const { fetch, seen } = server();
    await requestAppAttestationToken(
      options(fetch, () =>
        Promise.resolve({
          platform: "ios",
          keyId: "kid",
          attestationObject: "obj",
          clientDataHash: "aGFzaA==",
        } as const),
      ),
    );
    expect(new URLSearchParams(seen[1]?.body).get("client_data_hash")).toBe("aGFzaA==");
    expect(new URLSearchParams(seen[1]?.body).get("attestation_object")).toBe("obj");
  });
});

describe("app attestation con DPoP", () => {
  const NOW = 1_800_000_000;

  /** Servidor con DPoP: opcionalmente pide nonce la primera vez; guarda las cabeceras vistas. */
  function dpopServer(o: { askNonce?: boolean; tokenType?: string } = {}) {
    const seen: { url: string; headers: Headers }[] = [];
    let asked = false;
    const fetch: FetchFn = (url, init) => {
      const headers = new Headers(init?.headers);
      seen.push({ url, headers });
      if (url.endsWith("/challenge")) {
        return Promise.resolve(Response.json({ challenge: "DESAFIO", expires_in: 120 }));
      }
      if (url.endsWith("/oauth2/token")) {
        if (o.askNonce === true && !asked) {
          asked = true;
          return Promise.resolve(
            Response.json(
              { error: "use_dpop_nonce" },
              { status: 400, headers: { "DPoP-Nonce": "n-1" } },
            ),
          );
        }
        return Promise.resolve(
          Response.json({
            access_token: "tok",
            token_type: o.tokenType ?? "DPoP",
            expires_in: 600,
          }),
        );
      }
      return Promise.resolve(new Response("ok"));
    };
    return { fetch, seen };
  }

  const verify = (proof: string | null, method: string, url: string, accessToken?: string) =>
    verifyDpopProof({
      proof: proof ?? "",
      method,
      url,
      now: NOW,
      ...(accessToken === undefined ? {} : { accessToken }),
    });

  it("el canje lleva la prueba (htm/htu) y el token sale DPoP; las requests usan esquema DPoP con ath", async () => {
    const { fetch, seen } = dpopServer();
    const dpop = createDpopSigner({ now: () => NOW });
    const auth = appAttestation({ ...options(fetch), dpop });
    const client = createClient({ baseUrl: "https://api.example.com", auth, fetch });
    await client.request("/datos?x=1");
    const token = seen.find((s) => s.url.endsWith("/oauth2/token"));
    const proved = verify(token?.headers.get("dpop") ?? null, "POST", `${base}/oauth2/token`);
    expect(proved.jkt).toBe(dpop.jkt);
    const api = seen.find((s) => s.url.startsWith("https://api.example.com"));
    expect(api?.headers.get("authorization")).toBe("DPoP tok");
    const used = verify(
      api?.headers.get("dpop") ?? null,
      "GET",
      "https://api.example.com/datos",
      "tok",
    );
    expect(used.jkt).toBe(dpop.jkt);
    // el desafío no lleva DPoP
    expect(seen.find((s) => s.url.endsWith("/challenge"))?.headers.get("dpop")).toBeNull();
  });

  it("si el servidor pide nonce reintenta una vez con el nonce", async () => {
    const { fetch, seen } = dpopServer({ askNonce: true });
    const dpop = createDpopSigner({ now: () => NOW });
    const token = await requestAppAttestationToken({ ...options(fetch), dpop });
    expect(token.tokenType).toBe("DPoP");
    const proofs = seen
      .filter((s) => s.url.endsWith("/oauth2/token"))
      .map((s) => s.headers.get("dpop"));
    expect(proofs).toHaveLength(2);
    const payload = JSON.parse(
      Buffer.from(String(proofs[1]).split(".")[1] ?? "", "base64url").toString("utf8"),
    ) as Record<string, unknown>;
    expect(payload.nonce).toBe("n-1");
    expect(proofs[0]).not.toBe(proofs[1]);
  });

  it("con dpop exige token_type DPoP; sin dpop rechaza DPoP", async () => {
    const dpop = createDpopSigner({ now: () => NOW });
    await expect(
      requestAppAttestationToken({ ...options(dpopServer({ tokenType: "Bearer" }).fetch), dpop }),
    ).rejects.toThrow("TOKEN_RESPONSE_INVALID");
    await expect(requestAppAttestationToken(options(dpopServer().fetch))).rejects.toThrow(
      "TOKEN_RESPONSE_INVALID",
    );
  });

  it("createDpopSigner solo acepta claves P-256", async () => {
    const { generateKeyPairSync } = await import("node:crypto");
    const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
    expect(() => createDpopSigner({ privateKey: rsa })).toThrow("DPOP_KEY_NOT_P256");
    const ec = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;
    expect(createDpopSigner({ privateKey: ec }).jkt).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });
});
