// Grant de atestación de app desde el cliente: desafío, prueba, canje, caché y errores.
import { describe, expect, it, vi } from "vitest";
import {
  appAttestation,
  createClient,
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
    expect(token).toEqual({ accessToken: "tok", expiresIn: 600, scope: "a" });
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
});
