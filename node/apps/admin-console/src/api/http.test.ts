import { describe, expect, it } from "vitest";
import {
  ApiError,
  ConsoleApi,
  StepUpRequiredError,
  bffLoginUrl,
  parseStepUp,
  tenantPath,
} from "./http";
import { str } from "./parse";

const reply = (status: number, body?: unknown, headers: Record<string, string> = {}): Response =>
  status === 204
    ? new Response(null, { status })
    : new Response(JSON.stringify(body ?? {}), {
        status,
        headers: { "Content-Type": "application/json", ...headers },
      });

describe("ConsoleApi", () => {
  it("get parsea la respuesta; si no cumple el esquema es un 502", async () => {
    const api = new ConsoleApi(() => Promise.resolve(reply(200, { name: "x" })));
    expect(await api.get("/x", (v) => str((v as { name: unknown }).name))).toBe("x");
    await expect(api.get("/x", () => undefined)).rejects.toMatchObject({ status: 502 });
  });

  it("envía JSON con Accept y solo pone Content-Type si hay cuerpo", async () => {
    const seen: RequestInit[] = [];
    const api = new ConsoleApi((_p, init = {}) => {
      seen.push(init);
      return Promise.resolve(reply(204));
    });
    await api.delete("/x");
    await api.post("/x", { a: 1 });
    const headers = (i: RequestInit | undefined): Headers => new Headers(i?.headers);
    expect(headers(seen[0]).get("content-type")).toBeNull();
    expect(headers(seen[1]).get("content-type")).toBe("application/json");
    expect(seen[1]?.body).toBe('{"a":1}');
    expect(headers(seen[0]).get("accept")).toBe("application/json");
  });

  it("un error HTTP conserva solo el estado y un traceId válido, nunca el cuerpo", async () => {
    const trace = "a".repeat(32);
    const api = new ConsoleApi(() =>
      Promise.resolve(reply(403, { message: "secreto interno", traceId: trace })),
    );
    const err = await api.request("GET", "/x").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err).toMatchObject({ status: 403, traceId: trace });
    expect(JSON.stringify(err)).not.toContain("secreto interno");
    const bad = new ConsoleApi(() => Promise.resolve(reply(500, { traceId: "<script>" })));
    expect(await bad.request("GET", "/x").catch((e: unknown) => e)).toMatchObject({
      status: 500,
      traceId: undefined,
    });
  });

  it("un fallo de red es el estado 0 y un cuerpo no JSON no rompe", async () => {
    const down = new ConsoleApi(() => Promise.reject(new TypeError("fetch failed")));
    expect(await down.request("GET", "/x").catch((e: unknown) => e)).toMatchObject({ status: 0 });
    const html = new ConsoleApi(() => Promise.resolve(new Response("<html>", { status: 200 })));
    expect((await html.request("GET", "/x")).body).toBeNull();
  });

  it("401 con insufficient_user_authentication es un step-up con lo que hay que pedir", async () => {
    const api = new ConsoleApi(() =>
      Promise.resolve(
        reply(
          401,
          {},
          {
            "WWW-Authenticate":
              'Bearer error="insufficient_user_authentication", acr_values="urn:guardian:acr:2", max_age="900"',
          },
        ),
      ),
    );
    const err = await api.request("POST", "/x", {}).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(StepUpRequiredError);
    expect((err as StepUpRequiredError).challenge).toEqual({
      acr: "urn:guardian:acr:2",
      maxAge: 900,
    });
    // Un 401 común sigue siendo un error de estado 401.
    const plain = new ConsoleApi(() => Promise.resolve(reply(401, {})));
    expect(await plain.request("GET", "/x").catch((e: unknown) => e)).toMatchObject({
      status: 401,
    });
  });

  it("logout hace POST /oauth2/logout", async () => {
    const calls: string[] = [];
    const api = new ConsoleApi((p, init = {}) => {
      calls.push(`${init.method ?? "GET"} ${p}`);
      return Promise.resolve(reply(204));
    });
    await api.logout();
    expect(calls).toEqual(["POST /oauth2/logout"]);
  });
});

describe("helpers", () => {
  it("parseStepUp acota los valores", () => {
    expect(parseStepUp(null)).toBeUndefined();
    expect(parseStepUp('Bearer error="invalid_token"')).toBeUndefined();
    expect(parseStepUp('insufficient_user_authentication max_age="12345678"')).toEqual({});
  });

  it("bffLoginUrl arma la URL del login BFF con el step-up", () => {
    expect(bffLoginUrl("guardian-console", "/clients")).toBe(
      "/v1/bff/login?client_id=guardian-console&return_to=%2Fclients",
    );
    const url = new URL(
      bffLoginUrl("c", "/", { acr: "urn:guardian:acr:2", maxAge: 600 }),
      "http://x",
    );
    expect(url.searchParams.get("acr_values")).toBe("urn:guardian:acr:2");
    expect(url.searchParams.get("max_age")).toBe("600");
  });

  it("tenantPath codifica el id", () => {
    expect(tenantPath("a/b", "/users")).toBe("/v1/admin/tenants/a%2Fb/users");
  });
});
