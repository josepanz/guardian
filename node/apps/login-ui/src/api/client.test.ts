import { describe, expect, it, vi } from "vitest";
import { fakeFetch, VIEW } from "../test/fakeServer";
import { ApiError, GuardianApi } from "./client";

const ID = "interaction-id-0123456789";

describe("GuardianApi", () => {
  it("adjunta el CSRF automáticamente a cada POST con el token de la interacción", async () => {
    const srv = fakeFetch((c) => {
      if (c.method === "GET") return { status: 200, body: VIEW };
      return {
        status: 200,
        body: { next: "resume", resumeUrl: "http://x/oauth2/authorize/resume?interaction_id=a" },
      };
    });
    const api = new GuardianApi(srv.fetch);
    await api.getInteraction(ID);
    const next = await api.login(ID, "ana@example.com", "clave");
    expect(next.next).toBe("resume");
    const post = srv.calls.find((c) => c.method === "POST");
    expect(post?.headers["x-csrf-token"]).toBe("csrf-1");
    expect(post?.path).toBe(`/v1/interactions/${ID}/login`);
    expect(post?.body).toEqual({ email: "ana@example.com", password: "clave" });
  });

  it("si no tiene token todavía, lo pide solo antes de postear", async () => {
    const srv = fakeFetch((c) =>
      c.method === "GET" ? { status: 200, body: VIEW } : { status: 200, body: { next: "consent" } },
    );
    const api = new GuardianApi(srv.fetch);
    expect((await api.login(ID, "a@example.com", "x")).next).toBe("consent");
    expect(srv.calls.map((c) => c.method)).toEqual(["GET", "POST"]);
  });

  it("ante 403 renueva el CSRF una vez y reintenta; un segundo 403 falla", async () => {
    let n = 0;
    const srv = fakeFetch((c) => {
      if (c.method === "GET")
        return { status: 200, body: { ...VIEW, csrfToken: `csrf-${String(++n)}` } };
      return c.headers["x-csrf-token"] === "csrf-2"
        ? { status: 200, body: { next: "consent" } }
        : { status: 403 };
    });
    const api = new GuardianApi(srv.fetch);
    await api.getInteraction(ID);
    expect((await api.consent(ID, true)).next).toBe("consent");
    expect(srv.calls.filter((c) => c.method === "POST")).toHaveLength(2);

    const always403 = fakeFetch((c) =>
      c.method === "GET" ? { status: 200, body: VIEW } : { status: 403 },
    );
    await expect(
      new GuardianApi(always403.fetch).login(ID, "a@example.com", "x"),
    ).rejects.toMatchObject({ status: 403 });
    expect(always403.calls.filter((c) => c.method === "POST")).toHaveLength(2);
  });

  it("los errores no exponen el cuerpo del servidor, solo el estado y un traceId válido", async () => {
    const srv = fakeFetch(() => ({
      status: 401,
      body: { detail: "secreto", traceId: "a".repeat(32) },
    }));
    const err = await new GuardianApi(srv.fetch).getInteraction(ID).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).status).toBe(401);
    expect((err as ApiError).traceId).toBe("a".repeat(32));
    expect(JSON.stringify(err)).not.toContain("secreto");
    const bad = fakeFetch(() => ({ status: 500, body: { traceId: "<script>" } }));
    expect(
      ((await new GuardianApi(bad.fetch).getInteraction(ID).catch((e: unknown) => e)) as ApiError)
        .traceId,
    ).toBeUndefined();
  });

  it("una respuesta con forma inesperada es un error (502) y un fallo de red es estado 0", async () => {
    const odd = fakeFetch(() => ({ status: 200, body: { step: "otro" } }));
    await expect(new GuardianApi(odd.fetch).getInteraction(ID)).rejects.toMatchObject({
      status: 502,
    });
    const down = new GuardianApi(() => Promise.reject(new Error("offline")));
    await expect(down.getInteraction(ID)).rejects.toMatchObject({ status: 0 });
  });

  it("no usa el almacenamiento del navegador ni expone tokens", async () => {
    const getItem = vi.spyOn(Storage.prototype, "getItem");
    const setItem = vi.spyOn(Storage.prototype, "setItem");
    const srv = fakeFetch((c) =>
      c.method === "GET" ? { status: 200, body: VIEW } : { status: 200, body: { next: "consent" } },
    );
    const api = new GuardianApi(srv.fetch);
    await api.login(ID, "a@example.com", "x");
    expect(getItem).not.toHaveBeenCalled();
    expect(setItem).not.toHaveBeenCalled();
    expect(srv.calls.every((c) => c.headers.authorization === undefined)).toBe(true);
  });

  it("branding y sesión: parsea el branding y devuelve undefined sin sesión (401)", async () => {
    const srv = fakeFetch((c) => {
      if (c.path === "/v1/tenants/demo/branding")
        return {
          status: 200,
          body: {
            slug: "demo",
            name: "Demo",
            primaryColor: "#112233",
            texts: { es: { loginTitle: "Hola" } },
          },
        };
      if (c.path === "/v1/session/csrf") return { status: 401 };
      return undefined;
    });
    const api = new GuardianApi(srv.fetch);
    expect(await api.getBranding("demo")).toEqual({
      slug: "demo",
      name: "Demo",
      tokens: {
        slug: "demo",
        name: "Demo",
        primaryColor: "#112233",
        texts: { es: { loginTitle: "Hola" } },
      },
    });
    expect(await api.getSessionCsrf()).toBeUndefined();
  });
});
