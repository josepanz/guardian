// SDK React: refresh single-flight (con y sin Web Locks), CSRF automático, 401 -> refresh -> reintento,
// sesión BFF y permisos para la UI. `fetch` y `navigator.locks` son dobles locales.
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import {
  GuardianHttp,
  GuardianProvider,
  RefreshCoordinator,
  RequirePermission,
  hasPermission,
  useGuardian,
  useHasPermission,
  useSession,
  type FetchFn,
  type LockManagerLike,
} from "./index.js";

afterEach(cleanup);

/** Lock manager en memoria con exclusión mutua real (cola FIFO), compartido entre "pestañas". */
function memoryLocks(): LockManagerLike {
  let tail: Promise<unknown> = Promise.resolve();
  return {
    request: <T,>(_name: string, cb: () => Promise<T>): Promise<T> => {
      const run = tail.then(cb, cb);
      tail = run.catch(() => undefined);
      return run;
    },
  };
}
const memoryStorage = (): {
  getItem(k: string): string | null;
  setItem(k: string, v: string): void;
} => {
  const m = new Map<string, string>();
  return { getItem: (k) => m.get(k) ?? null, setItem: (k, v) => void m.set(k, v) };
};
const json = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

describe("RefreshCoordinator", () => {
  it("single-flight dentro de una pestaña: N llamadas, una renovación", async () => {
    let calls = 0;
    const c = new RefreshCoordinator({
      refresh: () => {
        calls += 1;
        return Promise.resolve(true);
      },
      locks: null,
      storage: null,
    });
    expect(c.usesLocks).toBe(false);
    expect(await Promise.all([c.refresh(), c.refresh(), c.refresh()])).toEqual([true, true, true]);
    expect(calls).toBe(1);
    await c.refresh(); // la siguiente ráfaga sí renueva otra vez
    expect(calls).toBe(2);
  });

  it("entre pestañas con locks: solo una refresca, la otra ve el marcador", async () => {
    const locks = memoryLocks();
    const storage = memoryStorage();
    let clock = 1_000_000;
    let calls = 0;
    const tab = (): RefreshCoordinator =>
      new RefreshCoordinator({
        refresh: async () => {
          calls += 1;
          await Promise.resolve();
          clock += 10;
          return true;
        },
        locks,
        storage,
        now: () => clock,
      });
    const results = await Promise.all([tab().refresh(), tab().refresh(), tab().refresh()]);
    expect(results).toEqual([true, true, true]);
    expect(calls).toBe(1);
    expect(tab().usesLocks).toBe(true);
  });

  it("si el refresh falla, no deja marcador y las demás pestañas lo intentan", async () => {
    const locks = memoryLocks();
    const storage = memoryStorage();
    let calls = 0;
    const mk = (ok: boolean): RefreshCoordinator =>
      new RefreshCoordinator({
        refresh: () => {
          calls += 1;
          return Promise.resolve(ok);
        },
        locks,
        storage,
        now: () => 5,
      });
    expect(await mk(false).refresh()).toBe(false);
    expect(await mk(true).refresh()).toBe(true);
    expect(calls).toBe(2);
    expect(storage.getItem("guardian:lastRefresh")).toBe("5");
  });

  it("respaldo sin locks: el marcador reciente evita la tormenta entre pestañas", async () => {
    const storage = memoryStorage();
    let calls = 0;
    const mk = (): RefreshCoordinator =>
      new RefreshCoordinator({
        refresh: () => {
          calls += 1;
          return Promise.resolve(true);
        },
        locks: null,
        storage,
        now: () => 10_000,
        leaseMs: 5000,
      });
    await mk().refresh();
    await mk().refresh(); // otra "pestaña" dentro de la ventana
    expect(calls).toBe(1);
  });

  it("detecta navigator.locks cuando existe", () => {
    const nav = navigator as unknown as { locks?: LockManagerLike };
    nav.locks = memoryLocks();
    try {
      expect(new RefreshCoordinator({ refresh: () => Promise.resolve(true) }).usesLocks).toBe(true);
    } finally {
      delete nav.locks;
    }
    expect(new RefreshCoordinator({ refresh: () => Promise.resolve(true) }).usesLocks).toBe(false);
  });
});

describe("GuardianHttp", () => {
  const mk = (
    plan: (url: string, init: RequestInit, n: number) => Response,
    extra: { onSessionLost?: () => void } = {},
  ): { http: GuardianHttp; log: { url: string; init: RequestInit }[] } => {
    const log: { url: string; init: RequestInit }[] = [];
    const fetch: FetchFn = (url, init = {}) => {
      log.push({ url, init });
      return Promise.resolve(plan(url, init, log.length));
    };
    return {
      http: new GuardianHttp({
        fetch,
        locks: null,
        storage: null,
        baseUrl: "https://bff.example.com",
        ...extra,
      }),
      log,
    };
  };
  const hdr = (init: RequestInit, n: string): string | null => new Headers(init.headers).get(n);

  it("GET sin CSRF; POST con CSRF automático (una sola petición de token) y cookies", async () => {
    const { http, log } = mk((url) =>
      url.endsWith("/v1/session/csrf") ? json({ csrfToken: "tok-falso" }) : json({}),
    );
    await http.fetch("/api/items");
    expect(log).toHaveLength(1);
    expect(hdr(log[0]?.init ?? {}, "x-csrf-token")).toBeNull();
    await Promise.all([
      http.fetch("/api/items", { method: "POST" }),
      http.fetch("/api/items", { method: "DELETE" }),
    ]);
    const csrfCalls = log.filter((l) => l.url.endsWith("/v1/session/csrf"));
    expect(csrfCalls).toHaveLength(1);
    const posts = log.filter((l) => l.init.method === "POST" || l.init.method === "DELETE");
    expect(
      posts.every(
        (p) => hdr(p.init, "x-csrf-token") === "tok-falso" && p.init.credentials === "include",
      ),
    ).toBe(true);
  });

  it("sin token CSRF no se envía el cambio (falla cerrado)", async () => {
    const { http } = mk(() => new Response("{}", { status: 401 }));
    await expect(http.fetch("/x", { method: "POST" })).rejects.toThrow("CSRF_UNAVAILABLE");
  });

  it("401 -> refresh único -> reintento; los CSRF se piden de nuevo tras renovar", async () => {
    let refreshed = false;
    const { http, log } = mk((url) => {
      if (url.endsWith("/csrf")) return json({ csrfToken: refreshed ? "nuevo" : "viejo" });
      if (url.endsWith("/refresh")) {
        refreshed = true;
        return new Response(null, { status: 204 });
      }
      return refreshed ? json({ ok: true }) : new Response(null, { status: 401 });
    });
    const res = await Promise.all([http.fetch("/api/a"), http.fetch("/api/b")]);
    expect(res.map((r) => r.status)).toEqual([200, 200]);
    expect(log.filter((l) => l.url.endsWith("/refresh"))).toHaveLength(1);
    const post = await http.fetch("/api/c", { method: "POST" });
    expect(post.status).toBe(200);
    expect(hdr(log.at(-1)?.init ?? {}, "x-csrf-token")).toBe("nuevo");
  });

  it("con refreshClientId renueva contra el token endpoint: formulario, CSRF y cookies, sin tokens en JS", async () => {
    let refreshed = false;
    const log: { url: string; init: RequestInit }[] = [];
    const fetch: FetchFn = (url, init = {}) => {
      log.push({ url, init });
      if (url.endsWith("/v1/session/csrf")) return Promise.resolve(json({ csrfToken: "csrf-1" }));
      if (url.endsWith("/oauth2/token")) {
        refreshed = true;
        return Promise.resolve(json({ token_type: "Bearer" }));
      }
      return Promise.resolve(refreshed ? json({ ok: true }) : new Response(null, { status: 401 }));
    };
    const http = new GuardianHttp({
      fetch,
      locks: null,
      storage: null,
      refreshClientId: "guardian-console",
    });
    expect((await http.fetch("/v1/me")).status).toBe(200);
    const call = log.find((l) => l.url === "/oauth2/token");
    expect(call?.init.method).toBe("POST");
    expect(call?.init.credentials).toBe("include");
    expect(hdr(call?.init ?? {}, "x-csrf-token")).toBe("csrf-1");
    expect(hdr(call?.init ?? {}, "content-type")).toBe("application/x-www-form-urlencoded");
    expect(call?.init.body).toBe("grant_type=refresh_token&client_id=guardian-console");
  });

  it("si el refresh falla, la sesión se da por perdida y se devuelve el 401", async () => {
    let lost = 0;
    const { http } = mk(
      (url) =>
        url.endsWith("/refresh")
          ? new Response(null, { status: 401 })
          : new Response(null, { status: 401 }),
      {
        onSessionLost: () => {
          lost += 1;
        },
      },
    );
    expect((await http.fetch("/api/a")).status).toBe(401);
    expect(lost).toBe(1);
  });

  it("un 403 en un cambio refresca el CSRF y reintenta una vez", async () => {
    let csrf = 0;
    const { http, log } = mk((url, init) => {
      if (url.endsWith("/csrf")) return json({ csrfToken: `t${String((csrf += 1))}` });
      return hdr(init, "x-csrf-token") === "t2" ? json({}) : new Response(null, { status: 403 });
    });
    expect((await http.fetch("/api/a", { method: "PUT" })).status).toBe(200);
    expect(log.filter((l) => l.url.endsWith("/csrf"))).toHaveLength(2);
    const { http: h2 } = mk((url) =>
      url.endsWith("/csrf") ? json({ csrfToken: "x" }) : new Response(null, { status: 403 }),
    );
    expect((await h2.fetch("/api/a", { method: "PUT" })).status).toBe(403); // 403 persistente: no se insiste
  });

  it("403 que pasa a 401 tras reintentar también renueva la sesión", async () => {
    let n = 0;
    let refreshed = false;
    const { http } = mk((url) => {
      if (url.endsWith("/csrf")) return json({ csrfToken: "x" });
      if (url.endsWith("/refresh")) {
        refreshed = true;
        return new Response(null, { status: 204 });
      }
      n += 1;
      return refreshed ? json({}) : new Response(null, { status: n === 1 ? 403 : 401 });
    });
    expect((await http.fetch("/api/a", { method: "POST" })).status).toBe(200);
  });
});

describe("GuardianProvider, useHasPermission y RequirePermission", () => {
  const bff =
    (session: unknown, status = 200): FetchFn =>
    (url) =>
      Promise.resolve(url.endsWith("/v1/session") ? json(session, status) : json({}, 404));

  function Probe(): React.ReactNode {
    const state = useSession();
    const read = useHasPermission("orders:read");
    const write = useHasPermission("orders:write");
    const { fetch } = useGuardian();
    return (
      <div>
        <span data-testid="status">{state.status}</span>
        <span data-testid="read">{String(read)}</span>
        <span data-testid="write">{String(write)}</span>
        <span data-testid="has-fetch">{typeof fetch}</span>
        <RequirePermission permission="orders:read" fallback={<i>sin permiso</i>}>
          <b>contenido</b>
        </RequirePermission>
        <RequirePermission permission="orders:write">
          <u>escritura</u>
        </RequirePermission>
      </div>
    );
  }
  const mount = (f: FetchFn): void => {
    render(
      <GuardianProvider fetch={f} locks={null} storage={null}>
        <Probe />
      </GuardianProvider>,
    );
  };

  it("sesión autenticada: permisos exactos y comodín", async () => {
    mount(bff({ subject: "u1", permissions: ["orders:read", 7] }));
    expect(screen.getByTestId("status").textContent).toBe("loading");
    expect(screen.getByTestId("read").textContent).toBe("false"); // cargando: nada de permisos
    await waitFor(() => {
      expect(screen.getByTestId("status").textContent).toBe("authenticated");
    });
    expect(screen.getByTestId("read").textContent).toBe("true");
    expect(screen.getByTestId("write").textContent).toBe("false");
    expect(screen.getByText("contenido")).toBeTruthy();
    expect(screen.queryByText("escritura")).toBeNull();
    expect(screen.getByTestId("has-fetch").textContent).toBe("function");
  });

  it("acepta la forma OIDC de /userinfo (`sub`) sin permisos", async () => {
    mount(bff({ sub: "u9" }));
    await waitFor(() => {
      expect(screen.getByTestId("status").textContent).toBe("authenticated");
    });
    expect(screen.getByTestId("read").textContent).toBe("false");
  });

  it("comodín recurso:*", async () => {
    mount(bff({ subject: "u1", permissions: ["orders:*"] }));
    await waitFor(() => {
      expect(screen.getByTestId("write").textContent).toBe("true");
    });
    expect(screen.getByText("escritura")).toBeTruthy();
  });

  it("sin sesión, sesión malformada o BFF caído: anónimo y sin permisos (fallo cerrado)", async () => {
    for (const f of [
      bff({}, 401),
      bff({ nada: 1 }),
      bff({ subject: "" }),
      (): Promise<Response> => Promise.reject(new Error("net")),
    ]) {
      cleanup();
      mount(f);
      await waitFor(() => {
        expect(screen.getByTestId("status").textContent).toBe("anonymous");
      });
      expect(screen.getByTestId("read").textContent).toBe("false");
      expect(screen.getByText("sin permiso")).toBeTruthy();
    }
  });

  it("los hooks fuera del provider fallan claramente; hasPermission es pura", () => {
    function Bad(): React.ReactNode {
      useGuardian();
      return null;
    }
    expect(() => render(<Bad />)).toThrow("GUARDIAN_PROVIDER_MISSING");
    expect(hasPermission(["a:*"], "a:b")).toBe(true);
    expect(hasPermission(["a:*"], "b:c")).toBe(false);
    expect(hasPermission(["*"], "a:b")).toBe(false);
  });
});
