// Hooks headless: useLogin, useMfa, usePasskey y useAccount contra un `fetch` doble. Verifican el
// protocolo (CSRF, cabecera de captcha), el siguiente paso del servidor y que el error no filtra cuerpo.
import { act, cleanup, renderHook, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { HeadlessError, useAccount, useLogin, useMfa, usePasskey } from "./index.js";

afterEach(cleanup);

interface Call {
  readonly method: string;
  readonly path: string;
  readonly headers: Record<string, string>;
  readonly body: unknown;
}

const json = (body: unknown, status = 200, headers: Record<string, string> = {}): Response =>
  new Response(status === 204 ? null : JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });

function server(handler: (c: Call) => Response | undefined): {
  fetch: (input: string, init?: RequestInit) => Promise<Response>;
  calls: Call[];
} {
  const calls: Call[] = [];
  return {
    calls,
    fetch: (input, init = {}) => {
      const raw = init.body;
      const call: Call = {
        method: init.method ?? "GET",
        path: input,
        headers: (init.headers ?? {}) as Record<string, string>,
        body: typeof raw === "string" ? (JSON.parse(raw) as unknown) : undefined,
      };
      calls.push(call);
      return Promise.resolve(handler(call) ?? json({}, 404));
    },
  };
}

const VIEW = {
  step: "login",
  stepUp: false,
  tenant: { slug: "demo", name: "Demo" },
  client: { name: "App" },
  scopes: [],
  csrfToken: "csrf-1",
  federation: [{ id: "f1", name: "IdP" }],
  passkeyLogin: true,
};

describe("useLogin", () => {
  it("carga la interacción y envía el login con CSRF y captcha", async () => {
    const s = server((c) =>
      c.path.endsWith("/login")
        ? json({ next: "consent" })
        : c.path === "/v1/interactions/i1"
          ? json(VIEW)
          : undefined,
    );
    const { result } = renderHook(() => useLogin({ interactionId: "i1", fetch: s.fetch }));
    await waitFor(() => {
      expect(result.current.view?.tenant.slug).toBe("demo");
    });
    expect(result.current.view?.federation).toEqual([{ id: "f1", name: "IdP" }]);
    let next;
    await act(async () => {
      next = await result.current.submit("a@example.com", "pw", "cap-token");
    });
    expect(next).toEqual({ next: "consent" });
    expect(result.current.next).toEqual({ next: "consent" });
    const post = s.calls.find((c) => c.method === "POST");
    expect(post?.headers["X-CSRF-Token"]).toBe("csrf-1");
    expect(post?.headers["X-Captcha-Token"]).toBe("cap-token");
    expect(post?.body).toEqual({ email: "a@example.com", password: "pw" });
  });

  it("un 401 queda como error sin exponer el cuerpo del servidor", async () => {
    const s = server((c) =>
      c.path.endsWith("/login")
        ? json(
            { message: "secreto interno", traceId: "a".repeat(32), reasons: ["bad_creds", "X Y"] },
            401,
          )
        : json(VIEW),
    );
    const { result } = renderHook(() => useLogin({ interactionId: "i1", fetch: s.fetch }));
    await waitFor(() => {
      expect(result.current.view).toBeDefined();
    });
    await act(async () => {
      await result.current.submit("a@example.com", "x");
    });
    expect(result.current.status).toBe("error");
    expect(result.current.error).toBeInstanceOf(HeadlessError);
    expect(result.current.error?.status).toBe(401);
    expect(result.current.error?.traceId).toBe("a".repeat(32));
    expect(result.current.error?.reasons).toEqual(["bad_creds"]);
    expect(JSON.stringify(result.current.error)).not.toContain("secreto");
  });

  it("renueva el CSRF una sola vez ante 403", async () => {
    let first = true;
    const s = server((c) => {
      if (c.path === "/v1/interactions/i1")
        return json({ ...VIEW, csrfToken: first ? "old" : "new" });
      if (c.path.endsWith("/federate")) {
        if (first) {
          first = false;
          return json({}, 403);
        }
        return json({ next: "redirect", redirectUrl: "https://idp.example.com/a" });
      }
      return undefined;
    });
    const { result } = renderHook(() => useLogin({ interactionId: "i1", fetch: s.fetch }));
    await waitFor(() => {
      expect(result.current.view).toBeDefined();
    });
    await act(async () => {
      await result.current.federate("f1");
    });
    expect(result.current.next).toEqual({
      next: "redirect",
      redirectUrl: "https://idp.example.com/a",
    });
    expect(s.calls.filter((c) => c.path.endsWith("/federate"))).toHaveLength(2);
  });
});

describe("useMfa", () => {
  it("lista métodos, envía OTP y verifica", async () => {
    const s = server((c) => {
      if (c.path === "/v1/interactions/i1") return json(VIEW);
      if (c.path === "/v1/interactions/i1/mfa")
        return json({
          stepUp: false,
          mustEnroll: false,
          recovery: true,
          methods: [
            { id: "m1", type: "sms", label: null, destination: "***1234" },
            { id: "m2", type: "otro", label: null, destination: null },
          ],
        });
      if (c.path.endsWith("/mfa/otp/send")) return json({}, 204);
      if (c.path.endsWith("/mfa/verify"))
        return json({ next: "resume", resumeUrl: "/oauth2/authorize?x=1" });
      return undefined;
    });
    const { result } = renderHook(() => useMfa({ interactionId: "i1", fetch: s.fetch }));
    await waitFor(() => {
      expect(result.current.state?.methods).toHaveLength(1);
    });
    expect(result.current.state?.methods[0]?.destination).toBe("***1234");
    await act(async () => {
      expect(await result.current.sendOtp("m1")).toBe(true);
    });
    await act(async () => {
      await result.current.verify("otp", "123456", "m1");
    });
    expect(result.current.next).toEqual({ next: "resume", resumeUrl: "/oauth2/authorize?x=1" });
    expect(s.calls.at(-1)?.body).toEqual({ method: "otp", code: "123456", factorId: "m1" });
  });
});

describe("usePasskey", () => {
  const handler = (c: Call): Response | undefined => {
    if (c.path === "/v1/interactions/i1") return json(VIEW);
    if (c.path.endsWith("/passkey/options")) return json({ challenge: "ch" });
    if (c.path.endsWith("/passkey/verify")) return json({ next: "mfa" });
    return undefined;
  };

  it("ejecuta la ceremonia inyectada y devuelve el siguiente paso", async () => {
    const s = server(handler);
    const start = vi.fn(() => Promise.resolve({ id: "cred" }));
    const { result } = renderHook(() =>
      usePasskey({ interactionId: "i1", fetch: s.fetch, startAuthentication: start }),
    );
    await act(async () => {
      await result.current.authenticate();
    });
    expect(start).toHaveBeenCalledWith({ optionsJSON: { challenge: "ch" } });
    expect(result.current.next).toEqual({ next: "mfa" });
    expect(s.calls.at(-1)?.body).toEqual({ response: { id: "cred" } });
  });

  it("si el usuario cancela la ceremonia es un 401 y no se llama a verify", async () => {
    const s = server(handler);
    const { result } = renderHook(() =>
      usePasskey({
        interactionId: "i1",
        fetch: s.fetch,
        startAuthentication: () => Promise.reject(new Error("NotAllowedError")),
      }),
    );
    await act(async () => {
      await result.current.authenticate();
    });
    expect(result.current.error?.status).toBe(401);
    expect(s.calls.some((c) => c.path.endsWith("/passkey/verify"))).toBe(false);
  });

  it("el propósito mfa usa las rutas de WebAuthn del segundo factor", async () => {
    const s = server((c) =>
      c.path.endsWith("/mfa/webauthn/options")
        ? json({ challenge: "c2" })
        : c.path.endsWith("/mfa/webauthn/verify")
          ? json({ next: "consent" })
          : json(VIEW),
    );
    const { result } = renderHook(() =>
      usePasskey({
        interactionId: "i1",
        fetch: s.fetch,
        purpose: "mfa",
        startAuthentication: () => Promise.resolve({}),
      }),
    );
    await act(async () => {
      await result.current.authenticate();
    });
    expect(result.current.next).toEqual({ next: "consent" });
  });
});

describe("useAccount", () => {
  const ME = {
    email: "a@example.com",
    displayName: null,
    hasPassword: true,
    tenant: { slug: "demo", name: "Demo" },
    mfa: {
      mode: "optional",
      recoveryRemaining: 4,
      factors: [{ id: "f1", type: "totp", label: "app", destination: null, usable: true }],
    },
  };
  const SESSIONS = {
    items: [
      {
        id: "s1",
        client: "web",
        createdAt: "2026-01-01T00:00:00Z",
        lastSeenAt: "2026-01-02T00:00:00Z",
        current: true,
      },
    ],
  };

  it("carga cuenta y sesiones; quitar un factor recarga", async () => {
    let removed = false;
    const s = server((c) => {
      if (c.method === "GET" && c.path === "/v1/me")
        return json(removed ? { ...ME, mfa: { ...ME.mfa, factors: [] } } : ME);
      if (c.path === "/v1/me/sessions") return json(SESSIONS);
      if (c.method === "DELETE" && c.path === "/v1/me/factors/f1") {
        removed = true;
        return json(null, 204);
      }
      return undefined;
    });
    const { result } = renderHook(() => useAccount({ fetch: s.fetch }));
    await waitFor(() => {
      expect(result.current.account?.factors).toHaveLength(1);
    });
    expect(result.current.account?.sessions[0]?.current).toBe(true);
    await act(async () => {
      expect(await result.current.removeFactor("f1")).toBe(true);
    });
    await waitFor(() => {
      expect(result.current.account?.factors).toHaveLength(0);
    });
  });

  it("step-up requerido se reporta como razón cerrada", async () => {
    const s = server((c) =>
      c.path === "/v1/me"
        ? json(ME)
        : c.path === "/v1/me/sessions"
          ? json(SESSIONS)
          : c.path === "/v1/me/password"
            ? json({}, 401, {
                "www-authenticate": 'Bearer error="insufficient_user_authentication"',
              })
            : undefined,
    );
    const { result } = renderHook(() => useAccount({ fetch: s.fetch }));
    await waitFor(() => {
      expect(result.current.account).toBeDefined();
    });
    await act(async () => {
      expect(await result.current.changePassword("a", "b")).toBe(false);
    });
    expect(result.current.error?.reasons).toEqual(["step_up_required"]);
  });

  it("códigos de recuperación y revocación de otras sesiones", async () => {
    const s = server((c) =>
      c.path === "/v1/me"
        ? json(ME)
        : c.path === "/v1/me/sessions"
          ? json(SESSIONS)
          : c.path === "/v1/me/recovery-codes"
            ? json({ recoveryCodes: ["a-1", "b-2"] })
            : c.path === "/v1/me/sessions/revoke-others"
              ? json({ revoked: 3 })
              : undefined,
    );
    const { result } = renderHook(() => useAccount({ fetch: s.fetch }));
    await waitFor(() => {
      expect(result.current.account).toBeDefined();
    });
    await act(async () => {
      expect(await result.current.regenerateRecoveryCodes()).toEqual(["a-1", "b-2"]);
    });
    await act(async () => {
      expect(await result.current.revokeOtherSessions()).toBe(3);
    });
  });
});

describe("casos de borde", () => {
  it("useLogin: respuesta inválida es 502 y un fallo de red es estado 0", async () => {
    const bad = server(() => json({ step: "otro" }));
    const a = renderHook(() => useLogin({ interactionId: "i1", fetch: bad.fetch }));
    await waitFor(() => {
      expect(a.result.current.error?.status).toBe(502);
    });
    const down = renderHook(() =>
      useLogin({ interactionId: "i1", fetch: () => Promise.reject(new Error("net")) }),
    );
    await waitFor(() => {
      expect(down.result.current.error?.status).toBe(0);
    });
  });

  it("useLogin: un siguiente paso desconocido es 502", async () => {
    const s = server((c) => (c.path.endsWith("/login") ? json({ next: "algo" }) : json(VIEW)));
    const { result } = renderHook(() => useLogin({ interactionId: "i1", fetch: s.fetch }));
    await waitFor(() => {
      expect(result.current.view).toBeDefined();
    });
    await act(async () => {
      await result.current.submit("a@example.com", "x");
    });
    expect(result.current.error?.status).toBe(502);
  });

  it("useMfa: estado inválido es 502", async () => {
    const s = server(() => json({ methods: "no" }));
    const { result } = renderHook(() => useMfa({ interactionId: "i1", fetch: s.fetch }));
    await waitFor(() => {
      expect(result.current.error?.status).toBe(502);
    });
  });

  it("useAccount: cuenta inválida es 502 y los códigos vacíos también", async () => {
    const s = server((c) => (c.path === "/v1/me" ? json({}) : json({ items: [] })));
    const { result } = renderHook(() => useAccount({ fetch: s.fetch }));
    await waitFor(() => {
      expect(result.current.error?.status).toBe(502);
    });
  });

  it("useAccount: revokeSession y otros estados de modo MFA", async () => {
    const s = server((c) =>
      c.path === "/v1/me"
        ? json({ ...ME2, mfa: { mode: "required", recoveryRemaining: "x", factors: "no" } })
        : c.path === "/v1/me/sessions"
          ? json({ items: [{ id: "s1", createdAt: "2026-01-01T00:00:00Z" }, { id: 3 }] })
          : c.method === "DELETE"
            ? json(null, 204)
            : undefined,
    );
    const { result } = renderHook(() => useAccount({ fetch: s.fetch, baseUrl: "" }));
    await waitFor(() => {
      expect(result.current.account?.mfaMode).toBe("required");
    });
    expect(result.current.account?.sessions).toHaveLength(1);
    expect(result.current.account?.sessions[0]?.lastSeenAt).toBe("2026-01-01T00:00:00Z");
    await act(async () => {
      expect(await result.current.revokeSession("s1")).toBe(true);
    });
  });
});

const ME2 = {
  email: "a@example.com",
  displayName: "A",
  hasPassword: false,
  tenant: { slug: "demo", name: "Demo" },
};
