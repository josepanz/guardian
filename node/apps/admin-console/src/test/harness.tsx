// Arnés de pruebas: un `fetch` falso que responde por método y ruta y registra cada llamada. La
// consola se monta con el mismo código de producción (`App`), solo cambia el transporte.
import { render } from "@testing-library/react";
import { vi } from "vitest";
import { App } from "../App";
import { ConsoleApi } from "../api/http";

export interface Call {
  readonly method: string;
  readonly path: string;
  readonly body: unknown;
  readonly headers?: Readonly<Record<string, string>>;
}

export interface Reply {
  readonly status: number;
  readonly body?: unknown;
  readonly headers?: Record<string, string>;
}

export type Handler = (c: Call) => Reply | undefined;

export const ALL_PERMISSIONS = [
  "tenants:*",
  "users:*",
  "roles:*",
  "api-clients:*",
  "consumers:*",
  "sources:*",
  "identity-sources:*",
  "captcha:*",
  "audit:*",
  "notifications:read",
  "notification-providers:*",
  "master-keys:*",
  "login-policy:*",
  "platform-settings:*",
  "branding:*",
  "data-audit:*",
  "maker-checker:*",
  "client-profiles:*",
  "memberships:*",
  "clients:*",
  "trusted-issuers:*",
  "webhooks:*",
  "email-rules:*",
  "signing-keys:*",
  "maintenance:purge",
];

export function meBody(permissions: readonly string[] = ALL_PERMISSIONS): unknown {
  return {
    subject: "u-admin",
    email: "admin@example.com",
    displayName: "Admin",
    emailVerified: true,
    hasPassword: true,
    tenant: { id: "t-demo", slug: "demo", name: "Demo" },
    permissions,
    session: { id: "s-1", acr: "urn:guardian:acr:2", authTime: 1 },
    mfa: { mode: "optional", factors: [] },
  };
}

export const page = (items: readonly unknown[], nextCursor: string | null = null): Reply => ({
  status: 200,
  body: { items, nextCursor },
});

export interface Mounted {
  readonly calls: Call[];
  readonly go: ReturnType<typeof vi.fn<(url: string) => void>>;
}

export function mount(
  path: string,
  handler: Handler,
  opts: { permissions?: readonly string[]; search?: string; me?: Reply } = {},
): Mounted {
  const calls: Call[] = [];
  const doFetch = (url: string, init: RequestInit = {}): Promise<Response> => {
    const raw = init.body;
    const call: Call = {
      method: init.method ?? "GET",
      path: url,
      body: typeof raw === "string" ? (JSON.parse(raw) as unknown) : undefined,
      headers: (init.headers ?? {}) as Record<string, string>,
    };
    calls.push(call);
    const isMe = call.method === "GET" && call.path === "/v1/me";
    const out: Reply = isMe
      ? (opts.me ?? { status: 200, body: meBody(opts.permissions) })
      : (handler(call) ?? { status: 404 });
    return Promise.resolve(
      out.status === 204
        ? new Response(null, { status: 204 })
        : new Response(JSON.stringify(out.body ?? {}), {
            status: out.status,
            headers: { "Content-Type": "application/json", ...out.headers },
          }),
    );
  };
  const go = vi.fn<(url: string) => void>();
  window.history.replaceState(null, "", path);
  render(
    <App
      api={new ConsoleApi(doFetch)}
      initial={{
        pathname: path.split("?")[0] ?? path,
        search: opts.search ?? (path.includes("?") ? `?${path.split("?")[1] ?? ""}` : ""),
      }}
      go={go}
    />,
  );
  return { calls, go };
}
