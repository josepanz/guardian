// Ciclo de vida en los listados: "Incluir eliminados" (solo con audit:read), activar, inactivar y
// restaurar, contra la API real de cada recurso (PATCH status y POST restore).
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { mount, page, type Call, type Reply } from "./test/harness";

const T = "/v1/admin/tenants/t-demo";
const DEL = "2026-02-01T00:00:00Z";

interface Case {
  readonly name: string;
  readonly route: string;
  readonly list: string;
  readonly live: Record<string, unknown>;
  readonly dead: Record<string, unknown>;
  readonly liveName: string;
  readonly deadName: string;
  readonly inactive: string;
  readonly toggleLabel: (name: string) => string;
  readonly restoreLabel: (name: string) => string;
  readonly itemPath: string;
  readonly restorePath: string | undefined;
}

const cases: readonly Case[] = [
  {
    name: "tenants",
    route: "/tenants",
    list: "/v1/admin/tenants",
    live: {
      id: "t-1",
      slug: "uno",
      name: "Uno",
      status: "active",
      createdAt: "x",
      passkeyLogin: false,
      mfa: null,
      deletedAt: null,
    },
    dead: {
      id: "t-2",
      slug: "dos",
      name: "Dos",
      status: "deleted",
      createdAt: "x",
      passkeyLogin: false,
      mfa: null,
      deletedAt: DEL,
    },
    liveName: "uno",
    deadName: "dos",
    inactive: "suspended",
    toggleLabel: (n) => `Inactivar ${n}`,
    restoreLabel: (n) => `Restaurar ${n}`,
    itemPath: "/v1/admin/tenants/t-1",
    restorePath: "/v1/admin/tenants/t-2/restore",
  },
  {
    name: "usuarios",
    route: "/users",
    list: `${T}/users`,
    live: {
      id: "u-1",
      email: "uno@example.com",
      displayName: null,
      status: "active",
      emailVerified: true,
      lastLoginAt: null,
      deletedAt: null,
    },
    dead: {
      id: "u-2",
      email: "dos@example.com",
      displayName: null,
      status: "disabled",
      emailVerified: true,
      lastLoginAt: null,
      deletedAt: DEL,
    },
    liveName: "uno@example.com",
    deadName: "dos@example.com",
    inactive: "disabled",
    toggleLabel: (n) => `Inactivar ${n}`,
    restoreLabel: (n) => `Restaurar ${n}`,
    itemPath: `${T}/users/u-1`,
    restorePath: `${T}/users/u-2/restore`,
  },
  {
    name: "roles",
    route: "/roles",
    list: `${T}/roles`,
    live: {
      id: "r-1",
      name: "editor",
      description: null,
      system: false,
      privileged: false,
      permissions: [],
      status: "active",
      deletedAt: null,
    },
    dead: {
      id: "r-2",
      name: "viejo",
      description: null,
      system: false,
      privileged: false,
      permissions: [],
      status: "disabled",
      deletedAt: DEL,
    },
    liveName: "editor",
    deadName: "viejo",
    inactive: "disabled",
    toggleLabel: (n) => `Inactivar ${n}`,
    restoreLabel: (n) => `Restaurar ${n}`,
    itemPath: `${T}/roles/r-1`,
    restorePath: `${T}/roles/r-2/restore`,
  },
  {
    name: "consumers",
    route: "/consumers",
    list: `${T}/consumers`,
    live: { id: "c-1", name: "app", description: null, status: "active", deletedAt: null },
    dead: { id: "c-2", name: "vieja", description: null, status: "revoked", deletedAt: DEL },
    liveName: "app",
    deadName: "vieja",
    inactive: "suspended",
    toggleLabel: (n) => `Inactivar consumer ${n}`,
    restoreLabel: (n) => `Restaurar consumer ${n}`,
    itemPath: `${T}/consumers/c-1`,
    restorePath: `${T}/consumers/c-2/restore`,
  },
  {
    name: "sources M2M",
    route: "/consumers",
    list: `${T}/sources`,
    live: {
      id: "s-1",
      name: "api",
      audience: "https://api.example.com",
      status: "active",
      deletedAt: null,
    },
    dead: {
      id: "s-2",
      name: "vieja",
      audience: "https://old.example.com",
      status: "revoked",
      deletedAt: DEL,
    },
    liveName: "api",
    deadName: "vieja",
    inactive: "suspended",
    toggleLabel: (n) => `Inactivar source ${n}`,
    restoreLabel: (n) => `Restaurar source ${n}`,
    itemPath: `${T}/sources/s-1`,
    restorePath: `${T}/sources/s-2/restore`,
  },
  {
    name: "sitios de captcha",
    route: "/captcha",
    list: `${T}/captcha-sites`,
    live: {
      id: "cs-1",
      name: "web",
      siteKey: "gck_1",
      allowedHosts: ["a.example.com"],
      status: "active",
      hasGatewaySecret: false,
      secretGraceUntil: null,
      deletedAt: null,
    },
    dead: {
      id: "cs-2",
      name: "vieja",
      siteKey: "gck_2",
      allowedHosts: ["b.example.com"],
      status: "revoked",
      hasGatewaySecret: false,
      secretGraceUntil: null,
      deletedAt: DEL,
    },
    liveName: "web",
    deadName: "vieja",
    inactive: "suspended",
    toggleLabel: (n) => `Inactivar ${n}`,
    restoreLabel: (n) => `Restaurar ${n}`,
    itemPath: `${T}/captcha-sites/cs-1`,
    restorePath: `${T}/captcha-sites/cs-2/restore`,
  },
  {
    name: "fuentes de identidad",
    route: "/sources",
    list: `${T}/identity-sources`,
    live: {
      id: "i-1",
      kind: "ldap",
      name: "directorio",
      enabled: true,
      priority: 1,
      hasSecret: false,
      federatedMfaPolicy: "require_local_mfa",
      status: "active",
      deletedAt: null,
    },
    dead: {
      id: "i-2",
      kind: "ldap",
      name: "vieja",
      enabled: false,
      priority: 2,
      hasSecret: false,
      federatedMfaPolicy: "require_local_mfa",
      status: "disabled",
      deletedAt: DEL,
    },
    liveName: "directorio",
    deadName: "vieja",
    inactive: "disabled",
    toggleLabel: (n) => `Inactivar ${n}`,
    restoreLabel: (n) => `Restaurar ${n}`,
    itemPath: `${T}/identity-sources/i-1`,
    restorePath: undefined,
  },
];

function server(c: Case, extra?: (call: Call) => Reply | undefined) {
  return (call: Call): Reply | undefined => {
    const url = new URL(call.path, "http://x");
    if (call.method === "GET" && url.pathname === c.list) {
      return page(url.searchParams.get("includeDeleted") === "true" ? [c.live, c.dead] : [c.live]);
    }
    if (call.method === "PATCH" || call.method === "POST") return { status: 200, body: c.live };
    return extra?.(call) ?? page([]);
  };
}

describe.each(cases)("ciclo de vida: $name", (c) => {
  it("incluir eliminados pide includeDeleted=true y muestra el estado eliminado", async () => {
    const user = userEvent.setup();
    const { calls } = mount(c.route, server(c));
    await screen.findByText(c.liveName);
    expect(screen.queryByText(c.deadName)).not.toBeInTheDocument();
    await user.click(screen.getByLabelText("Incluir eliminados"));
    expect(await screen.findByText(c.deadName)).toBeInTheDocument();
    expect(screen.getAllByText("eliminado").length).toBeGreaterThan(0);
    expect(
      calls.some(
        (x) =>
          x.method === "GET" && x.path.startsWith(c.list) && x.path.includes("includeDeleted=true"),
      ),
    ).toBe(true);
  });

  it("inactivar manda PATCH status al recurso", async () => {
    const user = userEvent.setup();
    const { calls } = mount(c.route, server(c));
    await user.click(await screen.findByRole("button", { name: c.toggleLabel(c.liveName) }));
    await waitFor(() => {
      expect(calls.find((x) => x.method === "PATCH")?.path).toBe(c.itemPath);
    });
    expect(calls.find((x) => x.method === "PATCH")?.body).toEqual({ status: c.inactive });
  });

  it("restaurar manda POST restore; sin API de restore no se ofrece", async () => {
    const user = userEvent.setup();
    const { calls } = mount(c.route, server(c));
    await user.click(await screen.findByLabelText("Incluir eliminados"));
    await screen.findByText(c.deadName);
    const restore = screen.queryByRole("button", { name: c.restoreLabel(c.deadName) });
    if (c.restorePath === undefined || restore === null) {
      expect(c.restorePath).toBeUndefined();
      expect(restore).not.toBeInTheDocument();
      return;
    }
    await user.click(restore);
    await waitFor(() => {
      expect(calls.find((x) => x.method === "POST")?.path).toBe(c.restorePath);
    });
  });

  it("sin audit:read no ofrece incluir eliminados", async () => {
    const perms = [
      "tenants:*",
      "users:*",
      "roles:*",
      "consumers:*",
      "sources:*",
      "captcha:*",
      "identity-sources:*",
    ];
    mount(c.route, server(c), { permissions: perms });
    await screen.findByText(c.liveName);
    expect(screen.queryByLabelText("Incluir eliminados")).not.toBeInTheDocument();
  });

  it("sin permiso de actualización no ofrece activar ni inactivar", async () => {
    mount(c.route, server(c), {
      permissions: [
        "audit:read",
        "tenants:read",
        "users:read",
        "roles:read",
        "consumers:read",
        "sources:read",
        "captcha:read",
        "identity-sources:read",
      ],
    });
    await screen.findByText(c.liveName);
    expect(
      screen.queryByRole("button", { name: c.toggleLabel(c.liveName) }),
    ).not.toBeInTheDocument();
  });
});

describe("ciclo de vida: clients y perfiles", () => {
  const client = {
    id: "k-1",
    clientId: "cli_1",
    name: "mi-client",
    consumerId: "c-1",
    profile: null,
    allowedAuthModes: ["basic"],
    scopes: [],
    allowedIps: [],
    rateLimitPerMinute: 60,
    burst: 10,
    expiresAt: null,
    status: "active",
    statusReason: null,
    lastUsedAt: null,
    deletedAt: null,
  };
  const dead = {
    ...client,
    id: "k-2",
    clientId: "cli_2",
    name: "borrado",
    status: "revoked",
    deletedAt: DEL,
  };
  const profile = { id: "p-1", name: "estandar", status: "active", deletedAt: null };
  const deadProfile = { id: "p-2", name: "viejo", status: "disabled", deletedAt: DEL };

  const handler = (call: Call): Reply | undefined => {
    const url = new URL(call.path, "http://x");
    const inc = url.searchParams.get("includeDeleted") === "true";
    if (call.method === "GET" && url.pathname === `${T}/api-clients`)
      return page(inc ? [client, dead] : [client]);
    if (call.method === "GET" && url.pathname === `${T}/client-profiles`)
      return page(inc ? [profile, deadProfile] : [profile]);
    if (call.method === "GET") return page([]);
    return { status: 200, body: client };
  };

  it("restaura un client borrado y no ofrece credenciales sobre él", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/clients", handler);
    await screen.findByText("mi-client");
    await user.click(screen.getByLabelText("Incluir eliminados"));
    await screen.findByText("borrado");
    expect(
      screen.queryByRole("button", { name: "Credenciales de borrado" }),
    ).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Restaurar borrado" }));
    await waitFor(() => {
      expect(calls.find((x) => x.method === "POST")?.path).toBe(`${T}/api-clients/k-2/restore`);
    });
  });

  it("inactiva un perfil con PATCH status y no ofrece restaurar (no hay API)", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/clients", handler);
    await user.click(await screen.findByRole("button", { name: "Inactivar perfil estandar" }));
    await waitFor(() => {
      expect(calls.find((x) => x.method === "PATCH")?.body).toEqual({ status: "disabled" });
    });
    await user.click(screen.getByLabelText("Incluir eliminados"));
    await screen.findByText("viejo");
    expect(
      screen.queryByRole("button", { name: "Restaurar perfil viejo" }),
    ).not.toBeInTheDocument();
  });
});
