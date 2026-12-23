// Tenants, usuarios, roles, consumers y fuentes de identidad de la consola.
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { mount, page, type Handler } from "./test/harness";

const T = "/v1/admin/tenants/t-demo";

describe("tenants", () => {
  const tenants = [
    {
      id: "t-demo",
      slug: "demo",
      name: "Demo",
      status: "active",
      createdAt: "2026-01-01T00:00:00Z",
      passkeyLogin: false,
      mfa: { mode: "optional", roles: { admin: { mode: "required" } } },
    },
  ];

  it("edita el modo MFA conservando el resto de la política y habilita passkey", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/tenants", (c) => {
      if (c.method === "GET" && c.path === "/v1/admin/tenants") return page(tenants);
      if (c.method === "PATCH") return { status: 200, body: tenants[0] };
      return undefined;
    });
    await user.click(await screen.findByRole("button", { name: "Editar demo" }));
    await user.click(screen.getByLabelText("Login sin contraseña con passkey"));
    await user.selectOptions(screen.getByLabelText("Modo MFA"), "required");
    await user.click(screen.getByRole("button", { name: "Guardar cambios" }));
    const patch = calls.find((c) => c.method === "PATCH");
    expect(patch?.path).toBe("/v1/admin/tenants/t-demo");
    expect(patch?.body).toEqual({
      passkeyLogin: true,
      mfa: { mode: "required", roles: { admin: { mode: "required" } } },
    });
    expect(await screen.findByRole("status")).toHaveTextContent("Tenant actualizado.");
  });

  it("el autoregistro se enciende desde la edición del tenant y solo se envía si cambió", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/tenants", (c) => {
      if (c.method === "GET" && c.path === "/v1/admin/tenants") return page(tenants);
      if (c.method === "PATCH") return { status: 200, body: tenants[0] };
      return undefined;
    });
    await user.click(await screen.findByRole("button", { name: "Editar demo" }));
    const box = screen.getByLabelText(/autoregistro/);
    expect(box).not.toBeChecked();
    await user.click(box);
    await user.click(screen.getByRole("button", { name: "Guardar cambios" }));
    expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({
      passkeyLogin: false,
      registrationEnabled: true,
    });
  });

  it("crear un tenant que queda pendiente de aprobación (maker-checker) se informa", async () => {
    const user = userEvent.setup();
    mount("/tenants", (c) => {
      if (c.method === "GET") return page(tenants);
      if (c.method === "POST")
        return { status: 202, body: { status: "pending", requestId: "r-1" } };
      return undefined;
    });
    await user.type(await screen.findByLabelText("Slug"), "nuevo");
    await user.type(screen.getByLabelText("Nombre del tenant"), "Nuevo");
    await user.click(screen.getByRole("button", { name: "Crear tenant" }));
    expect(await screen.findByRole("status")).toHaveTextContent("pendiente de aprobación");
  });

  it("eliminar pide confirmación", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/tenants", (c) => {
      if (c.method === "GET") return page(tenants);
      if (c.method === "DELETE") return { status: 204 };
      return undefined;
    });
    await user.click(await screen.findByRole("button", { name: "Eliminar demo" }));
    expect(calls.some((c) => c.method === "DELETE")).toBe(false);
    await user.click(screen.getByRole("button", { name: "Confirmar" }));
    await waitFor(() => {
      expect(
        calls.some((c) => c.method === "DELETE" && c.path === "/v1/admin/tenants/t-demo"),
      ).toBe(true);
    });
  });
});

describe("usuarios y roles", () => {
  const users = [
    {
      id: "u-1",
      email: "ana@example.com",
      displayName: "Ana",
      status: "active",
      emailVerified: true,
      lastLoginAt: null,
    },
  ];
  const roles = [
    {
      id: "r-1",
      name: "soporte",
      description: null,
      system: false,
      privileged: true,
      permissions: ["users:read"],
    },
  ];
  const base: Handler = (c) => {
    if (c.method === "GET" && c.path.startsWith(`${T}/users`)) return page(users);
    if (c.method === "GET" && c.path.startsWith(`${T}/roles`)) return page(roles);
    return undefined;
  };

  it("crea un usuario y no manda campos vacíos", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/users", (c) =>
      c.method === "POST" ? { status: 201, body: users[0] } : base(c),
    );
    await user.type(await screen.findByLabelText("Correo electrónico"), "nuevo@example.com");
    await user.click(screen.getByRole("button", { name: "Crear usuario" }));
    expect(await screen.findByRole("status")).toHaveTextContent("Usuario creado.");
    expect(calls.find((c) => c.method === "POST")?.body).toEqual({ email: "nuevo@example.com" });
  });

  it("asigna un rol; un rol privilegiado pendiente de aprobación se informa", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/users", (c) => {
      if (c.method === "PUT") return { status: 202, body: { status: "pending", requestId: "r-9" } };
      return base(c);
    });
    await user.click(await screen.findByRole("button", { name: "Gestionar ana@example.com" }));
    await user.selectOptions(screen.getByLabelText("Rol"), "r-1");
    await user.click(screen.getByRole("button", { name: "Asignar rol" }));
    expect(await screen.findByRole("status")).toHaveTextContent("pendiente de aprobación");
    expect(calls.find((c) => c.method === "PUT")?.path).toBe(`${T}/users/u-1/roles/r-1`);
  });

  it("deshabilita al usuario y quita un rol", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/users", (c) => {
      if (c.method === "PATCH") return { status: 200, body: { ...users[0], status: "disabled" } };
      if (c.method === "DELETE") return { status: 204 };
      return base(c);
    });
    await user.click(await screen.findByRole("button", { name: "Gestionar ana@example.com" }));
    await user.click(screen.getByRole("button", { name: "Deshabilitar" }));
    expect(await screen.findByRole("button", { name: "Habilitar" })).toBeInTheDocument();
    expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({ status: "disabled" });
    await user.selectOptions(screen.getByLabelText("Rol"), "r-1");
    await user.click(screen.getByRole("button", { name: "Quitar rol" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "DELETE")?.path).toBe(`${T}/users/u-1/roles/r-1`);
    });
  });

  it("roles: lista permisos, edita el conjunto y no ofrece borrar roles de sistema", async () => {
    const user = userEvent.setup();
    const sys = { ...roles[0], id: "r-sys", name: "admin", system: true, privileged: true };
    const { calls } = mount("/roles", (c) => {
      if (c.method === "GET") return page([roles[0], sys]);
      if (c.method === "PUT") return { status: 200, body: roles[0] };
      return undefined;
    });
    expect(await screen.findByRole("button", { name: "Eliminar soporte" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Eliminar admin" })).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Permisos de soporte" }));
    const box = screen.getByLabelText(/Permisos \(uno por línea/);
    await user.clear(box);
    await user.type(box, "users:read, roles:read");
    await user.click(screen.getByRole("button", { name: "Guardar permisos" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "PUT")?.body).toEqual({
        permissions: ["users:read", "roles:read"],
      });
    });
  });

  it("roles: crea con permisos iniciales", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/roles", (c) =>
      c.method === "POST" ? { status: 201, body: roles[0] } : page([]),
    );
    await user.type(await screen.findByLabelText("Nombre del rol"), "auditor");
    await user.type(screen.getByLabelText("Permisos iniciales"), "audit:read");
    await user.click(screen.getByRole("checkbox", { name: /Privilegiado/ }));
    await user.click(screen.getByRole("button", { name: "Crear rol" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "POST")?.body).toEqual({
        name: "auditor",
        privileged: true,
        permissions: ["audit:read"],
      });
    });
  });
});

describe("consumers y sources", () => {
  it("lista y crea consumers y sources del tenant", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/consumers", (c) => {
      if (c.method === "GET" && c.path.startsWith(`${T}/consumers`)) {
        return page([{ id: "c1", name: "app", description: "d", status: "active" }]);
      }
      if (c.method === "GET" && c.path.startsWith(`${T}/sources`)) {
        return page([
          { id: "s1", name: "api", audience: "https://api.example.com", status: "active" },
        ]);
      }
      if (c.method === "POST") return { status: 201, body: {} };
      return undefined;
    });
    expect(await screen.findByText("https://api.example.com")).toBeInTheDocument();
    await user.type(screen.getByLabelText("Nombre del consumer"), "nuevo-consumer");
    await user.click(screen.getByRole("button", { name: "Crear consumer" }));
    await user.type(screen.getByLabelText("Nombre del source"), "nuevo-source");
    await user.type(screen.getByLabelText("Audiencia del source"), "https://x.example.com");
    await user.click(screen.getByRole("button", { name: "Crear source" }));
    await waitFor(() => {
      expect(calls.filter((c) => c.method === "POST").map((c) => c.body)).toEqual([
        { name: "nuevo-consumer" },
        { name: "nuevo-source", audience: "https://x.example.com" },
      ]);
    });
  });
});

describe("fuentes de identidad", () => {
  const sources = [
    {
      id: "i-1",
      kind: "oidc_federation",
      name: "idp",
      enabled: true,
      priority: 20,
      hasSecret: true,
      federatedMfaPolicy: "require_local_mfa",
    },
    {
      id: "i-2",
      kind: "internal",
      name: "interna",
      enabled: true,
      priority: 10,
      hasSecret: false,
      federatedMfaPolicy: "require_local_mfa",
    },
  ];

  it("muestra la política MFA federada solo en oidc_federation y la edita", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/sources", (c) => {
      if (c.method === "GET") return page(sources);
      if (c.method === "PATCH") return { status: 200, body: sources[0] };
      return undefined;
    });
    const table = await screen.findByRole("table", { name: /Fuentes de/ });
    expect(await within(table).findByText("require_local_mfa")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Editar idp" }));
    await user.selectOptions(
      screen.getByLabelText("Política MFA del login federado"),
      "trust_idp_amr",
    );
    await user.click(screen.getByRole("button", { name: "Guardar fuente" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({
        enabled: true,
        federatedMfaPolicy: "trust_idp_amr",
        config: {}, // sin plantilla: el formulario genérico reenvía la config vigente (20f)
      });
    });
    await user.click(screen.getByRole("button", { name: "Editar interna" }));
    expect(screen.queryByLabelText("Política MFA del login federado")).not.toBeInTheDocument();
  });

  it("crea una fuente con su configuración JSON; un JSON inválido no se envía", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/sources", (c) =>
      c.method === "POST" ? { status: 201, body: sources[0] } : page([]),
    );
    await user.type(await screen.findByLabelText("Nombre de la fuente"), "idp-nuevo");
    await user.selectOptions(screen.getByLabelText("Tipo de fuente"), "oidc_federation");
    const config = screen.getByLabelText(/Configuración/);
    await user.click(config);
    await user.paste("{ roto");
    await user.click(screen.getByRole("button", { name: "Crear fuente" }));
    expect(await screen.findByRole("alert")).toBeInTheDocument();
    expect(calls.some((c) => c.method === "POST")).toBe(false);
    await user.clear(config);
    await user.click(config);
    await user.paste('{"issuer":"https://idp.example.com"}');
    await user.click(screen.getByRole("button", { name: "Crear fuente" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "POST")?.body).toEqual({
        kind: "oidc_federation",
        name: "idp-nuevo",
        config: { issuer: "https://idp.example.com" },
        federatedMfaPolicy: "require_local_mfa",
      });
    });
  });

  const presets = [
    {
      id: "google",
      name: "Google",
      outboundHosts: ["accounts.google.com", "oauth2.googleapis.com", "www.googleapis.com"],
      fields: [
        { key: "clientId", required: true, kind: "text" },
        { key: "secret", required: true, kind: "secret" },
        { key: "allowedHostedDomains", required: false, kind: "list" },
        { key: "linkByVerifiedEmail", required: false, kind: "boolean" },
      ],
    },
    {
      id: "apple",
      name: "Apple",
      outboundHosts: ["appleid.apple.com"],
      fields: [
        { key: "teamId", required: true, kind: "text" },
        { key: "keyId", required: true, kind: "text" },
        { key: "clientId", required: true, kind: "text" },
        { key: "secret", required: true, kind: "secret" },
        { key: "audiences", required: false, kind: "list" },
        { key: "linkByVerifiedEmail", required: false, kind: "boolean" },
      ],
    },
  ];

  it("plantilla Apple: pide Team ID, Key ID, Services ID y la clave .p8 (solo escritura) y avisa de la allowlist", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/sources", (c) => {
      if (c.method === "POST") return { status: 201, body: sources[0] };
      if (c.path.endsWith("/identity-sources/presets"))
        return { status: 200, body: { items: presets } };
      return page([]);
    });
    await user.selectOptions(await screen.findByLabelText("Plantilla de proveedor"), "apple");
    expect(screen.getByText(/OUTBOUND_ALLOWED_HOSTS\): appleid\.apple\.com/)).toBeInTheDocument();
    expect(screen.queryByLabelText("Tipo de fuente")).not.toBeInTheDocument();
    expect(screen.queryByLabelText(/Configuración/)).not.toBeInTheDocument();
    await user.type(screen.getByLabelText("Nombre de la fuente"), "Apple");
    await user.type(screen.getByLabelText("Team ID de Apple"), "TEAM123456");
    await user.type(screen.getByLabelText("Key ID de Apple"), "KEY1234567");
    await user.type(screen.getByLabelText("Services ID de Apple"), "com.example.web");
    await user.type(screen.getByLabelText(/Audiencias extra/), "com.example.app, com.example.app2");
    await user.click(screen.getByLabelText("Vincular cuentas locales por email verificado"));
    const key = screen.getByLabelText(/Clave privada \.p8/);
    expect(key).toHaveAttribute("autocomplete", "off");
    await user.click(key);
    await user.paste("-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----");
    await user.click(screen.getByRole("button", { name: "Crear fuente" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "POST")?.body).toEqual({
        kind: "oidc_federation",
        preset: "apple",
        name: "Apple",
        config: {
          teamId: "TEAM123456",
          keyId: "KEY1234567",
          clientId: "com.example.web",
          audiences: ["com.example.app", "com.example.app2"],
          linkByVerifiedEmail: true,
        },
        secret: "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----",
        federatedMfaPolicy: "require_local_mfa",
      });
    });
  });

  it("plantilla Google: el secreto es un campo de contraseña y los dominios van como lista", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/sources", (c) => {
      if (c.method === "POST") return { status: 201, body: sources[0] };
      if (c.path.endsWith("/identity-sources/presets"))
        return { status: 200, body: { items: presets } };
      return page([]);
    });
    await user.selectOptions(await screen.findByLabelText("Plantilla de proveedor"), "google");
    await user.type(screen.getByLabelText("Nombre de la fuente"), "Google");
    await user.type(
      screen.getByLabelText("ID de cliente de Google"),
      "123.apps.googleusercontent.com",
    );
    const secret = screen.getByLabelText(/Secreto de cliente de Google/);
    expect(secret).toHaveAttribute("type", "password");
    await user.type(secret, "gsecret");
    await user.type(screen.getByLabelText(/Dominios de Workspace/), "example.com");
    await user.click(screen.getByRole("button", { name: "Crear fuente" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "POST")?.body).toEqual({
        kind: "oidc_federation",
        preset: "google",
        name: "Google",
        config: {
          clientId: "123.apps.googleusercontent.com",
          allowedHostedDomains: ["example.com"],
        },
        secret: "gsecret",
        federatedMfaPolicy: "require_local_mfa",
      });
    });
  });
});
