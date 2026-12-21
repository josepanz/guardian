// Edición de fuentes SIN plantilla (20f): OIDC genérico, LDAP y verificador remoto con el formulario
// genérico; el secreto es de solo escritura y las claves fuera del esquema se conservan.
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { mount, page, type Call } from "./test/harness";
import {
  genericEditedConfig,
  genericSchemaOf,
  GENERIC_SCHEMAS,
} from "./pages/source-generic-model";

const T = "/v1/admin/tenants/t-demo";
const base = {
  enabled: true,
  priority: 100,
  federatedMfaPolicy: "require_local_mfa",
  status: "active",
  deletedAt: null,
};
const ldap = {
  ...base,
  id: "s-ldap",
  kind: "ldap",
  name: "Directorio",
  hasSecret: true,
  config: {
    url: "ldaps://ldap.example.com",
    baseDn: "dc=example,dc=com",
    bindDn: "cn=svc",
    extra: 1,
  },
};
const oidc = {
  ...base,
  id: "s-oidc",
  kind: "oidc_federation",
  name: "IdP",
  hasSecret: false,
  config: {
    issuer: "https://idp.example.com",
    clientId: "web",
    authorizationEndpoint: "https://idp.example.com/auth",
    tokenEndpoint: "https://idp.example.com/token",
    jwks: { keys: [] },
  },
};
const verifier = {
  ...base,
  id: "s-rv",
  kind: "remote_verifier",
  name: "Verificador",
  hasSecret: true,
  config: { url: "https://verify.example.com" },
};
const handler = (c: Call) => {
  if (c.path.endsWith("/identity-sources/presets")) return { status: 200, body: { items: [] } };
  if (c.method === "PATCH")
    return {
      status: 200,
      body: c.path.endsWith("s-rv") ? { ...verifier, secret: "K-NUEVA-123" } : ldap,
    };
  if (c.path.startsWith(`${T}/identity-sources`) && c.method === "GET")
    return page([ldap, oidc, verifier]);
  return undefined;
};

describe("genericEditedConfig", () => {
  it("conserva claves fuera del esquema, quita vacíos y no manda secreto vacío", () => {
    const form = new FormData();
    form.set("gf.url", " ldaps://otro.example.com ");
    form.set("gf.baseDn", "");
    form.set("gf.bindDn", "cn=svc");
    form.set("gf.secret", "  ");
    const out = genericEditedConfig(GENERIC_SCHEMAS.ldap, ldap.config, form);
    expect(out.secret).toBeUndefined();
    expect(out.rotateSecret).toBe(false);
    expect(out.config).toEqual({
      url: "ldaps://otro.example.com",
      bindDn: "cn=svc",
      extra: 1,
    });
  });
  it("solo los tipos genéricos tienen esquema", () => {
    expect(genericSchemaOf("internal")).toBeUndefined();
    expect(genericSchemaOf("trusted_issuer")).toBeUndefined();
    expect(genericSchemaOf("ldap")).toBeDefined();
  });
});

describe("edición genérica de fuentes", () => {
  it("LDAP: precarga, no muestra el secreto y manda la config completa con la contraseña nueva", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/sources", handler);
    await user.click(await screen.findByRole("button", { name: "Editar Directorio" }));
    expect(await screen.findByLabelText(/URL del servidor LDAP/)).toHaveValue(
      "ldaps://ldap.example.com",
    );
    const pwd = screen.getByLabelText(/Contraseña del bind DN/);
    expect(pwd).toHaveValue("");
    await user.type(pwd, "nueva-clave");
    await user.click(screen.getByLabelText(/Usar STARTTLS/));
    await user.click(screen.getByRole("button", { name: "Guardar fuente" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({
        enabled: true,
        config: { ...ldap.config, startTls: true },
        secret: "nueva-clave",
      });
    });
  });

  it("OIDC genérico: conserva jwks y no manda secreto si no se escribe", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/sources", handler);
    await user.click(await screen.findByRole("button", { name: "Editar IdP" }));
    expect(await screen.findByLabelText("Issuer")).toHaveValue("https://idp.example.com");
    await user.click(screen.getByRole("button", { name: "Guardar fuente" }));
    await waitFor(() => {
      const body = calls.find((c) => c.method === "PATCH")?.body as Record<string, unknown>;
      expect(body).not.toHaveProperty("secret");
      expect(body.config).toMatchObject({ jwks: { keys: [] }, clientId: "web" });
      expect(body.config).not.toHaveProperty("trustUnverifiedEmail");
      expect(body.config).not.toHaveProperty("linkByVerifiedEmail");
    });
  });

  it("verificador remoto: rotar la clave la muestra una sola vez", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/sources", handler);
    await user.click(await screen.findByRole("button", { name: "Editar Verificador" }));
    await user.click(await screen.findByLabelText(/Rotar la clave compartida/));
    await user.click(screen.getByRole("button", { name: "Guardar fuente" }));
    expect(await screen.findByText("K-NUEVA-123")).toBeInTheDocument();
    expect(calls.find((c) => c.method === "PATCH")?.body).toMatchObject({ rotateSecret: true });
  });
});
