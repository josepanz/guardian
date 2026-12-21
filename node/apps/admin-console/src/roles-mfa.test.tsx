// MFA por rol en pantalla (20e): modo y factores del rol se guardan por el PATCH del tenant sin
// tocar el resto del documento; sin permiso `tenants:update` el bloque no aparece.
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { withRoleMfa } from "./pages/RoleMfaForm";
import { mount, page, type Call } from "./test/harness";

const soporte = {
  id: "r1",
  name: "soporte",
  description: null,
  system: false,
  privileged: false,
  permissions: ["users:read"],
  status: "active",
};
const tenantBody = {
  id: "t-demo",
  slug: "demo",
  name: "Demo",
  status: "active",
  createdAt: "2026-01-01T00:00:00Z",
  passkeyLogin: false,
  tokenProfile: "classic",
  mfa: {
    mode: "optional",
    roles: { soporte: { mode: "required", allowedFactors: ["totp"] }, otro: { mode: "off" } },
  },
  deletedAt: null,
};
const handler = (c: Call) => {
  if (c.path === "/v1/admin/tenants/t-demo" && c.method === "GET") {
    return { status: 200, body: tenantBody };
  }
  if (c.method === "PATCH") return { status: 200, body: tenantBody };
  return c.method === "GET" ? page([soporte]) : undefined;
};

describe("MFA por rol", () => {
  it("precarga modo y factores del rol y guarda solo su entrada", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/roles", handler);
    await user.click(await screen.findByRole("button", { name: "Permisos de soporte" }));
    const mode = await screen.findByLabelText("Modo MFA del rol");
    expect(mode).toHaveValue("required");
    expect(screen.getByRole("checkbox", { name: /totp/i })).toBeChecked();
    await user.selectOptions(mode, "optional");
    await user.click(screen.getByRole("checkbox", { name: /webauthn|passkey/i }));
    await user.click(screen.getByRole("button", { name: "Guardar MFA del rol" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({
        mfa: {
          mode: "optional",
          roles: {
            soporte: { mode: "optional", allowedFactors: ["totp", "webauthn"] },
            otro: { mode: "off" },
          },
        },
      });
    });
    expect(await screen.findByText("Política MFA del rol guardada.")).toBeInTheDocument();
  });

  it("sin permiso de tenants:update no ofrece el bloque", async () => {
    const user = userEvent.setup();
    mount("/roles", handler, { permissions: ["roles:read", "roles:update"] });
    await user.click(await screen.findByRole("button", { name: "Permisos de soporte" }));
    await screen.findByLabelText("Permisos (uno por línea o separados por coma)");
    expect(screen.queryByLabelText("Modo MFA del rol")).not.toBeInTheDocument();
  });
});

describe("withRoleMfa", () => {
  it("quita la entrada si no queda nada, conserva el resto y ignora __proto__", () => {
    const base = { mode: "required", roles: { a: { mode: "off" }, b: { mode: "optional" } } };
    expect(withRoleMfa(base, "a", "", [])).toEqual({
      mode: "required",
      roles: { b: { mode: "optional" } },
    });
    expect(withRoleMfa(null, "a", "", ["sms", "zzz"])).toEqual({
      roles: { a: { allowedFactors: ["sms"] } },
    });
    expect(withRoleMfa(base, "__proto__", "required", [])).toEqual(base);
  });
});
