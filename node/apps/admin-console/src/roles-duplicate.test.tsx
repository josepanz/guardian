// Duplicar rol: precarga el formulario de alta con los permisos del original y "Copia de X". No se
// pueden duplicar roles de sistema ni sin permiso de alta.
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { mount, page } from "./test/harness";

const soporte = {
  id: "r1",
  name: "soporte",
  description: "Atención",
  system: false,
  privileged: true,
  permissions: ["users:read", "roles:read"],
  status: "active",
};
const sys = { ...soporte, id: "r2", name: "admin", system: true };

describe("duplicar rol", () => {
  it("precarga nombre, descripción, privilegio y permisos; crea con POST y limpia el formulario", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/roles", (c) => {
      if (c.method === "POST") return { status: 201, body: soporte };
      return c.method === "GET" ? page([soporte, sys]) : undefined;
    });
    await user.click(await screen.findByRole("button", { name: "Duplicar soporte" }));
    const name = screen.getByLabelText("Nombre del rol");
    expect(name).toHaveValue("Copia de soporte");
    expect(name).toHaveFocus();
    expect(
      screen.getByLabelText("Descripción", { selector: "input[name=description]" }),
    ).toHaveValue("Atención");
    expect(screen.getByRole("checkbox", { name: /Privilegiado/ })).toBeChecked();
    expect(screen.getByLabelText("Permisos iniciales")).toHaveValue("users:read\nroles:read");
    expect(screen.getByText(/Duplicando el rol soporte/)).toHaveAttribute("role", "status");
    await user.click(screen.getByRole("button", { name: "Crear rol" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "POST")?.body).toEqual({
        name: "Copia de soporte",
        description: "Atención",
        privileged: true,
        permissions: ["users:read", "roles:read"],
      });
    });
    // El original no se tocó (ningún PUT/PATCH) y el formulario vuelve a estar vacío.
    expect(calls.some((c) => c.method === "PUT" || c.method === "PATCH")).toBe(false);
    await waitFor(() => {
      expect(screen.getByLabelText("Nombre del rol")).toHaveValue("");
    });
    expect(screen.queryByText(/Duplicando el rol/)).not.toBeInTheDocument();
  });

  it("permite editar la copia antes de crearla", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/roles", (c) =>
      c.method === "POST"
        ? { status: 201, body: soporte }
        : c.method === "GET"
          ? page([soporte])
          : undefined,
    );
    await user.click(await screen.findByRole("button", { name: "Duplicar soporte" }));
    const name = screen.getByLabelText("Nombre del rol");
    await user.clear(name);
    await user.type(name, "soporte-n2");
    const perms = screen.getByLabelText("Permisos iniciales");
    await user.clear(perms);
    await user.type(perms, "users:read");
    await user.click(screen.getByRole("button", { name: "Crear rol" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "POST")?.body).toMatchObject({
        name: "soporte-n2",
        permissions: ["users:read"],
      });
    });
  });

  it("los roles de sistema no se pueden duplicar", async () => {
    mount("/roles", (c) => (c.method === "GET" ? page([soporte, sys]) : undefined));
    await screen.findByRole("button", { name: "Duplicar soporte" });
    expect(screen.queryByRole("button", { name: "Duplicar admin" })).not.toBeInTheDocument();
  });

  it("sin permiso para crear roles no hay botón Duplicar", async () => {
    mount("/roles", (c) => (c.method === "GET" ? page([soporte]) : undefined), {
      permissions: ["roles:read"],
    });
    await screen.findByText("soporte");
    expect(screen.queryByRole("button", { name: "Duplicar soporte" })).not.toBeInTheDocument();
  });

  it("duplicar otro rol reemplaza lo precargado", async () => {
    const user = userEvent.setup();
    const otro = {
      ...soporte,
      id: "r3",
      name: "auditor",
      privileged: false,
      permissions: ["audit:read"],
    };
    mount("/roles", (c) => (c.method === "GET" ? page([soporte, otro]) : undefined));
    await user.click(await screen.findByRole("button", { name: "Duplicar soporte" }));
    await user.click(screen.getByRole("button", { name: "Duplicar auditor" }));
    expect(screen.getByLabelText("Nombre del rol")).toHaveValue("Copia de auditor");
    expect(screen.getByLabelText("Permisos iniciales")).toHaveValue("audit:read");
    expect(screen.getByRole("checkbox", { name: /Privilegiado/ })).not.toBeChecked();
  });
});

describe("avisos de las acciones del rol", () => {
  it("guardar permisos cierra el editor y el resultado sigue visible en la lista", async () => {
    const user = userEvent.setup();
    mount("/roles", (c) => {
      if (c.method === "PUT") return { status: 200, body: soporte };
      return c.method === "GET" ? page([soporte]) : undefined;
    });
    await user.click(await screen.findByRole("button", { name: "Permisos de soporte" }));
    await user.click(screen.getByRole("button", { name: "Guardar permisos" }));
    expect(await screen.findByRole("status")).toHaveTextContent("Permisos actualizados.");
  });

  it("inactivar un rol informa el resultado aunque no haya editor abierto", async () => {
    const user = userEvent.setup();
    mount("/roles", (c) => {
      if (c.method === "PATCH") return { status: 200, body: { ...soporte, status: "disabled" } };
      return c.method === "GET" ? page([soporte]) : undefined;
    });
    await user.click(await screen.findByRole("button", { name: "Inactivar soporte" }));
    expect(await screen.findByRole("status")).toHaveTextContent("Rol inactivado.");
  });
});
