// Importación masiva de usuarios (oleada 20a): subir JSON, simulación por defecto, cuerpo exacto,
// resultado con filas rechazadas, validación del archivo y visibilidad por permiso.
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { ALL_PERMISSIONS, mount, page, type Call, type Reply } from "./test/harness";

const T = "/v1/admin/tenants/t-demo";

const handler =
  (importReply: Reply) =>
  (c: Call): Reply | undefined => {
    if (c.method === "POST" && c.path === `${T}/users/import`) return importReply;
    if (c.method === "GET") return page([]);
    return undefined;
  };

const upload = async (user: ReturnType<typeof userEvent.setup>, content: string): Promise<void> => {
  const input = await screen.findByLabelText("Archivo (JSON o CSV)");
  await user.upload(input, new File([content], "usuarios.json", { type: "application/json" }));
};

describe("importar usuarios", () => {
  it("envía el JSON con dryRun activo por defecto y muestra el resultado con las filas rechazadas", async () => {
    const user = userEvent.setup();
    const { calls } = mount(
      "/users",
      handler({
        status: 200,
        body: {
          created: 1,
          skipped: 1,
          rejected: [{ index: 2, reason: "password_hash_unsupported" }],
          dryRun: true,
        },
      }),
      { permissions: ALL_PERMISSIONS },
    );
    const rows = [
      { username: "ana@example.com", passwordHash: "$2b$10$x" },
      { username: "bea@example.com" },
      { username: "cris@example.com", passwordHash: "md5" },
    ];
    await upload(user, JSON.stringify({ users: rows }));
    expect(screen.getByRole("checkbox", { name: /Simulación/ })).toBeChecked();
    await user.click(screen.getByRole("button", { name: "Importar" }));
    const region = await screen.findByRole("region", { name: "Resultado de la importación" });
    expect(
      within(region).getByText(/Creados: 1 · Omitidos \(ya existen\): 1 · Rechazados: 1/),
    ).toBeInTheDocument();
    expect(within(region).getByText("Fila 3: formato de hash no aceptado")).toBeInTheDocument();
    expect(screen.getByText("Simulación terminada: no se creó nada.")).toBeInTheDocument();
    const post = calls.find((c) => c.method === "POST");
    expect(post?.body).toEqual({ users: rows, dryRun: true });
  });

  it("acepta una lista suelta y, sin simulación, importa de verdad", async () => {
    const user = userEvent.setup();
    const { calls } = mount(
      "/users",
      handler({ status: 200, body: { created: 2, skipped: 0, rejected: [], dryRun: false } }),
      { permissions: ALL_PERMISSIONS },
    );
    await upload(
      user,
      JSON.stringify([{ username: "a@example.com" }, { username: "b@example.com" }]),
    );
    await user.click(screen.getByRole("checkbox", { name: /Simulación/ }));
    await user.click(screen.getByRole("button", { name: "Importar" }));
    expect(await screen.findByText("Importación terminada.")).toBeInTheDocument();
    expect(calls.find((c) => c.method === "POST")?.body).toEqual({
      users: [{ username: "a@example.com" }, { username: "b@example.com" }],
      dryRun: false,
    });
  });

  it("un archivo que no es JSON de usuarios o excede el tope no llama a la API", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/users", handler({ status: 200, body: {} }), {
      permissions: ALL_PERMISSIONS,
    });
    await upload(user, "esto no es json");
    await user.click(screen.getByRole("button", { name: "Importar" }));
    expect(
      await screen.findByText("El archivo no es un JSON válido con una lista de usuarios."),
    ).toBeInTheDocument();
    await upload(
      user,
      JSON.stringify(Array.from({ length: 1001 }, () => ({ username: "x@example.com" }))),
    );
    await user.click(screen.getByRole("button", { name: "Importar" }));
    expect(
      await screen.findByText("El archivo debe tener entre 1 y 1000 usuarios."),
    ).toBeInTheDocument();
    expect(calls.some((c) => c.method === "POST")).toBe(false);
  });

  it("sin el permiso users:import no se ofrece la importación", async () => {
    mount("/users", handler({ status: 200, body: {} }), {
      permissions: ["users:read", "users:create"],
    });
    await screen.findByRole("heading", { name: "Nuevo usuario", level: 2 });
    await waitFor(() => {
      expect(screen.queryByRole("heading", { name: "Importar usuarios" })).not.toBeInTheDocument();
    });
  });
});
