// Tutorial guiado: arranque la primera vez, teclado, foco, omisión de pasos y almacenamiento de
// flags booleanos. Se prueba con un DOM mínimo (anclas `data-tour`) y con una pantalla real.
import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { I18nProvider } from "../i18n/I18nProvider";
import { mount, page } from "../test/harness";
import { Tour, TourProvider } from "./Tour";
import { hasSeenTour, TOUR_STORAGE_KEY } from "./tour-storage";

const unseen = (): void => {
  window.localStorage.removeItem(TOUR_STORAGE_KEY);
};

function Host(props: { readonly withManage?: boolean; readonly children?: React.ReactNode }) {
  return (
    <I18nProvider>
      <TourProvider>
        <button type="button">antes</button>
        <section data-tour="users-list">lista</section>
        <section data-tour="users-export">exportar</section>
        {props.withManage === true && <section data-tour="users-manage">gestionar</section>}
        <section data-tour="users-create">crear</section>
        <Tour id="users" />
        {props.children}
      </TourProvider>
    </I18nProvider>
  );
}

const dialog = (): HTMLElement => screen.getByRole("dialog");

describe("arranque", () => {
  it("la primera vez arranca solo, enfoca el popover y anuncia el paso", async () => {
    unseen();
    render(<Host />);
    expect(await screen.findByRole("dialog", { name: "Usuarios del tenant" })).toHaveFocus();
    expect(screen.getByText("Paso 1 de 3")).toHaveAttribute("aria-live", "polite");
    expect(dialog()).toHaveAttribute("aria-modal", "true");
    expect(dialog()).toHaveAccessibleDescription(/personas del tenant/);
  });

  it("omite los pasos cuyo elemento no está en pantalla (3 de 4)", async () => {
    unseen();
    render(<Host />);
    await screen.findByRole("dialog");
    expect(screen.getByText("Paso 1 de 3")).toBeInTheDocument();
  });

  it("con el elemento presente cuenta el paso (4 de 4)", async () => {
    unseen();
    render(<Host withManage />);
    expect(await screen.findByText("Paso 1 de 4")).toBeInTheDocument();
  });

  it("solo la primera vez: con el flag guardado no arranca, pero el botón lo relanza", async () => {
    const user = userEvent.setup();
    render(<Host />); // setup.ts deja todos los tours como vistos
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Ver tutorial" }));
    expect(await screen.findByRole("dialog")).toBeInTheDocument();
  });

  it("no arranca si no hay ningún paso visible", async () => {
    unseen();
    render(
      <I18nProvider>
        <TourProvider>
          <Tour id="users" />
        </TourProvider>
      </I18nProvider>,
    );
    await act(() => Promise.resolve());
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(hasSeenTour("users")).toBe(false);
  });

  it("no se superpone a un diálogo abierto (auto-arranque)", async () => {
    unseen();
    render(
      <Host>
        <div role="dialog" aria-modal="true" aria-label="Otro diálogo">
          abierto
        </div>
      </Host>,
    );
    await act(() => Promise.resolve());
    expect(screen.queryByRole("dialog", { name: "Usuarios del tenant" })).not.toBeInTheDocument();
  });

  it("solo hay un tutorial activo a la vez; el segundo espera y arranca al cerrarse el primero", async () => {
    unseen();
    render(
      <I18nProvider>
        <TourProvider>
          <section data-tour="users-list">a</section>
          <section data-tour="roles-list">b</section>
          <Tour id="users" />
          <Tour id="roles" />
        </TourProvider>
      </I18nProvider>,
    );
    const user = userEvent.setup();
    expect(await screen.findByRole("dialog", { name: "Usuarios del tenant" })).toBeInTheDocument();
    expect(screen.getAllByRole("dialog")).toHaveLength(1);
    await user.keyboard("{Escape}");
    expect(await screen.findByRole("dialog", { name: "Roles del tenant" })).toBeInTheDocument();
  });
});

describe("teclado y foco", () => {
  it("→ avanza, ← retrocede, Enter avanza con el foco en el popover y Esc cierra devolviendo el foco", async () => {
    unseen();
    const user = userEvent.setup();
    render(<Host />);
    await screen.findByText("Paso 1 de 3");
    await user.keyboard("{ArrowRight}");
    expect(screen.getByText("Paso 2 de 3")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Exportar a CSV" })).toBeInTheDocument();
    expect(dialog()).toHaveFocus();
    await user.keyboard("{ArrowLeft}");
    expect(screen.getByText("Paso 1 de 3")).toBeInTheDocument();
    await user.keyboard("{ArrowLeft}"); // en el primero no pasa nada
    expect(screen.getByText("Paso 1 de 3")).toBeInTheDocument();
    await user.keyboard("{Enter}");
    expect(screen.getByText("Paso 2 de 3")).toBeInTheDocument();
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Ver tutorial" })).toHaveFocus();
    });
  });

  it("el foco vuelve al elemento que lo tenía al abrir con el botón", async () => {
    const user = userEvent.setup();
    render(<Host />);
    const trigger = screen.getByRole("button", { name: "Ver tutorial" });
    await user.click(trigger);
    await screen.findByRole("dialog");
    await user.keyboard("{Escape}");
    await waitFor(() => {
      expect(trigger).toHaveFocus();
    });
  });

  it("Tab y Mayús+Tab quedan dentro del popover", async () => {
    unseen();
    const user = userEvent.setup();
    render(<Host />);
    await screen.findByRole("dialog");
    const next = screen.getByRole("button", { name: "Siguiente" });
    const skip = screen.getByRole("button", { name: "Omitir tutorial" });
    await user.tab();
    expect(next).toHaveFocus();
    await user.tab();
    expect(skip).toHaveFocus();
    await user.tab(); // vuelve al primero, no sale a la página
    expect(next).toHaveFocus();
    await user.tab({ shift: true });
    expect(skip).toHaveFocus();
  });

  it("Esc no se propaga: no cierra un diálogo que haya debajo", async () => {
    const user = userEvent.setup();
    const underlying = vi.fn();
    document.addEventListener("keydown", underlying);
    try {
      render(<Host />);
      await user.click(screen.getByRole("button", { name: "Ver tutorial" }));
      await screen.findByRole("dialog");
      await user.keyboard("{Escape}");
      expect(underlying).not.toHaveBeenCalled();
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
      // Sin tutorial, Esc llega normalmente.
      await user.keyboard("{Escape}");
      expect(underlying).toHaveBeenCalledTimes(1);
    } finally {
      document.removeEventListener("keydown", underlying);
    }
  });

  it("los botones recorren y finalizan: el último dice Finalizar", async () => {
    unseen();
    const user = userEvent.setup();
    render(<Host />);
    await screen.findByText("Paso 1 de 3");
    expect(screen.queryByRole("button", { name: "Anterior" })).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Siguiente" }));
    await user.click(screen.getByRole("button", { name: "Siguiente" }));
    expect(screen.getByText("Paso 3 de 3")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Omitir tutorial" })).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Anterior" }));
    expect(screen.getByText("Paso 2 de 3")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Siguiente" }));
    await user.click(screen.getByRole("button", { name: "Finalizar" }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });
});

describe("almacenamiento (solo flags booleanos, clave versionada)", () => {
  it("al cerrarlo (omitir) queda marcado como visto y no vuelve a arrancar solo", async () => {
    unseen();
    const user = userEvent.setup();
    const first = render(<Host />);
    await screen.findByRole("dialog");
    expect(hasSeenTour("users")).toBe(false); // no se marca hasta cerrarlo
    await user.click(screen.getByRole("button", { name: "Omitir tutorial" }));
    expect(hasSeenTour("users")).toBe(true);
    expect(JSON.parse(window.localStorage.getItem(TOUR_STORAGE_KEY) ?? "null")).toEqual({
      users: true,
    });
    expect(TOUR_STORAGE_KEY).toMatch(/:v\d+$/);
    first.unmount();
    render(<Host />);
    await act(() => Promise.resolve());
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("ignora contenido corrupto, ajeno o con valores que no son true", () => {
    window.localStorage.setItem(TOUR_STORAGE_KEY, "{no es json");
    expect(hasSeenTour("users")).toBe(false);
    window.localStorage.setItem(
      TOUR_STORAGE_KEY,
      JSON.stringify({ users: "yes", roles: 1, "../x": true, clients: true }),
    );
    expect(hasSeenTour("users")).toBe(false);
    expect(hasSeenTour("roles")).toBe(false);
    expect(hasSeenTour("clients")).toBe(true);
    window.localStorage.setItem(TOUR_STORAGE_KEY, JSON.stringify([true]));
    expect(hasSeenTour("clients")).toBe(false);
  });

  it("sin almacenamiento disponible no rompe: el tutorial se ofrece igual", async () => {
    const get = vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
      throw new Error("bloqueado");
    });
    const set = vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new Error("bloqueado");
    });
    try {
      const user = userEvent.setup();
      render(<Host />);
      await screen.findByRole("dialog"); // no hay flag legible: arranca
      await user.keyboard("{Escape}"); // y cerrar no explota aunque no pueda guardar
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    } finally {
      get.mockRestore();
      set.mockRestore();
    }
  });
});

describe("en una pantalla real", () => {
  it("Usuarios: arranca la primera vez con pasos de la pantalla y se relanza con el botón", async () => {
    unseen();
    const user = userEvent.setup();
    mount("/users", (c) => (c.method === "GET" ? page([]) : undefined));
    const popover = await screen.findByRole("dialog", { name: "Usuarios del tenant" });
    expect(popover).toHaveFocus();
    expect(screen.getByText("Paso 1 de 3")).toBeInTheDocument(); // sin el panel de gestión
    await user.keyboard("{Escape}");
    await user.click(await screen.findByRole("button", { name: "Ver tutorial" }));
    expect(await screen.findByRole("dialog", { name: "Usuarios del tenant" })).toBeInTheDocument();
  });

  it("sin permiso de crear, el paso de alta se omite", async () => {
    unseen();
    mount("/users", (c) => (c.method === "GET" ? page([]) : undefined), {
      permissions: ["users:read"],
    });
    expect(await screen.findByText("Paso 1 de 2")).toBeInTheDocument();
  });
});
