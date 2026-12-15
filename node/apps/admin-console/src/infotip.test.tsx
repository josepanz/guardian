// InfoTip: botón "i" accesible (disclosure) con teclado, Esc, foco y clic afuera.
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { InfoTip } from "./components/InfoTip";
import { Field } from "./components/ui";
import { I18nProvider } from "./i18n/I18nProvider";
import { mount, page } from "./test/harness";

function Tip() {
  return (
    <I18nProvider>
      <button type="button">otro</button>
      <InfoTip label="Scopes" text="Permisos del client con la forma dominio:acción." />
    </I18nProvider>
  );
}

describe("InfoTip", () => {
  it("es un botón con nombre accesible y cerrado por defecto", () => {
    render(<Tip />);
    const button = screen.getByRole("button", { name: "Ayuda sobre Scopes" });
    expect(button).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByRole("note")).not.toBeInTheDocument();
  });

  it("Enter y Espacio abren y cierran; el texto va referenciado con aria-controls", async () => {
    const user = userEvent.setup();
    render(<Tip />);
    const button = screen.getByRole("button", { name: "Ayuda sobre Scopes" });
    button.focus();
    await user.keyboard("{Enter}");
    const note = screen.getByRole("note");
    expect(note).toHaveTextContent("Permisos del client con la forma dominio:acción.");
    expect(button).toHaveAttribute("aria-expanded", "true");
    expect(button).toHaveAttribute("aria-controls", note.id);
    await user.keyboard(" ");
    expect(screen.queryByRole("note")).not.toBeInTheDocument();
  });

  it("Esc lo cierra y deja el foco en el botón; no se propaga", async () => {
    const user = userEvent.setup();
    render(<Tip />);
    const button = screen.getByRole("button", { name: "Ayuda sobre Scopes" });
    await user.click(button);
    expect(screen.getByRole("note")).toBeInTheDocument();
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("note")).not.toBeInTheDocument();
    expect(button).toHaveFocus();
  });

  it("se cierra al hacer clic afuera y al sacar el foco con Tab", async () => {
    const user = userEvent.setup();
    render(<Tip />);
    const button = screen.getByRole("button", { name: "Ayuda sobre Scopes" });
    await user.click(button);
    await user.click(screen.getByRole("button", { name: "otro" }));
    expect(screen.queryByRole("note")).not.toBeInTheDocument();
    await user.click(button);
    expect(screen.getByRole("note")).toBeInTheDocument();
    await user.tab();
    expect(screen.queryByRole("note")).not.toBeInTheDocument();
  });

  it("muestra el texto como texto (nunca HTML)", async () => {
    const user = userEvent.setup();
    render(
      <I18nProvider>
        <InfoTip label="X" text="<b>negrita</b>" />
      </I18nProvider>,
    );
    await user.click(screen.getByRole("button", { name: "Ayuda sobre X" }));
    expect(screen.getByRole("note").textContent).toBe("<b>negrita</b>");
    expect(document.querySelector("b")).toBeNull();
  });

  it("Field con `help` agrega el botón junto a la etiqueta sin cambiar el nombre del campo", () => {
    render(
      <I18nProvider>
        <Field label="Scopes" help="Ayuda" />
      </I18nProvider>,
    );
    expect(screen.getByRole("textbox", { name: "Scopes" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Ayuda sobre Scopes" })).toBeInTheDocument();
  });
});

describe("InfoTip en los formularios", () => {
  it("el alta de client tiene ayudas en los campos no obvios, en el idioma activo", async () => {
    const user = userEvent.setup();
    mount("/clients?lang=en", (c) => (c.method === "GET" ? page([]) : undefined));
    await user.click(
      await screen.findByRole("button", {
        name: "Help about Scopes (domain:action, comma-separated)",
      }),
    );
    expect(screen.getByRole("note")).toHaveTextContent("The client's permissions as domain:action");
  });

  it("roles: el rol privilegiado y los permisos iniciales explican qué hacen", async () => {
    const user = userEvent.setup();
    mount("/roles", (c) => (c.method === "GET" ? page([]) : undefined));
    await user.click(await screen.findByRole("button", { name: /Ayuda sobre Privilegiado/ }));
    expect(screen.getByRole("note")).toHaveTextContent(/segundo administrador/);
  });
});
