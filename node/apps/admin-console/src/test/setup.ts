import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterEach, beforeEach } from "vitest";

// jsdom anuncia `en-US`; los textos que buscan las pruebas están en español (idioma por defecto
// de la consola). Cada prueba parte de "navegador en español, sin preferencia guardada".
const setBrowserLanguage = (value: string): void => {
  Object.defineProperty(window.navigator, "language", { value, configurable: true });
};

beforeEach(() => {
  setBrowserLanguage("es-AR");
  window.localStorage.clear();
});

afterEach(() => {
  cleanup();
  window.localStorage.clear();
  document.documentElement.lang = "es";
});
