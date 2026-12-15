import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterEach, beforeEach } from "vitest";
import { TOUR_STORAGE_KEY } from "../tour/tour-storage";
import { TOUR_IDS } from "../tour/tours";

// jsdom anuncia `en-US`; los textos que buscan las pruebas están en español (idioma por defecto
// de la consola). Cada prueba parte de "navegador en español, sin preferencia guardada".
const setBrowserLanguage = (value: string): void => {
  Object.defineProperty(window.navigator, "language", { value, configurable: true });
};

beforeEach(() => {
  setBrowserLanguage("es-AR");
  window.localStorage.clear();
  // Los tutoriales arrancan solos la primera vez: las pruebas parten con todos ya vistos (las de
  // tour/tour.test.tsx borran este valor para probar el primer arranque).
  window.localStorage.setItem(
    TOUR_STORAGE_KEY,
    JSON.stringify(Object.fromEntries(TOUR_IDS.map((id) => [id, true]))),
  );
});

afterEach(() => {
  cleanup();
  window.localStorage.clear();
  document.documentElement.lang = "es";
});
