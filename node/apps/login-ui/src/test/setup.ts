import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterEach } from "vitest";

// jsdom reporta `en-US`; los tests asumen el idioma por defecto del producto (español).
Object.defineProperty(navigator, "language", { value: "es-AR", configurable: true });

afterEach(() => {
  cleanup();
  document.documentElement.removeAttribute("style");
});
