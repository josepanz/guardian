// Clave k-anonymity de HIBP: valor publicado en la documentación del servicio (SHA-1 de "password").
import { describe, expect, it } from "vitest";
import { breachLookupKey } from "../src/password.js";

describe("breachLookupKey", () => {
  it("divide el SHA-1 en prefijo de 5 y sufijo de 35 hex en mayúsculas", () => {
    expect(breachLookupKey("password")).toEqual({
      prefix: "5BAA6",
      suffix: "1E4C9B93F3F0682250B6CF8331B7EE68FD8",
    });
  });
});
