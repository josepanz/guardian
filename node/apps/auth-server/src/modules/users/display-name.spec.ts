import { normalizeDisplayName } from "./display-name";

describe("normalizeDisplayName", () => {
  it("normaliza espacios y acepta letras con tildes, apóstrofos, guiones y números", () => {
    expect(normalizeDisplayName("  José   Ñandú-O'Brien Jr. 2 ")).toBe("José Ñandú-O'Brien Jr. 2");
    expect(normalizeDisplayName("李 小龍")).toBe("李 小龍");
    expect(normalizeDisplayName("Café")).toBe("Café"); // NFC
  });

  it("rechaza vacío, controles, marcado y largo excesivo (en puntos de código)", () => {
    for (const bad of ["", "   ", "<b>x</b>", "a\nb", "a\u0000", "x".repeat(101), "=cmd", "@ana"]) {
      expect(normalizeDisplayName(bad)).toBeUndefined();
    }
    expect(normalizeDisplayName("😀".repeat(100))).toBeUndefined(); // emoji no es letra
    expect(normalizeDisplayName("é".repeat(100))).toBe("é".repeat(100));
  });
});
