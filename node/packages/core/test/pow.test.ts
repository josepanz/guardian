import { describe, expect, it } from "vitest";
import { POW_MAX_BITS, powLeadingZeroBits, randomIntBelow, verifyPow } from "../src/index.js";

function solve(seed: string, bits: number): string {
  for (let n = 0; ; n++) if (verifyPow(seed, String(n), bits)) return String(n);
}

describe("pow", () => {
  it("acepta un nonce que cumple la dificultad y rechaza uno que no", () => {
    const nonce = solve("semilla-de-prueba", 10);
    expect(powLeadingZeroBits("semilla-de-prueba", nonce)).toBeGreaterThanOrEqual(10);
    expect(verifyPow("semilla-de-prueba", nonce, 10)).toBe(true);
    expect(verifyPow("otra-semilla", nonce, 20)).toBe(false);
  });

  it("rechaza dificultades y nonces fuera de rango (fallo cerrado)", () => {
    expect(verifyPow("s", "1", 0)).toBe(false);
    expect(verifyPow("s", "1", POW_MAX_BITS + 1)).toBe(false);
    expect(verifyPow("s", "-1", 1)).toBe(false);
    expect(verifyPow("s", "1".repeat(17), 1)).toBe(false);
    expect(verifyPow("s", "abc", 1)).toBe(false);
  });

  it("randomIntBelow queda en rango y valida el máximo", () => {
    for (let i = 0; i < 50; i++) expect(randomIntBelow(7)).toBeLessThan(7);
    expect(() => randomIntBelow(0)).toThrow(RangeError);
  });
});
