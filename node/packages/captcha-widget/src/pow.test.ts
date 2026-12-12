import { webcrypto } from "node:crypto";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { leadingZeroBits, solvePow, solvePowInline } from "./pow";

beforeAll(() => {
  vi.stubGlobal("crypto", webcrypto);
});

async function digest(seed: string, nonce: string): Promise<Uint8Array> {
  return new Uint8Array(
    await webcrypto.subtle.digest("SHA-256", new TextEncoder().encode(`${seed}:${nonce}`)),
  );
}

describe("pow del widget", () => {
  it("cuenta bits en cero al inicio", () => {
    expect(leadingZeroBits(new Uint8Array([0, 0x10]))).toBe(11);
    expect(leadingZeroBits(new Uint8Array([0x80]))).toBe(0);
  });

  it("el nonce resuelto cumple la dificultad (mismo cálculo que el servidor)", async () => {
    const nonce = await solvePowInline("semilla", 10);
    expect(leadingZeroBits(await digest("semilla", nonce))).toBeGreaterThanOrEqual(10);
  });

  it("sin Worker cae al hilo principal y valida la dificultad", async () => {
    expect(typeof Worker).toBe("undefined");
    const nonce = await solvePow("otra", 8);
    expect(leadingZeroBits(await digest("otra", nonce))).toBeGreaterThanOrEqual(8);
    await expect(solvePow("x", 99)).rejects.toThrow();
  });

  it("se puede abortar", async () => {
    const ac = new AbortController();
    ac.abort();
    await expect(solvePowInline("s", 28, ac.signal)).rejects.toThrow("aborted");
  });
});
