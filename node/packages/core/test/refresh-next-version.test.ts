// Rotación con token presentado en una versión verify-only y token nuevo en la activa.
import { describe, expect, it } from "vitest";
import { KeyRing } from "../src/gkd.js";
import {
  MemoryRefreshStore,
  generateRefreshToken,
  refreshTokenHash,
  rotateRefreshToken,
} from "../src/refresh.js";

describe("rotateRefreshToken con nextVersion", () => {
  it("hashea el token nuevo con la versión activa", async () => {
    const ring = KeyRing.fromRootHex("22".repeat(32), { "1": "verify-only", "2": "active" });
    const store = new MemoryRefreshStore();
    const old = generateRefreshToken();
    // Alta del token antiguo con la versión 1 (verify-only): se inserta directo en el store.
    await store.insert(
      refreshTokenHash(KeyRing.fromRootHex("22".repeat(32), { "1": "active" }), 1, old),
      {
        family: "f1",
        createdAt: 0,
        lastUsedAt: 0,
      },
    );
    const next = generateRefreshToken();
    await rotateRefreshToken({
      ring,
      version: 1,
      nextVersion: 2,
      store,
      token: old,
      nextToken: next,
      now: 10,
      absoluteTtl: 1000,
      idleTtl: 1000,
    });
    expect(await store.get(refreshTokenHash(ring, 2, next))).toMatchObject({ family: "f1" });
  });
});
