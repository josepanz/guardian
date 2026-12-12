// Verifica en compilación (pnpm typecheck) que un cliente `ioredis` real cumple `RedisLike`.
import type { Redis } from "ioredis";
import { describe, expect, it } from "vitest";
import { RedisNonceStore, type RedisLike } from "../src/nonce-store.js";

const asLike = (client: Redis): RedisLike => client;

describe("compatibilidad con ioredis", () => {
  it("RedisNonceStore acepta un cliente ioredis (chequeo de tipos)", () => {
    const store = (client: Redis): RedisNonceStore => new RedisNonceStore(asLike(client));
    expect(store).toBeTypeOf("function");
  });
});
