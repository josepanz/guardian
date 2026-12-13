// Almacén de nonces de GRS-1 (anti-replay). Patrón: strategy — Redis (`SET NX EX`, compartido entre
// réplicas) si hay GUARDIAN_REDIS_URL; si no, memoria por pod (el warning de "Redis no configurado" ya sale
// al arrancar). Un store caído lanza y el guard responde 503 (fallo cerrado): jamás se acepta un
// request firmado sin poder registrar su nonce.
import type { Provider } from "@nestjs/common";
import { MemoryNonceStore, RedisNonceStore, type NonceStore } from "@josepanz/guardian-core";
import { ClockService } from "../../core/crypto/clock.service";
import { RedisService } from "../../core/redis/redis.service";

export const NONCE_STORE = Symbol("NONCE_STORE");

export const nonceStoreProvider: Provider = {
  provide: NONCE_STORE,
  inject: [RedisService, ClockService],
  useFactory: (redis: RedisService, clock: ClockService): NonceStore =>
    redis.client === undefined
      ? new MemoryNonceStore(() => clock.nowSeconds())
      : new RedisNonceStore(redis.client),
};
