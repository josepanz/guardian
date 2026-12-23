// Topes de Argon2id al verificar y limitador global de verificaciones de hashes heredados.
import bcrypt from "bcryptjs";
import { describe, expect, it } from "vitest";
import {
  LegacyVerifyBusyError,
  LegacyVerifyGate,
  isAcceptedImportHash,
  legacyVerifyGate,
} from "../src/legacy-password.js";
import {
  PasswordVerifier,
  hashPassword,
  verifyPassword,
  verifyPasswordOutcome,
} from "../src/password.js";

describe("topes de Argon2id al verificar", () => {
  it("un Argon2id con memoria, tiempo o paralelismo fuera de tope no se verifica (fail-closed)", async () => {
    const tail = "$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g";
    expect(isAcceptedImportHash(`$argon2id$v=19$m=262144,t=2,p=1${tail}`)).toBe(true); // 256 MiB
    for (const params of ["m=262145,t=2,p=1", "m=65536,t=11,p=1", "m=65536,t=2,p=17"]) {
      const h = `$argon2id$v=19$${params}${tail}`;
      expect(isAcceptedImportHash(h)).toBe(false);
      expect(await verifyPassword(h, "x")).toBe(false);
      expect(await verifyPasswordOutcome(h, "x")).toBe("invalid");
    }
  });
});

const deferred = (): { promise: Promise<void>; done: () => void } => {
  let done = (): void => undefined;
  const promise = new Promise<void>((r) => {
    done = r;
  });
  return { promise, done };
};

describe("limitador global de verificaciones heredadas", () => {
  it("deja correr maxConcurrent a la vez y rechaza al vencer la espera", async () => {
    const gate = new LegacyVerifyGate({ maxConcurrent: 2, maxWaitMs: 30, maxQueue: 4 });
    const a = deferred();
    const b = deferred();
    const running = [gate.run(() => a.promise), gate.run(() => b.promise)];
    expect(gate.active).toBe(2);
    await expect(gate.run(() => Promise.resolve(1))).rejects.toBeInstanceOf(LegacyVerifyBusyError);
    expect(gate.active).toBe(2); // el rechazo no consume cupo
    a.done();
    b.done();
    await Promise.all(running);
    expect(gate.active).toBe(0);
    await expect(gate.run(() => Promise.resolve(7))).resolves.toBe(7);
  });

  it("un cupo liberado a tiempo se traspasa al que espera, en orden", async () => {
    const gate = new LegacyVerifyGate({ maxConcurrent: 1, maxWaitMs: 1000, maxQueue: 4 });
    const first = deferred();
    const order: number[] = [];
    const p1 = gate.run(async () => {
      await first.promise;
      order.push(1);
    });
    const p2 = gate.run(() => {
      order.push(2);
      return Promise.resolve();
    });
    const p3 = gate.run(() => {
      order.push(3);
      return Promise.resolve();
    });
    first.done();
    await Promise.all([p1, p2, p3]);
    expect(order).toEqual([1, 2, 3]);
    expect(gate.active).toBe(0);
  });

  it("con la cola llena rechaza al instante y la excepción del trabajo libera el cupo", async () => {
    const gate = new LegacyVerifyGate({ maxConcurrent: 1, maxWaitMs: 1000, maxQueue: 1 });
    const hold = deferred();
    const p1 = gate.run(() => hold.promise);
    const p2 = gate.run(() => Promise.resolve());
    await expect(gate.run(() => Promise.resolve())).rejects.toBeInstanceOf(LegacyVerifyBusyError);
    hold.done();
    await Promise.all([p1, p2]);
    await expect(gate.run(() => Promise.reject(new Error("x")))).rejects.toThrow("x");
    expect(gate.active).toBe(0);
  });

  it("saturado → busy (no es una clave mala); verify() sigue dando false; Argon2id no pasa por el limitador", async () => {
    const h = await bcrypt.hash("clave", 4);
    legacyVerifyGate.configure({ maxConcurrent: 1, maxWaitMs: 0, maxQueue: 0 });
    const hold = deferred();
    const occupying = legacyVerifyGate.run(() => hold.promise);
    try {
      expect(await verifyPasswordOutcome(h, "clave")).toBe("busy");
      expect(await verifyPassword(h, "clave")).toBe(false);
      expect(await new PasswordVerifier().verifyOutcome(h, "clave")).toBe("busy");
      expect(await new PasswordVerifier().verify(h, "clave")).toBe(false);
      const a = await hashPassword("clave");
      expect(await verifyPasswordOutcome(a, "clave")).toBe("valid");
    } finally {
      hold.done();
      await occupying;
      legacyVerifyGate.configure({ maxConcurrent: 2, maxWaitMs: 2000, maxQueue: 16 });
    }
    expect(await verifyPasswordOutcome(h, "clave")).toBe("valid");
    expect(await verifyPasswordOutcome(h, "otra")).toBe("invalid");
  });
});
