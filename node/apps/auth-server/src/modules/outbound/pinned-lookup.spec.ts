import type { LookupAddress } from "node:dns";
import { describe, expect, it, vi } from "vitest";
import { parseCidrs } from "../../common/ip-policy";
import { createPinnedLookup } from "./outbound.service";

interface Reply {
  err: NodeJS.ErrnoException | null;
  address: string | LookupAddress[];
  family?: number;
}

function run(
  lookup: ReturnType<typeof createPinnedLookup>,
  options: { all?: boolean; family?: number } = {},
): Promise<Reply> {
  return new Promise((resolve) => {
    lookup("hooks.example.com", options, (err, address, family) => {
      resolve({ err, address, ...(family === undefined ? {} : { family }) });
    });
  });
}

const a = (address: string, family: 4 | 6 = 4): LookupAddress => ({ address, family });

describe("lookup con pinning", () => {
  it("devuelve solo direcciones aprobadas (all y no-all)", async () => {
    const lookup = createPinnedLookup([], vi.fn(), () => Promise.resolve([a("93.184.216.34")]));
    expect((await run(lookup, { all: true })).address).toEqual([a("93.184.216.34")]);
    const single = await run(lookup);
    expect(single.address).toBe("93.184.216.34");
    expect(single.family).toBe(4);
  });

  it("DNS rebinding: pública primero y privada después → la segunda resolución se bloquea", async () => {
    const answers = [[a("93.184.216.34")], [a("127.0.0.1")]];
    const onBlocked = vi.fn();
    const lookup = createPinnedLookup([], onBlocked, () => Promise.resolve(answers.shift() ?? []));
    expect((await run(lookup)).err).toBeNull();
    const second = await run(lookup);
    expect(second.err?.code).toBe("EDESTBLOCKED");
    expect(onBlocked).toHaveBeenCalledTimes(1);
  });

  it("respuesta mixta pública + privada → bloqueada entera", async () => {
    const onBlocked = vi.fn();
    const lookup = createPinnedLookup([], onBlocked, () =>
      Promise.resolve([a("93.184.216.34"), a("169.254.169.254")]),
    );
    const res = await run(lookup, { all: true });
    expect(res.err?.code).toBe("EDESTBLOCKED");
    expect(onBlocked).toHaveBeenCalled();
  });

  it("IPv6 interna y mapeada a loopback se bloquean", async () => {
    for (const ip of ["fd00::1", "::ffff:127.0.0.1", "fe80::1"]) {
      const lookup = createPinnedLookup([], vi.fn(), () => Promise.resolve([a(ip, 6)]));
      expect((await run(lookup)).err?.code, ip).toBe("EDESTBLOCKED");
    }
  });

  it("sin direcciones → bloqueado (fallo cerrado)", async () => {
    const lookup = createPinnedLookup([], vi.fn(), () => Promise.resolve([]));
    expect((await run(lookup)).err?.code).toBe("EDESTBLOCKED");
  });

  it("la excepción de CIDR permite la red propia y nada más", async () => {
    const allow = parseCidrs(["10.0.0.0/8"]);
    const ok = createPinnedLookup(allow, vi.fn(), () => Promise.resolve([a("10.2.3.4")]));
    expect((await run(ok)).err).toBeNull();
    const no = createPinnedLookup(allow, vi.fn(), () =>
      Promise.resolve([a("10.2.3.4"), a("127.0.0.1")]),
    );
    expect((await run(no)).err?.code).toBe("EDESTBLOCKED");
  });

  it("un error de DNS se propaga tal cual (no es un bloqueo)", async () => {
    const onBlocked = vi.fn();
    const lookup = createPinnedLookup([], onBlocked, () => Promise.reject(new Error("ENOTFOUND")));
    expect((await run(lookup)).err?.message).toBe("ENOTFOUND");
    expect(onBlocked).not.toHaveBeenCalled();
  });
});
