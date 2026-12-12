import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { inspect } from "node:util";
import { afterAll, describe, expect, it } from "vitest";
import { GuardianError, NotImplementedError } from "../src/errors.js";
import {
  KeyRing,
  checkSegment,
  decVersion,
  gkdDelegate,
  gkdSk,
  versionPolicy,
} from "../src/gkd.js";
import {
  EnvMasterKeyProvider,
  FileMasterKeyProvider,
  KmsMasterKeyProvider,
  Pkcs11MasterKeyProvider,
  keyRingFromProvider,
} from "../src/masterkey.js";
import { LruTtlCache } from "../src/lru.js";

const ROOT_HEX = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const ROOT = Buffer.from(ROOT_HEX, "hex");

describe("KeyRing", () => {
  it("no expone el material en toString, toJSON ni inspect", () => {
    const r = new KeyRing([{ version: 1, root: ROOT, state: "active" }]);
    for (const out of [r.toString(), JSON.stringify(r), inspect(r), String(r)]) {
      expect(out).not.toContain(ROOT_HEX);
      expect(out).toContain("redacted");
    }
  });

  it("valida versiones, largo de la ROOT y duplicados", () => {
    expect(() => new KeyRing([{ version: 0, root: ROOT, state: "active" }])).toThrow(GuardianError);
    expect(
      () => new KeyRing([{ version: 1, root: ROOT.subarray(0, 31), state: "active" }]),
    ).toThrow(expect.objectContaining({ code: "ROOT_TOO_SHORT" }));
    const dup = { version: 1, root: ROOT, state: "active" } as const;
    expect(() => new KeyRing([dup, dup])).toThrow(
      expect.objectContaining({ code: "DUPLICATE_VERSION" }),
    );
  });

  it("aplica la política de estados", () => {
    const r = new KeyRing([
      { version: 1, root: ROOT, state: "retired" },
      { version: 2, root: ROOT, state: "verify-only" },
      { version: 3, root: ROOT, state: "active" },
    ]);
    expect(r.activeVersion()).toBe(3);
    expect(r.versions()).toEqual([1, 2, 3]);
    expect(() => {
      r.requireActive(2);
    }).toThrow(expect.objectContaining({ code: "VERSION_NOT_ACTIVE" }));
    expect(() => {
      r.requireActive(9);
    }).toThrow(expect.objectContaining({ code: "UNKNOWN_VERSION" }));
    expect(() => {
      r.requireReadable(1);
    }).toThrow(expect.objectContaining({ code: "VERSION_RETIRED" }));
    expect(() => {
      r.requireReadable(9);
    }).toThrow(expect.objectContaining({ code: "UNKNOWN_VERSION" }));
    expect(() => r.derive("kek", 2, [], "issue")).toThrow(
      expect.objectContaining({ code: "VERSION_NOT_ACTIVE" }),
    );
    expect(r.derive("kek", 2, [], "validate")).toHaveLength(32);
    expect(() => r.derive("kek", 1, [], "validate")).toThrow(
      expect.objectContaining({ code: "VERSION_RETIRED" }),
    );
    expect(() => r.derive("kek", 7, [], "validate")).toThrow(
      expect.objectContaining({ code: "UNKNOWN_VERSION" }),
    );
  });

  it("sin versión activa falla; destroy vacía el ring", () => {
    const r = new KeyRing([{ version: 1, root: ROOT, state: "verify-only" }]);
    expect(() => r.activeVersion()).toThrow(expect.objectContaining({ code: "NO_ACTIVE_VERSION" }));
    r.destroy();
    expect(r.versions()).toEqual([]);
  });

  it("copia la ROOT: borrar el original no afecta al ring", () => {
    const copy = Buffer.from(ROOT);
    const r = new KeyRing([{ version: 1, root: copy, state: "active" }]);
    const before = r.derive("kek", 1, [], "issue");
    copy.fill(0);
    expect(r.derive("kek", 1, [], "issue").equals(before)).toBe(true);
  });
});

describe("GKD-1 auxiliares", () => {
  it("delegación de subárbol equivale a derivar desde la ROOT", () => {
    const sub = gkdSk(ROOT, "apikey", 1, ["tenant:acme"]);
    expect(
      gkdDelegate(sub, ["client:c1", "gen:2"]).equals(
        gkdSk(ROOT, "apikey", 1, ["tenant:acme", "client:c1", "gen:2"]),
      ),
    ).toBe(true);
  });

  it("valida segmentos, versiones y política", () => {
    expect(() => {
      checkSegment(5);
    }).toThrow();
    expect(() => {
      checkSegment("tenant:a\u0001b");
    }).toThrow();
    expect(() => {
      checkSegment("tenant:" + "x".repeat(250));
    }).toThrow();
    expect(() => {
      checkSegment("Tenant:a");
    }).toThrow();
    expect(() => {
      checkSegment("tenant:");
    }).toThrow();
    expect(() => {
      checkSegment("tenant:a:b");
    }).not.toThrow();
    expect(() => decVersion(2 ** 32)).toThrow();
    expect(() => decVersion("1")).toThrow();
    expect(decVersion(2 ** 32 - 1)).toBe("4294967295");
    expect(() => {
      versionPolicy("bogus", "issue");
    }).toThrow();
    expect(() => {
      versionPolicy("active", "bogus");
    }).toThrow();
  });
});

describe("MasterKeyProvider", () => {
  const warnings: string[] = [];
  let dir = "";
  afterAll(async () => {
    if (dir !== "") await rm(dir, { recursive: true, force: true });
  });

  it("env: avisa que es solo para desarrollo y define estados por defecto", async () => {
    const p = new EnvMasterKeyProvider({
      env: { GUARDIAN_ROOT_V1: ROOT_HEX, GUARDIAN_ROOT_V2: ROOT_HEX, OTRA: "x" },
      onWarn: (m) => warnings.push(m),
    });
    const ring = await keyRingFromProvider(p);
    expect(warnings).toHaveLength(1);
    expect(ring.stateOf(1)).toBe("verify-only");
    expect(ring.stateOf(2)).toBe("active");
  });

  it("env: estados explícitos y errores de configuración", async () => {
    const mk = (env: Record<string, string>) =>
      new EnvMasterKeyProvider({ env, prefix: "K_", onWarn: () => undefined }).load();
    const ok = await mk({
      K_1: ROOT_HEX,
      K_2: ROOT_HEX,
      GUARDIAN_ROOT_STATES: "1:active,2:retired",
    });
    expect(ok.map((m) => m.state)).toEqual(["active", "retired"]);
    await expect(mk({ K_1: ROOT_HEX, GUARDIAN_ROOT_STATES: "9:active" })).rejects.toMatchObject({
      code: "BAD_PROVIDER_CONFIG",
    });
    await expect(mk({ K_1: ROOT_HEX, GUARDIAN_ROOT_STATES: "1:zzz" })).rejects.toMatchObject({
      code: "BAD_PROVIDER_CONFIG",
    });
    await expect(mk({})).rejects.toMatchObject({ code: "MASTER_KEY_MISSING" });
    await expect(mk({ K_1: "zz" })).rejects.toMatchObject({ code: "BAD_ENCODING" });
  });

  it("file: lee un archivo por versión", async () => {
    dir = await mkdtemp(join(tmpdir(), "gdn-"));
    const f1 = join(dir, "v1");
    const f2 = join(dir, "v2");
    await writeFile(f1, ROOT_HEX + "\n");
    await writeFile(f2, ROOT_HEX);
    const ring = await keyRingFromProvider(new FileMasterKeyProvider({ files: { 1: f1, 2: f2 } }));
    expect(ring.activeVersion()).toBe(2);
    const forced = await new FileMasterKeyProvider({
      files: { 1: f1 },
      states: { 1: "retired" },
    }).load();
    expect(forced[0]?.state).toBe("retired");
    await expect(new FileMasterKeyProvider({ files: {} }).load()).rejects.toMatchObject({
      code: "MASTER_KEY_MISSING",
    });
  });

  it("kms: desenvuelve la ROOT y borra la copia del KMS", async () => {
    const wrapped = Buffer.from("wrapped");
    const unwrapped = Buffer.from(ROOT);
    const kms = {
      name: "aws-kms",
      unwrap: (w: Uint8Array) =>
        Promise.resolve(Buffer.from(w).equals(wrapped) ? unwrapped : Buffer.alloc(0)),
    };
    const p = new KmsMasterKeyProvider({ kms, wrapped: { 1: wrapped } });
    expect(p.name).toBe("aws-kms");
    const [m] = await p.load();
    expect(m?.state).toBe("active");
    expect(unwrapped.every((b) => b === 0)).toBe(true);
    await expect(new KmsMasterKeyProvider({ kms, wrapped: {} }).load()).rejects.toMatchObject({
      code: "MASTER_KEY_MISSING",
    });
  });

  it("pkcs11: declarado pero no implementado", async () => {
    const p = new Pkcs11MasterKeyProvider();
    await expect(p.load()).rejects.toBeInstanceOf(NotImplementedError);
    await expect(p.load()).rejects.toMatchObject({ code: "NOT_IMPLEMENTED" });
  });
});

describe("LruTtlCache", () => {
  it("expira por TTL, descarta el menos usado e invalida", () => {
    let now = 0;
    const c = new LruTtlCache<number>(2, 60, () => now);
    c.set("a", 1);
    c.set("b", 2);
    expect(c.get("a")).toBe(1); // a pasa a ser el más reciente
    c.set("c", 3); // desaloja b
    expect(c.get("b")).toBeUndefined();
    expect(c.size).toBe(2);
    c.invalidate("a");
    expect(c.get("a")).toBeUndefined();
    now = 61;
    expect(c.get("c")).toBeUndefined();
  });

  it("rechaza un TTL mayor a 60 s o parámetros inválidos", () => {
    expect(() => new LruTtlCache(1, 61, () => 0)).toThrow(GuardianError);
    expect(() => new LruTtlCache(1, 0, () => 0)).toThrow(GuardianError);
    expect(() => new LruTtlCache(0, 10, () => 0)).toThrow(GuardianError);
  });
});
