import { inspect } from "node:util";
import { describe, expect, it } from "vitest";
import { MemoryAuditSink } from "../src/audit.js";
import { toHex } from "../src/bytes.js";
import {
  type WrappedKey,
  checkUse,
  headerBytes,
  jwkThumbprint,
  kcv,
  notAfterEpoch,
  parseHeader,
  unwrapKey,
  unwrapRaw,
  verifyKcv,
  wrapKey,
  type GkbHeader,
} from "../src/gkb.js";
import { KeyRing } from "../src/gkd.js";

const ring = (): KeyRing =>
  new KeyRing([
    { version: 1, root: Buffer.alloc(32, 1), state: "active" },
    { version: 2, root: Buffer.alloc(32, 2), state: "retired" },
  ]);
const KEY = Buffer.alloc(32, 0x42);
const header = (over: Partial<GkbHeader> = {}): GkbHeader => ({
  alg: "aes-256",
  usage: "encrypt",
  mode: "both",
  exportability: "trusted",
  version: 1,
  kid: "kek-1",
  notAfter: "2030-01-01T00:00:00Z",
  ...over,
});
const code = (c: string): unknown => expect.objectContaining({ code: c });

describe("WrappedKey (enforcement y auditoría)", () => {
  it("entrega el material solo para el uso declarado y audita", () => {
    const audit = new MemoryAuditSink();
    const w = unwrapKey(ring(), wrapKey(ring(), header(), KEY), audit);
    const out = w.withKey("encrypt", { now: 1_700_000_000, actor: "svc" }, (k) =>
      Buffer.from(k).toString("hex"),
    );
    expect(out).toBe(KEY.toString("hex"));
    expect(audit.events.at(-1)).toMatchObject({ action: "use", kid: "kek-1", kcv: kcv(KEY) });
  });

  it("rechaza y audita (con KCV y motivo, sin material) un uso indebido", () => {
    const audit = new MemoryAuditSink();
    const w = unwrapKey(ring(), wrapKey(ring(), header(), KEY), audit);
    expect(() => w.withKey("sign", { now: 1_700_000_000, actor: "svc" }, () => 1)).toThrowError(
      code("USAGE_VIOLATION"),
    );
    expect(audit.events.at(-1)).toMatchObject({
      action: "reject",
      reason: "sign:USAGE_VIOLATION",
      kcv: kcv(KEY),
      actor: "svc",
    });
    expect(JSON.stringify(audit.events)).not.toContain(KEY.toString("hex"));
  });

  it("exportability: none nunca exporta; trusted exige destino de confianza; any exporta", () => {
    const mk = (exportability: GkbHeader["exportability"]): WrappedKey =>
      unwrapKey(ring(), wrapKey(ring(), header({ exportability }), KEY));
    const ctx = { now: 1_700_000_000, actor: "a" };
    expect(() => mk("none").exportKey(ctx)).toThrowError(code("EXPORT_DENIED"));
    expect(() => mk("trusted").exportKey(ctx)).toThrowError(code("EXPORT_DENIED"));
    expect(
      mk("trusted")
        .exportKey({ ...ctx, destinationTrusted: true })
        .equals(KEY),
    ).toBe(true);
    expect(mk("any").exportKey(ctx).equals(KEY)).toBe(true);
  });

  it("una clave vencida se rechaza; el instante exacto de notAfter es válido", () => {
    const w = unwrapKey(ring(), wrapKey(ring(), header({ notAfter: "2024-01-01T00:00:00Z" }), KEY));
    const at = notAfterEpoch("2024-01-01T00:00:00Z");
    expect(w.withKey("encrypt", { now: at, actor: "a" }, () => "ok")).toBe("ok");
    expect(() => w.withKey("encrypt", { now: at + 1, actor: "a" }, () => 1)).toThrowError(
      code("EXPIRED"),
    );
  });

  it("destroy borra el material y bloquea todo uso posterior", () => {
    const audit = new MemoryAuditSink();
    const w = unwrapKey(ring(), wrapKey(ring(), header(), KEY), audit);
    let leaked: Uint8Array = new Uint8Array();
    w.withKey("encrypt", { now: 1, actor: "a" }, (k) => {
      leaked = k;
    });
    w.destroy("a", 2);
    w.destroy("a", 3);
    expect(leaked.every((b) => b === 0)).toBe(true);
    expect(audit.events.filter((e) => e.action === "destroy")).toHaveLength(1);
    expect(() => w.withKey("encrypt", { now: 1, actor: "a" }, () => 1)).toThrowError(
      code("KEY_DESTROYED"),
    );
    expect(() => w.exportKey({ now: 1, actor: "a" })).toThrowError(code("KEY_DESTROYED"));
  });

  it("toString, toJSON e inspect enmascaran el material", () => {
    const w = unwrapKey(ring(), wrapKey(ring(), header(), KEY));
    for (const out of [String(w), JSON.stringify(w), inspect(w)]) {
      expect(out).not.toContain(KEY.toString("hex"));
      expect(out).not.toContain(KEY.toString("base64"));
      expect(out).toContain("kek-1");
    }
    expect(w.kcv).toBe(kcv(KEY));
  });

  it("wrap exige versión activa; unwrap rechaza versión retirada o desconocida", () => {
    expect(() => wrapKey(ring(), header({ version: 2 }), KEY)).toThrowError(
      code("VERSION_NOT_ACTIVE"),
    );
    expect(() => wrapKey(ring(), header({ version: 9 }), KEY)).toThrowError(
      code("UNKNOWN_VERSION"),
    );
    const block = wrapKey(ring(), header(), KEY);
    const retired = new KeyRing([{ version: 1, root: Buffer.alloc(32, 1), state: "retired" }]);
    expect(() => unwrapRaw(retired, block)).toThrowError(code("VERSION_RETIRED"));
    const unknown = new KeyRing([{ version: 5, root: Buffer.alloc(32, 1), state: "active" }]);
    expect(() => unwrapRaw(unknown, block)).toThrowError(code("UNKNOWN_VERSION"));
  });
});

describe("GKB-1 formato", () => {
  it("parseHeader rechaza prefijo, bytes sobrantes, truncados y UTF-8 inválido", () => {
    const hb = headerBytes(header());
    expect(parseHeader(hb)).toMatchObject({ kid: "kek-1", version: 1 });
    expect(() => parseHeader(Buffer.concat([Buffer.from("XXXX"), hb.subarray(4)]))).toThrowError(
      code("BAD_HEADER"),
    );
    expect(() => parseHeader(Buffer.concat([hb, Buffer.from([0])]))).toThrowError(
      code("BAD_HEADER"),
    );
    expect(() => parseHeader(hb.subarray(0, hb.length - 3))).toThrowError(code("BAD_HEADER"));
    expect(() => parseHeader(hb.subarray(0, 5))).toThrowError(code("BAD_HEADER"));
    const bad = Buffer.from(hb);
    bad[bad.indexOf(Buffer.from("kek-1"))] = 0xff;
    expect(() => parseHeader(bad)).toThrowError(code("BAD_HEADER"));
    expect(toHex(hb).startsWith("474b4231")).toBe(true);
  });

  it("notAfter: fechas inexistentes y formatos inválidos", () => {
    expect(notAfterEpoch("")).toBe(-1);
    for (const s of [
      "2024-02-30T00:00:00Z",
      "2024-13-01T00:00:00Z",
      "0000-01-01T00:00:00Z",
      "2024-01-01T24:00:00Z",
      "2024-01-01T00:00:60Z",
      "2024-01-01 00:00:00Z",
      "2024-01-01T00:00:00+00:00",
    ]) {
      expect(() => notAfterEpoch(s), s).toThrowError(code("INVALID_NOT_AFTER"));
    }
    expect(notAfterEpoch("2024-02-29T00:00:00Z")).toBe(1709164800);
  });

  it("checkUse: operación desconocida y consistencia de atributos", () => {
    expect(() => checkUse(header(), "constructor", 1)).toThrowError(code("INVALID_OPERATION"));
    expect(() => checkUse(header({ usage: "sign", mode: "verify-only" }), "sign", 1)).toThrowError(
      code("INCONSISTENT_ATTRIBUTES"),
    );
    expect(() => checkUse(header({ notAfter: 5 as unknown as string }), "encrypt", 1)).toThrowError(
      code("INVALID_NOT_AFTER"),
    );
  });

  it("KCV: 6 hex; verifyKcv compara sin distinguir mayúsculas", () => {
    const c = kcv(KEY);
    expect(c).toMatch(/^[0-9a-f]{6}$/);
    expect(verifyKcv(KEY, c.toUpperCase())).toBe(true);
    expect(verifyKcv(KEY, "000000")).toBe(false);
  });

  it("thumbprint: Ed25519 y miembros faltantes", () => {
    const t = jwkThumbprint({ kty: "OKP", crv: "Ed25519", x: "abc" });
    expect(t.canonical).toBe('{"crv":"Ed25519","kty":"OKP","x":"abc"}');
    expect(() => jwkThumbprint({ kty: "EC", crv: "P-256", x: "a" })).toThrowError(
      code("UNSUPPORTED_KEY"),
    );
    expect(() => jwkThumbprint({ kty: "EC", crv: "P-256" })).toThrowError(code("UNSUPPORTED_KEY"));
  });
});
