// Utilidades de bajo nivel y casos de borde del parser JSON, bytes y errores.
import { describe, expect, it } from "vitest";
import {
  b62Encode,
  b62ToBigInt,
  b62ToBytes,
  b64uDecode,
  crc32,
  ctEqual,
  fromHex,
  hasControl,
  lp,
  lpRead,
  toHex,
  wipe,
} from "../src/bytes.js";
import { GuardianError, NotImplementedError, fail } from "../src/errors.js";
import { hkdfExpand } from "../src/hkdf.js";
import { JsonFloat, isJsonObject, parseStrictJson, parseStrictJsonBytes } from "../src/json.js";
import { MemoryAuditSink, NULL_AUDIT } from "../src/audit.js";
import { gfInv, gfMul } from "../src/sss.js";

const code = (c: string): unknown => expect.objectContaining({ code: c });

describe("bytes", () => {
  it("CRC32 IEEE coincide con el valor conocido de '123456789'", () => {
    expect(crc32(Buffer.from("123456789"))).toBe(0xcbf43926);
  });

  it("hex y b64u estrictos", () => {
    expect(() => fromHex("abc")).toThrowError(code("BAD_ENCODING"));
    expect(() => fromHex("zz")).toThrowError(code("BAD_ENCODING"));
    expect(toHex(fromHex("00ff"))).toBe("00ff");
    for (const s of ["a", "ab=", "a+b/", "AB", "AAAA\n"]) {
      if (s === "AB") continue; // 'AB' decodifica a 1 byte pero no es canónico
      expect(() => b64uDecode(s), s).toThrowError(code("BAD_ENCODING"));
    }
    expect(() => b64uDecode("AB")).toThrowError(code("BAD_ENCODING"));
    expect(() => b64uDecode(5 as unknown as string)).toThrowError(code("BAD_ENCODING"));
  });

  it("LP rechaza más de 65535 bytes y lpRead valida límites", () => {
    expect(() => lp(Buffer.alloc(65536))).toThrowError(code("LP_TOO_LONG"));
    expect(lp(Buffer.alloc(65535))).toHaveLength(65537);
    expect(() => lpRead(Buffer.from([0, 5, 1]), 0)).toThrowError(code("BAD_HEADER"));
    expect(() => lpRead(Buffer.from([0]), 0)).toThrowError(code("BAD_HEADER"));
  });

  it("b62: overflow, entrada vacía y alfabeto", () => {
    expect(() => b62Encode(Buffer.alloc(32, 255), 6)).toThrowError(code("B62_OVERFLOW"));
    expect(b62Encode(Buffer.alloc(0), 3)).toBe("000");
    expect(() => b62ToBigInt("a_b")).toThrowError(code("BAD_ENCODING"));
    expect(() => b62ToBytes("zzzzzzzzzzzz", 4)).toThrowError(code("B62_OVERFLOW"));
  });

  it("ctEqual y wipe", () => {
    expect(ctEqual("abc", "abc")).toBe(true);
    expect(ctEqual("abc", "abd")).toBe(false);
    expect(ctEqual("abc", "abcd")).toBe(false);
    expect(ctEqual(Buffer.from("x"), "x")).toBe(true);
    const b = Buffer.from("secreto");
    wipe(b);
    expect(b.every((x) => x === 0)).toBe(true);
    expect(hasControl("a\u0000b")).toBe(true);
    expect(hasControl("áéí")).toBe(false);
  });

  it("HKDF valida el largo", () => {
    expect(() => hkdfExpand(Buffer.alloc(32), Buffer.alloc(0), 8161)).toThrowError(
      code("HKDF_LENGTH"),
    );
    expect(() => hkdfExpand(Buffer.alloc(32), Buffer.alloc(0), -1)).toThrowError(
      code("HKDF_LENGTH"),
    );
    expect(hkdfExpand(Buffer.alloc(32), Buffer.alloc(0), 0)).toHaveLength(0);
  });
});

describe("GF(256)", () => {
  it("es conmutativo, tiene identidad y a·a⁻¹ = 1 para todo a ≠ 0", () => {
    for (let a = 1; a < 256; a++) {
      expect(gfMul(a, 1)).toBe(a);
      expect(gfMul(a, gfInv(a))).toBe(1);
      expect(gfMul(a, 0x53)).toBe(gfMul(0x53, a));
    }
  });
});

describe("JSON estricto", () => {
  it("rechaza duplicados (también anidados), basura, profundidad y UTF-8 inválido", () => {
    expect(() => parseStrictJson('{"a":1,"a":2}')).toThrowError(code("BAD_JSON"));
    expect(() => parseStrictJson('{"x":{"a":1,"a":2}}')).toThrowError(code("BAD_JSON"));
    for (const s of [
      "",
      "{",
      "[1,",
      '{"a"}',
      '{"a":}',
      "tru",
      "[1 2]",
      '{"a":1,}',
      "1 2",
      '"x',
      '"\\u00zz"',
      "01",
      "-",
      "{1:2}",
      "[}",
    ]) {
      expect(() => parseStrictJson(s), s).toThrowError(code("BAD_JSON"));
    }
    expect(() => parseStrictJson("[".repeat(100) + "]".repeat(100))).toThrowError(code("BAD_JSON"));
    expect(() => parseStrictJsonBytes(Buffer.from([0xff, 0xfe]))).toThrowError(code("BAD_JSON"));
  });

  it("distingue enteros, flotantes y enteros no seguros", () => {
    const v = parseStrictJson(
      '{"i":5,"f":1.0,"e":1e2,"big":12345678901234567890,"n":null,"t":true,"s":"\\u00e1","a":[1,[2]]}',
    );
    expect(isJsonObject(v)).toBe(true);
    if (!isJsonObject(v)) return;
    expect(v["i"]).toBe(5);
    expect(v["f"]).toBeInstanceOf(JsonFloat);
    expect(v["e"]).toBeInstanceOf(JsonFloat);
    expect(v["big"]).toBeInstanceOf(JsonFloat);
    expect(v["s"]).toBe("á");
    expect(isJsonObject(v["f"])).toBe(false);
    expect(isJsonObject([])).toBe(false);
  });

  it("__proto__ es una clave más y no contamina el prototipo", () => {
    const v = parseStrictJson('{"__proto__":{"polluted":true}}');
    expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined();
    expect(isJsonObject(v) && Object.hasOwn(v, "__proto__")).toBe(true);
  });
});

describe("errores y auditoría", () => {
  it("GuardianError lleva solo el código; NotImplementedError describe el faltante", () => {
    const e = new GuardianError("X");
    expect(e.message).toBe("X");
    expect(() => fail("Y")).toThrowError(code("Y"));
    const n = new NotImplementedError("pkcs11");
    expect(n.code).toBe("NOT_IMPLEMENTED");
    expect(n.detail).toContain("pkcs11");
  });

  it("los sinks de auditoría registran o ignoran", () => {
    const s = new MemoryAuditSink();
    s.record({ action: "generate", actor: "a", at: 1 });
    expect(s.events).toHaveLength(1);
    expect(() => NULL_AUDIT.record({ action: "generate", actor: "a", at: 1 })).not.toThrow();
  });
});
